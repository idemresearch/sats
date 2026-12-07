use anyhow::{Context, Result, bail};
use sats_core::authz::{AlkanesScope, GRANT_FORMAT_VERSION, Grant, new_grant_id};
use sats_core::bitcoin::Network;
use sats_core::fmt::format_sats;
use sats_core::token;
use sats_wallet::config::network_name;
use sats_wallet::store::{Store, unix_now};

use crate::{keys, ui};

pub fn run(
    store: &Store,
    network: Network,
    args: &crate::cli::GrantArgs,
    json: bool,
) -> Result<()> {
    let agent = args.name.as_str();
    validate_agent_name(agent)?;
    let mode: sats_core::authz::GrantMode =
        args.mode.parse().map_err(|e: String| anyhow::anyhow!(e))?;
    let lifetime = humantime::parse_duration(&args.duration)
        .with_context(|| format!("invalid --for {:?} (try 24h, 7d)", args.duration))?
        .as_secs();
    if lifetime == 0 {
        bail!("--for must be a positive duration");
    }
    // Recipients are parsed and network-checked here, at the boundary,
    // and stored in the canonical spelling the intent digest hashes.
    // No --to means no allowlist: every recipient, as before.
    let allowed_recipients = if args.to.is_empty() {
        None
    } else {
        let mut list: Vec<String> = Vec::new();
        for address in &args.to {
            let normalized = std::str::FromStr::from_str(address)
                .map_err(|e| anyhow::anyhow!("invalid --to address: {e}"))
                .and_then(|a: sats_core::bitcoin::Address<_>| {
                    a.require_network(network).map_err(|_| {
                        anyhow::anyhow!(
                            "--to address {address} is not valid for {}",
                            network_name(network)
                        )
                    })
                })?
                .to_string();
            if !list.contains(&normalized) {
                list.push(normalized);
            }
        }
        Some(list)
    };
    let alkanes = alkanes_scope(args)?;
    let net_name = network_name(network);
    let replacing = store.load_grant(net_name, agent)?.is_some();
    // Resolve the launch context before issuing a token, so a path that
    // cannot be represented in shell instructions does not strand a grant.
    // A relay URL needs this device's relay link; check before the
    // password, so a missing link strands nothing.
    let relay = if args.relay {
        Some(sats_wallet::relay::load(store, network)?.with_context(|| {
            format!("no relay linked on {net_name} — run: sats relay link <URL>")
        })?)
    } else {
        None
    };
    let mcp_command = if json || relay.is_some() {
        None
    } else {
        Some(mcp_launch_command(store, net_name, agent)?)
    };

    if !json {
        let mut rows = vec![("Grant", agent.to_string())];
        rows.push((
            "Mode",
            match mode {
                sats_core::authz::GrantMode::Ask => {
                    "ask — every request needs your approval".to_string()
                }
                sats_core::authz::GrantMode::Observe => "observe — read-only".to_string(),
            },
        ));
        if let Some(list) = &allowed_recipients {
            for recipient in list {
                rows.push(("To", recipient.clone()));
            }
        }
        if let Some(max_tx) = args.max_tx {
            rows.push(("Max tx", format!("{} sat", format_sats(max_tx))));
        }
        rows.extend(alkanes_rows(&alkanes));
        rows.push(("For", ui::human_duration(lifetime)));
        ui::kv_rows(&rows);
    }

    // The password prompt IS the human authorization. Nothing derived
    // from it goes into the grant: the file that follows holds a policy
    // and a token hash, never key material.
    keys::verify_password(store)?;

    let issued = token::generate()?;
    let now = unix_now();
    let grant = Grant {
        format_version: GRANT_FORMAT_VERSION,
        agent: agent.to_string(),
        network: net_name.to_string(),
        max_tx_sat: args.max_tx,
        created_at: now,
        expires_at: now.saturating_add(lifetime),
        token_id: issued.token_id.clone(),
        token_hash: issued.token_hash.clone(),
        mode,
        allowed_recipients,
        alkanes,
        // The identity every request filed under this grant binds to:
        // 128 random bits, never reused by a re-issue.
        grant_id: new_grant_id().map_err(|e| anyhow::anyhow!(e))?,
    };
    // Under the grant lock so an in-flight request creation or approval
    // cannot interleave with this replacement.
    {
        let _lock = store.lock_grants(net_name)?;
        store.save_grant(net_name, &grant)?;
    }

    let relay_code = relay
        .as_ref()
        .map(|link| link.connection_code(&grant))
        .transpose()?;

    if json {
        // The token is emitted once, here, because there is nowhere else
        // it could come from later: only its hash is stored.
        let mut out = serde_json::json!({
            "agent": grant.agent,
            "mode": grant.mode.as_str(),
            "allowed_recipients": grant.allowed_recipients,
            "max_tx_sat": grant.max_tx_sat,
            "alkanes": grant.alkanes,
            "expires_at": grant.expires_at,
            "replaced": replacing,
            "grant_id": grant.grant_id,
            "token_id": grant.token_id,
            "token": &*issued.secret,
        });
        if let (Some(code), Some(link)) = (&relay_code, &relay) {
            out["relay_mcp_url"] = serde_json::Value::String(link.mcp_url());
            out["relay_code"] = serde_json::Value::String(code.to_string());
        }
        println!("{out}");
    } else {
        println!();
        if replacing {
            ui::ok(&format!(
                "granted  {agent} (previous grant replaced — its old token is now dead)"
            ));
        } else {
            ui::ok(&format!("granted  {agent}"));
        }
        println!();
        if let (Some(code), Some(link)) = (&relay_code, &relay) {
            println!("Add this MCP server to your agent (sign in with OAuth):");
            println!();
            println!("  {}", link.mcp_url());
            println!();
            println!("When it asks you to sign in, paste this connection code. It is the agent's");
            println!("credential at the relay: copy it now, sats cannot show it again.");
            println!();
            println!("{}", code.as_str());
            println!();
            println!("Bring requests here: sats relay sync --watch");
            if grant.mode == sats_core::authz::GrantMode::Ask {
                println!("Approve:             sats agent approve");
            }
            println!("Revoke:              sats agent revoke {agent}");
            return Ok(());
        }
        println!("Copy one command now; sats cannot recover its embedded token.");
        println!();
        let token_env = shell_quote(&format!("SATS_AGENT_TOKEN={}", *issued.secret));
        let mcp_command = mcp_command.expect("human output has a launch command");
        println!("ChatGPT desktop / Codex:");
        println!("codex mcp add sats --env {token_env} -- {mcp_command}");
        println!();
        println!("Claude Code (current project):");
        println!(
            "claude mcp add --transport stdio --scope local sats --env {token_env} -- {mcp_command}"
        );
        println!();
        if grant.mode == sats_core::authz::GrantMode::Ask {
            println!("Approve: sats agent approve");
        }
        println!("Revoke:  sats agent revoke {agent}");
    }
    Ok(())
}

/// Pin the same configuration and data locations, wallet, and network the
/// grant used. When the
/// config and data directories are identical (`--dir`, `SATS_DIR`, or the
/// macOS default), one explicit --dir is the shortest equivalent command.
/// A split default layout retains the directory resolver's roots and
/// removes a future client's SATS_DIR in the launched process itself.
fn mcp_launch_command(store: &Store, network: &str, agent: &str) -> Result<String> {
    let mut args = Vec::new();
    let config_dir = store.config_dir();
    let data_root = store.data_root();
    let pinned_dir = (config_dir == data_root).then_some(data_root);

    if pinned_dir.is_none() {
        let dirs = directories::BaseDirs::new().context("cannot determine home directory")?;
        args.extend(["env".into(), "-u".into(), "SATS_DIR".into()]);
        for (name, path) in [
            ("HOME", dirs.home_dir()),
            ("XDG_CONFIG_HOME", dirs.config_dir()),
            ("XDG_DATA_HOME", dirs.data_dir()),
        ] {
            args.push(format!("{name}={}", absolute_shell_path(path)?));
        }
    }
    args.extend([
        absolute_shell_path(
            &std::env::current_exe().context("cannot locate the running sats executable")?,
        )?,
        "--network".into(),
        network.into(),
    ]);
    // The wallet is pinned like the network: switching the default wallet
    // never moves an agent to another seed.
    if let Some(wallet) = store.wallet_name() {
        args.extend(["--wallet".into(), wallet.into()]);
    }
    if let Some(dir) = pinned_dir {
        args.extend(["--dir".into(), absolute_shell_path(dir)?]);
    }
    args.extend(["agent".into(), "serve".into()]);
    if agent.starts_with('-') {
        args.push("--".into());
    }
    args.push(agent.into());
    Ok(args
        .iter()
        .map(|arg| shell_quote(arg))
        .collect::<Vec<_>>()
        .join(" "))
}

fn absolute_shell_path(path: &std::path::Path) -> Result<String> {
    std::path::absolute(path)
        .context("cannot resolve wallet location for MCP instructions")?
        .to_str()
        .map(str::to_owned)
        .context("wallet location is not UTF-8; cannot print lossless MCP shell instructions")
}

fn shell_quote(value: &str) -> String {
    if !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_@%+=:,./-".contains(&b))
    {
        value.to_owned()
    } else {
        format!("'{}'", value.replace('\'', "'\"'\"'"))
    }
}

fn validate_agent_name(agent: &str) -> Result<()> {
    if !sats_core::authz::valid_agent_name(agent) {
        bail!("{}", sats_core::authz::AGENT_NAME_RULE);
    }
    Ok(())
}

/// The Alkanes scope the flags describe. Ids are resolved and stored in
/// the canonical spelling the intent digest hashes. A cap names an asset
/// the human evidently means to allow, so it allows it; `--allow-alkanes`
/// allows every asset and leaves the list empty.
fn alkanes_scope(args: &crate::cli::GrantArgs) -> Result<AlkanesScope> {
    let resolve = |flag: &str, asset: &str| {
        sats_alkanes::names::resolve(asset)
            .map(|id| id.to_string())
            .map_err(|e| anyhow::anyhow!("invalid {flag}: {e}"))
    };
    let mut scope = AlkanesScope {
        allow_wrap_frbtc: args.allow_wrap,
        ..Default::default()
    };
    for asset in &args.allow_asset {
        let id = resolve("--allow-asset", asset)?;
        if !scope.allowed_assets.contains(&id) {
            scope.allowed_assets.push(id);
        }
    }
    for entry in &args.max_asset {
        let (asset, cap) = entry
            .split_once('=')
            .with_context(|| format!("invalid --max-asset {entry:?} (try frbtc=100000)"))?;
        let id = resolve("--max-asset", asset)?;
        let cap = (!cap.is_empty() && cap.bytes().all(|b| b.is_ascii_digit()))
            .then(|| cap.parse::<u128>().ok())
            .flatten()
            .filter(|cap| *cap > 0)
            .with_context(|| {
                format!("invalid --max-asset {entry:?}: the cap is a positive whole number of base units")
            })?;
        if scope.max_asset_tx.insert(id.clone(), cap).is_some() {
            bail!("--max-asset names {id} more than once");
        }
        if !args.allow_alkanes && !scope.allowed_assets.contains(&id) {
            scope.allowed_assets.push(id);
        }
    }
    scope.allow_transfers = args.allow_alkanes || !scope.allowed_assets.is_empty();
    Ok(scope)
}

/// The scope as review rows.
fn alkanes_rows(scope: &AlkanesScope) -> Vec<(&'static str, String)> {
    let cap = |id: &str| {
        scope
            .max_asset_tx
            .get(id)
            .map(|cap| format!(", max {cap} base units"))
            .unwrap_or_default()
    };
    let mut rows = Vec::new();
    if scope.allow_transfers && scope.allowed_assets.is_empty() {
        rows.push(("Alkanes", "any asset".to_string()));
        for id in scope.max_asset_tx.keys() {
            rows.push(("Asset", format!("{id}{}", cap(id))));
        }
    } else if scope.allow_transfers {
        for id in &scope.allowed_assets {
            rows.push(("Asset", format!("{id}{}", cap(id))));
        }
    }
    if scope.allow_wrap_frbtc {
        rows.push(("Wrap", "BTC to frBTC".to_string()));
    }
    rows
}

/// The scope in one table cell, for `agent list`.
pub fn alkanes_summary(scope: &AlkanesScope) -> String {
    let mut parts = Vec::new();
    if scope.allow_transfers && scope.allowed_assets.is_empty() {
        parts.push("any".to_string());
    } else if scope.allow_transfers {
        parts.push(scope.allowed_assets.join(","));
    }
    if scope.allow_wrap_frbtc {
        parts.push("wrap".to_string());
    }
    if parts.is_empty() {
        "—".to_string()
    } else {
        parts.join(" + ")
    }
}
