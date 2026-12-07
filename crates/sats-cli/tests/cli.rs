//! End-to-end CLI tests. Fully offline and deterministic: every test gets
//! its own SATS_DIR and uses SATS_PASSWORD instead of a prompt.

mod common;

use common::{init_wallet, json_stdout, sats, write_mock_provider};
use predicates::prelude::*;
use tempfile::TempDir;

#[test]
fn init_receive_balance_flow() {
    let dir = TempDir::new().unwrap();
    init_wallet(&dir);

    // Fresh signet taproot address, then the next index.
    sats(&dir)
        .arg("receive")
        .assert()
        .success()
        .stdout(predicate::str::contains("tb1p"))
        .stdout(predicate::str::contains("index 0"));
    let out = sats(&dir).args(["receive", "--json"]).assert().success();
    let json: serde_json::Value =
        serde_json::from_slice(&out.get_output().stdout).expect("json output");
    assert_eq!(json["index"], 1);
    assert!(json["address"].as_str().unwrap().starts_with("tb1p"));

    let out = sats(&dir)
        .args(["balance", "--offline", "--json"])
        .assert()
        .success();
    let json: serde_json::Value =
        serde_json::from_slice(&out.get_output().stdout).expect("json output");
    assert_eq!(json["balance_sat"], 0);
    assert_eq!(json["synced"], false);
}

#[test]
fn init_refuses_existing_wallet() {
    let dir = TempDir::new().unwrap();
    init_wallet(&dir);
    sats(&dir)
        .arg("init")
        .assert()
        .failure()
        .stderr(predicate::str::contains("already exists"))
        .stderr(predicate::str::contains(
            "Use `sats balance` or `sats receive`",
        ))
        .stderr(predicate::str::contains("sats wallet create <name>"))
        .stderr(predicate::str::contains("delete").not());
}

/// Pull the mnemonic out of `sats init`'s stdout (indented six-word rows).
fn mnemonic_from_init(stdout: &[u8]) -> String {
    let text = String::from_utf8_lossy(stdout);
    let words: Vec<&str> = text
        .lines()
        .filter(|line| line.starts_with("  "))
        .flat_map(|line| line.split_whitespace())
        .collect();
    assert_eq!(words.len(), 12, "expected a 12-word mnemonic in: {text}");
    words.join(" ")
}

#[test]
fn restore_recovers_the_same_wallet() {
    let original = TempDir::new().unwrap();
    let out = sats(&original)
        .arg("init")
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let mnemonic = mnemonic_from_init(&out);
    let addr = sats(&original)
        .args(["receive", "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let addr: serde_json::Value = serde_json::from_slice(&addr).unwrap();

    let restored = TempDir::new().unwrap();
    sats(&restored)
        .args(["init", "--restore"])
        .write_stdin(format!("{mnemonic}\n"))
        .assert()
        .success()
        .stdout(predicate::str::contains("phrase is valid"))
        .stdout(predicate::str::contains("wallet restored  signet"));
    let restored_addr = sats(&restored)
        .args(["receive", "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let restored_addr: serde_json::Value = serde_json::from_slice(&restored_addr).unwrap();
    assert_eq!(addr["address"], restored_addr["address"]);
}

#[test]
fn restore_names_the_mistyped_word() {
    let dir = TempDir::new().unwrap();
    sats(&dir)
        .args(["init", "--restore"])
        .write_stdin("abandon abandon zzzz abandon abandon abandon abandon abandon abandon abandon abandon about\n")
        .assert()
        .failure()
        .stderr(predicate::str::contains("word 3"))
        .stderr(predicate::str::contains("Nothing was stored"));
}

#[test]
fn restore_explains_a_checksum_failure() {
    let dir = TempDir::new().unwrap();
    sats(&dir)
        .args(["init", "--restore"])
        .write_stdin(format!("{}\n", ["abandon"; 12].join(" ")))
        .assert()
        .failure()
        .stderr(predicate::str::contains("checksum"))
        .stderr(predicate::str::contains("cannot affect your funds"));
}

#[test]
fn restore_refuses_existing_seed() {
    let dir = TempDir::new().unwrap();
    init_wallet(&dir);
    sats(&dir)
        .args(["init", "--restore"])
        .write_stdin("ignored\n")
        .assert()
        .failure()
        .stderr(predicate::str::contains("already has a seed"))
        .stderr(predicate::str::contains("sats wallet import <name>"));
}

/// The test-network policy holds at every entry point: the flag, the
/// config, wallet creation, the agent server, and approval. Each refusal
/// happens before anything is written.
#[test]
fn mainnet_is_refused_everywhere() {
    let refused = |dir: &TempDir, args: &[&str], expect: &str| {
        sats(dir)
            .args(args)
            .assert()
            .failure()
            .stderr(predicate::str::contains("mainnet is not supported"))
            .stderr(predicate::str::contains(expect));
        assert!(
            !dir.path().join("wallets/main/mainnet").exists(),
            "{args:?}"
        );
    };

    let fresh = TempDir::new().unwrap();
    refused(&fresh, &["--network", "mainnet", "init"], "use signet");
    assert!(!fresh.path().join("wallets/main/seed.sealed").exists());
    assert!(!fresh.path().join("config.toml").exists());

    let dir = TempDir::new().unwrap();
    init_wallet(&dir);
    for args in [
        &["--network", "bitcoin", "balance", "--offline"][..],
        &["--network", "mainnet", "receive"],
        &["--network", "mainnet", "agent", "grant", "claude"],
        &["--network", "mainnet", "agent", "approve"],
        &["--network", "mainnet", "agent", "serve", "claude"],
    ] {
        refused(&dir, args, "use signet");
    }

    let config = dir.path().join("config.toml");
    std::fs::write(&config, "network = \"mainnet\"\n").unwrap();
    refused(&dir, &["receive"], "set network = \"signet\"");

    std::fs::write(
        &config,
        "network = \"signet\"\n\n[mainnet]\nchain = \"mempool\"\n",
    )
    .unwrap();
    refused(&dir, &["receive"], "remove [mainnet]");
}

#[test]
fn init_extends_seed_to_second_network() {
    let dir = TempDir::new().unwrap();
    init_wallet(&dir);
    sats(&dir)
        .args(["init", "--network", "testnet4"])
        .assert()
        .success()
        .stdout(predicate::str::contains("wallet extended to testnet4"));
    // Signet stays the configured default network.
    let config = std::fs::read_to_string(dir.path().join("config.toml")).unwrap();
    assert!(config.contains("network = \"signet\""));
}

#[test]
fn network_shows_default_and_override_without_writing() {
    let dir = TempDir::new().unwrap();
    sats(&dir)
        .arg("network")
        .assert()
        .success()
        .stdout("signet (default)\n");
    let view = json_stdout(
        sats(&dir)
            .args(["--network", "regtest", "network", "--json"])
            .assert()
            .success(),
    );
    assert_eq!(view["network"], "regtest");
    assert_eq!(view["default_network"], "signet");
    sats(&dir)
        .args(["network", "--network", "testnet4"])
        .assert()
        .success()
        .stdout("testnet4 (override; default: signet)\n");
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[test]
fn network_use_is_local_and_rejects_unsupported_networks_without_saving() {
    let dir = TempDir::new().unwrap();
    // Selecting a default needs neither a wallet nor a provider connection.
    for network in ["testnet4", "regtest", "signet"] {
        let view = json_stdout(
            sats(&dir)
                .args(["network", "use", network, "--json"])
                .assert()
                .success(),
        );
        assert_eq!(view["network"], network);
        assert_eq!(view["default_network"], network);
        sats(&dir)
            .arg("network")
            .assert()
            .success()
            .stdout(format!("{network} (default)\n"));
    }
    let config_path = dir.path().join("config.toml");
    let before = std::fs::read(&config_path).unwrap();
    for (network, message) in [
        ("mainnet", "mainnet is not supported"),
        ("bitcoin", "mainnet is not supported"),
        ("testnet", "legacy testnet3 is not supported"),
        ("typo", "unknown network"),
    ] {
        sats(&dir)
            .args(["network", "use", network])
            .assert()
            .failure()
            .stderr(predicate::str::contains(message));
        assert_eq!(std::fs::read(&config_path).unwrap(), before);
    }
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(config_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}

#[test]
fn network_use_selects_wallet_and_preserves_provider_settings_and_grants() {
    let dir = TempDir::new().unwrap();
    init_wallet(&dir);
    sats(&dir)
        .args(["--network", "testnet4", "init"])
        .assert()
        .success();
    sats(&dir)
        .args(["agent", "grant", "claude"])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "sats --network signet --wallet main --dir",
        ));
    let grant_path = dir.path().join("wallets/main/signet/grants/claude.json");
    let grant = std::fs::read(&grant_path).unwrap();
    let signet_address = json_stdout(sats(&dir).args(["receive", "--json"]).assert().success());
    assert_eq!(signet_address["index"], 0);
    let config_path = dir.path().join("config.toml");
    // An unresolvable provider proves switching never connects. All network
    // settings and credentials must survive the change to the default.
    std::fs::write(
        &config_path,
        "network = \"signet\"\n[subfrost]\napi_key = \"fixture-key\"\n\
         [signet]\nchain = \"subfrost\"\nfee_target = 6\n\
         [testnet4]\nchain = \"esplora\"\nfee_target = 3\n\
         [testnet4.esplora]\nurl = \"http://127.0.0.1:1/api\"\nbearer = \"fixture-token\"\n",
    )
    .unwrap();
    let before: toml::Value =
        toml::from_str(&std::fs::read_to_string(&config_path).unwrap()).unwrap();
    sats(&dir)
        .args(["--network", "regtest", "network", "use", "testnet4"])
        .assert()
        .success()
        .stdout("testnet4 (default)\n");
    let mut after: toml::Value =
        toml::from_str(&std::fs::read_to_string(&config_path).unwrap()).unwrap();
    assert_eq!(after["network"].as_str(), Some("testnet4"));
    after["network"] = before["network"].clone();
    assert_eq!(after, before);
    assert_eq!(std::fs::read(&grant_path).unwrap(), grant);
    assert!(!dir.path().join("wallets/main/testnet4/grants").exists());
    let address = json_stdout(sats(&dir).args(["receive", "--json"]).assert().success());
    assert_eq!(address["index"], 0);
    let overridden = json_stdout(
        sats(&dir)
            .args(["--network", "signet", "receive", "--json"])
            .assert()
            .success(),
    );
    assert_eq!(overridden["index"], 1);
    sats(&dir)
        .arg("network")
        .assert()
        .success()
        .stdout("testnet4 (default)\n");
    let grants = json_stdout(
        sats(&dir)
            .args(["agent", "list", "--json"])
            .assert()
            .success(),
    );
    assert!(grants.as_array().unwrap().is_empty());
}

#[test]
fn wrong_password_is_rejected() {
    let dir = TempDir::new().unwrap();
    init_wallet(&dir);
    sats(&dir)
        .args(["init", "--network", "regtest"])
        .env("SATS_PASSWORD", "wrong-password")
        .assert()
        .failure()
        .stderr(predicate::str::contains("wrong password"));
}

#[test]
fn dry_run_with_no_funds_fails_cleanly() {
    let dir = TempDir::new().unwrap();
    init_wallet(&dir);
    write_mock_provider(&dir);
    sats(&dir)
        .args([
            "send",
            "tb1pvlnw9n2zuefmxzwmuz0763uajw8nmaattkhd8002g3ekejjspxtshu2q9n",
            "25000",
            "--fee-rate",
            "2",
            "--dry-run",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("Insufficient funds"));
}

#[test]
fn send_rejects_wrong_network_address() {
    let dir = TempDir::new().unwrap();
    init_wallet(&dir);
    // No provider config needed: address validation runs before any IO.
    sats(&dir)
        .args([
            "send",
            "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr",
            "1000",
            "--fee-rate",
            "2",
            "--dry-run",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("not valid for signet"));
}

#[test]
fn send_refuses_stale_state_when_sync_fails() {
    let dir = TempDir::new().unwrap();
    init_wallet(&dir);
    let mockdata = write_mock_provider(&dir);
    std::fs::write(mockdata.join("sync-error"), "indexer down").unwrap();
    sats(&dir)
        .args([
            "send",
            "tb1pvlnw9n2zuefmxzwmuz0763uajw8nmaattkhd8002g3ekejjspxtshu2q9n",
            "25000",
            "--fee-rate",
            "2",
            "--dry-run",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("refusing to plan on stale state"));
}

#[test]
fn dry_run_conflicts_with_yes() {
    let dir = TempDir::new().unwrap();
    sats(&dir)
        .args(["send", "tb1qexample", "1000", "--dry-run", "--yes"])
        .assert()
        .code(2);
}

/// The PSBT file workflow is gone: sats signs only what it prepared and
/// verified itself, never a file built elsewhere.
#[test]
fn psbt_file_commands_are_removed() {
    let dir = TempDir::new().unwrap();
    for args in [
        vec!["psbt", "inspect", "x.psbt"],
        vec!["psbt", "sign", "x.psbt"],
        vec!["send", "tb1qexample", "1000", "--export-psbt", "x.psbt"],
    ] {
        sats(&dir).args(&args).assert().code(2);
    }
}

#[test]
fn provider_flag_overrides_config() {
    let dir = TempDir::new().unwrap();
    init_wallet(&dir);
    // Config points at a mock that would fail; the CLI override replaces it
    // with one that works.
    let mockdata = write_mock_provider(&dir);
    std::fs::write(mockdata.join("sync-error"), "config provider down").unwrap();
    let override_data = dir.path().join("override-mockdata");
    std::fs::create_dir_all(&override_data).unwrap();
    let out = sats(&dir)
        .args([
            "balance",
            "--json",
            "--provider",
            &format!("esplora=file://{}", override_data.display()),
        ])
        .assert()
        .success();
    let json: serde_json::Value =
        serde_json::from_slice(&out.get_output().stdout).expect("json output");
    assert_eq!(json["synced"], true);
}

#[test]
fn provider_flag_rejects_bad_grammar() {
    let dir = TempDir::new().unwrap();
    init_wallet(&dir);
    sats(&dir)
        .args(["balance", "--provider", "mempool.space"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("KIND=URL"));
}

#[test]
fn provider_flag_is_one_chain_source() {
    let dir = TempDir::new().unwrap();
    init_wallet(&dir);
    sats(&dir)
        .args([
            "balance",
            "--provider",
            "esplora=http://a.invalid/PATHSECRET",
            "--provider",
            "subfrost=http://b.invalid/PATHSECRET",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("cannot be used multiple times"))
        .stderr(predicate::str::contains("PATHSECRET").not());
}

#[test]
fn provider_resolution_is_only_required_for_online_commands() {
    let dir = TempDir::new().unwrap();
    init_wallet(&dir);
    let txid = common::fund_wallet(&dir, &[100_000])[0].txid.to_string();
    let servers = common::write_unresolvable_providers(&dir);
    sats(&dir)
        .args(["agent", "grant", "claude"])
        .assert()
        .success();
    let grants = json_stdout(
        sats(&dir)
            .args(["agent", "list", "--json"])
            .assert()
            .success(),
    );
    assert_eq!(grants.as_array().unwrap().len(), 1);
    let first = json_stdout(sats(&dir).args(["receive", "--json"]).assert().success());
    let second = json_stdout(sats(&dir).args(["receive", "--json"]).assert().success());
    assert_ne!(first["address"], second["address"]);
    assert_eq!(
        second["index"].as_u64().unwrap(),
        first["index"].as_u64().unwrap() + 1
    );
    let balance = json_stdout(
        sats(&dir)
            .args(["balance", "--offline", "--json"])
            .assert()
            .success(),
    );
    assert_eq!(balance["balance_sat"], 100_000);
    assert_eq!(balance["synced"], false);
    let history = json_stdout(
        sats(&dir)
            .args(["history", "--offline", "--json"])
            .assert()
            .success(),
    );
    assert_eq!(history[0]["txid"], txid);
    sats(&dir)
        .args(["status", "--offline", "--json"])
        .assert()
        .success();
    let status = json_stdout(
        sats(&dir)
            .args(["status", &txid, "--offline", "--json"])
            .assert()
            .success(),
    );
    assert_eq!(status["seen"], "confirmed");

    fabricate_pending_request(&dir, "claude", "r-pending");
    let request_before = request_json(&dir, "r-pending");
    let grant_path = dir.path().join("wallets/main/signet/grants/claude.json");
    let grant_before = std::fs::read(&grant_path).unwrap();
    for args in [
        vec!["balance", "--json"],
        vec!["history", "--json"],
        vec!["status", "--json"],
        vec!["status", &txid, "--json"],
        vec!["send", common::ADDRESS, "5000", "--dry-run"],
        vec!["agent", "approve", "r-pending", "--yes"],
    ] {
        sats(&dir)
            .args(args)
            .assert()
            .failure()
            .stderr(predicate::str::contains(common::UNRESOLVABLE))
            .stderr(predicate::str::contains("invalid config").not());
    }
    let attempted = request_json(&dir, "r-pending");
    assert_eq!(attempted["status"], "failed");
    assert_eq!(attempted["intent_digest"], request_before["intent_digest"]);
    assert!(
        attempted["message"]
            .as_str()
            .unwrap()
            .contains(common::UNRESOLVABLE)
    );
    // An unsaved incoming txid fails locally, before provider selection.
    sats(&dir)
        .args(["tx", "broadcast", &txid])
        .assert()
        .failure()
        .stderr(predicate::str::contains("no transaction"));
    assert_eq!(std::fs::read(grant_path).unwrap(), grant_before);
    assert!(!dir.path().join("wallets/main/signet/transactions").exists());
    common::assert_no_provider_calls(&servers);
}

#[test]
fn provider_resolution_follows_settled_and_revoked_approval_checks() {
    let dir = TempDir::new().unwrap();
    init_wallet(&dir);
    write_mock_provider(&dir);
    common::fund_wallet(&dir, &[100_000]);
    sats(&dir)
        .args(["agent", "grant", "claude"])
        .assert()
        .success();
    fabricate_pending_request(&dir, "claude", "r-sent");
    let sent = json_stdout(
        sats(&dir)
            .args(["agent", "approve", "r-sent", "--yes", "--json"])
            .assert()
            .success(),
    );
    assert_eq!(sent["status"], "sent");
    fabricate_pending_request(&dir, "claude", "r-revoked");
    let servers = common::write_unresolvable_providers(&dir);
    let record_before = request_json(&dir, "r-sent");
    let grant_path = dir.path().join("wallets/main/signet/grants/claude.json");
    let grant_before = std::fs::read(&grant_path).unwrap();

    sats(&dir)
        .env("SATS_PASSWORD", "wrong")
        .args(["agent", "approve", "r-sent", "--yes"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("already sent"))
        .stderr(predicate::str::contains("providers").not());
    assert_eq!(request_json(&dir, "r-sent"), record_before);
    assert_eq!(std::fs::read(&grant_path).unwrap(), grant_before);

    sats(&dir)
        .args(["agent", "revoke", "claude"])
        .assert()
        .success();
    sats(&dir)
        .env("SATS_PASSWORD", "wrong")
        .args(["agent", "approve", "r-revoked", "--yes"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("revoked"))
        .stderr(predicate::str::contains("providers").not());
    let revoked = request_json(&dir, "r-revoked");
    assert_eq!(revoked["status"], "denied");
    assert_eq!(revoked["deny"]["reason"], "revoked");
    assert!(!grant_path.exists());
    assert_eq!(
        std::fs::read_dir(dir.path().join("wallets/main/signet/transactions"))
            .unwrap()
            .count(),
        1
    );
    common::assert_no_provider_calls(&servers);
}

#[test]
fn provider_resolution_deferral_does_not_hide_malformed_config() {
    let dir = TempDir::new().unwrap();
    init_wallet(&dir);
    for config in [
        "network = [",
        "network = 7",
        "network = \"signet\"\n[signet]\nfee_target = 0",
    ] {
        std::fs::write(dir.path().join("config.toml"), config).unwrap();
        for args in [
            vec!["receive"],
            vec!["agent", "list"],
            vec!["balance", "--offline"],
            vec!["history", "--offline"],
            vec!["status", "--offline"],
        ] {
            sats(&dir)
                .args(args)
                .assert()
                .failure()
                .stderr(predicate::str::contains("invalid config"))
                .stderr(predicate::str::contains(common::UNRESOLVABLE).not());
        }
    }
}

#[test]
fn balance_tolerates_sync_failure_and_reports_it() {
    let dir = TempDir::new().unwrap();
    init_wallet(&dir);
    let mockdata = write_mock_provider(&dir);
    std::fs::write(mockdata.join("sync-error"), "chain offline").unwrap();
    let out = sats(&dir).args(["balance", "--json"]).assert().success();
    let json: serde_json::Value =
        serde_json::from_slice(&out.get_output().stdout).expect("json output");
    assert_eq!(json["balance_sat"], 0);
    assert_eq!(json["synced"], false);
}

#[test]
fn status_starts_empty() {
    let dir = TempDir::new().unwrap();
    init_wallet(&dir);
    let mockdata = write_mock_provider(&dir);

    let out = sats(&dir).args(["status", "--json"]).assert().success();
    let json: serde_json::Value =
        serde_json::from_slice(&out.get_output().stdout).expect("json output");
    assert_eq!(json["pending"], serde_json::json!([]));
    assert_eq!(json["broadcast"], serde_json::json!([]));

    // --offline never touches the provider, even a broken one.
    std::fs::write(mockdata.join("sync-error"), "chain offline").unwrap();
    sats(&dir)
        .args(["status", "--offline"])
        .assert()
        .success()
        .stdout(predicate::str::contains("no transactions"));

    sats(&dir)
        .args(["status", "deadbeef", "--offline"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("no transaction deadbeef"));
}

#[test]
fn history_starts_empty() {
    let dir = TempDir::new().unwrap();
    init_wallet(&dir);
    write_mock_provider(&dir);
    let out = sats(&dir)
        .args(["history", "--offline", "--json"])
        .assert()
        .success();
    let json: serde_json::Value =
        serde_json::from_slice(&out.get_output().stdout).expect("json output");
    assert_eq!(json, serde_json::json!([]));
}

#[test]
fn tx_broadcast_needs_an_explicit_target() {
    let dir = TempDir::new().unwrap();
    init_wallet(&dir);
    // No hidden "newest pending" default: the target is required.
    sats(&dir).args(["tx", "broadcast"]).assert().code(2);
    sats(&dir)
        .args(["tx", "broadcast", "deadbeef"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("no transaction deadbeef"));
    // Only transactions sats signed and saved: a raw hex file is not a
    // target, it is just an unknown txid.
    let raw = dir.path().join("raw.hex");
    std::fs::write(&raw, "0200000000010000000000").unwrap();
    sats(&dir)
        .args(["tx", "broadcast", raw.to_str().unwrap()])
        .assert()
        .failure()
        .stderr(predicate::str::contains("no transaction"));
}

#[test]
fn old_command_names_are_gone() {
    let dir = TempDir::new().unwrap();
    for args in [
        vec!["plan", "tb1qexample", "1000"],
        vec!["sign"],
        vec!["broadcast"],
        vec!["grant", "claude"],
        vec!["grants"],
        vec!["revoke", "claude"],
        vec!["mcp", "--agent", "claude"],
        vec!["daemon", "status"],
        vec!["agent", "deny", "r-1"],
        vec!["agent", "approve", "r-1", "--for", "1h"],
        vec!["send", common::ADDRESS, "1000", "--no-guards"],
        vec!["providers", "protect", "on"],
    ] {
        sats(&dir).args(&args).assert().code(2);
    }
}

#[test]
fn grant_list_revoke_lifecycle() {
    let dir = TempDir::new().unwrap();
    init_wallet(&dir);

    // Amount shorthand works on every sat-valued flag.
    sats(&dir)
        .args(["agent", "grant", "claude", "--max-tx", "10k"])
        .assert()
        .success()
        .stdout(predicate::str::contains("granted  claude"));

    // Grant file is a 0600 secret holding the wrapped seed.
    let grant_path = dir.path().join("wallets/main/signet/grants/claude.json");
    assert!(grant_path.exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&grant_path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    let out = sats(&dir)
        .args(["agent", "list", "--json"])
        .assert()
        .success();
    let json: serde_json::Value = serde_json::from_slice(&out.get_output().stdout).unwrap();
    assert_eq!(json[0]["agent"], "claude");
    assert_eq!(json[0]["max_tx_sat"], 10000);
    // A grant is a credential and a scope: no budget, no spending ledger.
    assert!(json[0].get("budget_sat").is_none());
    assert!(json[0].get("spent_sat").is_none());
    // Key material must never appear on a read surface.
    assert!(json[0].get("grant_key").is_none());
    assert!(json[0].get("wrapped_seed").is_none());

    sats(&dir)
        .args(["agent", "revoke", "claude"])
        .assert()
        .success()
        .stdout(predicate::str::contains("revoked  claude"));
    assert!(
        !grant_path.exists(),
        "revocation must delete the grant file"
    );

    sats(&dir)
        .args(["agent", "revoke", "claude"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("no grant"));
}

/// A grant holds no budget and no fee cap: the human reviews the real
/// amount and fee of every execution. The removed flags stay removed.
#[test]
fn grant_has_no_budget_or_fee_cap() {
    let dir = TempDir::new().unwrap();
    init_wallet(&dir);

    for removed in [["--budget", "50000"], ["--max-fee", "1000"]] {
        sats(&dir)
            .args(["agent", "grant", "claude"])
            .args(removed)
            .assert()
            .code(2);
    }
    let out = sats(&dir)
        .args(["--json", "agent", "grant", "claude"])
        .assert()
        .success();
    let grant: serde_json::Value = serde_json::from_slice(&out.get_output().stdout).unwrap();
    assert_eq!(grant["mode"], "ask");
    assert!(grant["max_tx_sat"].is_null());
    assert!(grant.get("budget_sat").is_none(), "{grant}");
    assert!(grant.get("max_fee_sat").is_none(), "{grant}");

    // The human output names no budget or fee cap.
    let out = sats(&dir)
        .args(["agent", "grant", "claude"])
        .assert()
        .success();
    let stdout = String::from_utf8_lossy(&out.get_output().stdout);
    assert!(!stdout.contains("Budget"), "{stdout}");
    assert!(!stdout.contains("Max fee"), "{stdout}");
}

#[test]
fn grant_requires_correct_password() {
    let dir = TempDir::new().unwrap();
    init_wallet(&dir);
    sats(&dir)
        .args(["agent", "grant", "claude"])
        .env("SATS_PASSWORD", "not-the-password")
        .assert()
        .failure()
        .stderr(predicate::str::contains("wrong password"));
}

#[test]
fn grant_rejects_bad_inputs() {
    let dir = TempDir::new().unwrap();
    init_wallet(&dir);
    sats(&dir)
        .args(["agent", "grant", "Bad Name!"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("agent name"));
    sats(&dir)
        .args(["agent", "grant", "claude", "--for", "soon"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("invalid --for"));
    // Shorthand must land on whole sats.
    sats(&dir)
        .args(["agent", "grant", "claude", "--max-tx", "1.2345k"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("whole number"));
    // --expires still works as an alias for --for.
    sats(&dir)
        .args(["agent", "grant", "claude", "--expires", "2h"])
        .assert()
        .success()
        .stdout(predicate::str::contains("granted  claude"));
}

#[test]
fn missing_wallet_points_to_init() {
    let dir = TempDir::new().unwrap();
    sats(&dir)
        .arg("receive")
        .assert()
        .failure()
        .stderr(predicate::str::contains("run: sats init"));
}

#[test]
fn agent_requests_lists_pending_requests() {
    let dir = TempDir::new().unwrap();
    let requests_dir = dir.path().join("wallets/main/signet/agent-requests/claude");
    std::fs::create_dir_all(&requests_dir).unwrap();
    // Fabricate records the way the MCP server writes them: one pending
    // review, one denied at creation, one already sent.
    let pending = serde_json::json!({
        "format_version": 1,
        "id": "r-pay-1",
        "network": "signet",
        "agent": "claude",
        "grant_id": "t1",
        "idempotency_key": "pay-1",
        "recipient": common::ADDRESS,
        "amount_sat": 5_000,
        "intent_digest": "d".repeat(64),
        "created_at": 1_000,
        "updated_at": 1_000,
        "status": "pending_approval",
    });
    let denied = serde_json::json!({
        "format_version": 1,
        "id": "r-big-1",
        "network": "signet",
        "agent": "claude",
        "grant_id": "t1",
        "idempotency_key": "big-1",
        "recipient": common::ADDRESS,
        "amount_sat": 20_000,
        "intent_digest": "e".repeat(64),
        "created_at": 1_000,
        "updated_at": 1_001,
        "status": "denied",
        "deny": { "reason": "over_max_tx", "requested_sat": 20_000, "max_tx_sat": 10_000 },
        "at": 1_001,
    });
    let sent = serde_json::json!({
        "format_version": 1,
        "id": "r-aa00bb11",
        "network": "signet",
        "agent": "claude",
        "grant_id": "t1",
        "recipient": common::ADDRESS,
        "amount_sat": 4_500,
        "intent_digest": "f".repeat(64),
        "created_at": 900,
        "updated_at": 950,
        "status": "sent", "txid": "ab".repeat(32), "fee_sat": 281, "at": 950,
    });
    std::fs::write(requests_dir.join("r-pay-1.json"), pending.to_string()).unwrap();
    std::fs::write(requests_dir.join("r-big-1.json"), denied.to_string()).unwrap();
    std::fs::write(requests_dir.join("r-aa00bb11.json"), sent.to_string()).unwrap();
    std::fs::write(requests_dir.join("garbage.json"), b"not json").unwrap();

    // Default view: pending only; unreadable files warn, not fail.
    let queue = json_stdout(
        sats(&dir)
            .args(["agent", "requests", "--json"])
            .assert()
            .success()
            .stderr(predicate::str::contains("skipping unreadable")),
    );
    let queue = queue.as_array().unwrap();
    assert_eq!(queue.len(), 1);
    assert_eq!(queue[0]["id"], "r-pay-1");
    assert_eq!(queue[0]["status"], "pending_approval");

    // --all includes the settled ones.
    let all = json_stdout(
        sats(&dir)
            .args(["agent", "requests", "--all", "--json"])
            .assert()
            .success(),
    );
    assert_eq!(all.as_array().unwrap().len(), 3);
    assert!(
        all.as_array()
            .unwrap()
            .iter()
            .any(|r| r["status"] == "denied" && r["deny"]["reason"] == "over_max_tx")
    );

    // The human table names the pending request and the next commands.
    sats(&dir)
        .args(["agent", "requests"])
        .assert()
        .success()
        .stdout(predicate::str::contains("r-pay-1"))
        .stdout(predicate::str::contains("pending_approval"))
        .stdout(predicate::str::contains("sats agent approve"));
    sats(&dir)
        .args(["agent", "requests", "--all"])
        .assert()
        .success()
        .stdout(predicate::str::contains("denied over_max_tx"))
        .stdout(predicate::str::contains("sent abababab"));
}

#[test]
fn agent_log_renders_events_and_filters_by_request() {
    let dir = TempDir::new().unwrap();
    let events_dir = dir.path().join("wallets/main/signet/events");
    std::fs::create_dir_all(&events_dir).unwrap();
    let line = |request_id: &str, event: serde_json::Value| {
        let mut object = serde_json::json!({
            "format_version": 1,
            "at": 1_000,
            "network": "signet",
            "agent": "claude",
            "request_id": request_id,
            "intent_digest": "d".repeat(64),
        });
        object
            .as_object_mut()
            .unwrap()
            .extend(event.as_object().unwrap().clone());
        object.to_string()
    };
    let log = [
        line(
            "r-big-1",
            serde_json::json!({ "event": "request_received", "recipient": common::ADDRESS, "amount_sat": 20_000 }),
        ),
        line(
            "r-big-1",
            serde_json::json!({ "event": "denied", "stage": "create",
                "deny": { "reason": "over_max_tx", "requested_sat": 20_000, "max_tx_sat": 10_000 } }),
        ),
        line("r-aa00bb11", serde_json::json!({ "event": "approved" })),
        // A kind from a future sats: shown raw, never hidden or fatal.
        line(
            "r-future-1",
            serde_json::json!({ "event": "quantum_settled", "detail": 42 }),
        ),
        // A torn tail line, as a crash mid-append would leave.
        "{\"format_version\":1,\"at\":1".to_string(),
    ]
    .join("\n");
    std::fs::write(events_dir.join("log.jsonl"), log).unwrap();
    // The --request filter resolves ids through the request records.
    let requests_dir = dir.path().join("wallets/main/signet/agent-requests/claude");
    std::fs::create_dir_all(&requests_dir).unwrap();
    std::fs::write(
        requests_dir.join("r-big-1.json"),
        serde_json::json!({
            "format_version": 1, "id": "r-big-1", "network": "signet",
            "agent": "claude", "grant_id": "t1",
            "recipient": common::ADDRESS, "amount_sat": 20_000,
            "intent_digest": "d".repeat(64), "created_at": 1_000, "updated_at": 1_000,
            "status": "pending_approval",
        })
        .to_string(),
    )
    .unwrap();

    let events = json_stdout(
        sats(&dir)
            .args(["agent", "log", "--json"])
            .assert()
            .success()
            .stderr(predicate::str::contains("event log line that is not JSON")),
    );
    let events = events.as_array().unwrap();
    assert_eq!(events.len(), 4, "the unknown kind is reported, raw");
    assert_eq!(events[3]["event"], "quantum_settled");
    assert_eq!(events[3]["detail"], 42);

    let filtered = json_stdout(
        sats(&dir)
            .args(["agent", "log", "--request", "r-big", "--json"])
            .assert()
            .success(),
    );
    let filtered = filtered.as_array().unwrap();
    assert_eq!(filtered.len(), 2);
    assert!(filtered.iter().all(|e| e["request_id"] == "r-big-1"));

    // Human render: one line per event with the typed denial code, the
    // future kind shown raw with a warning, and no abort.
    sats(&dir)
        .args(["agent", "log"])
        .assert()
        .success()
        .stdout(predicate::str::contains("over_max_tx at create"))
        .stdout(predicate::str::contains("quantum_settled"))
        .stdout(predicate::str::contains("unknown to this sats"))
        .stdout(predicate::str::contains("written by a newer sats"));

    // --limit keeps the newest events — unknown lines count like any
    // other, because hiding them would misstate what happened last.
    let limited = json_stdout(
        sats(&dir)
            .args(["agent", "log", "--limit", "1", "--json"])
            .assert()
            .success(),
    );
    assert_eq!(limited.as_array().unwrap().len(), 1);
    assert_eq!(limited.as_array().unwrap()[0]["event"], "quantum_settled");
}

/// One amount boundary: `--max-tx` is hard, the removed band flag stays
/// removed, and the grant file carries the current format.
#[test]
fn grant_writes_the_current_format() {
    let dir = TempDir::new().unwrap();
    init_wallet(&dir);

    sats(&dir)
        .args([
            "agent",
            "grant",
            "claude",
            "--max-tx",
            "10000",
            "--ask-max-tx",
            "25000",
        ])
        .assert()
        .code(2);
    assert!(
        !dir.path()
            .join("wallets/main/signet/grants/claude.json")
            .exists(),
        "a refused grant writes nothing"
    );

    let issued = json_stdout(
        sats(&dir)
            .args(["--json", "agent", "grant", "claude", "--max-tx", "10000"])
            .assert()
            .success(),
    );
    assert_eq!(issued["max_tx_sat"], 10_000);
    let grant: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(dir.path().join("wallets/main/signet/grants/claude.json"))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(grant["max_tx_sat"], 10_000);
    assert_eq!(
        grant["format_version"],
        sats_core::authz::GRANT_FORMAT_VERSION
    );
    assert!(grant.get("ask_max_tx_sat").is_none());
}

/// `--watch` is the trusted discovery channel: it must announce each
/// newly pending approvable request exactly once, stay quiet for
/// everything else, and keep streaming past torn records.
#[test]
fn agent_requests_watch_streams_newly_pending_requests() {
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};
    use std::sync::mpsc;
    use std::time::Duration;

    let dir = TempDir::new().unwrap();
    init_wallet(&dir);
    sats(&dir)
        .args(["agent", "grant", "claude", "--max-tx", "10000"])
        .assert()
        .success();

    let fabricate_hard = |id: &str| {
        let requests_dir = dir.path().join("wallets/main/signet/agent-requests/claude");
        std::fs::create_dir_all(&requests_dir).unwrap();
        let record = serde_json::json!({
            "format_version": 1, "id": id, "network": "signet", "agent": "claude",
            "grant_id": "t1",
            "recipient": common::ADDRESS, "amount_sat": 30_000,
            "intent_digest": "d".repeat(64), "created_at": 1_000, "updated_at": 1_000,
            "status": "denied",
            "deny": { "reason": "over_max_tx", "requested_sat": 30_000, "max_tx_sat": 10_000 },
            "at": 1_001,
        });
        std::fs::write(requests_dir.join(format!("{id}.json")), record.to_string()).unwrap();
    };

    // One request is already waiting before the watcher starts.
    fabricate_pending_request(&dir, "claude", "r-w-0");

    let mut child = Command::new(env!("CARGO_BIN_EXE_sats"))
        .args(["--json", "agent", "requests", "--watch"])
        .env("SATS_DIR", dir.path())
        .env("SATS_PASSWORD", common::PASSWORD)
        .env("NO_COLOR", "1")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let (tx, lines) = mpsc::channel::<String>();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let expect_id = |lines: &mpsc::Receiver<String>, id: &str| {
        let line = lines
            .recv_timeout(Duration::from_secs(10))
            .unwrap_or_else(|_| panic!("expected a line for {id}"));
        let value: serde_json::Value = serde_json::from_str(&line).expect("JSONL stream");
        assert_eq!(value["id"], id, "line: {line}");
        value
    };
    let expect_quiet = |lines: &mpsc::Receiver<String>| {
        if let Ok(line) = lines.recv_timeout(Duration::from_millis(2_500)) {
            panic!("expected silence, got: {line}");
        }
    };

    // Startup renders what is already pending, once.
    assert_eq!(expect_id(&lines, "r-w-0")["agent"], "claude");

    // Request ids are scoped to an agent. A later ask from another
    // agent must announce even while the first agent's same id is pending.
    fabricate_pending_request(&dir, "bob", "r-w-0");
    assert_eq!(expect_id(&lines, "r-w-0")["agent"], "bob");

    // A new ask announces once; repeats and rewrites stay silent.
    fabricate_pending_request(&dir, "claude", "r-w-1");
    expect_id(&lines, "r-w-1");
    fabricate_pending_request(&dir, "claude", "r-w-1"); // rewritten, still pending
    expect_quiet(&lines);

    // Dismissing removes it from the queue silently; only the next new
    // request prints.
    sats(&dir)
        .args(["agent", "dismiss", "r-w-1"])
        .assert()
        .success();
    fabricate_pending_request(&dir, "claude", "r-w-2");
    expect_id(&lines, "r-w-2");

    // A hard denial is not "awaiting approval" and never announces.
    fabricate_hard("r-w-3");
    expect_quiet(&lines);

    // A torn record is skipped, and the stream survives it.
    std::fs::write(
        dir.path()
            .join("wallets/main/signet/agent-requests/claude/r-torn.json"),
        "{ not json",
    )
    .unwrap();
    fabricate_pending_request(&dir, "claude", "r-w-4");
    expect_id(&lines, "r-w-4");

    child.kill().unwrap();
    let _ = child.wait();

    // The human rendering names the exact approval command.
    let mut human = Command::new(env!("CARGO_BIN_EXE_sats"))
        .args(["agent", "requests", "--watch"])
        .env("SATS_DIR", dir.path())
        .env("SATS_PASSWORD", common::PASSWORD)
        .env("NO_COLOR", "1")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut reader = BufReader::new(human.stdout.take().unwrap());
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    assert!(
        line.contains("sats agent approve r-w-"),
        "watch line must name the command: {line}"
    );
    human.kill().unwrap();
    let _ = human.wait();

    // And --all remains the home of hard denials.
    let all = json_stdout(
        sats(&dir)
            .args(["agent", "requests", "--all", "--json"])
            .assert()
            .success(),
    );
    assert!(
        all.as_array()
            .unwrap()
            .iter()
            .any(|request| request["id"] == "r-w-3"),
        "hard denials stay reviewable with --all"
    );
}

/// Mode transitions carry the attenuation rule: tightening never asks
/// for the password, widening always does, and both land in the file
/// and the causal log.
#[test]
fn agent_mode_transitions_gate_on_widening() {
    let dir = TempDir::new().unwrap();
    init_wallet(&dir);
    let issued = json_stdout(
        sats(&dir)
            .args(["--json", "agent", "grant", "claude", "--mode", "ask"])
            .assert()
            .success(),
    );
    assert_eq!(issued["mode"], "ask");
    let grant_mode = |dir: &TempDir| {
        serde_json::from_str::<serde_json::Value>(
            &std::fs::read_to_string(dir.path().join("wallets/main/signet/grants/claude.json"))
                .unwrap(),
        )
        .unwrap()["mode"]
            .clone()
    };
    assert_eq!(grant_mode(&dir), "ask");

    // Tightening works even with the wrong password on hand: no prompt
    // runs at all.
    sats(&dir)
        .args(["agent", "mode", "claude", "observe"])
        .env("SATS_PASSWORD", "wrong-password")
        .assert()
        .success()
        .stdout(predicate::str::contains("observe mode"));
    assert_eq!(grant_mode(&dir), "observe");

    // Widening with the wrong password fails and changes nothing.
    sats(&dir)
        .args(["agent", "mode", "claude", "ask"])
        .env("SATS_PASSWORD", "wrong-password")
        .assert()
        .failure()
        .stderr(predicate::str::contains("wrong password"));
    assert_eq!(grant_mode(&dir), "observe");

    // Widening with the right password succeeds; repeating is a no-op.
    sats(&dir)
        .args(["agent", "mode", "claude", "ask"])
        .assert()
        .success();
    assert_eq!(grant_mode(&dir), "ask");
    sats(&dir)
        .args(["agent", "mode", "claude", "ask"])
        .assert()
        .success()
        .stdout(predicate::str::contains("already"));
    sats(&dir)
        .args(["agent", "mode", "claude", "sideways"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("unknown mode"));
    // There is no autonomous mode: "auto" is just an unknown word.
    sats(&dir)
        .args(["agent", "mode", "claude", "auto"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("unknown mode"));
    assert_eq!(grant_mode(&dir), "ask");

    // Both real transitions are attributable in the log, with direction.
    let log = json_stdout(
        sats(&dir)
            .args(["agent", "log", "--json"])
            .assert()
            .success(),
    );
    let changes: Vec<&serde_json::Value> = log
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["event"] == "mode_changed")
        .collect();
    assert_eq!(changes.len(), 2);
    assert_eq!(changes[0]["from"], "ask");
    assert_eq!(changes[0]["to"], "observe");
    assert_eq!(changes[0]["widened"], false);
    assert_eq!(changes[1]["from"], "observe");
    assert_eq!(changes[1]["to"], "ask");
    assert_eq!(changes[1]["widened"], true);

    // The list shows the mode column.
    let list = json_stdout(
        sats(&dir)
            .args(["--json", "agent", "list"])
            .assert()
            .success(),
    );
    assert_eq!(list.as_array().unwrap()[0]["mode"], "ask");
}

/// Pre-release state discipline: a grant file spelling the removed
/// `auto` mode is unreleased development state. It is never honored as
/// any mode and never migrated — commands that use the grant fail with
/// the recreate hint, listing skips it, and re-granting replaces it.
#[test]
fn unreleased_auto_state_fails_closed_and_is_recreated() {
    let dir = TempDir::new().unwrap();
    init_wallet(&dir);
    sats(&dir)
        .args(["agent", "grant", "claude", "--mode", "auto"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("unknown mode"));
    sats(&dir)
        .args(["agent", "grant", "claude"])
        .assert()
        .success();
    let grant_path = dir.path().join("wallets/main/signet/grants/claude.json");
    let mut grant: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&grant_path).unwrap()).unwrap();
    grant["mode"] = serde_json::json!("auto");
    std::fs::write(&grant_path, grant.to_string()).unwrap();

    // A command that reasons about the grant refuses with the fix.
    sats(&dir)
        .args(["agent", "mode", "claude", "observe"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("not migrated; recreate it"));
    // Listing does not honor it as authority in any mode.
    let list = json_stdout(
        sats(&dir)
            .args(["--json", "agent", "list"])
            .assert()
            .success(),
    );
    assert_eq!(list, serde_json::json!([]));
    // The file is untouched — nothing migrates unreleased state...
    let raw = std::fs::read_to_string(&grant_path).unwrap();
    assert!(raw.contains("auto"), "no silent rewrite: {raw}");

    // ...and the named recreate flow replaces it with a clean
    // current-format record.
    sats(&dir)
        .args(["agent", "revoke", "claude"])
        .assert()
        .success();
    sats(&dir)
        .args(["agent", "grant", "claude"])
        .assert()
        .success();
    let grant: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&grant_path).unwrap()).unwrap();
    assert_eq!(grant["mode"], "ask");
    assert_eq!(
        grant["format_version"],
        sats_core::authz::GRANT_FORMAT_VERSION
    );
}

/// The Alkanes flags build the grant's scope: ids are canonical, a cap
/// allows its asset, and a malformed flag issues nothing.
#[test]
fn grant_flags_build_the_alkanes_scope() {
    let dir = TempDir::new().unwrap();
    init_wallet(&dir);
    let grant_path = dir.path().join("wallets/main/signet/grants/claude.json");
    for bad in [
        vec!["--max-asset", "frbtc"],
        vec!["--max-asset", "frbtc=0"],
        vec!["--max-asset", "frbtc=1.5"],
        vec!["--max-asset", "frbtc=1", "--max-asset", "32:0=2"],
        vec!["--allow-asset", "diesel"],
        vec!["--allow-alkanes", "--allow-asset", "2:0"],
    ] {
        sats(&dir)
            .args(["agent", "grant", "claude"])
            .args(&bad)
            .assert()
            .failure();
        assert!(!grant_path.exists(), "{bad:?} issued a grant");
    }

    // The default grant has no Alkanes scope on disk at all.
    sats(&dir)
        .args(["agent", "grant", "claude"])
        .assert()
        .success();
    let grant: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&grant_path).unwrap()).unwrap();
    assert!(grant.get("alkanes").is_none());

    let issued = json_stdout(
        sats(&dir)
            .args([
                "--json",
                "agent",
                "grant",
                "claude",
                "--allow-asset",
                "02:00",
                "--allow-asset",
                "2:0",
                "--max-asset",
                "FRBTC=1000",
                "--allow-wrap",
            ])
            .assert()
            .success(),
    );
    let scope = serde_json::json!({
        "allow_transfers": true,
        "allowed_assets": ["2:0", "32:0"],
        "max_asset_tx": {"32:0": "1000"},
        "allow_wrap_frbtc": true,
    });
    assert_eq!(issued["alkanes"], scope);
    let listed = json_stdout(
        sats(&dir)
            .args(["--json", "agent", "list"])
            .assert()
            .success(),
    );
    assert_eq!(listed[0]["alkanes"], scope);
    sats(&dir)
        .args(["agent", "list"])
        .assert()
        .success()
        .stdout(predicate::str::contains("2:0,32:0 + wrap"));

    // Any asset, with one of them capped.
    let any = json_stdout(
        sats(&dir)
            .args([
                "--json",
                "agent",
                "grant",
                "claude",
                "--allow-alkanes",
                "--max-asset",
                "32:0=5",
            ])
            .assert()
            .success(),
    );
    assert_eq!(
        any["alkanes"],
        serde_json::json!({
            "allow_transfers": true,
            "max_asset_tx": {"32:0": "5"},
            "allow_wrap_frbtc": false,
        })
    );
}

/// Allowlist edits carry the attenuation rule (allow = password,
/// disallow = none), normalize at the boundary, and never let history
/// or approvals change the list.
#[test]
fn agent_allowlist_edits_gate_on_widening() {
    use bdk_wallet::bitcoin::Network;

    let dir = TempDir::new().unwrap();
    init_wallet(&dir);
    let stranger = common::foreign_address(Network::Signet);

    // Wrong-network entries are refused at creation, before anything is
    // written; textual variants normalize and deduplicate.
    sats(&dir)
        .args([
            "agent",
            "grant",
            "claude",
            "--to",
            "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("not valid for signet"));
    let upper = common::ADDRESS.to_uppercase();
    let issued = json_stdout(
        sats(&dir)
            .args([
                "--json",
                "agent",
                "grant",
                "claude",
                "--to",
                &upper,
                "--to",
                common::ADDRESS,
            ])
            .assert()
            .success(),
    );
    let listed = issued["allowed_recipients"].as_array().unwrap();
    assert_eq!(listed.len(), 1, "variants normalize to one entry");
    assert_eq!(listed[0], common::ADDRESS);

    let allowed_in_file = |dir: &TempDir| {
        serde_json::from_str::<serde_json::Value>(
            &std::fs::read_to_string(dir.path().join("wallets/main/signet/grants/claude.json"))
                .unwrap(),
        )
        .unwrap()["allowed_recipients"]
            .as_array()
            .map(|l| l.len())
    };

    // Widening with the wrong password fails and writes nothing.
    sats(&dir)
        .args(["agent", "allow", "claude", &stranger])
        .env("SATS_PASSWORD", "wrong-password")
        .assert()
        .failure()
        .stderr(predicate::str::contains("wrong password"));
    assert_eq!(allowed_in_file(&dir), Some(1));

    // With the right password it lands; re-allowing is a passwordless
    // no-op.
    // Allowing never implies autonomy: every send still waits for approval.
    sats(&dir)
        .args(["agent", "allow", "claude", &stranger])
        .assert()
        .success()
        .stdout(predicate::str::contains("still needs your approval"))
        .stdout(predicate::str::contains("automatic").not());
    assert_eq!(allowed_in_file(&dir), Some(2));
    sats(&dir)
        .args(["agent", "allow", "claude", &stranger])
        .env("SATS_PASSWORD", "wrong-password")
        .assert()
        .success()
        .stdout(predicate::str::contains("already"));

    // Tightening never prompts — wrong password on hand, still fine —
    // and emptying the list means every request is refused.
    sats(&dir)
        .args(["agent", "disallow", "claude", &stranger])
        .env("SATS_PASSWORD", "wrong-password")
        .assert()
        .success();
    assert_eq!(allowed_in_file(&dir), Some(1));
    sats(&dir)
        .args(["agent", "disallow", "claude", common::ADDRESS])
        .env("SATS_PASSWORD", "wrong-password")
        .assert()
        .success()
        .stdout(predicate::str::contains("requests to it are now refused"))
        .stdout(predicate::str::contains("every request is refused"))
        .stdout(predicate::str::contains("now ask").not());
    assert_eq!(allowed_in_file(&dir), Some(0));

    // A grant with no allowlist: allow is an informative no-op, disallow
    // refuses — an allowlist cannot express "all except".
    sats(&dir)
        .args(["agent", "grant", "ghost"])
        .assert()
        .success();
    sats(&dir)
        .args(["agent", "allow", "ghost", common::ADDRESS])
        .env("SATS_PASSWORD", "wrong-password")
        .assert()
        .success()
        .stdout(predicate::str::contains("already allowed"));
    sats(&dir)
        .args(["agent", "disallow", "ghost", common::ADDRESS])
        .assert()
        .failure()
        .stderr(predicate::str::contains("all except"));

    // Both edits are attributable control-plane events.
    let log = json_stdout(
        sats(&dir)
            .args(["agent", "log", "--json"])
            .assert()
            .success(),
    );
    let kinds: Vec<&str> = log
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["event"].as_str())
        .filter(|k| k.starts_with("recipient_"))
        .collect();
    assert_eq!(
        kinds,
        [
            "recipient_allowed",
            "recipient_disallowed",
            "recipient_disallowed"
        ]
    );
}

/// Write the durable record an agent's novel ask leaves behind: an
/// in-grant proposal resolved with the terminal, approvable ask.
/// Fabricate a pending request the way the MCP server files one, bound
/// to the agent's current grant when one exists.
fn fabricate_pending_request(dir: &TempDir, agent: &str, id: &str) {
    let grant_id = std::fs::read(
        dir.path()
            .join(format!("wallets/main/signet/grants/{agent}.json")),
    )
    .ok()
    .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
    .and_then(|grant| grant["grant_id"].as_str().map(str::to_string))
    .unwrap_or_else(|| "no-grant".to_string());
    let requests_dir = dir
        .path()
        .join("wallets/main/signet/agent-requests")
        .join(agent);
    std::fs::create_dir_all(&requests_dir).unwrap();
    let digest = sats_core::intent::SendIntent {
        network: "signet".into(),
        agent: agent.into(),
        recipient: common::ADDRESS.into(),
        amount_sat: 5_000,
    }
    .digest();
    let request = serde_json::json!({
        "format_version": 1,
        "id": id,
        "network": "signet",
        "agent": agent,
        "grant_id": grant_id,
        "recipient": common::ADDRESS,
        "amount_sat": 5_000,
        "intent_digest": digest,
        "created_at": 1_000,
        "updated_at": 1_001,
        "status": "pending_approval",
    });
    std::fs::write(requests_dir.join(format!("{id}.json")), request.to_string()).unwrap();
}

fn request_json(dir: &TempDir, id: &str) -> serde_json::Value {
    serde_json::from_slice(
        &std::fs::read(
            dir.path()
                .join("wallets/main/signet/agent-requests/claude")
                .join(format!("{id}.json")),
        )
        .unwrap(),
    )
    .unwrap()
}

/// The human-authorized execution path: the password is the
/// authorization, and only a correct one produces a signature.
#[test]
fn approve_executes_with_the_password() {
    let dir = TempDir::new().unwrap();
    init_wallet(&dir);
    write_mock_provider(&dir);
    common::fund_wallet(&dir, &[100_000]);
    // A request filed under a grant that no longer exists is denied
    // before the password, before any chain access, and stays denied
    // after a new grant for the same agent.
    fabricate_pending_request(&dir, "claude", "r-orphan");
    sats(&dir)
        .env("SATS_PASSWORD", "wrong")
        .args(["agent", "approve", "r-orphan", "--yes"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("revoked"));
    sats(&dir)
        .args(["agent", "grant", "claude", "--max-tx", "10000"])
        .assert()
        .success();
    assert_eq!(request_json(&dir, "r-orphan")["status"], "denied");
    sats(&dir)
        .args(["agent", "approve", "r-orphan", "--yes"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("denied revoked"));
    fabricate_pending_request(&dir, "claude", "r-pay-1");

    // Without --yes and without a terminal, the review cannot be
    // confirmed: nothing executes.
    sats(&dir)
        .args(["agent", "approve", "r-pay-1"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("--yes"));

    // The wrong password is a hard failure: no signature, no state change.
    sats(&dir)
        .env("SATS_PASSWORD", "wrong")
        .args(["agent", "approve", "r-pay-1", "--yes"])
        .assert()
        .failure();
    assert_eq!(request_json(&dir, "r-pay-1")["status"], "pending_approval");
    assert!(!dir.path().join("wallets/main/signet/transactions").exists());

    // The right password signs, persists, broadcasts, and settles. In
    // --json mode the review still reaches the human, on stderr, before
    // the password; stdout stays the machine-readable result.
    let sent = json_stdout(
        sats(&dir)
            .args(["agent", "approve", "r-pay-1", "--yes", "--json"])
            .assert()
            .success()
            .stderr(predicate::str::contains("Recipient"))
            .stderr(predicate::str::contains(common::ADDRESS))
            .stderr(predicate::str::contains("Amount"))
            .stderr(predicate::str::contains("5,000 sat"))
            .stderr(predicate::str::contains("Fee"))
            .stderr(predicate::str::contains("Total")),
    );
    assert_eq!(sent["id"], "r-pay-1");
    assert_eq!(sent["status"], "sent");
    let txid = sent["txid"].as_str().unwrap();
    assert_eq!(sent["amount_sat"], 5_000);
    let record = request_json(&dir, "r-pay-1");
    assert_eq!(record["status"], "sent");
    assert_eq!(record["txid"], txid);
    assert!(
        dir.path()
            .join(format!("wallets/main/signet/transactions/{txid}.json"))
            .exists()
    );

    // Executed once: a second approve refuses and signs nothing.
    sats(&dir)
        .args(["agent", "approve", "r-pay-1", "--yes"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("already sent"));
    assert_eq!(
        std::fs::read_dir(dir.path().join("wallets/main/signet/transactions"))
            .unwrap()
            .count(),
        1
    );

    // An ambiguous prefix refuses rather than guessing.
    fabricate_pending_request(&dir, "claude", "r-pay-2");
    fabricate_pending_request(&dir, "claude", "r-pay-3");
    sats(&dir)
        .args(["agent", "approve", "r-pay", "--yes"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("ambiguous"));
}

/// The approving human may set the fee rate. It is validated before
/// anything is touched, shown in the review with its source, never part
/// of the request's intent, and a fee above the payment needs a
/// confirmation that --yes does not give.
#[test]
fn approve_takes_a_human_fee_rate() {
    let dir = TempDir::new().unwrap();
    init_wallet(&dir);
    let mock = write_mock_provider(&dir);
    common::fund_wallet(&dir, &[100_000, 100_000]);
    sats(&dir)
        .args(["agent", "grant", "claude", "--max-tx", "10000"])
        .assert()
        .success();
    fabricate_pending_request(&dir, "claude", "r-fee-1");
    let filed = request_json(&dir, "r-fee-1");

    // Out-of-range rates are refused, not clamped, and change nothing.
    for bad in ["0", "10001"] {
        sats(&dir)
            .args(["agent", "approve", "r-fee-1", "--yes", "--fee-rate", bad])
            .assert()
            .failure()
            .stderr(predicate::str::contains("invalid fee rate"));
    }
    sats(&dir)
        .args(["agent", "approve", "r-fee-1", "--yes", "--fee-rate", "1.5"])
        .assert()
        .failure();
    assert_eq!(request_json(&dir, "r-fee-1"), filed);

    // A rate that makes the fee exceed the payment is not covered by
    // --yes: without a terminal to confirm on, nothing is signed.
    sats(&dir)
        .args(["agent", "approve", "r-fee-1", "--yes", "--fee-rate", "100"])
        .assert()
        .failure()
        .stdout(predicate::str::contains("100 sat/vB [override]"))
        .stderr(predicate::str::contains(
            "more than the 5,000 sat being sent",
        ))
        .stderr(predicate::str::contains("--yes does not skip"));
    assert_eq!(request_json(&dir, "r-fee-1")["status"], "pending_approval");
    assert!(!dir.path().join("wallets/main/signet/transactions").exists());

    // The override reaches the transaction, and the review names it on
    // stderr even under --json.
    let sent = json_stdout(
        sats(&dir)
            .args([
                "agent",
                "approve",
                "r-fee-1",
                "--yes",
                "--json",
                "--fee-rate",
                "7",
            ])
            .assert()
            .success()
            .stderr(predicate::str::contains("7 sat/vB [override]")),
    );
    assert_eq!(sent["status"], "sent");
    let overridden_fee = sent["fee_sat"].as_u64().unwrap();
    // The rate is the human's, for this execution: the request's intent
    // is what the agent filed.
    let record = request_json(&dir, "r-fee-1");
    assert_eq!(record["intent_digest"], filed["intent_digest"]);
    assert!(!record.to_string().contains("fee_rate"));

    // Without the flag the provider's estimate is used and labelled.
    fabricate_pending_request(&dir, "claude", "r-fee-2");
    let estimated = json_stdout(
        sats(&dir)
            .args(["agent", "approve", "r-fee-2", "--yes", "--json"])
            .assert()
            .success()
            .stderr(predicate::str::contains("sat/vB [estimated]")),
    );
    assert!(estimated["fee_sat"].as_u64().unwrap() < overridden_fee);

    // An estimate above the payment is flagged in the review, on stderr
    // under --json, and changes nothing about --yes.
    std::fs::write(mock.join("fees.json"), r#"{"2": 100.0}"#).unwrap();
    fabricate_pending_request(&dir, "claude", "r-fee-3");
    let spiked = json_stdout(
        sats(&dir)
            .args(["agent", "approve", "r-fee-3", "--yes", "--json"])
            .assert()
            .success()
            .stderr(predicate::str::contains("100 sat/vB [estimated]"))
            .stderr(predicate::str::contains("the estimated fee ("))
            .stderr(predicate::str::contains("pass --fee-rate")),
    );
    assert_eq!(spiked["status"], "sent");
}

/// A grant change that lands while an approve is waiting on the grant
/// lock is honored: the request is denied, nothing is drawn or signed.
/// (The in-process re-check between the review and the commit is
/// proved by the executor's unit tests, where the two can be separated
/// deterministically.)
#[test]
fn approve_honors_a_policy_change_that_lands_while_it_waits_for_the_lock() {
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    let dir = TempDir::new().unwrap();
    init_wallet(&dir);
    write_mock_provider(&dir);
    common::fund_wallet(&dir, &[100_000]);
    sats(&dir)
        .args(["agent", "grant", "claude", "--mode", "ask"])
        .assert()
        .success();
    fabricate_pending_request(&dir, "claude", "r-race-1");

    // Hold the real grant lock so the approving process cannot read the
    // grant until this concurrent policy change has finished.
    let lock = std::fs::File::create(dir.path().join("wallets/main/signet/grants/.lock")).unwrap();
    lock.lock().unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_sats"))
        .args(["agent", "approve", "r-race-1", "--yes"])
        .env("SATS_DIR", dir.path())
        .env("SATS_PASSWORD", common::PASSWORD)
        .env("NO_COLOR", "1")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    // The request claim is taken before the grant lock is needed: once
    // it exists, the approve is past its lookup and waiting on us.
    let claim_path = dir
        .path()
        .join("wallets/main/signet/agent-requests/claude/r-race-1.lock");
    let deadline = Instant::now() + Duration::from_secs(15);
    let claimed = loop {
        if claim_path.exists() {
            break true;
        }
        if Instant::now() >= deadline || child.try_wait().unwrap().is_some() {
            break false;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let grant_path = dir.path().join("wallets/main/signet/grants/claude.json");
    let mut grant: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&grant_path).unwrap()).unwrap();
    grant["mode"] = serde_json::json!("observe");
    std::fs::write(&grant_path, grant.to_string()).unwrap();
    drop(lock);

    let deadline = Instant::now() + Duration::from_secs(15);
    while child.try_wait().unwrap().is_none() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    let _ = child.kill();
    let output = child.wait_with_output().unwrap();
    assert!(claimed, "approval never claimed the request");
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("observe_only"));
    assert_eq!(request_json(&dir, "r-race-1")["status"], "denied");
    assert!(
        !dir.path().join("wallets/main/signet/transactions").exists(),
        "nothing signed"
    );
}

#[test]
fn dismiss_declines_a_pending_request() {
    let dir = TempDir::new().unwrap();
    init_wallet(&dir);
    sats(&dir)
        .args(["agent", "grant", "claude", "--max-tx", "10000"])
        .assert()
        .success();
    fabricate_pending_request(&dir, "claude", "r-pay-1");

    let dismissed = json_stdout(
        sats(&dir)
            .args(["agent", "dismiss", "r-pay-1", "--json"])
            .assert()
            .success(),
    );
    assert_eq!(dismissed["id"], "r-pay-1");
    assert_eq!(dismissed["status"], "dismissed");
    assert_eq!(request_json(&dir, "r-pay-1")["status"], "dismissed");

    // Dismissed requests leave the default review queue and are terminal.
    let pending = json_stdout(
        sats(&dir)
            .args(["agent", "requests", "--json"])
            .assert()
            .success(),
    );
    assert_eq!(pending.as_array().unwrap().len(), 0);
    sats(&dir)
        .args(["agent", "dismiss", "r-pay-1"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("already dismissed"));
    sats(&dir)
        .args(["agent", "approve", "r-pay-1", "--yes"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("already dismissed"));
    let log = json_stdout(
        sats(&dir)
            .args(["agent", "log", "--json"])
            .assert()
            .success(),
    );
    assert_eq!(log.as_array().unwrap().len(), 1);
    assert_eq!(log[0]["event"], "dismissed");
}

#[test]
fn pending_saved_transaction_requires_providers_but_receipt_repair_does_not() {
    let dir = TempDir::new().unwrap();
    init_wallet(&dir);
    let mockdata = write_mock_provider(&dir);
    common::fund_wallet(&dir, &[100_000]);
    // A send whose broadcast fails leaves a signed, saved, pending record.
    std::fs::write(mockdata.join("broadcast-fail"), "provider down").unwrap();
    sats(&dir)
        .args(["send", common::ADDRESS, "5000", "--fee-rate", "2", "--yes"])
        .assert()
        .failure();
    std::fs::remove_file(mockdata.join("broadcast-fail")).unwrap();
    let saved: Vec<_> = std::fs::read_dir(dir.path().join("wallets/main/signet/transactions"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    assert_eq!(saved.len(), 1);
    let txid = saved[0].file_stem().unwrap().to_str().unwrap().to_string();
    let txid = txid.as_str();
    let record_path = dir
        .path()
        .join(format!("wallets/main/signet/transactions/{txid}.json"));
    let before = std::fs::read(&record_path).unwrap();
    let servers = common::write_unresolvable_providers(&dir);
    sats(&dir)
        .env_remove("SATS_PASSWORD")
        .args(["tx", "broadcast", txid])
        .assert()
        .failure()
        .stderr(predicate::str::contains(common::UNRESOLVABLE));
    assert_eq!(std::fs::read(&record_path).unwrap(), before);
    let mut record: serde_json::Value = serde_json::from_slice(&before).unwrap();
    record["status"] = "broadcast".into();
    std::fs::write(&record_path, record.to_string()).unwrap();
    sats(&dir)
        .env_remove("SATS_PASSWORD")
        .args(["tx", "broadcast", txid])
        .assert()
        .success();
    common::assert_no_provider_calls(&servers);
}

/// Named wallets: one seed each, selected independently of the network.
#[test]
fn named_wallets_are_created_listed_switched_and_pinned() {
    let dir = TempDir::new().unwrap();
    sats(&dir)
        .args(["wallet", "create", "main"])
        .assert()
        .success();
    sats(&dir)
        .args(["--network", "testnet4", "init"])
        .assert()
        .success();
    sats(&dir)
        .args(["wallet", "create", "test"])
        .assert()
        .success()
        .stdout(predicate::str::contains("sats wallet use test"));
    let listed = json_stdout(
        sats(&dir)
            .args(["--json", "wallet", "list"])
            .assert()
            .success(),
    );
    assert_eq!(listed["selected"], "main", "{listed}");
    assert_eq!(listed["default_wallet"], "main");
    assert_eq!(
        listed["wallets"],
        serde_json::json!([
            {"name": "main", "networks": ["signet", "testnet4"]},
            {"name": "test", "networks": ["signet"]},
        ])
    );

    // Separate seeds: separate addresses on the same network.
    let main = json_stdout(sats(&dir).args(["--json", "receive"]).assert().success());
    let test = json_stdout(
        sats(&dir)
            .args(["--wallet", "test", "--json", "receive"])
            .assert()
            .success(),
    );
    assert_ne!(main["address"], test["address"]);

    // The default switches; a one-command flag and SATS_WALLET override it.
    sats(&dir)
        .args(["wallet", "use", "test"])
        .assert()
        .success();
    let shown = json_stdout(sats(&dir).args(["--json", "wallet"]).assert().success());
    assert_eq!(shown["wallet"], "test");
    let shown = json_stdout(
        sats(&dir)
            .env("SATS_WALLET", "main")
            .args(["--json", "wallet"])
            .assert()
            .success(),
    );
    assert_eq!(shown["wallet"], "main");

    // Grants and their MCP commands are pinned to the wallet they were made in.
    sats(&dir)
        .args(["agent", "grant", "claude"])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "--network signet --wallet test --dir",
        ));
    assert!(
        dir.path()
            .join("wallets/test/signet/grants/claude.json")
            .exists()
    );
    assert!(
        !dir.path()
            .join("wallets/main/signet/grants/claude.json")
            .exists()
    );

    // Refusals: unknown, duplicate, and unsafe names.
    sats(&dir)
        .args(["wallet", "use", "nope"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("no wallet named \"nope\""));
    sats(&dir)
        .args(["wallet", "create", "test"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("already exists"));
    for bad in ["../x", "Main", "-x"] {
        sats(&dir)
            .args(["--wallet", bad, "receive"])
            .assert()
            .failure();
    }
    assert!(!dir.path().join("x").exists());
}

#[test]
fn a_pre_wallets_data_directory_is_refused_with_the_move_that_adopts_it() {
    let dir = TempDir::new().unwrap();
    init_wallet(&dir);
    let first = json_stdout(sats(&dir).args(["--json", "receive"]).assert().success());
    assert_eq!(first["index"], 0);
    // Recreate the old layout: the seed and network folders at the top level.
    let main = dir.path().join("wallets/main");
    std::fs::rename(main.join("seed.sealed"), dir.path().join("seed.sealed")).unwrap();
    std::fs::rename(main.join("signet"), dir.path().join("signet")).unwrap();
    let refused = sats(&dir).args(["balance", "--offline"]).assert().failure();
    let stderr = String::from_utf8(refused.get_output().stderr.clone()).unwrap();
    assert!(stderr.contains("predates named wallets"), "{stderr}");
    assert!(stderr.contains("wallets/main"), "{stderr}");
    // Nothing was moved for us.
    assert!(dir.path().join("seed.sealed").exists());
    // The printed move restores the same wallet.
    std::fs::rename(dir.path().join("seed.sealed"), main.join("seed.sealed")).unwrap();
    std::fs::rename(dir.path().join("signet"), main.join("signet")).unwrap();
    // The same wallet is back: the next receive address follows on from index 0.
    let again = json_stdout(sats(&dir).args(["--json", "receive"]).assert().success());
    assert_eq!(again["index"], 1, "{again}");
    let listed = json_stdout(
        sats(&dir)
            .args(["--json", "wallet", "list"])
            .assert()
            .success(),
    );
    assert_eq!(
        listed["wallets"],
        serde_json::json!([{"name": "main", "networks": ["signet"]}])
    );
}
