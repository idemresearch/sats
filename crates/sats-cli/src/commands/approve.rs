//! `sats agent approve` — the human-authorized execution path, v0.0.1.
//!
//! A thin adapter: the request is staged on current chain state so the
//! human reviews the real fee, the password prompt is the authorization,
//! and the shared executor in `sats_wallet::request::execute` does the rest.

use anyhow::Result;
use sats_core::bitcoin::Network;
use sats_core::fmt::format_sats;
use sats_core::signer::LocalSigner;
use sats_wallet::config::network_name;
use sats_wallet::provider::Services;
use sats_wallet::request::execute::{self, Outcome, Stage, StageOptions};
use sats_wallet::store::Store;

use crate::commands::requests;
use crate::{keys, ui};

pub fn run(
    store: &Store,
    network: Network,
    resolve_services: impl FnOnce() -> Result<Services>,
    id_or_prefix: Option<&str>,
    yes: bool,
    fee_rate: Option<u64>,
    json: bool,
) -> Result<()> {
    #[cfg(feature = "mcp")]
    return crate::commands::relay::after_decision(store, network, || {
        approve(
            store,
            network,
            resolve_services,
            id_or_prefix,
            yes,
            fee_rate,
            json,
        )
    });
    #[cfg(not(feature = "mcp"))]
    approve(
        store,
        network,
        resolve_services,
        id_or_prefix,
        yes,
        fee_rate,
        json,
    )
}

fn approve(
    store: &Store,
    network: Network,
    resolve_services: impl FnOnce() -> Result<Services>,
    id_or_prefix: Option<&str>,
    yes: bool,
    fee_rate: Option<u64>,
    json: bool,
) -> Result<()> {
    // A mistyped rate stops here, before a menu or any request is touched.
    if let Some(sat_vb) = fee_rate {
        sats_wallet::prepare::fee_rate_override(sat_vb)?;
    }
    let selected = if id_or_prefix.is_none() {
        match requests::select_for_review(store, network)? {
            Some(selected) => Some(selected),
            None => {
                if json {
                    println!("{}", serde_json::json!({"status": "cancelled"}));
                }
                return Ok(());
            }
        }
    } else {
        None
    };
    // Keep the exact snapshot id, never a number looked up in a new queue.
    // Selection confers no authority and claims no request.
    if let Some(selected) = &selected {
        requests::reread_selection(store, network, selected)?;
    }
    let id = id_or_prefix.unwrap_or_else(|| &selected.as_ref().expect("selected request").id);
    let options = StageOptions { fee_rate };
    let staged = match execute::stage_with(store, network, resolve_services, id, options)? {
        Stage::Ready(staged) => staged,
        Stage::Denied(request, reason) => return report_denied(&request.id, &reason, json),
    };
    if let Some(selected) = &selected {
        requests::validate_selection(selected, staged.request())?;
    }
    // A menu choice only asks to review. Even --yes cannot turn that
    // choice into authorization without the subsequent confirmation.
    // Nor can it skip a fee larger than the payment under a typed rate.
    let high_fee = staged.fee_exceeds_amount();
    let confirm = selected.is_some() || !yes || high_fee;
    let rate = staged.fee_rate();

    // The human reviews the real transaction before authorizing it, in
    // every mode. With --json, stdout stays a machine-readable result and
    // the review goes to stderr, the human's channel.
    let mut rows = vec![
        (
            "Wallet",
            std::fs::canonicalize(store.wallet_db_path(network_name(network)))?
                .display()
                .to_string(),
        ),
        ("Network", network_name(network).to_string()),
        ("Approve", staged.request().id.clone()),
        ("Agent", staged.request().agent.clone()),
        ("Recipient", staged.request().recipient.clone()),
        (
            "Amount",
            format!("{} sat", format_sats(staged.spend().amount_sat)),
        ),
        (
            "Fee",
            format!("{} sat", format_sats(staged.spend().fee_sat)),
        ),
        (
            "Fee rate",
            format!(
                "{} sat/vB [{}]",
                rate.sat_vb,
                if rate.overridden {
                    "override"
                } else {
                    "estimated"
                }
            ),
        ),
        (
            "Total",
            format!("{} sat", format_sats(staged.spend().total_sat())),
        ),
    ];
    if let Some(wrap) = staged.wrap_review() {
        rows.push(("Operation", "Wrap BTC to frBTC (32:0, opcode 77)".into()));
        rows.push(("Contract code hash", wrap.code_hash.clone()));
        rows.push(("frBTC receive", wrap.receive_address.clone()));
        rows.push((
            "Predicted frBTC",
            format!("{} base units (advisory)", wrap.predicted_frbtc),
        ));
        rows.push((
            "Postage",
            format!("{} sat retained by this wallet", wrap.postage_sat),
        ));
        rows.push(("Excluded outputs", wrap.excluded_utxos.to_string()));
    }
    if let Some(transfer) = staged.asset_transfer_review() {
        rows.push(("Operation", "Asset transfer".into()));
        rows.push((
            "Asset",
            format!(
                "alkanes:{}",
                crate::commands::alkanes::asset(transfer.asset)
            ),
        ));
        rows.push(("Asset amount", format!("{} base units", transfer.amount)));
        rows.push((
            "BTC postage",
            format!(
                "{} sat to recipient (included in Amount)",
                transfer.summary.recipient_sat
            ),
        ));
        rows.push((
            "Returned assets",
            transfer
                .summary
                .returned
                .iter()
                .map(|(id, amount)| format!("{id}: {amount} base units"))
                .collect::<Vec<_>>()
                .join(", "),
        ));
    }
    let prompt = if high_fee {
        "Approve and sign with this fee?"
    } else {
        "Approve and sign?"
    };
    // A fee above the payment never defaults to yes.
    let default_yes = selected.is_none() && !high_fee;
    let no_terminal = !std::io::IsTerminal::is_terminal(&std::io::stdin());
    let estimate_warning = staged.estimated_fee_exceeds_amount().then(|| {
        format!(
            "the estimated fee ({} sat at {} sat/vB) is more than the {} sat being sent — \
             pass --fee-rate to choose a lower rate",
            format_sats(staged.spend().fee_sat),
            rate.sat_vb,
            format_sats(staged.spend().amount_sat),
        )
    });
    if json {
        ui::kv_rows_stderr(&rows);
        if let Some(warning) = &estimate_warning {
            eprintln!("! {warning}");
        }
        if high_fee && no_terminal {
            anyhow::bail!("{} — confirm it on a terminal", high_fee_warning(&staged));
        }
        if high_fee {
            eprintln!("{}", high_fee_warning(&staged));
        }
        if confirm && !ui::confirm_stderr(prompt, default_yes)? {
            eprintln!("aborted — the request remains available for review");
            if selected.is_some() {
                println!(
                    "{}",
                    serde_json::json!({"status": "cancelled", "id": staged.request().id})
                );
            }
            return Ok(());
        }
    } else {
        ui::kv_rows(&rows);
        if let Some(warning) = &estimate_warning {
            ui::warn(warning);
        }
        if high_fee && no_terminal {
            anyhow::bail!("{} — confirm it on a terminal", high_fee_warning(&staged));
        }
        if high_fee {
            ui::warn(&high_fee_warning(&staged));
        }
        if confirm && !ui::confirm(prompt, default_yes)? {
            ui::dim("aborted — the request remains available for review");
            return Ok(());
        }
    }

    // The password prompt IS the human authorization. The mnemonic it
    // unseals is held by this process from here until the signer is
    // dropped: captured by the factory closure, which the executor
    // invokes only after `signing` is durable, and zeroized with
    // the signer. The seed and private descriptors are never persisted.
    let mnemonic = keys::unlock(store)?;
    let request_id = staged.request().id.clone();
    let outcome = execute::commit(store, network, *staged, move || {
        Ok(Box::new(LocalSigner::new(mnemonic, network)?))
    })?;

    match outcome {
        Outcome::Sent {
            txid,
            amount_sat,
            fee_sat,
        } => {
            if json {
                println!(
                    "{}",
                    serde_json::json!({
                        "id": request_id,
                        "status": "sent",
                        "txid": txid,
                        "amount_sat": amount_sat,
                        "fee_sat": fee_sat,
                        "total_sat": amount_sat.saturating_add(fee_sat),
                    })
                );
            } else {
                println!();
                ui::ok(&format!("sent  {request_id}  {txid}"));
            }
            Ok(())
        }
        Outcome::BroadcastPending {
            txid,
            amount_sat,
            fee_sat,
            message,
        } => {
            if json {
                println!(
                    "{}",
                    serde_json::json!({
                        "id": request_id,
                        "status": "broadcast_pending",
                        "txid": txid,
                        "amount_sat": amount_sat,
                        "fee_sat": fee_sat,
                        "message": message,
                    })
                );
                Ok(())
            } else {
                anyhow::bail!("{message}")
            }
        }
        Outcome::Unresolved { txid, message } => {
            if json {
                println!(
                    "{}",
                    serde_json::json!({
                        "id": request_id,
                        "status": "unresolved",
                        "txid": txid,
                        "message": message,
                    })
                );
                Ok(())
            } else {
                anyhow::bail!(
                    "{message} — the request is unresolved: sats will not sign it again; \
                     check sats status, then dismiss it"
                )
            }
        }
        Outcome::Failed { message } => {
            if json {
                println!(
                    "{}",
                    serde_json::json!({
                        "id": request_id,
                        "status": "failed",
                        "message": message,
                    })
                );
                Ok(())
            } else {
                anyhow::bail!("{message} — the request can be approved again")
            }
        }
        Outcome::Denied(reason) => report_denied(&request_id, &reason, json),
    }
}

fn high_fee_warning(staged: &execute::Staged) -> String {
    format!(
        "the fee ({} sat at {} sat/vB) is more than the {} sat being sent — \
         check --fee-rate; --yes does not skip this confirmation",
        format_sats(staged.spend().fee_sat),
        staged.fee_rate().sat_vb,
        format_sats(staged.spend().amount_sat),
    )
}

/// A grant boundary refused the request at execution. In JSON the
/// terminal state is the result; for a human it is a failure to act on.
fn report_denied(
    request_id: &str,
    reason: &sats_core::authz::DenyReason,
    json: bool,
) -> Result<()> {
    if json {
        println!(
            "{}",
            serde_json::json!({
                "id": request_id,
                "status": "denied",
                "reason": reason.code(),
            })
        );
        return Ok(());
    }
    anyhow::bail!(
        "denied  {request_id} — {} (outside the grant; only changing the grant lifts it)",
        reason.code()
    )
}
