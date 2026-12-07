use std::collections::BTreeSet;
use std::str::FromStr;

use anyhow::{Context, Result, anyhow, bail};
use sats_core::bdk_wallet::error::CreateTxError;
use sats_core::bitcoin::{Address, Amount, FeeRate, OutPoint};
use sats_core::engine;
use sats_core::error::PlanError;
use sats_core::plan::PreparedSpend;

use crate::provider::{MAX_FEE_RATE_SAT_VB, Services};
use crate::store::unix_now;
use crate::walletd::WalletCtx;

/// One preparation request. Human-approved agent requests always use the
/// default for the dust escape: agents get no bypass.
pub struct PrepareRequest<'a> {
    pub address: &'a str,
    pub amount: u64,
    pub fee_rate: Option<u64>,
    pub allow_dust: bool,
}

impl<'a> PrepareRequest<'a> {
    /// The agent form: no dust bypass. `fee_rate` is the approving
    /// human's override, never a value the agent supplied.
    pub fn for_agent(address: &'a str, amount: u64, fee_rate: Option<u64>) -> Self {
        PrepareRequest {
            address,
            amount,
            fee_rate,
            allow_dust: false,
        }
    }
}

/// A fee rate a human typed, in whole sat/vB. It replaces the provider's
/// estimate and nothing else: the chain sync and every exclusion still
/// run. Zero would not relay, and anything above the ceiling applied to
/// provider estimates is far likelier a typo than an intention, so both
/// are refused rather than clamped.
pub fn fee_rate_override(sat_vb: u64) -> Result<FeeRate> {
    let max = MAX_FEE_RATE_SAT_VB as u64;
    if sat_vb == 0 || sat_vb > max {
        bail!("invalid fee rate: {sat_vb} sat/vB — use a whole number from 1 to {max}");
    }
    Ok(FeeRate::from_sat_per_vb_u32(sat_vb as u32))
}

/// Unconfirmed payments every spend leaves out, and what they total. No
/// flag lifts this: the sender can still replace them.
pub(crate) fn unconfirmed_exclusions(ctx: &WalletCtx) -> (Vec<OutPoint>, Amount) {
    let outpoints = engine::unconfirmed_received(&ctx.wallet);
    let waiting = outpoints
        .iter()
        .filter_map(|outpoint| ctx.wallet.get_utxo(*outpoint))
        .map(|utxo| utxo.txout.value)
        .sum();
    if !outpoints.is_empty() {
        log::warn!(
            "{} utxo{} excluded (unconfirmed payment)",
            outpoints.len(),
            if outpoints.len() == 1 { "" } else { "s" },
        );
    }
    (outpoints, waiting)
}

/// Name the coins a shortfall is waiting on, so "insufficient funds" isn't
/// read against a balance that includes them.
fn explain_shortfall(err: PlanError, waiting: Amount) -> anyhow::Error {
    let short = matches!(
        &err,
        PlanError::CreateTx(create) if matches!(**create, CreateTxError::CoinSelection(_))
    );
    let err = anyhow::Error::from(err);
    if short && waiting > Amount::ZERO {
        err.context(format!(
            "{} sat is waiting for confirmation and can't be spent yet",
            waiting.to_sat()
        ))
    } else {
        err
    }
}

/// The shared preparation pipeline for human sends and approved agent
/// requests:
/// validate → sync → check funds → exclude dust and unconfirmed payments →
/// estimate → build. A
/// request that can never succeed (bad address) fails before any network
/// IO. Spending never plans on stale chain state — a failed sync is a hard
/// error.
pub fn build(
    ctx: &mut WalletCtx,
    services: &Services,
    req: &PrepareRequest,
) -> Result<PreparedSpend> {
    let addr = Address::from_str(req.address)
        .map_err(|e| anyhow!("invalid address: {e}"))?
        .require_network(ctx.network)
        .map_err(|_| anyhow!("address is not valid for {}", ctx.net_name))?;
    services
        .sync_wallet(ctx)
        .map_err(|e| anyhow!("{e} — refusing to plan on stale state"))?;

    // Exclusions: the dust heuristic. The escape is a per-invocation flag
    // only.
    let utxos: Vec<(OutPoint, Amount)> = ctx
        .wallet
        .list_unspent()
        .map(|u| (u.outpoint, u.txout.value))
        .collect();
    if utxos.is_empty() {
        bail!(
            "Insufficient funds: wallet has no unspent outputs after synchronization — \
             fund this wallet using an address from sats receive"
        );
    }
    let mut unspendable: BTreeSet<OutPoint> = BTreeSet::new();
    if !req.allow_dust {
        let dust = engine::dust_suspects(utxos.iter().copied());
        if !dust.is_empty() {
            log::warn!(
                "{} utxo{} excluded (dust heuristic: possible inscriptions)",
                dust.len(),
                if dust.len() == 1 { "" } else { "s" },
            );
        }
        unspendable.extend(dust);
    }
    // Outputs carrying alkanes, or not yet indexed, where the provider
    // serves Alkanes. No flag bypasses this: spending one burns its assets.
    if let Some(assets) = crate::assets::excluded_for_send(ctx, services)? {
        if !assets.is_empty() {
            log::warn!(
                "{} utxo{} excluded (carrying alkanes or not yet indexed)",
                assets.len(),
                if assets.len() == 1 { "" } else { "s" },
            );
        }
        unspendable.extend(assets);
    }
    let (unconfirmed, waiting) = unconfirmed_exclusions(ctx);
    unspendable.extend(unconfirmed);
    if utxos.iter().all(|(op, _)| unspendable.contains(op)) {
        if waiting > Amount::ZERO {
            bail!(
                "Insufficient confirmed funds: {} sat is waiting for confirmation — try again \
                 once it confirms",
                waiting.to_sat()
            );
        }
        bail!(
            "Insufficient spendable funds: all {} unspent outputs are excluded by the dust \
             heuristic (546 or 330 sats, possible inscriptions) or as asset carriers — add \
             funds in other outputs before retrying",
            utxos.len()
        );
    }
    let unspendable: Vec<OutPoint> = unspendable.into_iter().collect();

    let rate = match req.fee_rate {
        Some(sat_vb) => fee_rate_override(sat_vb)?,
        None => services
            .estimate_fee_rate()
            .context("cannot estimate fee — check the configured fee provider and try again")?,
    };
    engine::build_plan(
        &mut ctx.wallet,
        &addr,
        Amount::from_sat(req.amount),
        rate,
        &unspendable,
        ctx.net_name,
        unix_now(),
    )
    .map_err(|err| explain_shortfall(err, waiting))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_typed_fee_rate_is_refused_out_of_range_never_clamped() {
        assert!(fee_rate_override(0).is_err());
        assert!(fee_rate_override(10_001).is_err());
        assert!(fee_rate_override(u64::MAX).is_err());
        assert_eq!(
            fee_rate_override(1).unwrap(),
            FeeRate::from_sat_per_vb_u32(1)
        );
        assert_eq!(
            fee_rate_override(10_000).unwrap(),
            FeeRate::from_sat_per_vb_u32(10_000)
        );
    }
}
