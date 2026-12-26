//! Epoch records as thin-sync data (Phase D, DYN-1): the exact active shard count of every
//! governance epoch, learned from beacon blocks Filament verified itself.
//!
//! Since NC-200 the first block of every governance epoch carries an epoch record (extension `0x0004`)
//! in its coinbase, and the proof-of-work covers it through the beacon body root. A Keystone serves
//! `GET /chain/epoch-record/{epoch}`: the block's header with a range proof into the beacon MMR, and
//! the record with its path under the header's body root ([`ThinEpochRecordResponse`]). Filament
//! checks the header's proof-of-work and its place in its own verified beacon chain, then the record
//! under the header's body root: the count is a fact of that block, not a Keystone's word.
//!
//! What it gives:
//! * **Dynamic shards** (DYN-1). A shard an expand vote opened is active from
//!   `epoch * epoch_length + activation_delay` of the first epoch whose record count exceeds its id
//!   ([`discover_dynamic_activation`]); the anchor then comes from the same header-proof route a genesis
//!   shard uses, and the shard is followed with the same checks. Counts only grow (an expand vote
//!   never shrinks the set), so the first such epoch is found by binary search.
//! * **The admissible range and `s_ref`** (V7, DAA-C1) for every followed shard, genesis ones included
//!   (`ThinShardParams::admissible_range`).
//!
//! Records are trusted only for epochs strictly before the beacon's current one: the block that starts
//! the current epoch may still be reorganised, an earlier one is buried by a whole epoch of work.

use network_common::common::proofs::{
    adopted_epoch_record, verify_chain_summary_v2, ChainSummaryV2Error, MMRChainSummaryV2,
    ThinEpochRecordResponse, CHAIN_SUMMARY_V2_PATH,
};
use network_common::transaction::BeaconEpochRecord;

use crate::mmr_client::thin_chain::{ThinBeaconState, ThinSyncError};
use crate::mmr_client::thin_shard::{verified_headers, ThinShardParams};
use crate::mmr_client::thin_sync::fetch_json;

/// The record in `resp` for `epoch`, after every check described in the module doc.
pub fn verify_epoch_record(
    beacon: &ThinBeaconState,
    bitcoin_anchor_hash: [u8; 32],
    epoch_length: u32,
    epoch: u32,
    resp: &ThinEpochRecordResponse,
) -> Result<BeaconEpochRecord, ThinSyncError> {
    let bad = |m: &str| ThinSyncError::BadResponse(m.to_string());
    if epoch == 0 || resp.epoch != epoch {
        return Err(bad("the response is not for the epoch asked"));
    }
    let height = epoch.checked_mul(epoch_length).ok_or_else(|| bad("epoch out of range"))?;
    let hs = verified_headers(beacon, bitcoin_anchor_hash, height, 1, &resp.header_proof)?;
    let record = resp
        .record_proof
        .verify(&hs[0].tx_merkle_root)
        .ok_or_else(|| bad("the epoch record does not verify under the header's beacon body root"))?;
    if record.epoch_index != epoch {
        return Err(bad("the record is for another epoch"));
    }
    Ok(record)
}

/// The newest epoch whose record Filament trusts: the one before the beacon's current epoch.
pub fn newest_trusted_epoch(beacon: &ThinBeaconState, epoch_length: u32) -> u32 {
    let tip = beacon.leaf_count().saturating_sub(1);
    (tip / epoch_length.max(1)).saturating_sub(1)
}

/// On-demand fetch of one **trusted** epoch's record (T-CS1 F-4 polish).
///
/// Summary/v2 only carries `W`≤2 newest trusted slots. When Filament must check an older
/// coinbase / admissible range epoch, call this (or [`ensure_epoch_counts`]) — never invent
/// a count. Refuses epochs above [`newest_trusted_epoch`].
pub async fn fetch_historical_epoch_record(
    http: &reqwest::Client,
    urls: &[String],
    beacon: &ThinBeaconState,
    bitcoin_anchor_hash: [u8; 32],
    epoch_length: u32,
    epoch: u32,
    counts: &mut Vec<(u32, u16)>,
) -> Result<u16, String> {
    if epoch == 0 {
        return Err("epoch 0 has no on-chain record; use genesis initial_shard_count".into());
    }
    let newest = newest_trusted_epoch(beacon, epoch_length);
    if epoch > newest {
        return Err(format!(
            "epoch {epoch} is not trusted yet (newest trusted is {newest}); refusing on-demand adopt"
        ));
    }
    if let Some(c) = known(counts, epoch) {
        return Ok(c);
    }
    let rec = fetch_epoch_record(http, urls, beacon, bitcoin_anchor_hash, epoch_length, epoch).await?;
    insert_record(counts, &rec);
    Ok(rec.active_shard_count)
}

/// R-39 Option 2: make sure the thin beacon holds the verified record of its **tip's** epoch, so
/// `check_pow` bounds new headers by EX-7 instead of the genesis schedule. At most one request per
/// epoch (none while the record is held). The current epoch's record is safe to use here, unlike for
/// [`newest_trusted_epoch`]: it is verified against this state's own chain and stored in that state,
/// and a reorganisation replaces the state (and the table) with a new session.
///
/// Returns the record when one was fetched this call.
pub async fn ensure_tip_epoch_record(
    http: &reqwest::Client,
    urls: &[String],
    beacon: &mut ThinBeaconState,
    bitcoin_anchor_hash: [u8; 32],
    epoch_length: u32,
) -> Result<Option<BeaconEpochRecord>, String> {
    let Some(tip) = beacon.height() else { return Ok(None) };
    let epoch = tip / epoch_length.max(1);
    if epoch == 0 || beacon.epoch_count(epoch).is_some() {
        return Ok(None);
    }
    let rec = fetch_epoch_record(http, urls, beacon, bitcoin_anchor_hash, epoch_length, epoch).await?;
    beacon.record_verified_epoch(&rec);
    Ok(Some(rec))
}

/// Fetch and verify one epoch's record from the first Keystone that gives a valid answer.
pub async fn fetch_epoch_record(
    http: &reqwest::Client,
    urls: &[String],
    beacon: &ThinBeaconState,
    bitcoin_anchor_hash: [u8; 32],
    epoch_length: u32,
    epoch: u32,
) -> Result<BeaconEpochRecord, String> {
    let resp =
        fetch_epoch_record_response(http, urls, beacon, bitcoin_anchor_hash, epoch_length, epoch).await?;
    verify_epoch_record(beacon, bitcoin_anchor_hash, epoch_length, epoch, &resp).map_err(|e| e.to_string())
}

/// Like [`fetch_epoch_record`], but keeps the full response so callers can read
/// `record_proof.sam_registry_root` (S4 / IPP slot → address).
pub async fn fetch_epoch_record_response(
    http: &reqwest::Client,
    urls: &[String],
    beacon: &ThinBeaconState,
    bitcoin_anchor_hash: [u8; 32],
    epoch_length: u32,
    epoch: u32,
) -> Result<ThinEpochRecordResponse, String> {
    let at = beacon.leaf_count();
    let mut last = String::from("no Keystone answered");
    for url in urls {
        let resp: Result<ThinEpochRecordResponse, String> =
            fetch_json(http, &format!("{url}/chain/epoch-record/{epoch}?at={at}")).await.map_err(|e| e.to_string());
        match resp.and_then(|r| {
            verify_epoch_record(beacon, bitcoin_anchor_hash, epoch_length, epoch, &r)
                .map_err(|e| e.to_string())
                .map(|_| r)
        }) {
            Ok(r) => return Ok(r),
            Err(e) => last = format!("{url}: {e}"),
        }
    }
    Err(last)
}

/// Like [`fetch_epoch_record_response`], for a call that can not wait for the next sync round (I-16).
///
/// A Keystone proves a record only for its exact current length, so it refuses while this Filament is a block
/// behind it. Then the missing headers are fetched from that Keystone, verified on top of our own chain in a copy
/// of the state, and it is asked again. The record is that of an old block of our own chain either way: the copy
/// only extends it, and it is dropped afterwards. The tip Filament trusts still moves only in a sync round.
pub(crate) async fn fetch_epoch_record_catching_up(
    http: &reqwest::Client,
    urls: &[String],
    beacon: &ThinBeaconState,
    bitcoin_anchor_hash: [u8; 32],
    epoch_length: u32,
    epoch: u32,
) -> Result<ThinEpochRecordResponse, String> {
    /// Blocks can arrive between fetching the headers and asking again.
    const TRIES: usize = 4;
    let mut last = String::from("no Keystone answered");
    for url in urls {
        let one = std::slice::from_ref(url);
        let mut st = beacon.clone();
        for left in (0..TRIES).rev() {
            match fetch_epoch_record_response(http, one, &st, bitcoin_anchor_hash, epoch_length, epoch).await {
                Ok(r) => return Ok(r),
                Err(e) => last = e,
            }
            if left == 0 {
                break;
            }
            match super::thin_sync::beacon_catch_up_step(http, url, st).await {
                Ok(s) => st = s,
                Err(_) => break, // not ahead of us, or not on our chain
            }
        }
    }
    Err(last)
}

fn insert_count(counts: &mut Vec<(u32, u16)>, epoch: u32, count: u16) {
    match counts.binary_search_by_key(&epoch, |(e, _)| *e) {
        Ok(i) => counts[i].1 = count,
        Err(i) => counts.insert(i, (epoch, count)),
    }
}

/// A verified record gives its own epoch's count and the previous epoch's (`prev_active_shard_count`).
pub fn insert_record(counts: &mut Vec<(u32, u16)>, rec: &BeaconEpochRecord) {
    insert_count(counts, rec.epoch_index, rec.active_shard_count);
    if rec.epoch_index >= 2 {
        insert_count(counts, rec.epoch_index - 1, rec.prev_active_shard_count);
    }
}

/// Merge trusted epoch counts from a verified [`MMRChainSummaryV2`] into `counts`.
///
/// T-CS1 F-4: Filament adopts `active_shard_count` (and returns the newest record for `k`)
/// only after [`verify_chain_summary_v2`]. The summary tip height must match Filament's
/// own verified beacon tip (same leaf) so we do not adopt params from a heavier/foreign tip.
///
/// **Not sound today (R-39 Option 2 review, Dec 19, 2026); the sync loop does not call it.** A
/// summary's epoch-boundary block is a `BeaconBlockData`, from which the PoW leaf cannot be
/// recomputed (the wire header's coinbase hash and asserted count are missing), and nothing ties it
/// to a leaf of `recent_blocks_proof` or that proof's root to Filament's root. A Keystone can pair
/// any body root with a matching record path, so the counts are its word. Use
/// [`fetch_epoch_record`] (header range proof against Filament's own chain) until the summary
/// carries the wire header of each boundary block.
pub fn adopt_counts_from_summary_v2(
    summary: &MMRChainSummaryV2,
    genesis_anchor: [u8; 32],
    epoch_length: u32,
    beacon: &ThinBeaconState,
    counts: &mut Vec<(u32, u16)>,
) -> Result<BeaconEpochRecord, String> {
    verify_chain_summary_v2(summary, genesis_anchor, epoch_length).map_err(|e: ChainSummaryV2Error| e.to_string())?;
    let tip_h = summary.tip_block.height();
    let our_tip = beacon.leaf_count().saturating_sub(1);
    if tip_h != our_tip {
        return Err(format!(
            "summary tip height {tip_h} != Filament beacon tip {our_tip}; not adopting"
        ));
    }
    if summary.recent_blocks_proof.leaf_count != beacon.leaf_count() {
        return Err(format!(
            "summary proof leaf_count {} != Filament beacon leaf_count {}",
            summary.recent_blocks_proof.leaf_count,
            beacon.leaf_count()
        ));
    }
    for eb in &summary.epoch_boundaries {
        let rec = eb
            .record_proof
            .verify(match &eb.block {
                network_common::common::proofs::BlockData::Beacon(h) => &h.tx_merkle_root,
                _ => return Err(format!("epoch {} boundary is not a beacon block", eb.epoch)),
            })
            .ok_or_else(|| format!("epoch {} record proof failed after verify", eb.epoch))?;
        insert_count(counts, rec.epoch_index, rec.active_shard_count);
    }
    adopted_epoch_record(summary).ok_or_else(|| "v2 summary has no adopt-able trusted record".into())
}

/// Fetch `GET /chain/summary/v2` from the first Keystone that verifies, then adopt counts.
pub async fn fetch_and_adopt_summary_v2(
    http: &reqwest::Client,
    urls: &[String],
    beacon: &ThinBeaconState,
    bitcoin_anchor_hash: [u8; 32],
    epoch_length: u32,
    counts: &mut Vec<(u32, u16)>,
) -> Result<BeaconEpochRecord, String> {
    let mut last = String::from("no Keystone answered summary/v2");
    for url in urls {
        let resp: Result<MMRChainSummaryV2, String> =
            fetch_json(http, &format!("{url}{CHAIN_SUMMARY_V2_PATH}")).await.map_err(|e| e.to_string());
        match resp.and_then(|s| adopt_counts_from_summary_v2(&s, bitcoin_anchor_hash, epoch_length, beacon, counts)) {
            Ok(rec) => return Ok(rec),
            Err(e) => last = format!("{url}: {e}"),
        }
    }
    Err(last)
}

fn known(counts: &[(u32, u16)], epoch: u32) -> Option<u16> {
    counts.binary_search_by_key(&epoch, |(e, _)| *e).ok().map(|i| counts[i].1)
}

/// The count of `epoch` (>= 1): known, or fetched, verified and remembered in `counts`.
async fn count_of_epoch(
    http: &reqwest::Client,
    urls: &[String],
    beacon: &ThinBeaconState,
    bitcoin_anchor_hash: [u8; 32],
    epoch_length: u32,
    counts: &mut Vec<(u32, u16)>,
    epoch: u32,
) -> Result<u16, String> {
    if let Some(c) = known(counts, epoch) {
        return Ok(c);
    }
    let rec = fetch_epoch_record(http, urls, beacon, bitcoin_anchor_hash, epoch_length, epoch).await?;
    insert_record(counts, &rec);
    Ok(rec.active_shard_count)
}

/// Make sure the counts the admissible range of a shard's held blocks needs are verified (R-39
/// Option 2, sparse fill): `c(E-1)` and `c(E-2)` for every epoch `E` from `oldest_block_epoch` (the
/// epoch of the oldest shard block the caller will check; `None` = the beacon's current epoch) up to
/// the beacon's current one, never below two before the shard's activation epoch and never above
/// [`newest_trusted_epoch`]. Not the whole prefix since activation: a block whose counts are not held
/// is checked without the range (the shard module's documented fallback), never refused.
///
/// Walks newest first and fetches only what is missing; each record also gives the previous epoch's
/// count, so a steady state costs one request per new epoch. Stops at the first epoch no Keystone
/// can prove (the caller retries next round).
pub async fn ensure_epoch_counts(
    http: &reqwest::Client,
    urls: &[String],
    beacon: &ThinBeaconState,
    bitcoin_anchor_hash: [u8; 32],
    p: &ThinShardParams,
    oldest_block_epoch: Option<u32>,
    counts: &mut Vec<(u32, u16)>,
) -> Result<(), String> {
    let Some(activation) = p.activation_height() else {
        return Ok(());
    };
    let el = p.epoch_length.max(1);
    let newest = newest_trusted_epoch(beacon, el);
    let current = beacon.leaf_count().saturating_sub(1) / el;
    let from_blocks = oldest_block_epoch.unwrap_or(current).min(current).saturating_sub(2);
    let first = (activation / el).saturating_sub(2).max(from_blocks).max(1);
    let mut epoch = newest;
    while epoch >= first {
        if known(counts, epoch).is_none() {
            count_of_epoch(http, urls, beacon, bitcoin_anchor_hash, el, counts, epoch).await?;
        }
        epoch -= 1;
    }
    Ok(())
}

/// DYN-1: the beacon height at which dynamically activated shard `p.shard_id` becomes active, from
/// verified epoch records: `epoch * epoch_length + activation_delay` for the first epoch whose active
/// count exceeds the id. `Ok(None)` when no trusted epoch has opened it yet. Counts only grow, so the
/// first such epoch is found by binary search over the trusted epochs (`O(log epochs)` records).
pub async fn discover_dynamic_activation(
    http: &reqwest::Client,
    urls: &[String],
    beacon: &ThinBeaconState,
    bitcoin_anchor_hash: [u8; 32],
    p: &ThinShardParams,
    counts: &mut Vec<(u32, u16)>,
) -> Result<Option<u32>, String> {
    debug_assert!(p.is_dynamic());
    let hi = newest_trusted_epoch(beacon, p.epoch_length);
    if hi < 1 {
        return Ok(None);
    }
    let opened = |c: u16| c > p.shard_id;
    if !opened(count_of_epoch(http, urls, beacon, bitcoin_anchor_hash, p.epoch_length, counts, hi).await?) {
        return Ok(None);
    }
    // Invariant: epoch `hi` has the shard open; `lo - 1` does not (epoch 0 is the genesis count,
    // which is `initial_shard_count <= shard_id`).
    let (mut lo, mut hi) = (1u32, hi);
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if opened(count_of_epoch(http, urls, beacon, bitcoin_anchor_hash, p.epoch_length, counts, mid).await?) {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    Ok(Some(lo.saturating_mul(p.epoch_length).saturating_add(p.activation_delay)))
}
