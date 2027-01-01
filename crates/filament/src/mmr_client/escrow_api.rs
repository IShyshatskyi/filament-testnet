// src/mmr_client/escrow_api.rs
//
// Escrow commands (IPP D14) shared by the local HTTP API (`filament_server.rs`,
// `/escrow/*`) and the desktop app's commands.
// Library: `crate::wallet::escrow`. Protocol: the IPP protocol spec.
//
// * Heights come from the light client's own verified chain state (`local_tip`), never
//   from the request: H checks (open, pay, recover) must not trust the UI.
// * Signing uses the wallet's hot key (`FilamentWallet::with_signing_key`, D10); the key
//   never leaves the wallet.
// * Recovery is broadcast as raw bytes to Keystone `POST /mempool/submit`
//   (`/mempool/submit/beacon` for the beacon chain), the route Keystone actually serves.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::mmr_client::filament_wallet::FilamentWallet;
use crate::mmr_client::multi_chain_client::MultiChainClient;
use crate::wallet::escrow::{
    build_payment, build_recovery, new_policy, EscrowError, EscrowOutpoint, EscrowRecord, EscrowStore, HeldPayment,
};
use network_common::common::ipp::NearHMargins;

/// The wallet's own near-H floor for a chain (`None` = beacon): the approved defaults in blocks of
/// that chain, from the network's shard calibration. A provider's terms only raise it.
pub fn app_floor(client: &MultiChainClient, shard_id: Option<u16>) -> NearHMargins {
    NearHMargins::default_for_chain(shard_id.is_none(), client.shard_calibration())
}

/// Margins the wallet applies to `record`: its provider's advertised terms, never below `floor`.
pub fn record_margins(record: &EscrowRecord, floor: NearHMargins) -> NearHMargins {
    record.provider_margins.map_or(floor, |m| m.at_least(floor))
}

#[derive(Debug)]
pub enum EscrowApiError {
    NotFound(String),
    BadRequest(String),
    /// Chain state or Keystone not available.
    Unavailable(String),
    Internal(String),
}

impl std::fmt::Display for EscrowApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound(s) | Self::BadRequest(s) | Self::Unavailable(s) | Self::Internal(s) => f.write_str(s),
        }
    }
}

impl From<EscrowError> for EscrowApiError {
    fn from(e: EscrowError) -> Self {
        match e {
            EscrowError::NotFound => Self::NotFound(e.to_string()),
            EscrowError::Io(_) | EscrowError::Json(_) => Self::Internal(e.to_string()),
            _ => Self::BadRequest(e.to_string()),
        }
    }
}

type Result<T> = std::result::Result<T, EscrowApiError>;

pub fn open_store(data_dir: &str) -> Result<EscrowStore> {
    Ok(EscrowStore::open(std::path::Path::new(data_dir))?)
}

/// Verified beacon tip height, `None` while the beacon is not synced at all.
///
/// Under `--thin-sync` the old `ChainState.tip` stays at genesis (height 0) while the thin
/// state tracks the real tip, so everything that stamps a height into a transaction (expiry)
/// or checks one against H must go through `beacon_tip_height`, never `get_beacon_state()`.
/// Found live Nov 29, 2026 (F-TIP-1): a beacon send under `--thin-sync` got expiry 144 and
/// was refused with `TransactionExpired`.
pub async fn verified_beacon_tip(client: &MultiChainClient) -> Option<u32> {
    if client.thin_beacon_slot().is_none() && client.get_beacon_state().await.is_err() {
        return None;
    }
    Some(client.beacon_tip_height().await)
}

/// Verified tip height of the escrow's chain (`None` = beacon), from the light client.
pub async fn local_tip(client: &MultiChainClient, shard_id: Option<u16>) -> Option<u32> {
    match shard_id {
        None => verified_beacon_tip(client).await,
        Some(s) => {
            if let Ok(st) = client.get_shard_state(s as u32).await {
                return Some(st.tip.height());
            }
            // Thin sync keeps a followed shard in its own slot, not in the shard map: use its verified
            // height, otherwise a thin-sync Filament can never send or open an escrow (devnet run, Nov 13).
            use crate::mmr_client::thin_chain::ThinState;
            return client.thin_shard(s).and_then(|t| t.slot.state().and_then(|st| st.height()));
        }
    }
}

pub(crate) async fn require_tip(client: &MultiChainClient, shard_id: Option<u16>) -> Result<u32> {
    local_tip(client, shard_id).await.ok_or_else(|| {
        EscrowApiError::Unavailable(match shard_id {
            None => "beacon chain not synced yet — escrow heights need a verified tip".into(),
            Some(s) => format!("shard {} not synced yet — escrow heights need a verified tip", s + 1),
        })
    })
}

/// The light client behind its lock. Functions that take it read what they need and release it
/// before they ask a provider or a node: a slow answer must not stop sync or other requests (CR-143).
pub type ClientLock = tokio::sync::RwLock<MultiChainClient>;

pub(crate) async fn tip_and_floor(client: &ClientLock, shard_id: Option<u16>) -> (Option<u32>, NearHMargins) {
    let c = client.read().await;
    (local_tip(&c, shard_id).await, app_floor(&c, shard_id))
}

pub(crate) async fn require_tip_and_floor(client: &ClientLock, shard_id: Option<u16>) -> Result<(u32, NearHMargins)> {
    let c = client.read().await;
    Ok((require_tip(&c, shard_id).await?, app_floor(&c, shard_id)))
}

fn hex32(s: &str, what: &str) -> Result<[u8; 32]> {
    hex::decode(s.trim().trim_start_matches("0x"))
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| EscrowApiError::BadRequest(format!("{what} must be 64 hex chars")))
}

// ─── List ─────────────────────────────────────────────────────────────────────

/// One escrow as the Providers screen shows it.
#[derive(Debug, Clone, Serialize)]
pub struct EscrowView {
    #[serde(flatten)]
    pub record: EscrowRecord,
    pub value_atoms: u64,
    /// Verified tip of the escrow's chain, when synced.
    pub tip_height: Option<u32>,
    /// `"empty"` (no funding output yet), `"open"` (cooperative payments possible),
    /// `"closing"` (fewer than `max_W + R + SAFE_WINDOW` blocks left before H: no new payment),
    /// `"recoverable"` (tip ≥ H: payer-only recovery), `"unknown"` (no tip).
    pub state: &'static str,
    pub backed_up: bool,
    /// Margins the wallet applies to this escrow (provider terms raised to the wallet's floor).
    pub margins: NearHMargins,
    /// The provider's longest delivery window (0 for an escrow opened by hand).
    pub max_window_blocks: u32,
    /// Last tip height at which a new payment is still accepted; `None` when none ever is.
    pub last_pay_tip: Option<u32>,
    /// Held payments with their state (`held_state`).
    pub payments: Vec<HeldPaymentView>,
}

/// A held payment and where it stands.
#[derive(Debug, Clone, Serialize)]
pub struct HeldPaymentView {
    #[serde(flatten)]
    pub payment: HeldPayment,
    /// See [`held_state`].
    pub state: &'static str,
}

/// Where a held payment stands at `tip` (last applied height), H = `unlock_height`:
/// `"spent"` (its escrow outputs are gone: in a block), `"unknown"` (no tip),
/// `"unanswered"` (sent, no commitment came back: the provider may hold it, before H),
/// `"held"` (tip < window_end), `"releasing"` (window_end ≤ tip < settle_by),
/// `"late"` (settle_by ≤ tip < settle_by + I: should be in a block by now),
/// `"at_risk"` (settle_by + I ≤ tip < H: the inclusion margin is used up),
/// `"recoverable"` (tip ≥ H and not spent: the payer recovers the outputs).
pub fn held_state(p: &HeldPayment, record: &EscrowRecord, tip: Option<u32>, margins: &NearHMargins) -> &'static str {
    let still_unspent = p
        .outpoints
        .iter()
        .any(|o| record.outpoints.iter().any(|x| x.height == o.height && x.output_idx == o.output_idx));
    if !still_unspent {
        return "spent";
    }
    if tip.is_some_and(|t| t >= record.unlock_height) {
        return "recoverable";
    }
    if p.commitment.is_none() {
        return "unanswered";
    }
    let Some(t) = tip else { return "unknown" };
    if t >= p.settle_by_height.saturating_add(margins.inclusion_blocks) {
        "at_risk"
    } else if t >= p.settle_by_height {
        "late"
    } else if t >= p.window_end_height {
        "releasing"
    } else {
        "held"
    }
}

/// `tip` is the last applied height, so `H − n < closing` with `n = tip + 1` reads
/// `tip + closing ≥ H`. `closing` is `max_W + R + SAFE_WINDOW`, the same lead
/// `ipp_api::pay_at_tip` requires before it hands out the payer's half.
pub(crate) fn view(record: EscrowRecord, tip: Option<u32>, floor: NearHMargins) -> EscrowView {
    let value_atoms = record.outpoints.iter().map(|o| o.value_atoms).sum();
    let margins = record_margins(&record, floor);
    let max_window_blocks = record.provider_max_window_blocks.unwrap_or(0);
    let closing = margins.acceptance_blocks(max_window_blocks);
    let state = match tip {
        _ if record.outpoints.is_empty() => "empty",
        None => "unknown",
        Some(t) if t >= record.unlock_height => "recoverable",
        Some(t) if t.saturating_add(closing) >= record.unlock_height => "closing",
        Some(_) => "open",
    };
    let last_pay_tip = record.unlock_height.checked_sub(closing).and_then(|h| h.checked_sub(1));
    let payments = record
        .held_payments
        .iter()
        .map(|p| HeldPaymentView { state: held_state(p, &record, tip, &margins), payment: p.clone() })
        .collect();
    EscrowView {
        backed_up: record.backed_up_at_ms.is_some(),
        record,
        value_atoms,
        tip_height: tip,
        state,
        margins,
        max_window_blocks,
        last_pay_tip,
        payments,
    }
}

// ─── Escrow outputs as the nodes see them ─────────────────────────────────────

/// One escrow output as Keystone `GET /shard/{id}/utxo/{h}/{i}` (`/chain/utxo/{h}/{i}` for the
/// beacon chain) reports it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum NodeOutput {
    Unspent { value_atoms: u64, recipient_hex: String },
    Spent,
    /// No output at that position.
    Missing,
}

/// What each answering node said about one output. Nodes that did not answer are left out.
#[derive(Debug, Clone, Serialize)]
pub struct OutputReport {
    pub height: u32,
    pub output_idx: u16,
    /// `(endpoint, answer)` per node that answered.
    pub answers: Vec<(String, NodeOutput)>,
}

impl OutputReport {
    /// The common answer, when at least one node answered and all agree.
    pub fn agreed(&self) -> Option<&NodeOutput> {
        let first = &self.answers.first()?.1;
        self.answers.iter().all(|(_, a)| a == first).then_some(first)
    }
}

#[derive(Debug, Deserialize)]
struct UtxoBody {
    #[serde(default)]
    spent: bool,
    #[serde(default)]
    value: Option<u64>,
    #[serde(default)]
    recipient: Option<String>,
}

/// Ask every Keystone endpoint about each output. A node's word, not a proof: callers require
/// all answering nodes to agree (D12) and say how many answered.
pub async fn node_outputs(
    http: &reqwest::Client,
    endpoints: &[String],
    shard_id: Option<u16>,
    outpoints: &[network_common::common::ipp::Outpoint],
) -> Vec<OutputReport> {
    let mut out = Vec::with_capacity(outpoints.len());
    for o in outpoints {
        let mut answers = Vec::new();
        for ep in endpoints {
            let base = ep.trim_end_matches('/');
            let url = match shard_id {
                Some(s) => format!("{base}/shard/{s}/utxo/{}/{}", o.height, o.output_idx),
                None => format!("{base}/chain/utxo/{}/{}", o.height, o.output_idx),
            };
            let Ok(r) = http.get(&url).timeout(std::time::Duration::from_secs(5)).send().await else { continue };
            let answer = match r.status() {
                reqwest::StatusCode::NOT_FOUND => {
                    // 404 is also "shard not registered"; only "no output" counts as an answer.
                    let body: Value = r.json().await.unwrap_or(Value::Null);
                    if body["error"].as_str().is_some_and(|e| e.contains("no output")) {
                        NodeOutput::Missing
                    } else {
                        continue;
                    }
                }
                s if s.is_success() => match r.json::<UtxoBody>().await {
                    Ok(b) if b.spent => NodeOutput::Spent,
                    Ok(UtxoBody { value: Some(v), recipient: Some(rc), .. }) => {
                        NodeOutput::Unspent { value_atoms: v, recipient_hex: rc }
                    }
                    _ => continue,
                },
                _ => continue,
            };
            answers.push((base.to_string(), answer));
        }
        out.push(OutputReport { height: o.height, output_idx: o.output_idx, answers });
    }
    out
}

/// Payments past their window whose outputs every answering node reports spent are in a block:
/// mark them `"spent"` before the outpoint watch catches up (and before an at-risk alert).
/// Returns the payments no node could say anything about (`payment_request_id`).
pub(crate) async fn refresh_from_nodes(v: &mut EscrowView, http: &reqwest::Client, endpoints: &[String]) -> Vec<String> {
    let mut unanswered = Vec::new();
    if endpoints.is_empty() {
        return unanswered;
    }
    for p in &mut v.payments {
        if !matches!(p.state, "unanswered" | "releasing" | "late" | "at_risk" | "recoverable") {
            continue;
        }
        let reports = node_outputs(http, endpoints, v.record.shard_id, &p.payment.outpoints).await;
        if !reports.is_empty() && reports.iter().all(|r| r.agreed() == Some(&NodeOutput::Spent)) {
            p.state = "spent";
        } else if reports.iter().all(|r| r.answers.is_empty()) {
            unanswered.push(p.payment.payment_request_id.clone());
        }
    }
    unanswered
}

// ─── Funding-output watch (indexer) ───────────────────────────────────────────

#[derive(Debug, Deserialize)]
struct IndexerUtxoPage {
    utxos: Vec<IndexerUtxo>,
    #[serde(default)]
    truncated: bool,
    #[serde(default)]
    next_cursor: Option<String>,
    #[serde(default)]
    as_of: Vec<IndexerAsOf>,
}

#[derive(Debug, Deserialize)]
struct IndexerUtxo {
    chain: String,
    shard_id: Option<u16>,
    height: u32,
    output_idx: u16,
    value: u64,
}

#[derive(Debug, Deserialize)]
struct IndexerAsOf {
    chain: String,
    shard_id: Option<u16>,
    indexed_height: Option<u32>,
}

/// Whether the indexer's chain name is a shard: its rows say "shard", its `as_of` and balances "shard_<id>". The id
/// is in `shard_id` either way.
pub(crate) fn is_shard_name(chain: &str) -> bool {
    chain == "shard" || chain.starts_with("shard_")
}

fn on_chain(chain: &str, shard: Option<u16>, want: Option<u16>) -> bool {
    match want {
        None => chain == "beacon",
        Some(s) => is_shard_name(chain) && shard == Some(s),
    }
}

/// Unspent outputs paying `p_hex` on the escrow's chain, from the first indexer that
/// answers, plus that indexer's indexed height for the chain.
pub(crate) async fn indexer_outputs(
    http: &reqwest::Client,
    endpoints: &[String],
    p_hex: &str,
    shard_id: Option<u16>,
) -> std::result::Result<(Vec<EscrowOutpoint>, Option<u32>), String> {
    let mut last = String::from("no indexer endpoint configured");
    'endpoints: for ep in endpoints {
        let base = ep.trim_end_matches('/');
        let (mut out, mut indexed, mut cursor) = (Vec::new(), None, None::<String>);
        for _page in 0..64 {
            let mut url = format!("{base}/explorer/utxos?address={p_hex}");
            if let Some(c) = &cursor {
                url.push_str(&format!("&cursor={c}"));
            }
            let page: IndexerUtxoPage = match http.get(&url).timeout(std::time::Duration::from_secs(5)).send().await {
                Ok(r) if r.status().is_success() => match r.json().await {
                    Ok(p) => p,
                    Err(e) => {
                        last = format!("{base}: {e}");
                        continue 'endpoints;
                    }
                },
                Ok(r) => {
                    last = format!("{base}: HTTP {}", r.status());
                    continue 'endpoints;
                }
                Err(e) => {
                    last = format!("{base}: {e}");
                    continue 'endpoints;
                }
            };
            if indexed.is_none() {
                indexed = page.as_of.iter().find(|a| on_chain(&a.chain, a.shard_id, shard_id)).and_then(|a| a.indexed_height);
            }
            out.extend(
                page.utxos
                    .iter()
                    .filter(|u| on_chain(&u.chain, u.shard_id, shard_id))
                    .map(|u| EscrowOutpoint { height: u.height, output_idx: u.output_idx, value_atoms: u.value }),
            );
            match (page.truncated, page.next_cursor) {
                (true, Some(c)) => cursor = Some(c),
                _ => return Ok((out, indexed)),
            }
        }
        // Cut off before the end: what is missing from the list is not known to be spent.
        return Ok((out, None));
    }
    Err(last)
}

/// Bring every escrow's funding outputs in line with the indexer: add outputs paying `P`;
/// forget a stored output once the indexer has indexed its height and no longer lists it
/// (spent). Outputs above the indexer's height are kept (it may lag). Returns warnings.
pub async fn sync_outpoints(store: &EscrowStore, http: &reqwest::Client, endpoints: &[String]) -> Vec<String> {
    let mut warnings = Vec::new();
    if endpoints.is_empty() {
        return warnings;
    }
    let records = match store.list() {
        Ok(r) => r,
        Err(e) => return vec![e.to_string()],
    };
    for rec in records {
        let (found, indexed) = match indexer_outputs(http, endpoints, &rec.policy_hash_hex, rec.shard_id).await {
            Ok(v) => v,
            Err(e) => {
                warnings.push(format!("escrow {}: {e}", rec.id));
                continue;
            }
        };
        warnings.extend(apply_indexer_outputs(store, &rec, &found, indexed));
    }
    warnings
}

/// Write one indexer answer into the stored escrow (the rules of [`sync_outpoints`]).
fn apply_indexer_outputs(
    store: &EscrowStore,
    rec: &EscrowRecord,
    found: &[EscrowOutpoint],
    indexed: Option<u32>,
) -> Vec<String> {
    let mut warnings = Vec::new();
    for o in found {
        if !rec.outpoints.iter().any(|x| x.height == o.height && x.output_idx == o.output_idx) {
            if let Err(e) = store.add_outpoint(&rec.id, *o) {
                warnings.push(e.to_string());
            }
        }
    }
    for o in &rec.outpoints {
        let covered = indexed.is_some_and(|h| o.height <= h);
        let listed = found.iter().any(|x| x.height == o.height && x.output_idx == o.output_idx);
        if covered && !listed {
            if let Err(e) = store.remove_outpoint(&rec.id, o.height, o.output_idx) {
                warnings.push(e.to_string());
            }
        }
    }
    warnings
}

/// Before account `id` is removed and its key deleted: ask the indexer about every escrow of the account, so
/// that a funding output this Filament never recorded blocks the removal (`AccountBook::remove` judges the
/// stored records). `Err` when that cannot be established (no indexer answers, no tip is verified
/// here yet, or the indexer is behind it): the key may then be the only one that can recover the funds. An escrow file that cannot be read is
/// left to `AccountBook::remove`, which refuses it.
pub async fn refresh_before_removal(
    accounts: &tokio::sync::RwLock<crate::wallet::accounts::AccountBook>,
    id: &str,
    endpoints: &[String],
    client: &tokio::sync::RwLock<MultiChainClient>,
) -> std::result::Result<(), String> {
    let Some(data_dir) = accounts.read().await.data_dir().map(|d| d.to_path_buf()) else { return Ok(()) };
    let dir = crate::wallet::accounts::account_data_dir(&data_dir, Some(id))?;
    if !dir.join("escrows.json").exists() {
        return Ok(());
    }
    let Ok(store) = EscrowStore::open(&dir) else { return Ok(()) };
    let Ok(records) = store.list() else { return Ok(()) };
    let http = reqwest::Client::new();
    for rec in records {
        refresh_escrow(&store, &rec, &http, endpoints, client).await.map_err(|e| {
            format!(
                "this account cannot be removed yet: whether its escrow {} still holds funds could not be checked \
                 ({e}). Removing it deletes the only key that can recover them. Set a working indexer and try again.",
                rec.id
            )
        })?;
    }
    Ok(())
}

async fn refresh_escrow(
    store: &EscrowStore,
    rec: &EscrowRecord,
    http: &reqwest::Client,
    endpoints: &[String],
    client: &tokio::sync::RwLock<MultiChainClient>,
) -> std::result::Result<(), String> {
    let (found, indexed) = indexer_outputs(http, endpoints, &rec.policy_hash_hex, rec.shard_id).await?;
    let indexed = indexed.ok_or("the indexer does not follow its chain")?;
    // Height 0 is the genesis block, which this Filament knows without asking anyone: no tip was verified yet.
    let tip = local_tip(&*client.read().await, rec.shard_id).await.filter(|t| *t > 0);
    let tip = tip.ok_or("this Filament has not verified the chain of this escrow yet: let it sync that chain first")?;
    if tip > indexed.saturating_add(crate::mmr_client::watch_notify::MIN_CONFIRMATION_DEPTH) {
        return Err("the indexer is behind the chain".into());
    }
    match apply_indexer_outputs(store, rec, &found, Some(indexed)).pop() {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

// ─── Funding-output watch (Path-2 `WatchAddress`) ─────────────────────────────
//
// IPP-WATCH-1, the half for users without an indexer: Keystone pushes a `TxInclusionNotif`
// for every output paying a watched address, with an inclusion proof that Filament verifies
// against its own shard anchor (`watch_notify`, FUD-5) before anything below runs. So an
// output added here was proved inside a block of the shard chain; the indexer path
// (`sync_outpoints`) trusts the indexer's answer. `TxInclusionNotif` is a shard message:
// a beacon-chain escrow cannot be watched this way and still needs an indexer or manual
// outpoints.

/// `(policy hash P, shard)` of every shard escrow: the addresses to register with `WatchAddress`.
pub fn watch_targets(store: &EscrowStore) -> Vec<([u8; 32], u16)> {
    store
        .list()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|r| Some((hex32(&r.policy_hash_hex, "policy hash").ok()?, r.shard_id?)))
        .collect()
}

/// A verified inclusion of an output paying `address` on `shard_id`: if `address` is the policy
/// hash of one of this wallet's escrows on that shard, record the output (idempotent). Returns
/// the escrow ids that gained it (empty when the address is not an escrow's, or the output was
/// already known).
pub fn apply_verified_inclusion(
    store: &EscrowStore,
    shard_id: u16,
    height: u32,
    output_idx: u16,
    value_atoms: u64,
    address: &[u8; 32],
) -> Result<Vec<String>> {
    let mut added = Vec::new();
    for rec in store.list()? {
        if rec.shard_id != Some(shard_id) || hex32(&rec.policy_hash_hex, "policy hash").ok().as_ref() != Some(address) {
            continue;
        }
        if rec.outpoints.iter().any(|o| o.height == height && o.output_idx == output_idx) {
            continue;
        }
        store.add_outpoint(&rec.id, EscrowOutpoint { height, output_idx, value_atoms })?;
        added.push(rec.id);
    }
    Ok(added)
}

/// [`apply_verified_inclusion`] for a pushed notice. The proof shows that the output was created, not that it
/// is unspent, and a Keystone reports the last blocks again after every new connection. So before a new
/// output is recorded the nodes are asked, and one that they report spent is left out. Without an answer it
/// is recorded: a missing funding output is worse than one the next check removes.
pub async fn apply_reported_inclusion(
    store: &EscrowStore,
    http: &reqwest::Client,
    endpoints: &[String],
    shard_id: u16,
    height: u32,
    output_idx: u16,
    value_atoms: u64,
    address: &[u8; 32],
) -> Result<Vec<String>> {
    let new = store.list()?.iter().any(|rec| {
        rec.shard_id == Some(shard_id)
            && hex32(&rec.policy_hash_hex, "policy hash").ok().as_ref() == Some(address)
            && !rec.outpoints.iter().any(|o| o.height == height && o.output_idx == output_idx)
    });
    if !new {
        return Ok(Vec::new());
    }
    let asked = [network_common::common::ipp::Outpoint { height, output_idx }];
    let reports = node_outputs(http, endpoints, Some(shard_id), &asked).await;
    if reports.iter().any(|r| r.agreed() == Some(&NodeOutput::Spent)) {
        return Ok(Vec::new());
    }
    apply_verified_inclusion(store, shard_id, height, output_idx, value_atoms, address)
}

/// An output of an escrow was spent (`TxSpentNotif`: a payment or a recovery in a block) or its
/// block was reverted (`TxRevertNotif`): forget it. Returns the escrow ids that lost it.
pub fn apply_outpoint_gone(store: &EscrowStore, shard_id: u16, height: u32, output_idx: u16) -> Result<Vec<String>> {
    let mut gone = Vec::new();
    for rec in store.list()? {
        if rec.shard_id == Some(shard_id) && rec.outpoints.iter().any(|o| o.height == height && o.output_idx == output_idx) {
            store.remove_outpoint(&rec.id, height, output_idx)?;
            gone.push(rec.id);
        }
    }
    Ok(gone)
}

/// Every escrow with its state. Held payments past their window are checked against the
/// wallet's Keystone endpoints (`http`, `endpoints`; empty = no check).
pub async fn list(
    store: &EscrowStore,
    client: &ClientLock,
    http: &reqwest::Client,
    endpoints: &[String],
) -> Result<Vec<EscrowView>> {
    let mut out = Vec::new();
    for r in store.list()? {
        let (tip, floor) = tip_and_floor(client, r.shard_id).await;
        out.push(view(r, tip, floor));
    }
    for v in &mut out {
        refresh_from_nodes(v, http, endpoints).await;
    }
    Ok(out)
}

// ─── Open ─────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Deserialize)]
pub struct OpenEscrowRequest {
    /// Manual provider key (64 hex). Prefer [`Self::provider_slot_id`] when thin sync is up.
    #[serde(default)]
    pub provider_pk_hex: String,
    /// SAM slot id: Filament verifies `slot → address` and uses the address as `provider_pk`.
    #[serde(default)]
    pub provider_slot_id: Option<u16>,
    pub unlock_height: u32,
    /// `None` = beacon chain; `Some(n)` = shard n (0-indexed).
    #[serde(default)]
    pub shard_id: Option<u16>,
    #[serde(default)]
    pub provider_label: String,
    /// Extra lead above the floor `R + SAFE_WINDOW` (e.g. the provider's return window); can
    /// only raise it.
    #[serde(default)]
    pub min_lead_blocks: Option<u32>,
    /// POL-3 advanced escape: skip the issuer's client policy (deny / allow / epoch gate).
    /// Label in UX as bypassing the policy channel, not as "verified by Filament's policy."
    #[serde(default)]
    pub bypass_sam_policy: bool,
}

/// Proven (or pasted) provider identity for escrow / IPP open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedProvider {
    pub provider_pk: [u8; 32],
    pub slot_id: Option<u16>,
    /// From the S4 leaf when resolved via SAM; zeros for paste-only.
    pub meta_hash: [u8; 32],
    /// Verified OQ-16 P-2 endpoint from slot meta (when published).
    pub endpoint: Option<String>,
    /// Optional display label from slot meta.
    pub meta_label: Option<String>,
    /// P-2 `terms_hash` when meta verified; `None` when absent / paste-only.
    pub terms_hash: Option<[u8; 32]>,
    /// Scheme catalog ids from verified meta (empty when unknown).
    pub schemes: Vec<u8>,
}

/// Where the open path took the provider endpoint from (persisted on [`EscrowRecord`]).
pub fn endpoint_source_label(pasted_url: bool, has_verified_endpoint: bool) -> &'static str {
    if pasted_url {
        "paste"
    } else if has_verified_endpoint {
        "verified_meta"
    } else {
        "none"
    }
}

/// Persist slot / P-2 provenance on an escrow after resolve.
pub fn persist_resolved_provenance(
    store: &crate::wallet::escrow::EscrowStore,
    id: &str,
    resolved: &ResolvedProvider,
    endpoint_source: &str,
) -> Result<crate::wallet::escrow::EscrowRecord> {
    use network_common::transaction::EMPTY_SAM_SLOT_META_HASH;
    let meta_hash_hex = if resolved.meta_hash == EMPTY_SAM_SLOT_META_HASH || resolved.meta_hash == [0u8; 32]
    {
        None
    } else {
        Some(hex::encode(resolved.meta_hash))
    };
    let terms_hash_hex = resolved.terms_hash.map(hex::encode);
    Ok(store.set_provider_provenance(
        id,
        resolved.slot_id,
        meta_hash_hex,
        terms_hash_hex,
        resolved.schemes.clone(),
        endpoint_source,
        resolved.endpoint.as_deref(),
    )?)
}

/// Newest trusted beacon governance epoch from thin sync (0 if not ready).
pub fn trusted_beacon_epoch(client: &MultiChainClient) -> u32 {
    use crate::mmr_client::thin_chain::ThinState;
    use crate::mmr_client::thin_epoch::newest_trusted_epoch;
    client
        .thin_beacon_slot()
        .and_then(|s| s.state().map(|st| newest_trusted_epoch(st, client.epoch_length())))
        .unwrap_or(0)
}

/// What a SAM slot proof is checked against, copied out of the light client.
pub struct SamView {
    beacon: crate::mmr_client::thin_chain::ThinBeaconState,
    anchor: [u8; 32],
    epoch_length: u32,
}

/// [`SamView`] for a request that names a slot; `None` when it names none.
pub async fn sam_view(client: &ClientLock, slot_id: Option<u16>) -> Result<Option<SamView>> {
    use crate::mmr_client::thin_chain::ThinState;
    if slot_id.is_none() {
        return Ok(None);
    }
    let client = client.read().await;
    let beacon = client.thin_beacon_slot().and_then(|s| s.state().cloned()).ok_or_else(|| {
        EscrowApiError::Unavailable(
            "thin beacon sync is required to resolve a SAM slot — wait for sync or paste the provider key".into(),
        )
    })?;
    let anchor = client.thin_bitcoin_anchor().ok_or_else(|| {
        EscrowApiError::Unavailable("thin sync has not recorded the genesis bitcoin anchor yet".into())
    })?;
    Ok(Some(SamView { beacon, anchor, epoch_length: client.epoch_length() }))
}

/// Resolve the provider's x-only key: SAM slot proof when `slot_id` is set, else a pasted hex key.
///
/// When both are set, the pasted key must equal the proven address (defence in depth).
pub async fn resolve_provider_pk(
    wallet: &FilamentWallet,
    sam: Option<&SamView>,
    slot_id: Option<u16>,
    provider_pk_hex: &str,
) -> Result<ResolvedProvider> {
    let pasted = provider_pk_hex.trim();
    if let Some(slot) = slot_id {
        use crate::mmr_client::thin_sam::resolve_provider_slot;
        let sam = sam.ok_or_else(|| EscrowApiError::Internal("a SAM slot needs the beacon state it is checked against".into()))?;
        let urls = wallet.keystone_endpoints();
        if urls.is_empty() {
            return Err(EscrowApiError::Unavailable(
                "no Keystone endpoints configured — cannot fetch a SAM slot proof".into(),
            ));
        }
        let resolved = resolve_provider_slot(
            wallet.http_client(),
            urls,
            &sam.beacon,
            sam.anchor,
            sam.epoch_length,
            slot,
        )
        .await
        .map_err(EscrowApiError::BadRequest)?;
        if !pasted.is_empty() {
            let pasted_pk = hex32(pasted, "provider_pk_hex")?;
            if pasted_pk != resolved.proof.address {
                return Err(EscrowApiError::BadRequest(format!(
                    "pasted provider key does not match SAM slot {slot}'s proven address"
                )));
            }
        }
        let (endpoint, meta_label, terms_hash, schemes) = match resolved.meta {
            Some(m) => {
                let label = if m.label.is_empty() { None } else { Some(m.label) };
                (Some(m.endpoint), label, Some(m.terms_hash), m.schemes)
            }
            None => (None, None, None, Vec::new()),
        };
        return Ok(ResolvedProvider {
            provider_pk: resolved.proof.address,
            slot_id: Some(slot),
            meta_hash: resolved.proof.meta_hash,
            endpoint,
            meta_label,
            terms_hash,
            schemes,
        });
    }
    if pasted.is_empty() {
        return Err(EscrowApiError::BadRequest(
            "provide a SAM slot id (preferred) or a 64-hex provider key".into(),
        ));
    }
    Ok(ResolvedProvider {
        provider_pk: hex32(pasted, "provider_pk_hex")?,
        slot_id: None,
        meta_hash: [0u8; 32],
        endpoint: None,
        meta_label: None,
        terms_hash: None,
        schemes: Vec::new(),
    })
}

/// POL-3: refuse denied / non-allowlisted providers when the policy channel is active.
pub fn admit_resolved_provider(
    policy: Option<&crate::mmr_client::sam_policy_cache::PolicyAdmitCtx<'_>>,
    resolved: &ResolvedProvider,
    bypass_sam_policy: bool,
) -> Result<()> {
    use crate::mmr_client::sam_policy::SamPolicyFeature;
    use crate::mmr_client::sam_policy_cache::admit_provider;
    let meta = if resolved.meta_hash != [0u8; 32] {
        Some(&resolved.meta_hash)
    } else {
        None
    };
    admit_provider(
        policy,
        SamPolicyFeature::ESCROW_OPEN,
        resolved.slot_id,
        &resolved.provider_pk,
        meta,
        bypass_sam_policy,
    )
    .map_err(|e| EscrowApiError::BadRequest(e.to_string()))
}

/// Store a new policy (back it up before funding: spec §5.2). The funding transaction
/// itself is an ordinary send to `policy_hash_hex`; record its outputs with
/// [`add_outpoint`] once they are in a block.
pub async fn open(
    store: &EscrowStore,
    wallet: &FilamentWallet,
    client: &ClientLock,
    req: &OpenEscrowRequest,
    policy: Option<&crate::mmr_client::sam_policy_cache::PolicyAdmitCtx<'_>>,
) -> Result<EscrowView> {
    let resolved =
        resolve_provider_pk(wallet, sam_view(client, req.provider_slot_id).await?.as_ref(), req.provider_slot_id, &req.provider_pk_hex)
            .await?;
    admit_resolved_provider(policy, &resolved, req.bypass_sam_policy)?;
    let (tip, floor) = require_tip_and_floor(client, req.shard_id).await?;
    let lead = req.min_lead_blocks.unwrap_or(0).max(floor.closing_blocks());
    let policy_escrow = wallet
        .with_signing_key(|k| new_policy(k, resolved.provider_pk, req.unlock_height, tip, lead))
        .map_err(EscrowApiError::BadRequest)??;
    let mut rec = store.add(&policy_escrow, req.shard_id, &req.provider_label)?;
    let source = endpoint_source_label(false, resolved.endpoint.is_some());
    rec = persist_resolved_provenance(store, &rec.id, &resolved, source)?;
    Ok(view(rec, Some(tip), floor))
}

pub fn add_outpoint(store: &EscrowStore, id: &str, o: EscrowOutpoint) -> Result<EscrowRecord> {
    Ok(store.add_outpoint(id, o)?)
}

pub fn remove_outpoint(store: &EscrowStore, id: &str, height: u32, output_idx: u16) -> Result<EscrowRecord> {
    Ok(store.remove_outpoint(id, height, output_idx)?)
}

// ─── Backup ───────────────────────────────────────────────────────────────────

/// Export every policy (marks them backed up). Returned as JSON, ready to save.
pub fn export_backup(store: &EscrowStore) -> Result<Value> {
    let json = store.export_backup()?;
    serde_json::from_str(&json).map_err(|e| EscrowApiError::Internal(e.to_string()))
}

/// Import a backup; returns how many escrows were added.
pub fn import_backup(store: &EscrowStore, backup: &Value) -> Result<usize> {
    Ok(store.import_backup(&backup.to_string())?)
}

// ─── Pay (payer half) ─────────────────────────────────────────────────────────

/// A positional reference to one of the escrow's funding outputs.
#[derive(Debug, Clone, Copy, Deserialize)]
pub struct OutpointRef {
    pub height: u32,
    pub output_idx: u16,
}

fn pick(record: &EscrowRecord, refs: &Option<Vec<OutpointRef>>) -> Result<Vec<EscrowOutpoint>> {
    match refs {
        None => Ok(record.outpoints.clone()),
        Some(refs) => refs
            .iter()
            .map(|r| {
                record
                    .outpoints
                    .iter()
                    .find(|o| o.height == r.height && o.output_idx == r.output_idx)
                    .copied()
                    .ok_or_else(|| {
                        EscrowApiError::BadRequest(format!(
                            "{}:{} is not a funding output of escrow {}",
                            r.height, r.output_idx, record.id
                        ))
                    })
            })
            .collect(),
    }
}

/// The outputs a new payment spends: never one that a payment already handed to the provider uses.
/// Without a list, as few as needed: the smallest single output that covers `need`, else the largest
/// ones until they do (CR-139: taking all of them left a balance good for one payment only).
fn pick_for_payment(record: &EscrowRecord, refs: &Option<Vec<OutpointRef>>, need: u64) -> Result<Vec<EscrowOutpoint>> {
    if refs.is_some() {
        let picked = pick(record, refs)?;
        if let Some(o) = picked.iter().find(|o| record.is_reserved(o.height, o.output_idx)) {
            return Err(EscrowApiError::BadRequest(format!(
                "escrow output {}:{} is reserved for another payment",
                o.height, o.output_idx
            )));
        }
        return Ok(picked);
    }
    let mut free: Vec<EscrowOutpoint> =
        record.outpoints.iter().filter(|o| !record.is_reserved(o.height, o.output_idx)).copied().collect();
    if let Some(one) = free.iter().filter(|o| o.value_atoms >= need).min_by_key(|o| o.value_atoms) {
        return Ok(vec![*one]);
    }
    free.sort_by_key(|o| std::cmp::Reverse(o.value_atoms));
    let (mut sum, mut picked) = (0u64, Vec::new());
    for o in free {
        sum = sum.saturating_add(o.value_atoms);
        picked.push(o);
        if sum >= need {
            return Ok(picked);
        }
    }
    Err(EscrowApiError::BadRequest(format!(
        "the free escrow outputs hold {sum} atoms, the payment needs {need} (outputs of payments already sent stay reserved)"
    )))
}

#[derive(Debug, Clone, Deserialize)]
pub struct PayRequest {
    /// Merchant address (64 hex).
    pub to_hex: String,
    pub amount_atoms: u64,
    pub fee_atoms: u64,
    /// Escrow outputs to spend; default as few free ones as needed.
    #[serde(default)]
    pub outpoints: Option<Vec<OutpointRef>>,
    /// Blocks that must be left before H; can only raise the margins' floor.
    #[serde(default)]
    pub min_blocks_left: Option<u32>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PrevoutView {
    pub value_atoms: u64,
    pub recipient_hex: String,
}

/// `PayHalfSign` body for the provider: the unsigned payment, its prevouts and the
/// payer's signature per input.
#[derive(Debug, Clone, Serialize)]
pub struct PayResponse {
    pub escrow_id: String,
    pub shard_id: Option<u16>,
    /// `Transaction::serialize_with_witnesses` with no witnesses yet.
    pub tx_hex: String,
    pub txid: String,
    pub prevouts: Vec<PrevoutView>,
    pub payer_sigs_hex: Vec<String>,
    pub change_atoms: u64,
    /// The escrow outputs it spends, in input order.
    pub outpoints: Vec<network_common::common::ipp::Outpoint>,
}

impl PayResponse {
    /// The `PayHalfSign` message for the provider endpoint (`common::ipp`).
    pub fn to_message(&self, session_id: &str, payment_request_id: &str, chain_id: u16) -> network_common::common::ipp::PayHalfSign {
        network_common::common::ipp::PayHalfSign {
            version: network_common::common::ipp::IPP_VERSION,
            session_id: session_id.to_string(),
            payment_request_id: payment_request_id.to_string(),
            chain_id,
            tx_hex: self.tx_hex.clone(),
            prevouts: self
                .prevouts
                .iter()
                .map(|p| network_common::common::ipp::Prevout { value_atoms: p.value_atoms, recipient_hex: p.recipient_hex.clone() })
                .collect(),
            payer_sigs_hex: self.payer_sigs_hex.clone(),
        }
    }
}

pub async fn pay(
    store: &EscrowStore,
    wallet: &FilamentWallet,
    client: &MultiChainClient,
    id: &str,
    req: &PayRequest,
) -> Result<PayResponse> {
    let record = store.get(id)?;
    let tip = require_tip(client, record.shard_id).await?;
    let min_left = record_margins(&record, app_floor(client, record.shard_id))
        .acceptance_blocks(record.provider_max_window_blocks.unwrap_or(0));
    pay_at_tip(store, wallet, id, req, tip, min_left)
}

/// [`pay`] with the verified tip and the least blocks that must be left before H given.
pub fn pay_at_tip(
    store: &EscrowStore,
    wallet: &FilamentWallet,
    id: &str,
    req: &PayRequest,
    tip: u32,
    min_blocks_left: u32,
) -> Result<PayResponse> {
    let record = store.get(id)?;
    let need = req.amount_atoms.saturating_add(req.fee_atoms);
    let outpoints = pick_for_payment(&record, &req.outpoints, need)?;
    let left = req.min_blocks_left.unwrap_or(0).max(min_blocks_left);
    build_half(&record, wallet, &outpoints, req, tip, left)
}

/// The same payment again, for one the provider has not answered: same outputs, recipient, amount and
/// fee, so the same txid. Only H limits it, because the provider may hold the first copy already.
pub(crate) fn pay_again(
    record: &EscrowRecord,
    wallet: &FilamentWallet,
    held: &HeldPayment,
    req: &PayRequest,
    tip: u32,
) -> Result<PayResponse> {
    let to = hex::encode(hex32(&req.to_hex, "to_hex")?);
    if (to.as_str(), req.amount_atoms, req.fee_atoms) != (held.merchant_hex.as_str(), held.amount_atoms, held.fee_atoms) {
        return Err(EscrowApiError::BadRequest(format!(
            "payment {} was already sent to the provider with another recipient, amount or fee",
            held.payment_request_id
        )));
    }
    let refs = held.outpoints.iter().map(|o| OutpointRef { height: o.height, output_idx: o.output_idx }).collect();
    let built = build_half(record, wallet, &pick(record, &Some(refs))?, req, tip, 0)?;
    if built.txid != held.txid_hex {
        return Err(EscrowApiError::Internal(format!("payment {} rebuilds to another txid", held.payment_request_id)));
    }
    Ok(built)
}

fn build_half(
    record: &EscrowRecord,
    wallet: &FilamentWallet,
    outpoints: &[EscrowOutpoint],
    req: &PayRequest,
    tip: u32,
    left: u32,
) -> Result<PayResponse> {
    let to = hex32(&req.to_hex, "to_hex")?;
    let pay = wallet
        .with_signing_key(|k| build_payment(record, outpoints, k, to, req.amount_atoms, req.fee_atoms, tip, left))
        .map_err(EscrowApiError::BadRequest)??;
    let change_atoms = pay.tx.outputs.get(1).map(|o| o.value).unwrap_or(0);
    Ok(PayResponse {
        escrow_id: record.id.clone(),
        shard_id: record.shard_id,
        tx_hex: hex::encode(pay.tx.serialize_with_witnesses()),
        txid: hex::encode(pay.tx.txid(record.chain_id()).0),
        prevouts: pay
            .prevouts
            .iter()
            .map(|(v, r)| PrevoutView { value_atoms: *v, recipient_hex: hex::encode(r) })
            .collect(),
        payer_sigs_hex: pay.payer_sigs.iter().map(hex::encode).collect(),
        change_atoms,
        outpoints: outpoints
            .iter()
            .map(|o| network_common::common::ipp::Outpoint { height: o.height, output_idx: o.output_idx })
            .collect(),
    })
}

// ─── Recover ──────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Deserialize)]
pub struct RecoverRequest {
    /// Destination (64 hex); default the wallet's own address.
    #[serde(default)]
    pub to_hex: Option<String>,
    pub fee_atoms: u64,
    #[serde(default)]
    pub outpoints: Option<Vec<OutpointRef>>,
    /// Submit to Keystone after signing.
    #[serde(default)]
    pub broadcast: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct RecoverResponse {
    pub escrow_id: String,
    pub shard_id: Option<u16>,
    /// `Transaction::serialize_with_witnesses` (signed `0x03` witnesses).
    pub tx_hex: String,
    pub txid: String,
    pub value_atoms: u64,
    /// Keystone's answer when `broadcast` was requested.
    pub broadcast: Option<Value>,
}

/// Build and sign the payer-only recovery (from H). Does not broadcast; see
/// [`submit_raw_tx`].
pub async fn recover(
    store: &EscrowStore,
    wallet: &FilamentWallet,
    client: &MultiChainClient,
    id: &str,
    req: &RecoverRequest,
) -> Result<(RecoverResponse, Vec<u8>)> {
    let record = store.get(id)?;
    let to = match &req.to_hex {
        Some(h) => hex32(h, "to_hex")?,
        None => hex32(wallet.address(), "wallet address")?,
    };
    let outpoints = pick(&record, &req.outpoints)?;
    let tip = require_tip(client, record.shard_id).await?;
    let tx = wallet
        .with_signing_key(|k| build_recovery(&record, &outpoints, k, to, req.fee_atoms, tip))
        .map_err(EscrowApiError::BadRequest)??;
    let bytes = tx.serialize_with_witnesses();
    Ok((
        RecoverResponse {
            escrow_id: record.id.clone(),
            shard_id: record.shard_id,
            tx_hex: hex::encode(&bytes),
            txid: hex::encode(tx.txid(record.chain_id()).0),
            value_atoms: tx.outputs[0].value,
            broadcast: None,
        },
        bytes,
    ))
}

/// Submit raw transaction bytes to Keystone (`keystone_submit::submit_raw_tx`).
pub async fn submit_raw_tx(
    http: &reqwest::Client,
    endpoints: &[String],
    shard_id: Option<u16>,
    bytes: Vec<u8>,
) -> Result<Value> {
    crate::mmr_client::keystone_submit::submit_raw_tx(http, endpoints, shard_id, bytes)
        .await
        .map_err(EscrowApiError::Unavailable)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(outpoints: Vec<EscrowOutpoint>) -> EscrowRecord {
        EscrowRecord {
            id: "abcd".into(),
            provider_label: String::new(),
            shard_id: Some(0),
            sender_pk_hex: String::new(),
            provider_pk_hex: String::new(),
            unlock_height: 100,
            policy_hash_hex: String::new(),
            outpoints,
            created_at_ms: 0,
            backed_up_at_ms: None,
            provider_url: None,
            session_id: None,
            provider_slot_id: None,
            meta_hash_hex: None,
            terms_hash_hex: None,
            provider_schemes: Vec::new(),
            endpoint_source: None,
            provider_margins: None,
            provider_max_window_blocks: None,
            held_payments: Vec::new(),
        }
    }

    #[test]
    fn paste_only_resolve_needs_a_64_hex_key() {
        // Sync check of the paste branch (no thin sync / slot).
        let pasted = "aa".repeat(32);
        let bad = hex32("zz", "provider_pk_hex");
        assert!(bad.is_err());
        assert_eq!(hex32(&pasted, "provider_pk_hex").unwrap(), [0xaa; 32]);
    }

    #[test]
    fn view_state_follows_tip_and_h() {
        // Beacon floor: R 6 + I 4 + F 100 = 110 blocks; the record's H is 1000.
        let floor = NearHMargins::default_for_chain(true, 16);
        let r = |o: Vec<EscrowOutpoint>| EscrowRecord { unlock_height: 1000, ..rec(o) };
        let o = vec![EscrowOutpoint { height: 5, output_idx: 0, value_atoms: 700 }];
        assert_eq!(view(r(vec![]), Some(10), floor).state, "empty");
        assert_eq!(view(r(o.clone()), None, floor).state, "unknown");
        // n = tip + 1: tip 889 leaves 110 blocks (open), tip 890 leaves 109 (closing).
        assert_eq!(view(r(o.clone()), Some(889), floor).state, "open");
        assert_eq!(view(r(o.clone()), Some(890), floor).state, "closing");
        assert_eq!(view(r(o.clone()), Some(1000), floor).state, "recoverable");
        assert_eq!(view(r(o.clone()), Some(50), floor).value_atoms, 700);
        // A provider's larger F moves "closing" earlier; a smaller one cannot move it later.
        let mut wide = r(o.clone());
        wide.provider_margins = Some(NearHMargins { finality_blocks: 200, ..floor });
        assert_eq!(view(wide, Some(800), floor).state, "closing");
        let mut narrow = r(o.clone());
        narrow.provider_margins = Some(NearHMargins { finality_blocks: 1, ..floor });
        assert_eq!(view(narrow, Some(890), floor).state, "closing");

        // Last tip for a new payment: H − (max_W + R + SAFE) − 1, the same bound pay applies.
        assert_eq!(view(r(o.clone()), Some(10), floor).last_pay_tip, Some(889));
        let mut win = r(o.clone());
        win.provider_max_window_blocks = Some(40);
        let v = view(win.clone(), Some(849), floor);
        assert_eq!((v.last_pay_tip, v.state, v.max_window_blocks), (Some(849), "open", 40));
        assert_eq!(view(win, Some(850), floor).state, "closing");
        let mut tiny = r(o);
        tiny.unlock_height = 110;
        assert_eq!(view(tiny, Some(0), floor).last_pay_tip, None);
    }

    #[test]
    fn held_state_boundaries() {
        use network_common::common::ipp::{Outpoint, SignedMessage};
        let floor = NearHMargins::default_for_chain(true, 16); // I = 4
        let mut r = EscrowRecord { unlock_height: 1000, ..rec(vec![EscrowOutpoint { height: 5, output_idx: 0, value_atoms: 700 }]) };
        let p = HeldPayment {
            payment_request_id: "x".into(),
            txid_hex: String::new(),
            merchant_hex: String::new(),
            amount_atoms: 1,
            fee_atoms: 1,
            outpoints: vec![Outpoint { height: 5, output_idx: 0 }],
            window_end_height: 700,
            settle_by_height: 706,
            created_at_ms: 0,
            commitment: Some(SignedMessage { msg_type: String::new(), body: String::new(), signer_pk_hex: String::new(), sig_hex: String::new() }),
            dispute_case_ref: None,
        };
        let s = |t| held_state(&p, &r, t, &floor);
        assert_eq!(s(None), "unknown");
        assert_eq!((s(Some(699)), s(Some(700))), ("held", "releasing"));
        assert_eq!((s(Some(705)), s(Some(706))), ("releasing", "late"));
        assert_eq!((s(Some(709)), s(Some(710))), ("late", "at_risk"));
        assert_eq!((s(Some(999)), s(Some(1000))), ("at_risk", "recoverable"));

        // Each worse state raises one alert, however often the list is read.
        let mut ring = crate::mmr_client::alerts::NotifRing::new();
        let held = EscrowRecord { held_payments: vec![p.clone()], provider_label: "Northwind".into(), ..r.clone() };
        for tip in [699, 706, 707, 710, 711, 1000, 1001] {
            ring.alert_held_payments(&[view(held.clone(), Some(tip), floor)]);
        }
        let titles: Vec<_> = ring.since(0, 50, None).into_iter().map(|n| (n.severity, n.title)).collect();
        assert_eq!(titles, [
            ("CRITICAL".to_string(), "Held payment never settled".to_string()),
            ("CRITICAL".to_string(), "Held payment at risk".to_string()),
            ("WARN".to_string(), "Held payment not in a block yet".to_string()),
        ]);
        assert!(ring.since(0, 50, None)[1].body.contains("contact Northwind — from height 1000"));

        r.outpoints.clear();
        assert_eq!(held_state(&p, &r, Some(710), &floor), "spent");
        r.held_payments = vec![p.clone()];
        assert_eq!(view(r, Some(710), floor).payments[0].state, "spent");
    }

    /// Funding watch against a fake indexer: new outputs are added, an indexed-and-missing
    /// one is forgotten, one above the indexer's height is kept, other chains are ignored.
    #[tokio::test]
    async fn sync_outpoints_follows_the_indexer() {
        use axum::{routing::get, Json, Router};
        let dir = tempfile::tempdir().unwrap();
        let store = EscrowStore::open(dir.path()).unwrap();
        let policy = network_common::common::crypto::escrow::EscrowPolicy {
            sender_pk: [1; 32],
            provider_pk: [2; 32],
            unlock_height: 500,
        };
        let rec = store.add(&policy, Some(0), "P").unwrap();
        store.add_outpoint(&rec.id, EscrowOutpoint { height: 10, output_idx: 0, value_atoms: 5 }).unwrap(); // spent
        store.add_outpoint(&rec.id, EscrowOutpoint { height: 99, output_idx: 0, value_atoms: 6 }).unwrap(); // above indexer

        let p_hex = rec.policy_hash_hex.clone();
        let app = Router::new().route(
            "/explorer/utxos",
            get(move |q: axum::extract::Query<std::collections::HashMap<String, String>>| {
                let p = p_hex.clone();
                async move {
                    assert_eq!(q.get("address"), Some(&p));
                    let (utxos, truncated, cursor) = if q.get("cursor").is_none() {
                        (serde_json::json!([
                            { "chain": "shard", "shard_id": 0, "height": 20, "output_idx": 1, "value": 700 },
                            { "chain": "shard", "shard_id": 3, "height": 21, "output_idx": 0, "value": 9 }
                        ]), true, Some("c1"))
                    } else {
                        (serde_json::json!([{ "chain": "shard", "shard_id": 0, "height": 22, "output_idx": 2, "value": 800 }]), false, None)
                    };
                    Json(serde_json::json!({
                        "address": p, "utxos": utxos, "truncated": truncated, "next_cursor": cursor,
                        "as_of": [{ "chain": "shard", "shard_id": 0, "indexed_height": 50, "durable_height": 50 }]
                    }))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let warnings = sync_outpoints(&store, &reqwest::Client::new(), &[format!("http://{addr}")]).await;
        assert!(warnings.is_empty(), "{warnings:?}");
        let mut got: Vec<(u32, u16, u64)> =
            store.get(&rec.id).unwrap().outpoints.iter().map(|o| (o.height, o.output_idx, o.value_atoms)).collect();
        got.sort();
        assert_eq!(got, vec![(20, 1, 700), (22, 2, 800), (99, 0, 6)]);

        // Unreachable indexer: a warning, nothing changed.
        let w = sync_outpoints(&store, &reqwest::Client::new(), &["http://127.0.0.1:1".into()]).await;
        assert_eq!(w.len(), 1);
        assert_eq!(store.get(&rec.id).unwrap().outpoints.len(), 3);
    }

    #[test]
    fn pick_refuses_unknown_outpoint() {
        let r = rec(vec![EscrowOutpoint { height: 5, output_idx: 1, value_atoms: 700 }]);
        assert_eq!(pick(&r, &None).unwrap().len(), 1);
        assert_eq!(pick(&r, &Some(vec![OutpointRef { height: 5, output_idx: 1 }])).unwrap().len(), 1);
        assert!(pick(&r, &Some(vec![OutpointRef { height: 5, output_idx: 0 }])).is_err());
    }

    /// I-20: the indexer names a chain "shard_0" in `as_of` (and "shard" in its rows). Outputs it no longer lists
    /// are forgotten up to its height on this chain, not on another one; nothing is forgotten from a listing
    /// that was cut off.
    #[tokio::test]
    async fn i20_spent_outputs_are_forgotten_with_the_indexers_own_chain_names() {
        use axum::{routing::get, Json, Router};
        let dir = tempfile::tempdir().unwrap();
        let store = EscrowStore::open(dir.path()).unwrap();
        let mut ids = Vec::new();
        for (h, shard) in [(500, Some(0)), (501, Some(1)), (502, None)] {
            let policy = network_common::common::crypto::escrow::EscrowPolicy {
                sender_pk: [1; 32], provider_pk: [2; 32], unlock_height: h,
            };
            let rec = store.add(&policy, shard, "P").unwrap();
            for height in [10, 30, 99] {
                store.add_outpoint(&rec.id, EscrowOutpoint { height, output_idx: 0, value_atoms: 5 }).unwrap();
            }
            ids.push(rec.id);
        }
        let endless = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let e = endless.clone();
        let app = Router::new().route("/explorer/utxos", get(move || async move {
            let cut = e.load(std::sync::atomic::Ordering::SeqCst);
            Json(serde_json::json!({
                "utxos": [], "truncated": cut, "next_cursor": cut.then_some("c"),
                "as_of": [
                    { "chain": "beacon", "shard_id": null, "indexed_height": 5, "durable_height": 5 },
                    { "chain": "shard_1", "shard_id": 1, "indexed_height": 20, "durable_height": 20 },
                    { "chain": "shard_0", "shard_id": 0, "indexed_height": 50, "durable_height": 50 }
                ]
            }))
        }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let heights = |id: &String| -> Vec<u32> { store.get(id).unwrap().outpoints.iter().map(|o| o.height).collect() };

        endless.store(true, std::sync::atomic::Ordering::SeqCst);
        sync_outpoints(&store, &reqwest::Client::new(), &[url.clone()]).await;
        assert_eq!(heights(&ids[0]), vec![10, 30, 99], "a listing that never ended proves nothing");

        endless.store(false, std::sync::atomic::Ordering::SeqCst);
        let warnings = sync_outpoints(&store, &reqwest::Client::new(), &[url]).await;
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(heights(&ids[0]), vec![99], "shard 0 is indexed to 50");
        assert_eq!(heights(&ids[1]), vec![30, 99], "shard 1 is indexed to 20");
        assert_eq!(heights(&ids[2]), vec![10, 30, 99], "the beacon is indexed to 5");
    }

    /// IPP-WATCH-1: Path-2 watch targets and notifications feed the escrow's outputs.
    #[test]
    fn path2_watch_adds_and_forgets_escrow_outputs() {
        use secp256k1::SecretKey;
        let dir = tempfile::tempdir().unwrap();
        let store = EscrowStore::open(dir.path()).unwrap();
        let payer = SecretKey::from_slice(&[0x22; 32]).unwrap();
        let provider_pk = crate::wallet::escrow::own_xonly(&SecretKey::from_slice(&[0x11; 32]).unwrap());
        let policy = new_policy(&payer, provider_pk, 5001, 100, 144).unwrap();
        let shard_rec = store.add(&policy, Some(2), "shard escrow").unwrap();
        let beacon_policy = new_policy(&payer, provider_pk, 6000, 100, 144).unwrap();
        let beacon_rec = store.add(&beacon_policy, None, "beacon escrow").unwrap();

        // Only the shard escrow can be watched.
        assert_eq!(watch_targets(&store), vec![(policy.hash(), 2)]);

        // A verified output paying P on the right shard is recorded once.
        let p = policy.hash();
        assert_eq!(apply_verified_inclusion(&store, 2, 120, 0, 777, &p).unwrap(), vec![shard_rec.id.clone()]);
        assert!(apply_verified_inclusion(&store, 2, 120, 0, 777, &p).unwrap().is_empty(), "idempotent");
        // The same address on another shard, or an address that is no escrow's, is ignored.
        assert!(apply_verified_inclusion(&store, 3, 121, 0, 5, &p).unwrap().is_empty());
        assert!(apply_verified_inclusion(&store, 2, 122, 0, 5, &[9u8; 32]).unwrap().is_empty());
        assert!(apply_verified_inclusion(&store, 0, 123, 0, 5, &beacon_policy.hash()).unwrap().is_empty());
        let rec = store.get(&shard_rec.id).unwrap();
        assert_eq!(rec.outpoints.len(), 1);
        assert_eq!(rec.outpoints[0].value_atoms, 777);
        assert!(store.get(&beacon_rec.id).unwrap().outpoints.is_empty());

        // Spent or reverted: forgotten, and a second notice finds nothing.
        assert_eq!(apply_outpoint_gone(&store, 2, 120, 0).unwrap(), vec![shard_rec.id.clone()]);
        assert!(store.get(&shard_rec.id).unwrap().outpoints.is_empty());
        assert!(apply_outpoint_gone(&store, 2, 120, 0).unwrap().is_empty());
    }

    /// A Keystone reports old outputs again after a reconnect: one that was spent since must not come back.
    #[tokio::test]
    async fn a_reported_output_that_is_already_spent_is_not_recorded() {
        use axum::{extract::Path, routing::get, Json, Router};
        let dir = tempfile::tempdir().unwrap();
        let store = EscrowStore::open(dir.path()).unwrap();
        let policy = network_common::common::crypto::escrow::EscrowPolicy {
            sender_pk: [1; 32],
            provider_pk: [2; 32],
            unlock_height: 500,
        };
        let id = store.add(&policy, Some(0), "P").unwrap().id;
        // Height 10 is spent, everything else is unspent.
        let app = Router::new().route(
            "/shard/0/utxo/{h}/{i}",
            get(|Path((h, _i)): Path<(u32, u16)>| async move {
                Json(if h == 10 {
                    serde_json::json!({ "spent": true })
                } else {
                    serde_json::json!({ "spent": false, "value": 5, "recipient": "00" })
                })
            }),
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let node = vec![format!("http://{}", l.local_addr().unwrap())];
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        let http = reqwest::Client::new();
        let p = policy.hash();
        assert!(apply_reported_inclusion(&store, &http, &node, 0, 10, 0, 5, &p).await.unwrap().is_empty());
        assert_eq!(apply_reported_inclusion(&store, &http, &node, 0, 11, 0, 5, &p).await.unwrap(), vec![id.clone()]);
        assert!(apply_reported_inclusion(&store, &http, &node, 0, 11, 0, 5, &p).await.unwrap().is_empty(), "known");
        // No node answers: recorded, as before.
        assert_eq!(apply_reported_inclusion(&store, &http, &[], 0, 12, 0, 5, &p).await.unwrap(), vec![id.clone()]);
        let heights: Vec<u32> = store.get(&id).unwrap().outpoints.iter().map(|o| o.height).collect();
        assert_eq!(heights, vec![11, 12]);
    }
}
