// src/mmr_client/sent_txs.rs
//
// The persisted record of what this Filament sent, the rules that decide when a send is stuck, and the
// one second spend Filament will ever sign: a replacement that raises the fee.
//
// Described in the technical reference, "Sent transactions". The file holds signed transactions and
// bookkeeping, never keys.
//
// A replacement keeps the original's inputs and every payee output, and takes the higher fee from the
// change output only. [`verify_replacement`] checks that again on the signed result, so a payee or an
// amount cannot be changed by any caller of [`build_replacement`].

use std::path::{Path, PathBuf};

use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey};
use network_common::transaction::types::{Transaction, TxOutput};
use serde::{Deserialize, Serialize};

use crate::mmr_client::filament_wallet::{min_fee_atoms_for_size, SpentOutpoint, MIN_FEE_PER_4_BYTES};
use crate::mmr_client::keystone_submit::NodeResult;
use crate::wallet::transaction_builder::SchnorrSigner;

pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Entries kept at most (newest first).
pub const MAX_ENTRIES: usize = 500;
/// Entries older than this are dropped.
pub const MAX_AGE_MS: u64 = 60 * 24 * 3600 * 1000;
/// Confirmations after which an included entry is not asked about again.
pub const FINAL_CONFIRMATIONS: u64 = 100;
/// Seconds without inclusion after which a send counts as stuck (`FILAMENT_STUCK_AFTER_SECS`).
pub const DEFAULT_STUCK_AFTER_SECS: u64 = 600;
/// A node accepted it but the indexer has no record: only counted after this long (gossip takes time).
const UNKNOWN_GRACE_SECS: u64 = 120;
/// Blocks a replacement stays valid, as for a send.
const EXPIRY_BLOCKS: u32 = 144;

pub fn stuck_after_secs() -> u64 {
    std::env::var("FILAMENT_STUCK_AFTER_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(DEFAULT_STUCK_AFTER_SECS)
}

/// One attempt to hand the transaction to a node.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Submission {
    pub at_ms: u64,
    #[serde(flatten)]
    pub result: NodeResult,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SentTx {
    pub txid: String,
    /// Address of the account that sent it.
    pub owner: String,
    pub shard_id: u16,
    pub beacon: bool,
    pub tx_hex: String,
    pub created_at_ms: u64,
    pub tip_height_at_build: u32,
    /// First payee (display).
    pub to: String,
    /// Sum of the outputs that are not change.
    pub amount_atoms: u64,
    /// `None` when Filament did not build it (a raw broadcast): the input values are unknown.
    pub fee_atoms: Option<u64>,
    pub change_atoms: Option<u64>,
    #[serde(default)]
    pub change_index: Option<u32>,
    #[serde(default)]
    pub spent_outpoints: Vec<SpentOutpoint>,
    #[serde(default)]
    pub input_atoms: Vec<u64>,
    #[serde(default)]
    pub submissions: Vec<Submission>,
    #[serde(default)]
    pub replaces: Option<String>,
    #[serde(default)]
    pub replaced_by: Option<String>,
    /// Last stage computed, kept for entries that are not asked about again.
    #[serde(default)]
    pub stage: Option<String>,
    #[serde(default)]
    pub confirmations: u64,
    /// The transaction that spent the inputs instead, as the indexer reported it.
    #[serde(default)]
    pub conflicted_by: Option<String>,
    /// When set, Filament will send a F2F `PaymentProof` once this send is `included`
    /// (A6.3 / Path-2 residual). Cleared after a successful send.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payment_proof: Option<PendingPaymentProof>,
    /// True after a `PaymentProof` for this send was handed to the relay.
    #[serde(default)]
    pub payment_proof_sent: bool,
    /// The invoice this send pays, in full (one allowed shard) or as one leg (`/wallet/send-multi`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invoice_leg: Option<InvoiceLegRef>,
    /// The network it was sent on: beacon genesis hash (hex), or `EARLIER_NETWORK`; `None` when not known yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
}

/// The invoice commitment preimage an invoice payment was signed under, kept so that the invoice is not paid twice
/// and the payer can export the portal claim of a multi-shard one (`GET /wallet/claim-bundle/{invoice_id}`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InvoiceLegRef {
    /// Invoice id (16 bytes) as lowercase hex.
    pub invoice_id_hex: String,
    /// Merchant address (32 bytes) as lowercase hex.
    pub merchant_hex: String,
    pub total_atoms: u64,
    /// Sorted, de-duplicated: the set the commitment hash binds.
    pub allowed_shards: Vec<u16>,
}

/// The `multi_shard_invoice` portal claim for `invoice_id_hex`, built from this wallet's own legs, or
/// `None` when no leg of it was recorded. `claim.legs` is only the included legs (what the portal will
/// accept); status `legs` lists every live leg with its stage. `ready` is true once at least two
/// distinct shards have an included leg. One entry per shard (prefer included, else newest).
pub fn claim_bundle(entries: &[SentTx], invoice_id_hex: &str) -> Option<serde_json::Value> {
    let mut legs: Vec<&SentTx> = entries
        .iter()
        .filter(|t| t.invoice_leg.as_ref().is_some_and(|r| r.invoice_id_hex.eq_ignore_ascii_case(invoice_id_hex)))
        .collect();
    let invoice = legs.first()?.invoice_leg.clone()?;
    // A leg that lost its inputs to another spend cannot be included; leaving it in would only make the claim fail.
    // A fee-bumped original is represented by its replacement, unless the original was mined after all.
    legs.retain(|t| t.conflicted_by.is_none() && (t.replaced_by.is_none() || t.stage.as_deref() == Some("included")));
    // Newest first so the first win per shard is the latest attempt; included still beats a newer pending.
    legs.sort_by(|a, b| b.created_at_ms.cmp(&a.created_at_ms));
    let mut by_shard: std::collections::BTreeMap<u16, &SentTx> = std::collections::BTreeMap::new();
    for t in legs {
        match by_shard.get(&t.shard_id) {
            None => {
                by_shard.insert(t.shard_id, t);
            }
            Some(prev) if prev.stage.as_deref() != Some("included") && t.stage.as_deref() == Some("included") => {
                by_shard.insert(t.shard_id, t);
            }
            _ => {}
        }
    }
    let status: Vec<&SentTx> = by_shard.into_values().collect();
    let claim_legs: Vec<&SentTx> = status.iter().copied().filter(|t| t.stage.as_deref() == Some("included")).collect();
    Some(serde_json::json!({
        "mission": "multi_shard_invoice",
        "claim": {
            "invoiceId": invoice.invoice_id_hex,
            "merchantHex": invoice.merchant_hex,
            "totalAtoms": invoice.total_atoms,
            "allowedShards": invoice.allowed_shards,
            "legs": claim_legs.iter().map(|t| serde_json::json!({ "shardId": t.shard_id, "txHex": t.tx_hex })).collect::<Vec<_>>(),
        },
        "legs": status.iter().map(|t| serde_json::json!({
            "shardId": t.shard_id,
            "txid": t.txid,
            "stage": t.stage.as_deref().unwrap_or("unchecked"),
        })).collect::<Vec<_>>(),
        "ready": claim_legs.len() >= 2,
    }))
}

/// Merchant invoice details so the payer can notify them after inclusion.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PendingPaymentProof {
    /// Invoice id (16 bytes) as lowercase hex.
    pub invoice_id_hex: String,
    /// Merchant address (32 bytes) as lowercase hex — F2F relay recipient.
    pub to_hex: String,
    /// Merchant F2F public key (33 bytes) as lowercase hex.
    pub f2f_pubkey_hex: String,
    /// Index of the invoice payee output in this transaction (0 for a normal Filament send).
    #[serde(default)]
    pub payee_output_idx: u16,
}

impl SentTx {
    pub fn is_final(&self) -> bool {
        self.stage.as_deref() == Some("included") && self.confirmations >= FINAL_CONFIRMATIONS
    }

    /// A `PaymentProof` is owed to the merchant and has not left yet.
    pub fn proof_pending(&self) -> bool {
        self.payment_proof.is_some() && !self.payment_proof_sent
    }

    pub fn any_accepted(&self) -> bool {
        self.submissions.iter().any(|s| s.result.ok)
    }

    /// Fee, change and amount of `tx`, given what its inputs are worth and which address is ours.
    #[allow(clippy::too_many_arguments)]
    pub fn record(
        tx: &Transaction,
        txid: String,
        owner: &str,
        shard_id: u16,
        beacon: bool,
        input_atoms: Vec<u64>,
        tip: u32,
        now_ms: u64,
    ) -> SentTx {
        let own: Option<[u8; 32]> = hex::decode(owner).ok().and_then(|b| b.try_into().ok());
        // Filament builds the payment first and the change second.
        let change_index = (tx.outputs.len() > 1)
            .then(|| tx.outputs.len() - 1)
            .filter(|&i| own == Some(tx.outputs[i].recipient));
        let known = !input_atoms.is_empty() && input_atoms.len() == tx.inputs.len();
        let total_out: u64 = tx.outputs.iter().map(|o| o.value).sum();
        let change = change_index.map(|i| tx.outputs[i].value);
        SentTx {
            txid,
            owner: owner.to_string(),
            shard_id,
            beacon,
            tx_hex: hex::encode(tx.serialize_with_witnesses()),
            created_at_ms: now_ms,
            tip_height_at_build: tip,
            to: tx.outputs.first().map(|o| hex::encode(o.recipient)).unwrap_or_default(),
            amount_atoms: total_out - change.unwrap_or(0),
            fee_atoms: known.then(|| input_atoms.iter().sum::<u64>().saturating_sub(total_out)),
            change_atoms: known.then(|| change.unwrap_or(0)),
            change_index: change_index.map(|i| i as u32),
            spent_outpoints: tx
                .inputs
                .iter()
                .map(|i| SpentOutpoint { height: i.prev_height, output_idx: i.prev_output_idx })
                .collect(),
            input_atoms: if known { input_atoms } else { Vec::new() },
            submissions: Vec::new(),
            replaces: None,
            replaced_by: None,
            stage: None,
            confirmations: 0,
            conflicted_by: None,
            payment_proof: None,
            payment_proof_sent: false,
            invoice_leg: None,
            network: None,
        }
    }
}

// ── Store ────────────────────────────────────────────────────────────────────

/// [`SentTx::network`] of an old entry that was sent before the genesis in use was made.
const EARLIER_NETWORK: &str = "earlier";

/// `<data_dir>/sent_txs.json`, newest first. Written whole, atomically, mode 0600.
pub struct SentStore {
    path: PathBuf,
    items: Vec<SentTx>,
    /// The network in use (beacon genesis hash, hex), when known.
    network: Option<String>,
}

impl SentStore {
    /// A file that cannot be read as the record is set aside, never overwritten.
    pub fn open(data_dir: &Path) -> SentStore {
        let path = data_dir.join("sent_txs.json");
        let items = read_or_set_aside(&path).unwrap_or_default();
        SentStore { path, items, network: None }
    }

    /// The network in use, and the time of its genesis (Unix seconds): entries recorded from now on belong to
    /// it. Entries without a network (recorded before Filament noted it) are labelled once: one sent before
    /// this genesis was made belongs to an earlier network.
    pub fn on_network(&mut self, genesis_hash: &str, genesis_secs: u64) {
        self.network = Some(genesis_hash.to_string());
        let mut labelled = false;
        for t in self.items.iter_mut().filter(|t| t.network.is_none()) {
            let here = t.created_at_ms / 1_000 >= genesis_secs;
            t.network = Some(if here { genesis_hash } else { EARLIER_NETWORK }.to_string());
            labelled = true;
        }
        if labelled {
            self.save();
        }
    }

    /// The sends of `owner` that can matter on the network in use (all but those known to be of another one).
    pub fn list_here(&self, owner: &str) -> Vec<SentTx> {
        self.items.iter().filter(|t| t.owner == owner && !self.elsewhere(t)).cloned().collect()
    }

    pub fn list(&self, owner: &str) -> Vec<SentTx> {
        self.items.iter().filter(|t| t.owner == owner).cloned().collect()
    }

    /// Every recorded leg of one merchant's invoice, from any account, newest first.
    pub fn invoice_legs(&self, invoice_id_hex: &str, merchant_hex: &str) -> Vec<SentTx> {
        self.items
            .iter()
            .filter(|t| {
                t.invoice_leg.as_ref().is_some_and(|r| {
                    r.invoice_id_hex.eq_ignore_ascii_case(invoice_id_hex) && r.merchant_hex.eq_ignore_ascii_case(merchant_hex)
                })
            })
            .cloned()
            .collect()
    }

    /// Recorded payments of exactly this amount to this address that name no invoice, from any account, on the
    /// network in use, newest first. Any shard counts: a link can be paid from another one the second time.
    pub fn same_payments(&self, to: &str, amount_atoms: u64, beacon: bool) -> Vec<SentTx> {
        self.items
            .iter()
            .filter(|t| {
                t.invoice_leg.is_none()
                    && t.beacon == beacon
                    && t.amount_atoms == amount_atoms
                    && t.to.eq_ignore_ascii_case(to)
                    && !self.elsewhere(t)
            })
            .cloned()
            .collect()
    }

    /// Known to be of another network than the one in use.
    fn elsewhere(&self, t: &SentTx) -> bool {
        t.network.is_some() && self.network.is_some() && t.network != self.network
    }

    /// Sends since `since_ms` that owe a merchant a payment proof, from any account, newest first.
    pub fn proofs_owed(&self, since_ms: u64) -> Vec<SentTx> {
        self.items.iter().filter(|t| t.proof_pending() && t.created_at_ms >= since_ms).cloned().collect()
    }

    pub fn get(&self, owner: &str, txid: &str) -> Option<SentTx> {
        self.items.iter().find(|t| t.owner == owner && t.txid == txid).cloned()
    }

    /// Add a send, or append the new attempts to the entry that already holds it.
    pub fn record(&mut self, mut tx: SentTx) {
        tx.network = tx.network.or_else(|| self.network.clone());
        match self.items.iter_mut().find(|t| t.owner == tx.owner && t.txid == tx.txid) {
            Some(old) => old.submissions.extend(tx.submissions),
            None => self.items.insert(0, tx),
        }
        self.trim(now_ms());
        self.save();
    }

    pub fn update(&mut self, owner: &str, txid: &str, change: impl FnOnce(&mut SentTx)) {
        if let Some(t) = self.items.iter_mut().find(|t| t.owner == owner && t.txid == txid) {
            change(t);
            self.save();
        }
    }

    fn trim(&mut self, now_ms: u64) {
        self.items.retain(|t| now_ms.saturating_sub(t.created_at_ms) <= MAX_AGE_MS);
        self.items.truncate(MAX_ENTRIES);
    }

    fn save(&self) {
        if let Err(e) = self.write() {
            log::warn!("sent-transaction record {:?} not saved: {e}", self.path);
        }
    }

    fn write(&self) -> std::io::Result<()> {
        write_private(&self.path, &serde_json::to_vec(&self.items)?)
    }
}

/// Write a `.json` file whole, atomically, mode 0600.
pub(crate) fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("json.tmp");
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut f = options.open(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)
}

/// Read a JSON file. One that cannot be read as `T` is set aside, never overwritten.
pub(crate) fn read_or_set_aside<T: serde::de::DeserializeOwned>(path: &Path) -> Option<T> {
    let bytes = std::fs::read(path).ok()?;
    serde_json::from_slice(&bytes)
        .map_err(|e| {
            let aside = path.with_extension(format!("json.corrupt-{}", now_ms()));
            log::warn!("{path:?} cannot be read ({e}); keeping it as {aside:?}");
            let _ = std::fs::rename(path, &aside);
        })
        .ok()
}

// ── Stuck ────────────────────────────────────────────────────────────────────

/// What is known about a send that has not finished.
pub struct Observed<'a> {
    /// The indexer's `status`; `None` when no indexer answered.
    pub status: Option<&'a str>,
    pub at_risk: bool,
    pub age_secs: u64,
    pub any_accepted: bool,
    /// Without an indexer: are all spent outputs still in the wallet's unspent set?
    pub inputs_unspent: bool,
}

/// Why a send is stuck; empty = it is not.
pub fn stuck_reasons(o: &Observed<'_>, stuck_after: u64) -> Vec<&'static str> {
    if matches!(o.status, Some("included") | Some("conflicted")) {
        return Vec::new();
    }
    let mut reasons = Vec::new();
    let old = o.age_secs >= stuck_after;
    match o.status {
        Some("pending") => {
            if old {
                reasons.push("pending_too_long");
            }
            if o.at_risk {
                reasons.push("at_risk");
            }
        }
        Some("dropped") => reasons.push("indexer_says_dropped"),
        Some(_) => {
            if o.any_accepted && o.age_secs >= UNKNOWN_GRACE_SECS {
                reasons.push("indexer_says_unknown_after_accept");
            }
            if old {
                reasons.push("pending_too_long");
            }
        }
        None => {
            if old && o.inputs_unspent {
                reasons.push("pending_too_long");
            }
        }
    }
    if !o.any_accepted {
        reasons.push("no_accepting_keystone");
    }
    reasons
}

/// The stage the list shows.
pub fn stage_of(o: &Observed<'_>, replaced: bool, reasons: &[&str]) -> &'static str {
    match o.status {
        Some("included") => "included",
        _ if replaced => "replaced",
        Some("conflicted") => "conflicted",
        _ if !reasons.is_empty() => "stuck",
        Some("pending") => "pending",
        _ if o.any_accepted && o.age_secs < UNKNOWN_GRACE_SECS => "pending",
        None if o.inputs_unspent => "pending",
        None => "unchecked",
        Some(_) => "unknown",
    }
}

// ── Replacement ──────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplaceError {
    /// Filament does not know this send's input values or it has no change output.
    NoChange,
    FeeTooLow { min: u64 },
    ChangeTooSmall,
    /// The signing key is not the one that made the original.
    WrongKey,
    /// The signed result differs from the original in more than the fee and change.
    CheckFailed,
}

impl ReplaceError {
    pub fn code(&self) -> &'static str {
        match self {
            ReplaceError::NoChange | ReplaceError::ChangeTooSmall => "change_too_small",
            ReplaceError::FeeTooLow { .. } => "fee_too_low",
            ReplaceError::WrongKey => "wrong_account",
            ReplaceError::CheckFailed => "internal_check_failed",
        }
    }
}

/// The least a replacement may pay: the old fee plus a tenth of it (at least one TX-12 step), and
/// never below the floor for its size.
pub fn min_replacement_fee(old_fee: u64, wire_len: u64) -> u64 {
    let bump = old_fee.div_ceil(10).max(MIN_FEE_PER_4_BYTES);
    old_fee.saturating_add(bump).max(min_fee_atoms_for_size(wire_len))
}

/// What a replacement paying `new_fee` would change, without signing anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplacePlan {
    pub old_fee: u64,
    pub new_fee: u64,
    pub change_before: u64,
    pub change_after: u64,
}

pub fn plan_replacement(original: &SentTx, new_fee: u64) -> Result<ReplacePlan, ReplaceError> {
    let (Some(old_fee), Some(change), Some(_)) = (original.fee_atoms, original.change_atoms, original.change_index)
    else {
        return Err(ReplaceError::NoChange);
    };
    let min = min_replacement_fee(old_fee, original.tx_hex.len() as u64 / 2);
    if new_fee < min {
        return Err(ReplaceError::FeeTooLow { min });
    }
    let change_after = change.checked_sub(new_fee - old_fee).ok_or(ReplaceError::ChangeTooSmall)?;
    Ok(ReplacePlan { old_fee, new_fee, change_before: change, change_after })
}

/// Sign the replacement of `original` paying `new_fee`. `tip` is the verified tip of its chain.
pub fn build_replacement(
    original: &SentTx,
    key: &SecretKey,
    new_fee: u64,
    tip: u32,
    chain_id: u16,
) -> Result<Transaction, ReplaceError> {
    let plan = plan_replacement(original, new_fee)?;
    let old = decode(&original.tx_hex).ok_or(ReplaceError::CheckFailed)?;
    let change_index = original.change_index.ok_or(ReplaceError::NoChange)? as usize;
    let own = Keypair::from_secret_key(&Secp256k1::new(), key).x_only_public_key().0.serialize();
    if hex::encode(own) != original.owner || old.outputs.get(change_index).map(|o| o.recipient) != Some(own) {
        return Err(ReplaceError::WrongKey);
    }
    if original.input_atoms.len() != old.inputs.len() {
        return Err(ReplaceError::NoChange);
    }

    let mut outputs: Vec<TxOutput> = old.outputs.clone();
    if plan.change_after == 0 {
        outputs.remove(change_index);
    } else {
        outputs[change_index].value = plan.change_after;
    }
    let mut tx = Transaction {
        version: old.version,
        inputs: old.inputs.clone(),
        outputs,
        // The original's locktime was valid when it was made; never past the tip seen now (a node on
        // a shorter branch would refuse a later one).
        locktime: old.locktime.min(tip),
        expiration_height: tip.saturating_add(EXPIRY_BLOCKS),
        witnesses: Vec::new(),
        extensions: old.extensions.clone(),
    };
    let keys: Vec<SecretKey> = vec![*key; tx.inputs.len()];
    let prevouts: Vec<(u64, [u8; 32])> = original.input_atoms.iter().map(|&v| (v, own)).collect();
    tx.witnesses = SchnorrSigner::sign_transaction(&tx, &keys, chain_id, &prevouts)
        .map_err(|_| ReplaceError::CheckFailed)?;

    if !verify_replacement(&old, &tx, change_index, own) {
        return Err(ReplaceError::CheckFailed);
    }
    Ok(tx)
}

pub fn decode(tx_hex: &str) -> Option<Transaction> {
    Transaction::deserialize_with_witnesses(&hex::decode(tx_hex).ok()?).ok()
}

/// True only when `new` spends exactly the inputs of `old`, pays every payee the same amount in the
/// same order, and moves value from the change output to the fee and nowhere else.
pub fn verify_replacement(old: &Transaction, new: &Transaction, change_index: usize, own: [u8; 32]) -> bool {
    let same_inputs = old.inputs.len() == new.inputs.len()
        && old
            .inputs
            .iter()
            .zip(&new.inputs)
            .all(|(a, b)| a.prev_height == b.prev_height && a.prev_output_idx == b.prev_output_idx);
    let Some(old_change) = old.outputs.get(change_index).filter(|o| o.recipient == own) else {
        return false;
    };
    let payees: Vec<TxOutput> = old
        .outputs
        .iter()
        .enumerate()
        .filter(|(i, _)| *i != change_index)
        .map(|(_, o)| *o)
        .collect();
    let outputs_ok = if new.outputs.len() == old.outputs.len() {
        let mut new_payees = new.outputs.clone();
        let change = new_payees.remove(change_index);
        new_payees == payees && change.recipient == own && change.value < old_change.value
    } else {
        // The whole change went to the fee.
        new.outputs == payees
    };
    same_inputs && outputs_ok && new.version == old.version && new.extensions == old.extensions
}

#[cfg(test)]
mod tests {
    use super::*;
    use network_common::transaction::types::TxInput;

    const ADMIT: u64 = 100_000_000;

    fn key(b: u8) -> SecretKey {
        SecretKey::from_slice(&[b; 32]).unwrap()
    }

    fn xonly(k: &SecretKey) -> [u8; 32] {
        Keypair::from_secret_key(&Secp256k1::new(), k).x_only_public_key().0.serialize()
    }

    /// A send of 1 coin to `payee` out of a 5-coin output, fee 1 000, change back to key 0x61.
    fn sent(change: u64) -> (SentTx, Transaction) {
        let me = xonly(&key(0x61));
        let mut outputs = vec![TxOutput { value: ADMIT, recipient: [7u8; 32] }];
        outputs.push(TxOutput { value: change, recipient: me });
        let tx = Transaction {
            version: 1,
            inputs: vec![TxInput { prev_height: 10, prev_output_idx: 1 }],
            outputs,
            locktime: 50,
            expiration_height: 194,
            witnesses: Vec::new(),
            extensions: Vec::new(),
        };
        let input = ADMIT + change + 1_000;
        let entry = SentTx::record(&tx, "ab".repeat(32), &hex::encode(me), 0, false, vec![input], 50, 1);
        (entry, tx)
    }

    #[test]
    fn the_record_reads_fee_change_and_payee_from_the_transaction() {
        let (e, _) = sent(399_999_000);
        assert_eq!((e.amount_atoms, e.fee_atoms, e.change_atoms, e.change_index), (ADMIT, Some(1_000), Some(399_999_000), Some(1)));
        assert_eq!(e.to, hex::encode([7u8; 32]));
        // A transaction Filament did not build: no input values, so no fee and no replacement.
        let (_, tx) = sent(5_000);
        let raw = SentTx::record(&tx, "cd".repeat(32), &e.owner, 0, false, Vec::new(), 50, 1);
        assert_eq!(raw.fee_atoms, None);
        assert_eq!(plan_replacement(&raw, 10_000), Err(ReplaceError::NoChange));
    }

    #[test]
    fn claim_bundle_collects_this_invoices_legs_in_portal_claim_shape() {
        let invoice = InvoiceLegRef {
            invoice_id_hex: "11".repeat(16),
            merchant_hex: hex::encode([7u8; 32]),
            total_atoms: 2 * ADMIT,
            allowed_shards: vec![0, 1],
        };
        let leg = |shard: u16, txid: &str, stage: &str, at_ms: u64| {
            let (mut e, _) = sent(5_000);
            e.txid = txid.repeat(32);
            e.shard_id = shard;
            e.stage = Some(stage.into());
            e.created_at_ms = at_ms;
            e.invoice_leg = Some(invoice.clone());
            e
        };
        let other = sent(5_000).0;
        let mut entries = vec![leg(1, "b1", "included", 2), other, leg(0, "a0", "pending", 1)];
        assert_eq!(claim_bundle(&entries, &"22".repeat(16)), None);

        let b = claim_bundle(&entries, &"11".repeat(16)).unwrap();
        assert_eq!(b["mission"], "multi_shard_invoice");
        // The portal refuses unknown claim fields and infers the mission from the shape.
        assert!(b["claim"].get("mission").is_none());
        assert_eq!(b["claim"]["merchantHex"], invoice.merchant_hex);
        assert_eq!(b["claim"]["allowedShards"], serde_json::json!([0, 1]));
        // Pending legs stay in status `legs` only; the claim body is what the portal will accept.
        assert_eq!(b["claim"]["legs"].as_array().unwrap().len(), 1);
        assert_eq!(b["claim"]["legs"][0]["shardId"], 1);
        assert_eq!(b["legs"].as_array().unwrap().len(), 2);
        assert_eq!(b["ready"], false);

        entries[2].stage = Some("included".into());
        let b = claim_bundle(&entries, &"11".repeat(16)).unwrap();
        assert_eq!(b["ready"], true);
        let shards: Vec<u64> = b["claim"]["legs"].as_array().unwrap().iter().map(|l| l["shardId"].as_u64().unwrap()).collect();
        assert_eq!(shards, vec![0, 1]);

        // A leg that lost its inputs is dropped, and one included leg alone is not ready.
        entries[0].conflicted_by = Some("cc".repeat(32));
        let b = claim_bundle(&entries, &"11".repeat(16)).unwrap();
        assert_eq!(b["claim"]["legs"].as_array().unwrap().len(), 1);
        assert_eq!(b["ready"], false);

        // Two attempts on the same shard: keep the included one even if an older pending exists.
        let entries = vec![
            leg(0, "old", "pending", 10),
            leg(0, "new", "included", 5),
            leg(1, "b1", "included", 6),
        ];
        let b = claim_bundle(&entries, &"11".repeat(16)).unwrap();
        assert_eq!(b["claim"]["legs"].as_array().unwrap().len(), 2);
        assert_eq!(b["legs"].as_array().unwrap().len(), 2);
        assert_eq!(b["ready"], true);
        let shard0 = b["legs"].as_array().unwrap().iter().find(|l| l["shardId"] == 0).unwrap();
        assert_eq!(shard0["txid"], "new".repeat(32));
        assert_eq!(shard0["stage"], "included");
    }

    #[test]
    fn a_replacement_moves_only_change_into_the_fee() {
        let (e, old) = sent(399_999_000);
        let new = build_replacement(&e, &key(0x61), 3_000, 60, 1).expect("replacement");
        assert_eq!(new.inputs.len(), 1);
        assert_eq!((new.inputs[0].prev_height, new.inputs[0].prev_output_idx), (10, 1));
        assert_eq!(new.outputs[0], old.outputs[0], "the payee is untouched");
        assert_eq!(new.outputs[1].value, 399_999_000 - 2_000);
        assert_eq!(new.locktime, 50, "the original's locktime, still valid at tip 60");
        assert_eq!(new.expiration_height, 60 + 144);
        assert_eq!(new.witnesses.len(), 1);
        assert_ne!(new.txid(1).0, old.txid(1).0);
        // A verified tip behind the original's locktime wins: the replacement must be minable there.
        assert_eq!(build_replacement(&e, &key(0x61), 3_000, 40, 1).unwrap().locktime, 40);
    }

    #[test]
    fn the_whole_change_may_become_fee_and_no_more() {
        let (e, old) = sent(2_000);
        let new = build_replacement(&e, &key(0x61), 3_000, 60, 1).expect("all change into fee");
        assert_eq!(new.outputs, vec![old.outputs[0]]);
        assert_eq!(build_replacement(&e, &key(0x61), 3_001, 60, 1).unwrap_err(), ReplaceError::ChangeTooSmall);
    }

    #[test]
    fn fee_floor_and_wrong_key_are_refused() {
        let (e, _) = sent(399_999_000);
        let min = min_replacement_fee(1_000, e.tx_hex.len() as u64 / 2);
        assert!(min >= 1_100);
        assert_eq!(build_replacement(&e, &key(0x61), min - 1, 60, 1).unwrap_err(), ReplaceError::FeeTooLow { min });
        assert_eq!(build_replacement(&e, &key(0x62), 3_000, 60, 1).unwrap_err(), ReplaceError::WrongKey);
    }

    #[test]
    fn the_check_refuses_any_other_difference() {
        let me = xonly(&key(0x61));
        let (e, old) = sent(399_999_000);
        let good = build_replacement(&e, &key(0x61), 3_000, 60, 1).unwrap();
        assert!(verify_replacement(&old, &good, 1, me));
        let tampered = |change: &dyn Fn(&mut Transaction)| {
            let mut t = good.clone();
            change(&mut t);
            !verify_replacement(&old, &t, 1, me)
        };
        assert!(tampered(&|t| t.outputs[0].recipient = [9u8; 32]), "another payee");
        assert!(tampered(&|t| t.outputs[0].value -= 1), "another amount");
        assert!(tampered(&|t| t.outputs.push(TxOutput { value: 1, recipient: [9u8; 32] })), "an added output");
        assert!(tampered(&|t| t.outputs[1].recipient = [9u8; 32]), "change sent elsewhere");
        assert!(tampered(&|t| t.outputs[1].value = old.outputs[1].value), "fee not raised");
        assert!(tampered(&|t| t.inputs[0].prev_output_idx = 2), "another coin");
        assert!(tampered(&|t| t.inputs.push(TxInput { prev_height: 11, prev_output_idx: 0 })), "an added input");
    }

    #[test]
    fn stuck_rules() {
        let see = |status: Option<&'static str>, age_secs, any_accepted, inputs_unspent| Observed {
            status, at_risk: false, age_secs, any_accepted, inputs_unspent,
        };
        let why = |o: Observed<'_>| stuck_reasons(&o, 600);
        assert!(why(see(Some("pending"), 599, true, true)).is_empty());
        assert_eq!(why(see(Some("pending"), 600, true, true)), ["pending_too_long"]);
        assert_eq!(why(see(Some("dropped"), 1, true, true)), ["indexer_says_dropped"]);
        assert!(why(see(Some("unknown"), 119, true, true)).is_empty(), "gossip takes time");
        assert_eq!(why(see(Some("unknown"), 120, true, true)), ["indexer_says_unknown_after_accept"]);
        assert!(why(see(Some("included"), 9_000, false, false)).is_empty());
        assert!(why(see(Some("conflicted"), 9_000, false, false)).is_empty());
        // Without an indexer, only an unspent coin shows that it is not in a block.
        assert_eq!(why(see(None, 600, true, true)), ["pending_too_long"]);
        assert!(why(see(None, 600, true, false)).is_empty());
        assert_eq!(why(see(None, 1, false, false)), ["no_accepting_keystone"]);

        assert_eq!(stage_of(&see(Some("included"), 1, true, false), true, &[]), "included");
        assert_eq!(stage_of(&see(Some("pending"), 1, true, true), true, &[]), "replaced");
        assert_eq!(stage_of(&see(Some("pending"), 700, true, true), false, &["pending_too_long"]), "stuck");
        assert_eq!(stage_of(&see(None, 700, true, false), false, &[]), "unchecked");
    }

    #[test]
    fn the_record_survives_a_restart_and_a_bad_file_is_kept_aside() {
        let dir = tempfile::tempdir().unwrap();
        let (mut e, _) = sent(399_999_000);
        e.created_at_ms = now_ms();
        SentStore::open(dir.path()).record(e.clone());
        let mut reopened = SentStore::open(dir.path());
        reopened.on_network("aa", 0);
        reopened.record(SentTx { txid: "other".into(), ..e.clone() });
        assert_eq!(reopened.list_here(&e.owner).len(), 2);
        reopened.on_network("bb", 0);
        assert!(reopened.list_here(&e.owner).is_empty(), "both were sent on another network");
        assert_eq!(reopened.list(&e.owner).len(), 2, "and stay in the record");
        let dir = tempfile::tempdir().unwrap();
        SentStore::open(dir.path()).record(e.clone());
        let reopened = SentStore::open(dir.path());
        assert_eq!(reopened.list(&e.owner).len(), 1);
        assert!(reopened.list("someone-else").is_empty());
        let file = dir.path().join("sent_txs.json");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
        }
        std::fs::write(&file, b"not json").unwrap();
        assert!(SentStore::open(dir.path()).list(&e.owner).is_empty());
        let aside = std::fs::read_dir(dir.path()).unwrap().filter_map(|f| f.ok())
            .any(|f| f.file_name().to_string_lossy().contains("corrupt"));
        assert!(aside, "the unreadable file is kept");
    }

    /// A record written before Filament noted the network: the time of the genesis tells which entries are of it.
    #[test]
    fn entries_without_a_network_are_labelled_by_the_time_of_the_genesis() {
        let dir = tempfile::tempdir().unwrap();
        let (e, _) = sent(399_999_000);
        let now = now_ms() / 1_000;
        let at = |txid: &str, secs: u64| SentTx { txid: txid.into(), created_at_ms: secs * 1_000, ..e.clone() };
        let mut old = SentStore::open(dir.path());
        old.record(at("before", now - 101));
        old.record(at("after", now - 100));
        assert!(old.items.iter().all(|t| t.network.is_none()));

        let here = |s: &SentStore| s.list_here(&e.owner).into_iter().map(|t| t.txid).collect::<Vec<_>>();
        SentStore::open(dir.path()).on_network("aa", now - 100);
        let mut s = SentStore::open(dir.path());
        s.on_network("aa", now - 100);
        assert_eq!(here(&s), ["after"], "the labels are saved");
        s.on_network("bb", 0);
        assert!(here(&s).is_empty(), "labelled once, for good");
    }

    #[test]
    fn old_and_excess_entries_are_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let (mut e, _) = sent(399_999_000);
        let mut store = SentStore::open(dir.path());
        e.created_at_ms = 1;
        store.record(e.clone());
        assert!(store.list(&e.owner).is_empty(), "older than 60 days");
    }
}
