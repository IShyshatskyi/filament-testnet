//! Short-address hints (consensus extension `0x0020`; slice S1, tasks SAM-1..SAM-3).
//!
//! A transaction that pays a recipient registered in the beacon-chain slot registry may carry one
//! hint record naming, for some of its outputs, the slot whose address the output pays. The sender
//! signs the **long form**: every output with its full 32-byte recipient, plus the hint record
//! (it is in the txid like every non-validity extension). On the wire a hinted output can then
//! travel as its value only; every receiver writes the slot's address back before computing the
//! txid and checking witnesses. A wrong slot, or a slot whose mapping changed, yields a recipient
//! the sender did not sign: different txid, failed signature.
//!
//! Stored and committed forms are always expanded (`txid`, `tx_leaf_hash`, body roots, the UTXO
//! set). Only the wire encoding and the size that TX-12 / NC-155 charge (§8) use the compact form.
//!
//! Consensus reads the record through `parse_flat_tx_meta_with_hints` (blocks) and
//! `check_spend_extensions` (mempools) and checks it with [`check_hinted_recipients`] against the
//! registry snapshot of the block's epoch. `parse_flat_tx_meta`, which has no registry, still
//! refuses it; coinbases refuse it for good (SAR-9, `validate_coinbase_extensions`).

use crate::transaction::{
    ExtensionHeader, ExtensionRecord, FlatInput, FlatOutput, Transaction, TransactionDescriptor,
    TxOutput, WitnessEntry, EMPTY_SAM_SLOT_META_HASH,
};

/// Consensus extension type: short-address hints. Non-coinbase transactions, any chain.
pub const CONSENSUS_EXT_SHORT_ADDR_HINTS: u16 = 0x0020;
pub const SHORT_ADDR_HINTS_VERSION: u16 = 1;
/// One entry: `out_idx: u16 LE ‖ slot_id: u16 LE`.
pub const SHORT_ADDR_HINT_ENTRY_LEN: usize = 4;
/// Slot ids are `0..MAX_SAM_SLOTS` (owner, Sep 13, 2026: 2¹⁵, provisional). Ids above are reserved.
pub const MAX_SAM_SLOTS: u16 = 1 << 15;
/// Wire size of a hinted output: its value only.
pub const COMPACT_OUTPUT_SIZE: usize = 8;

/// One hint: output `out_idx` of the transaction pays slot `slot_id`'s address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ShortAddrHint {
    pub out_idx: u16,
    pub slot_id: u16,
}

/// Why a hint record is refused. SAR-1 covers the shape, SAR-2 the registry lookup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SamHintError {
    WrongVersion(u16),
    PayloadLengthMismatch { header: u32, actual: usize },
    PayloadNotMultipleOfEntry(usize),
    Empty,
    /// More entries than the transaction has outputs, or an `out_idx` past the last output.
    OutputIndexOutOfRange { out_idx: u16, out_len: usize },
    /// Entries must be strictly ascending by `out_idx`, so the record has one encoding.
    NotStrictlyAscending { prev: u16, next: u16 },
    SlotIdOutOfRange(u16),
    MoreThanOneRecord,
    OnCoinbase,
    /// The slot is free, protocol-reserved or otherwise not hintable in the snapshot (SAR-2).
    SlotNotHintable(u16),
    /// Sender side: the output does not pay the slot's current address.
    RecipientMismatch { out_idx: u16, slot_id: u16 },
}

impl std::fmt::Display for SamHintError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::WrongVersion(v) => write!(
                f,
                "short-address hints version {v} (expected {SHORT_ADDR_HINTS_VERSION})"
            ),
            Self::PayloadLengthMismatch { header, actual } => write!(
                f,
                "short-address hints header says {header} payload bytes, record has {actual}"
            ),
            Self::PayloadNotMultipleOfEntry(n) => write!(
                f,
                "short-address hints payload of {n} bytes is not a multiple of {SHORT_ADDR_HINT_ENTRY_LEN}"
            ),
            Self::Empty => write!(f, "short-address hints record has no entries"),
            Self::OutputIndexOutOfRange { out_idx, out_len } => write!(
                f,
                "short-address hint for output {out_idx}, transaction has {out_len} outputs"
            ),
            Self::NotStrictlyAscending { prev, next } => write!(
                f,
                "short-address hints not strictly ascending: output {next} after {prev}"
            ),
            Self::SlotIdOutOfRange(s) => {
                write!(f, "short-address slot id {s} is not below {MAX_SAM_SLOTS}")
            }
            Self::MoreThanOneRecord => write!(f, "more than one short-address hints record"),
            Self::OnCoinbase => write!(f, "a coinbase cannot carry short-address hints"),
            Self::SlotNotHintable(s) => {
                write!(f, "short-address slot {s} is free or not hintable in this epoch")
            }
            Self::RecipientMismatch { out_idx, slot_id } => write!(
                f,
                "output {out_idx} does not pay the address of short-address slot {slot_id}"
            ),
        }
    }
}

impl std::error::Error for SamHintError {}

/// A well-formed hint record: non-empty, strictly ascending `out_idx`, slot ids in range.
/// `out_idx` against the transaction's own output count is checked by [`Self::check_out_len`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShortAddrHints {
    entries: Vec<ShortAddrHint>,
}

impl ShortAddrHints {
    /// Build from entries in any order; refuses duplicates of an `out_idx`, an empty set and
    /// out-of-range slot ids.
    pub fn new(mut entries: Vec<ShortAddrHint>) -> Result<Self, SamHintError> {
        entries.sort_unstable();
        Self::from_sorted(entries)
    }

    fn from_sorted(entries: Vec<ShortAddrHint>) -> Result<Self, SamHintError> {
        if entries.is_empty() {
            return Err(SamHintError::Empty);
        }
        for w in entries.windows(2) {
            if w[1].out_idx <= w[0].out_idx {
                return Err(SamHintError::NotStrictlyAscending {
                    prev: w[0].out_idx,
                    next: w[1].out_idx,
                });
            }
        }
        if let Some(h) = entries.iter().find(|h| h.slot_id >= MAX_SAM_SLOTS) {
            return Err(SamHintError::SlotIdOutOfRange(h.slot_id));
        }
        Ok(Self { entries })
    }

    pub fn entries(&self) -> &[ShortAddrHint] {
        &self.entries
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Every `out_idx` names an output of a transaction with `out_len` outputs.
    pub fn check_out_len(&self, out_len: usize) -> Result<(), SamHintError> {
        // Entries are strictly ascending, so the last one is the largest and `len <= out_len` follows.
        let last = self.entries[self.entries.len() - 1].out_idx;
        if last as usize >= out_len {
            return Err(SamHintError::OutputIndexOutOfRange { out_idx: last, out_len });
        }
        Ok(())
    }

    pub fn payload_bytes(&self) -> Vec<u8> {
        let mut p = Vec::with_capacity(self.entries.len() * SHORT_ADDR_HINT_ENTRY_LEN);
        for h in &self.entries {
            p.extend_from_slice(&h.out_idx.to_le_bytes());
            p.extend_from_slice(&h.slot_id.to_le_bytes());
        }
        p
    }

    pub fn to_extension(&self) -> ExtensionRecord {
        let payload = self.payload_bytes();
        ExtensionRecord {
            header: ExtensionHeader {
                extension_type: CONSENSUS_EXT_SHORT_ADDR_HINTS,
                version: SHORT_ADDR_HINTS_VERSION,
                payload_length: payload.len() as u32,
            },
            payload,
        }
    }

    /// Bytes the record occupies in the body (header plus entries).
    pub fn record_size(&self) -> usize {
        ExtensionRecord::HEADER_SIZE + self.entries.len() * SHORT_ADDR_HINT_ENTRY_LEN
    }

    /// SAR-1: strict parse of one record for a transaction with `out_len` outputs.
    pub fn parse(ext: &ExtensionRecord, out_len: usize) -> Result<Self, SamHintError> {
        debug_assert_eq!(ext.header.extension_type, CONSENSUS_EXT_SHORT_ADDR_HINTS);
        if ext.header.version != SHORT_ADDR_HINTS_VERSION {
            return Err(SamHintError::WrongVersion(ext.header.version));
        }
        if ext.header.payload_length as usize != ext.payload.len() {
            return Err(SamHintError::PayloadLengthMismatch {
                header: ext.header.payload_length,
                actual: ext.payload.len(),
            });
        }
        if ext.payload.len() % SHORT_ADDR_HINT_ENTRY_LEN != 0 {
            return Err(SamHintError::PayloadNotMultipleOfEntry(ext.payload.len()));
        }
        let entries = ext
            .payload
            .chunks_exact(SHORT_ADDR_HINT_ENTRY_LEN)
            .map(|c| ShortAddrHint {
                out_idx: u16::from_le_bytes([c[0], c[1]]),
                slot_id: u16::from_le_bytes([c[2], c[3]]),
            })
            .collect();
        let hints = Self::from_sorted(entries)?;
        hints.check_out_len(out_len)?;
        Ok(hints)
    }
}

/// The hint record of one transaction's extension slice, if any (SAR-1: at most one).
pub fn find_short_addr_hints(
    extensions: &[ExtensionRecord],
    out_len: usize,
) -> Result<Option<ShortAddrHints>, SamHintError> {
    let mut found = None;
    for ext in extensions
        .iter()
        .filter(|e| e.header.extension_type == CONSENSUS_EXT_SHORT_ADDR_HINTS)
    {
        if found.is_some() {
            return Err(SamHintError::MoreThanOneRecord);
        }
        found = Some(ShortAddrHints::parse(ext, out_len)?);
    }
    Ok(found)
}

/// Read access to one registry snapshot `S(e)` (plan §3). Implemented by the node-side registry
/// (slice S2) and by test fixtures.
pub trait SamSnapshot {
    /// The address a hint to `slot_id` expands to, or `None` when the slot is free, reserved or
    /// otherwise not hintable in this snapshot.
    fn hint_target(&self, slot_id: u16) -> Option<[u8; 32]>;
}

impl<S: SamSnapshot + ?Sized> SamSnapshot for &S {
    fn hint_target(&self, slot_id: u16) -> Option<[u8; 32]> {
        (**self).hint_target(slot_id)
    }
}

impl<S: SamSnapshot + ?Sized> SamSnapshot for std::sync::Arc<S> {
    fn hint_target(&self, slot_id: u16) -> Option<[u8; 32]> {
        (**self).hint_target(slot_id)
    }
}

/// Slots 0 (burn) and 1 (miner subsidy) are protocol slots (plan §4.3): never hintable and never
/// assignable. Slot 0's burn sentinel `[0u8; 32]` is not a valid x-only key, so TX-10 would refuse
/// an output paying it anyway.
pub const FIRST_ASSIGNABLE_SAM_SLOT: u16 = 2;

/// One occupied slot in a published snapshot: address + OQ-16 P-2 metadata commitment (and
/// optional preimage so Keystone can serve `meta_hex` without a second store).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SamTableSlot {
    pub address: [u8; 32],
    #[serde(default = "empty_meta_hash")]
    pub meta_hash: [u8; 32],
    /// Encoded [`crate::transaction::SamProviderMeta`] when `meta_hash` is non-empty.
    #[serde(default)]
    pub meta: Option<Vec<u8>>,
}

fn empty_meta_hash() -> [u8; 32] {
    EMPTY_SAM_SLOT_META_HASH
}

impl SamTableSlot {
    pub fn address_only(address: [u8; 32]) -> Self {
        Self {
            address,
            meta_hash: EMPTY_SAM_SLOT_META_HASH,
            meta: None,
        }
    }
}

/// One registry snapshot as data: the hintable slots and the address (+ meta) each expands to.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SamSlotTable {
    slots: std::collections::BTreeMap<u16, SamTableSlot>,
}

impl SamSlotTable {
    /// Build from `(slot_id, address)` pairs (empty metadata). Refuses protocol and out-of-range
    /// slot ids, a slot given twice, and an address that is not a valid x-only key (TX-10).
    pub fn from_entries(
        entries: impl IntoIterator<Item = (u16, [u8; 32])>,
    ) -> Result<Self, String> {
        Self::from_slot_entries(entries.into_iter().map(|(id, a)| (id, SamTableSlot::address_only(a))))
    }

    /// Build from full slot entries (address + meta). Validates address keys and meta consistency.
    pub fn from_slot_entries(
        entries: impl IntoIterator<Item = (u16, SamTableSlot)>,
    ) -> Result<Self, String> {
        let mut slots = std::collections::BTreeMap::new();
        for (slot_id, entry) in entries {
            if !(FIRST_ASSIGNABLE_SAM_SLOT..MAX_SAM_SLOTS).contains(&slot_id) {
                return Err(format!(
                    "short-address slot {slot_id} is outside {FIRST_ASSIGNABLE_SAM_SLOT}..{MAX_SAM_SLOTS}"
                ));
            }
            if secp256k1::XOnlyPublicKey::from_slice(&entry.address).is_err() {
                return Err(format!(
                    "short-address slot {slot_id}: address is not a valid x-only public key"
                ));
            }
            check_meta_consistent(slot_id, &entry)?;
            if slots.insert(slot_id, entry).is_some() {
                return Err(format!("short-address slot {slot_id} is assigned twice"));
            }
        }
        Ok(Self { slots })
    }

    /// SAM-12a (one-epoch gap, `SAM_Slot_Change_Gap_Design_2026-12-17.md` section 3): the table hints
    /// expand against in the epoch whose published table is `cur`, given the previous epoch's table
    /// `prev`. A slot that was occupied in `prev` and whose address changed in `cur`, or that is gone
    /// from `cur` (Release, eviction), keeps its **previous** entry for this epoch: a change made during
    /// epoch `e - 1` is published in `S(e)` but takes effect one epoch later. A slot that was free in
    /// `prev` (a fresh Rent) and a change that only touches the metadata take effect at once.
    pub fn effective_after(prev: &Self, cur: &Self) -> Self {
        let mut slots = cur.slots.clone();
        for (id, p) in &prev.slots {
            match cur.slots.get(id) {
                None => {
                    slots.insert(*id, p.clone());
                }
                Some(c) if c.address != p.address => {
                    slots.insert(*id, p.clone());
                }
                Some(_) => {}
            }
        }
        Self { slots }
    }

    /// Is the mapping of `slot_id` in `cur` still pending, i.e. the slot was occupied in `prev` and its
    /// address changed or it is gone? (The same test `effective_after` applies.)
    pub fn change_pending(prev: &Self, cur: &Self, slot_id: u16) -> bool {
        match (prev.slots.get(&slot_id), cur.slots.get(&slot_id)) {
            (Some(p), Some(c)) => p.address != c.address,
            (Some(_), None) => true,
            _ => false,
        }
    }

    pub fn len(&self) -> usize {
        self.slots.len()
    }

    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = (u16, &[u8; 32])> {
        self.slots.iter().map(|(k, v)| (*k, &v.address))
    }

    pub fn get(&self, slot_id: u16) -> Option<&SamTableSlot> {
        self.slots.get(&slot_id)
    }

    pub fn iter_slots(&self) -> impl Iterator<Item = (u16, &SamTableSlot)> {
        self.slots.iter().map(|(k, v)| (*k, v))
    }
}

// ── SAM-12: when a hinted transaction must expire (design 2026-12-17, sections 3 to 5) ──────────────────────────

/// How a chain's heights map to beacon governance epochs, for the one-epoch-gap rule. The node's
/// `SamValidationContext` and the wallet use these functions, so the limit the pool enforces and the
/// limit the wallet signs to are the same number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HintChainGeometry {
    Beacon,
    /// A shard block's epoch comes from the shard's own anchor: `(anchor + height / calibration) / epoch_length`.
    Shard { beacon_anchor_height: u32, shard_calibration: u32 },
}

/// The governance epoch of `height` on this chain.
pub fn hint_epoch_of_height(height: u32, epoch_length: u32, geo: HintChainGeometry) -> u32 {
    let l = epoch_length.max(1) as u64;
    let beacon_height = match geo {
        HintChainGeometry::Beacon => height as u64,
        HintChainGeometry::Shard { beacon_anchor_height, shard_calibration } => {
            beacon_anchor_height as u64 + height as u64 / shard_calibration.max(1) as u64
        }
    };
    (beacon_height / l).min(u32::MAX as u64) as u32
}

/// First height of this chain (its own units) that belongs to `epoch`.
pub fn hint_epoch_start_height(epoch: u32, epoch_length: u32, geo: HintChainGeometry) -> u64 {
    let first_beacon = epoch as u64 * epoch_length.max(1) as u64;
    match geo {
        HintChainGeometry::Beacon => first_beacon,
        HintChainGeometry::Shard { beacon_anchor_height, shard_calibration } => {
            first_beacon.saturating_sub(beacon_anchor_height as u64) * shard_calibration.max(1) as u64
        }
    }
}

/// The first height at which a slot's effective mapping can differ from the one a transaction admitted in `epoch`
/// is expanded with: the next epoch start when a change is already visible (`pending`), else two epoch starts away
/// (a change made now is published at the end of this epoch and takes effect one epoch later).
pub fn hint_horizon_height(epoch: u32, pending: bool, epoch_length: u32, geo: HintChainGeometry) -> u64 {
    hint_epoch_start_height(epoch.saturating_add(if pending { 1 } else { 2 }), epoch_length, geo)
}

/// A hinted payment needs at least this many blocks before the horizon, else the wallet pays without the hint.
pub const MIN_HINT_WINDOW_BLOCKS: u32 = 144;

/// What a wallet does with a hinted payment signed at `tip`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HintExpiry {
    /// Keep the hint and sign with this `expiration_height`.
    Expire(u32),
    /// Too close to the horizon: sign without the hint (the full recipient is already in the transaction).
    Unhinted,
}

/// `expiry = min(tip + default_window, horizon)`; unhinted when fewer than [`MIN_HINT_WINDOW_BLOCKS`] remain before the horizon.
pub fn plan_hint_expiry(tip: u32, default_window: u32, horizon: u64) -> HintExpiry {
    if horizon < tip as u64 + MIN_HINT_WINDOW_BLOCKS as u64 {
        return HintExpiry::Unhinted;
    }
    let wanted = tip as u64 + default_window as u64;
    HintExpiry::Expire(wanted.min(horizon).min(u32::MAX as u64) as u32)
}

fn check_meta_consistent(slot_id: u16, entry: &SamTableSlot) -> Result<(), String> {
    match (&entry.meta, entry.meta_hash == EMPTY_SAM_SLOT_META_HASH) {
        (None, true) => Ok(()),
        (Some(bytes), false) => {
            let h = crate::transaction::meta_hash_of_encoded(bytes);
            if h != entry.meta_hash {
                return Err(format!(
                    "short-address slot {slot_id}: meta bytes do not match meta_hash"
                ));
            }
            crate::transaction::SamProviderMeta::decode(bytes)
                .map(|_| ())
                .map_err(|e| format!("short-address slot {slot_id}: {e}"))
        }
        (None, false) => Err(format!(
            "short-address slot {slot_id}: non-empty meta_hash without meta preimage"
        )),
        (Some(_), true) => Err(format!(
            "short-address slot {slot_id}: meta preimage present but meta_hash is empty"
        )),
    }
}

impl SamSnapshot for SamSlotTable {
    fn hint_target(&self, slot_id: u16) -> Option<[u8; 32]> {
        self.slots.get(&slot_id).map(|s| s.address)
    }
}

/// SAR-2 on an expanded transaction: every hinted output already pays the address its slot
/// expands to in `snapshot`. This is the consensus check; [`expand_outputs`] is only how a
/// decoder fills recipients the wire left out.
pub fn check_hinted_recipients(
    outputs: &[TxOutput],
    hints: &ShortAddrHints,
    snapshot: &impl SamSnapshot,
) -> Result<(), SamHintError> {
    hints.check_out_len(outputs.len())?;
    for h in hints.entries() {
        let addr = snapshot
            .hint_target(h.slot_id)
            .ok_or(SamHintError::SlotNotHintable(h.slot_id))?;
        if outputs[h.out_idx as usize].recipient != addr {
            return Err(SamHintError::RecipientMismatch { out_idx: h.out_idx, slot_id: h.slot_id });
        }
    }
    Ok(())
}

/// [`check_hinted_recipients`] for a flat-body output slice.
pub fn check_hinted_flat_recipients(
    outputs: &[FlatOutput],
    hints: &ShortAddrHints,
    snapshot: &impl SamSnapshot,
) -> Result<(), SamHintError> {
    hints.check_out_len(outputs.len())?;
    for h in hints.entries() {
        let addr = snapshot
            .hint_target(h.slot_id)
            .ok_or(SamHintError::SlotNotHintable(h.slot_id))?;
        if outputs[h.out_idx as usize].recipient != addr {
            return Err(SamHintError::RecipientMismatch { out_idx: h.out_idx, slot_id: h.slot_id });
        }
    }
    Ok(())
}

/// Receiver side: write each hinted output's recipient from the snapshot (SAR-2). Outputs that
/// are not hinted are left as they are. On error `outputs` may be partly written.
pub fn expand_outputs(
    outputs: &mut [TxOutput],
    hints: &ShortAddrHints,
    snapshot: &impl SamSnapshot,
) -> Result<(), SamHintError> {
    hints.check_out_len(outputs.len())?;
    for h in hints.entries() {
        let addr = snapshot
            .hint_target(h.slot_id)
            .ok_or(SamHintError::SlotNotHintable(h.slot_id))?;
        outputs[h.out_idx as usize].recipient = addr;
    }
    Ok(())
}

/// Receiver side for a whole transaction: find its hint record and expand. Returns whether the
/// transaction carried hints.
pub fn expand_hints(
    tx: &mut Transaction,
    snapshot: &impl SamSnapshot,
) -> Result<bool, SamHintError> {
    let Some(hints) = find_short_addr_hints(&tx.extensions, tx.outputs.len())? else {
        return Ok(false);
    };
    if tx.is_coinbase() {
        return Err(SamHintError::OnCoinbase);
    }
    expand_outputs(&mut tx.outputs, &hints, snapshot)?;
    Ok(true)
}

/// Sender side: attach a hint record for `entries` to a transaction built with full recipients,
/// before it is signed. Refuses a coinbase, a second record, and any entry whose output does not
/// already pay the slot's address in `snapshot` (the snapshot the next block will use), so a
/// wallet cannot sign a hint that would expand to someone else.
pub fn attach_short_addr_hints(
    tx: &mut Transaction,
    entries: Vec<ShortAddrHint>,
    snapshot: &impl SamSnapshot,
) -> Result<(), SamHintError> {
    if tx.is_coinbase() {
        return Err(SamHintError::OnCoinbase);
    }
    if tx
        .extensions
        .iter()
        .any(|e| e.header.extension_type == CONSENSUS_EXT_SHORT_ADDR_HINTS)
    {
        return Err(SamHintError::MoreThanOneRecord);
    }
    let hints = ShortAddrHints::new(entries)?;
    check_hinted_recipients(&tx.outputs, &hints, snapshot)?;
    tx.extensions.push(hints.to_extension());
    Ok(())
}

/// The size TX-12 charges and NC-155 counts for one transaction (plan §8): descriptor, outputs
/// (value only for a hinted one), inputs, length-prefixed witnesses and every extension record
/// (`extensions`: the transaction's records, the hint record and the validity window included).
pub fn compact_flat_tx_size_bytes(
    out_len: u32,
    in_len: u32,
    witnesses: &[WitnessEntry],
    extensions: &[ExtensionRecord],
    hints: Option<&ShortAddrHints>,
) -> u64 {
    let hinted = hints.map_or(0, |h| h.len() as u64);
    let full = (out_len as u64).saturating_sub(hinted);
    TransactionDescriptor::SIZE as u64
        + full * FlatOutput::SIZE as u64
        + hinted * COMPACT_OUTPUT_SIZE as u64
        + in_len as u64 * FlatInput::SIZE as u64
        + witnesses.iter().map(|w| 4 + w.witness_data.len() as u64).sum::<u64>()
        + extensions.iter().map(|e| (ExtensionRecord::HEADER_SIZE + e.payload.len()) as u64).sum::<u64>()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transaction::{TxInput, BEACON_CHAIN_ID};
    use std::collections::HashMap;

    struct Snap(HashMap<u16, [u8; 32]>);

    impl SamSnapshot for Snap {
        fn hint_target(&self, slot_id: u16) -> Option<[u8; 32]> {
            self.0.get(&slot_id).copied()
        }
    }

    fn snap() -> Snap {
        Snap(HashMap::from([(2, [0xA2; 32]), (7, [0xA7; 32]), (300, [0xB3; 32])]))
    }

    fn h(out_idx: u16, slot_id: u16) -> ShortAddrHint {
        ShortAddrHint { out_idx, slot_id }
    }

    fn spend(recipients: &[[u8; 32]]) -> Transaction {
        let mut tx = Transaction::new(1, 0);
        tx.add_input(TxInput { prev_height: 10, prev_output_idx: 3 });
        for (i, r) in recipients.iter().enumerate() {
            tx.add_output(TxOutput { value: 1_000 + i as u64, recipient: *r });
        }
        tx
    }

    fn record(version: u16, payload: &[u8]) -> ExtensionRecord {
        ExtensionRecord {
            header: ExtensionHeader {
                extension_type: CONSENSUS_EXT_SHORT_ADDR_HINTS,
                version,
                payload_length: payload.len() as u32,
            },
            payload: payload.to_vec(),
        }
    }

    // SAM-T-4 (shape half): SAR-1.
    #[test]
    fn parse_refuses_every_malformed_record() {
        let ok = ShortAddrHints::new(vec![h(0, 2), h(2, 7)]).unwrap().to_extension();
        assert!(ShortAddrHints::parse(&ok, 3).is_ok());

        let mut v2 = ok.clone();
        v2.header.version = 2;
        assert_eq!(ShortAddrHints::parse(&v2, 3), Err(SamHintError::WrongVersion(2)));

        let mut lie = ok.clone();
        lie.header.payload_length += 4;
        assert!(matches!(
            ShortAddrHints::parse(&lie, 3),
            Err(SamHintError::PayloadLengthMismatch { .. })
        ));

        assert_eq!(
            ShortAddrHints::parse(&record(1, &[0, 0, 2]), 3),
            Err(SamHintError::PayloadNotMultipleOfEntry(3))
        );
        assert_eq!(ShortAddrHints::parse(&record(1, &[]), 3), Err(SamHintError::Empty));

        // out of order, duplicate
        let unsorted = [2u16, 7, 0, 2].iter().flat_map(|x| x.to_le_bytes()).collect::<Vec<_>>();
        assert!(matches!(
            ShortAddrHints::parse(&record(1, &unsorted), 3),
            Err(SamHintError::NotStrictlyAscending { prev: 2, next: 0 })
        ));
        let dup = [1u16, 7, 1, 2].iter().flat_map(|x| x.to_le_bytes()).collect::<Vec<_>>();
        assert!(matches!(
            ShortAddrHints::parse(&record(1, &dup), 3),
            Err(SamHintError::NotStrictlyAscending { prev: 1, next: 1 })
        ));

        // output index past the transaction's outputs
        assert_eq!(
            ShortAddrHints::parse(&ok, 2),
            Err(SamHintError::OutputIndexOutOfRange { out_idx: 2, out_len: 2 })
        );

        // slot id in the reserved upper half
        let high = [0u16, MAX_SAM_SLOTS].iter().flat_map(|x| x.to_le_bytes()).collect::<Vec<_>>();
        assert_eq!(
            ShortAddrHints::parse(&record(1, &high), 3),
            Err(SamHintError::SlotIdOutOfRange(MAX_SAM_SLOTS))
        );
    }

    #[test]
    fn at_most_one_record_per_transaction() {
        let r = ShortAddrHints::new(vec![h(0, 2)]).unwrap().to_extension();
        assert_eq!(find_short_addr_hints(&[], 1), Ok(None));
        assert!(find_short_addr_hints(std::slice::from_ref(&r), 1).unwrap().is_some());
        assert_eq!(
            find_short_addr_hints(&[r.clone(), r], 1),
            Err(SamHintError::MoreThanOneRecord)
        );
    }

    // SAM-T-1: sign the long form with hints, strip the hinted recipients as the wire does, expand,
    // and get the signed txid back.
    #[test]
    fn expanded_transaction_has_the_signed_txid() {
        let change = [0x11; 32];
        let mut tx = spend(&[[0xA7; 32], change, [0xB3; 32]]);
        attach_short_addr_hints(&mut tx, vec![h(2, 300), h(0, 7)], &snap()).unwrap();
        let signed = tx.txid(BEACON_CHAIN_ID);

        let mut received = tx.clone();
        for o in [0usize, 2] {
            received.outputs[o].recipient = [0u8; 32];
        }
        assert_ne!(received.txid(BEACON_CHAIN_ID), signed);
        assert!(expand_hints(&mut received, &snap()).unwrap());
        assert_eq!(received.txid(BEACON_CHAIN_ID), signed);
        assert_eq!(received.outputs[1].recipient, change);
    }

    // SAM-T-2: any edit of the hints after signing changes the txid, so the witnesses fail.
    #[test]
    fn editing_dropping_or_adding_a_hint_changes_the_txid() {
        let mut tx = spend(&[[0xA7; 32], [0xA2; 32]]);
        attach_short_addr_hints(&mut tx, vec![h(0, 7)], &snap()).unwrap();
        let signed = tx.txid(BEACON_CHAIN_ID);

        let mut edited = tx.clone();
        edited.extensions[0] = ShortAddrHints::new(vec![h(0, 2)]).unwrap().to_extension();
        assert_ne!(edited.txid(BEACON_CHAIN_ID), signed);

        let mut dropped = tx.clone();
        dropped.extensions.clear();
        assert_ne!(dropped.txid(BEACON_CHAIN_ID), signed);

        let mut added = tx.clone();
        added.extensions[0] =
            ShortAddrHints::new(vec![h(0, 7), h(1, 2)]).unwrap().to_extension();
        assert_ne!(added.txid(BEACON_CHAIN_ID), signed);
    }

    // A relayer that expands against a remapped slot produces a recipient nobody signed.
    #[test]
    fn expansion_against_a_changed_mapping_does_not_give_the_signed_txid() {
        let mut tx = spend(&[[0xA7; 32]]);
        attach_short_addr_hints(&mut tx, vec![h(0, 7)], &snap()).unwrap();
        let signed = tx.txid(BEACON_CHAIN_ID);
        let remapped = Snap(HashMap::from([(7, [0xEE; 32])]));
        let mut received = tx.clone();
        expand_hints(&mut received, &remapped).unwrap();
        assert_ne!(received.txid(BEACON_CHAIN_ID), signed);
    }

    // SAM-T-3 (snapshot half): a hint to a slot the snapshot does not map is refused.
    #[test]
    fn hint_to_an_unmapped_slot_is_refused() {
        let mut tx = spend(&[[0xA7; 32]]);
        tx.extensions.push(ShortAddrHints::new(vec![h(0, 9)]).unwrap().to_extension());
        assert_eq!(expand_hints(&mut tx, &snap()), Err(SamHintError::SlotNotHintable(9)));
    }

    #[test]
    fn sender_cannot_hint_an_output_that_does_not_pay_the_slot() {
        let mut tx = spend(&[[0x55; 32]]);
        assert_eq!(
            attach_short_addr_hints(&mut tx, vec![h(0, 7)], &snap()),
            Err(SamHintError::RecipientMismatch { out_idx: 0, slot_id: 7 })
        );
        assert!(tx.extensions.is_empty());
    }

    // SAM-T-5 (unit half): SAR-9.
    #[test]
    fn coinbase_refuses_hints() {
        let mut cb = Transaction::new(1, 0);
        cb.add_output(TxOutput { value: 50, recipient: [0xA7; 32] });
        assert_eq!(
            attach_short_addr_hints(&mut cb, vec![h(0, 7)], &snap()),
            Err(SamHintError::OnCoinbase)
        );
        let rec = ShortAddrHints::new(vec![h(0, 7)]).unwrap().to_extension();
        cb.extensions.push(rec.clone());
        assert_eq!(expand_hints(&mut cb, &snap()), Err(SamHintError::OnCoinbase));
    }

    #[test]
    fn compact_size_matches_the_plan_examples() {
        let w = vec![WitnessEntry { witness_data: vec![0; 65] }];
        let one = ShortAddrHints::new(vec![h(0, 7)]).unwrap();
        // §1 table: 183 -> 163, 143 -> 123, 903 -> 351.
        assert_eq!(compact_flat_tx_size_bytes(2, 1, &w, &[], None), 183);
        assert_eq!(compact_flat_tx_size_bytes(2, 1, &w, &[one.to_extension()], Some(&one)), 163);
        assert_eq!(compact_flat_tx_size_bytes(1, 1, &w, &[], None), 143);
        assert_eq!(compact_flat_tx_size_bytes(1, 1, &w, &[one.to_extension()], Some(&one)), 123);
        let all = ShortAddrHints::new((0..20).map(|i| h(i, 2)).collect()).unwrap();
        assert_eq!(compact_flat_tx_size_bytes(20, 1, &w, &[], None), 903);
        assert_eq!(compact_flat_tx_size_bytes(20, 1, &w, &[all.to_extension()], Some(&all)), 351);
    }
}

#[cfg(test)]
mod hint_horizon_tests {
    use super::*;

    #[test]
    fn beacon_and_shard_geometry() {
        // Beacon: epochs of 8.
        assert_eq!(hint_epoch_of_height(9, 8, HintChainGeometry::Beacon), 1);
        assert_eq!(hint_epoch_start_height(3, 8, HintChainGeometry::Beacon), 24);
        assert_eq!(hint_horizon_height(1, true, 8, HintChainGeometry::Beacon), 16);
        assert_eq!(hint_horizon_height(1, false, 8, HintChainGeometry::Beacon), 24);
        // Shard: anchor 4, calibration 16, epochs of 8 beacon blocks: epoch 1 starts at beacon 8 = shard (8-4)*16 = 64.
        let g = HintChainGeometry::Shard { beacon_anchor_height: 4, shard_calibration: 16 };
        assert_eq!(hint_epoch_start_height(1, 8, g), 64);
        assert_eq!(hint_epoch_of_height(63, 8, g), 0);
        assert_eq!(hint_epoch_of_height(64, 8, g), 1);
        // The start of an epoch before the anchor is height 0.
        assert_eq!(hint_epoch_start_height(0, 8, g), 0);
    }

    #[test]
    fn the_wallet_keeps_the_hint_only_with_a_safe_window() {
        // Plenty of room: the normal window.
        assert_eq!(plan_hint_expiry(100, 144, 100_000), HintExpiry::Expire(244));
        // With the 144-block window and the 144-block minimum the window is never cut short: a hint is kept with
        // the full window or not at all.
        assert_eq!(plan_hint_expiry(100, 144, 250), HintExpiry::Expire(244));
        assert_eq!(plan_hint_expiry(100, 144, 244), HintExpiry::Expire(244));
        // A longer requested window is cut at the horizon.
        assert_eq!(plan_hint_expiry(100, 1000, 500), HintExpiry::Expire(500));
        // Fewer than MIN_HINT_WINDOW_BLOCKS left: pay without the hint.
        assert_eq!(plan_hint_expiry(100, 144, 243), HintExpiry::Unhinted);
        assert_eq!(plan_hint_expiry(100, 144, 100), HintExpiry::Unhinted);
        assert_eq!(plan_hint_expiry(100, 144, 50), HintExpiry::Unhinted);
    }
}
