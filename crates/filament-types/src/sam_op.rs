//! Short-address slot operations (consensus extension `0x0021`; task SAM-10, rules SAR-5/8/10/12).
//!
//! A slot operation is an ordinary non-coinbase **beacon** transaction carrying exactly one `SamOp`
//! record (owner decision D-3). Its inputs pay for it with their own witnesses; an operation on an
//! existing slot also needs one input that spends an output paying the slot's owner (SAR-8), checked
//! by the registry, which knows the owner. Coins held by the registry move only through
//! [`SamOp::registry_flow`]: a `Rent` deposit leaves the transaction's value, a `Release` refund
//! enters it (SAR-10). Everything here is shape (SAR-5/12); the registry state rules live with the
//! node's registry, not in this crate.
//!
//! Slice S2 has no tax: `self_assessed_value` is recorded, and a `Release` refunds the whole deposit.
//! `Buy` and `TopUp` (op codes 2 and 3) are reserved for slice S3 and refused until then.

use crate::transaction::short_addr::{FIRST_ASSIGNABLE_SAM_SLOT, MAX_SAM_SLOTS};
use crate::transaction::{
    meta_hash_of_encoded, ExtensionHeader, ExtensionRecord, SamProviderMeta, EMPTY_SAM_SLOT_META_HASH,
    SAM_PROVIDER_META_MAX_LEN,
};

/// Consensus extension type: one short-address slot operation. Beacon chain, non-coinbase only.
pub const CONSENSUS_EXT_SAM_OP: u16 = 0x0021;
pub const SAM_OP_VERSION: u16 = 1;

pub const SAM_OP_RENT: u8 = 1;
pub const SAM_OP_REASSESS: u8 = 4;
pub const SAM_OP_RELEASE: u8 = 5;
/// Owner-only: publish or clear OQ-16 P-2 provider metadata (`SetMeta`).
pub const SAM_OP_SET_META: u8 = 6;

/// `op ‖ slot_id`.
const OP_PREFIX_LEN: usize = 3;
/// `address ‖ owner ‖ self_assessed_value ‖ deposit`.
pub const SAM_RENT_PAYLOAD_LEN: usize = OP_PREFIX_LEN + 32 + 32 + 8 + 8;
/// `self_assessed_value`, without and with a new `address`.
pub const SAM_REASSESS_PAYLOAD_LEN: usize = OP_PREFIX_LEN + 8;
pub const SAM_REASSESS_WITH_ADDRESS_PAYLOAD_LEN: usize = SAM_REASSESS_PAYLOAD_LEN + 32;
/// `refund`.
pub const SAM_RELEASE_PAYLOAD_LEN: usize = OP_PREFIX_LEN + 8;
/// `meta_len: u16` (+ optional meta bytes).
pub const SAM_SET_META_HEADER_LEN: usize = OP_PREFIX_LEN + 2;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SamOp {
    /// Take a free slot. `deposit` leaves the transaction's value and is held by the registry.
    Rent { slot_id: u16, address: [u8; 32], owner: [u8; 32], self_assessed_value: u64, deposit: u64 },
    /// Owner only: restate the value and optionally point the slot at a new address.
    Reassess { slot_id: u16, self_assessed_value: u64, address: Option<[u8; 32]> },
    /// Owner only: free the slot. `refund` must equal the slot's deposit (no tax in slice S2) and
    /// enters the transaction's value.
    Release { slot_id: u16, refund: u64 },
    /// Owner only: set or clear the slot's P-2 metadata preimage (`None` / empty ⇒ clear).
    SetMeta { slot_id: u16, meta: Option<Vec<u8>> },
}

/// Why a `SamOp` record is refused on its own (SAR-5, SAR-12).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SamOpError {
    WrongVersion(u16),
    PayloadLengthMismatch { header: u32, actual: usize },
    UnknownOp(u8),
    /// Op code 2 (`Buy`) or 3 (`TopUp`): slice S3.
    NotYetActive(u8),
    BadLength { op: u8, len: usize },
    /// Protocol slot (0, 1) or an id at or above `MAX_SAM_SLOTS` (SAR-12).
    ReservedSlot(u16),
    InvalidKey { what: &'static str },
    /// `SetMeta` body failed `SamProviderMeta` checks or exceeded the size cap.
    BadMeta(String),
    MoreThanOneRecord,
    OnCoinbase,
    NotOnBeacon { chain_id: u16 },
}

impl std::fmt::Display for SamOpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::WrongVersion(v) => write!(f, "slot operation version {v} (expected {SAM_OP_VERSION})"),
            Self::PayloadLengthMismatch { header, actual } => {
                write!(f, "slot operation header says {header} payload bytes, record has {actual}")
            }
            Self::UnknownOp(op) => write!(f, "unknown slot operation code {op}"),
            Self::NotYetActive(op) => write!(f, "slot operation code {op} is not active yet"),
            Self::BadLength { op, len } => write!(f, "slot operation {op} with a {len}-byte payload"),
            Self::ReservedSlot(s) => write!(
                f,
                "short-address slot {s} cannot be operated on (assignable slots are \
                 {FIRST_ASSIGNABLE_SAM_SLOT}..{MAX_SAM_SLOTS})"
            ),
            Self::InvalidKey { what } => write!(f, "slot operation {what} is not a valid x-only public key"),
            Self::BadMeta(m) => write!(f, "slot SetMeta: {m}"),
            Self::MoreThanOneRecord => write!(f, "more than one slot operation in a transaction"),
            Self::OnCoinbase => write!(f, "a coinbase cannot carry a slot operation"),
            Self::NotOnBeacon { chain_id } => {
                write!(f, "slot operations are beacon-only, found on chain {chain_id}")
            }
        }
    }
}

impl std::error::Error for SamOpError {}

fn check_slot(slot_id: u16) -> Result<(), SamOpError> {
    if (FIRST_ASSIGNABLE_SAM_SLOT..MAX_SAM_SLOTS).contains(&slot_id) {
        Ok(())
    } else {
        Err(SamOpError::ReservedSlot(slot_id))
    }
}

fn check_key(key: &[u8; 32], what: &'static str) -> Result<(), SamOpError> {
    secp256k1::XOnlyPublicKey::from_slice(key).map(|_| ()).map_err(|_| SamOpError::InvalidKey { what })
}

fn u64_at(p: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(p[at..at + 8].try_into().unwrap())
}

fn key_at(p: &[u8], at: usize) -> [u8; 32] {
    p[at..at + 32].try_into().unwrap()
}

impl SamOp {
    pub fn slot_id(&self) -> u16 {
        match self {
            Self::Rent { slot_id, .. }
            | Self::Reassess { slot_id, .. }
            | Self::Release { slot_id, .. }
            | Self::SetMeta { slot_id, .. } => *slot_id,
        }
    }

    pub fn op_code(&self) -> u8 {
        match self {
            Self::Rent { .. } => SAM_OP_RENT,
            Self::Reassess { .. } => SAM_OP_REASSESS,
            Self::Release { .. } => SAM_OP_RELEASE,
            Self::SetMeta { .. } => SAM_OP_SET_META,
        }
    }

    /// `(into_registry, out_of_registry)`: the coins this operation moves from the transaction to the
    /// registry and back (SAR-10). Value conservation of a transaction with an operation is
    /// `inputs + out_of_registry = outputs + into_registry + fee`, and the fee is only what is left.
    pub fn registry_flow(&self) -> (u64, u64) {
        match self {
            Self::Rent { deposit, .. } => (*deposit, 0),
            Self::Reassess { .. } | Self::SetMeta { .. } => (0, 0),
            Self::Release { refund, .. } => (0, *refund),
        }
    }

    /// Whether the operation acts on an existing slot and so needs an owner input (SAR-8).
    pub fn needs_owner(&self) -> bool {
        !matches!(self, Self::Rent { .. })
    }

    /// Commitment hash for a `SetMeta` body (`EMPTY` when clearing).
    pub fn set_meta_hash(meta: &Option<Vec<u8>>) -> [u8; 32] {
        match meta {
            None => EMPTY_SAM_SLOT_META_HASH,
            Some(b) if b.is_empty() => EMPTY_SAM_SLOT_META_HASH,
            Some(b) => meta_hash_of_encoded(b),
        }
    }

    /// SAR-5/12 on the decoded value: an assignable slot, valid keys / meta.
    pub fn check_shape(&self) -> Result<(), SamOpError> {
        check_slot(self.slot_id())?;
        match self {
            Self::Rent { address, owner, .. } => {
                check_key(address, "address")?;
                check_key(owner, "owner")
            }
            Self::Reassess { address: Some(a), .. } => check_key(a, "address"),
            Self::Reassess { address: None, .. } | Self::Release { .. } => Ok(()),
            Self::SetMeta { meta: None, .. } => Ok(()),
            Self::SetMeta { meta: Some(bytes), .. } => {
                if bytes.is_empty() {
                    return Ok(());
                }
                if bytes.len() > SAM_PROVIDER_META_MAX_LEN {
                    return Err(SamOpError::BadMeta(format!(
                        "meta is {} bytes (max {SAM_PROVIDER_META_MAX_LEN})",
                        bytes.len()
                    )));
                }
                SamProviderMeta::decode(bytes).map(|_| ()).map_err(|e| SamOpError::BadMeta(e.to_string()))
            }
        }
    }

    pub fn payload_bytes(&self) -> Vec<u8> {
        let mut p = Vec::with_capacity(SAM_RENT_PAYLOAD_LEN);
        p.push(self.op_code());
        p.extend_from_slice(&self.slot_id().to_le_bytes());
        match self {
            Self::Rent { address, owner, self_assessed_value, deposit, .. } => {
                p.extend_from_slice(address);
                p.extend_from_slice(owner);
                p.extend_from_slice(&self_assessed_value.to_le_bytes());
                p.extend_from_slice(&deposit.to_le_bytes());
            }
            Self::Reassess { self_assessed_value, address, .. } => {
                p.extend_from_slice(&self_assessed_value.to_le_bytes());
                if let Some(a) = address {
                    p.extend_from_slice(a);
                }
            }
            Self::Release { refund, .. } => p.extend_from_slice(&refund.to_le_bytes()),
            Self::SetMeta { meta, .. } => {
                let bytes = meta.as_deref().unwrap_or(&[]);
                p.extend_from_slice(&(bytes.len() as u16).to_le_bytes());
                p.extend_from_slice(bytes);
            }
        }
        p
    }

    pub fn to_extension(&self) -> ExtensionRecord {
        let payload = self.payload_bytes();
        ExtensionRecord {
            header: ExtensionHeader {
                extension_type: CONSENSUS_EXT_SAM_OP,
                version: SAM_OP_VERSION,
                payload_length: payload.len() as u32,
            },
            payload,
        }
    }

    /// SAR-5/12: strict parse of one record. Every op has exact payload lengths, so the record has
    /// one encoding.
    pub fn parse(ext: &ExtensionRecord) -> Result<Self, SamOpError> {
        debug_assert_eq!(ext.header.extension_type, CONSENSUS_EXT_SAM_OP);
        if ext.header.version != SAM_OP_VERSION {
            return Err(SamOpError::WrongVersion(ext.header.version));
        }
        let p = &ext.payload;
        if ext.header.payload_length as usize != p.len() {
            return Err(SamOpError::PayloadLengthMismatch { header: ext.header.payload_length, actual: p.len() });
        }
        if p.len() < OP_PREFIX_LEN {
            return Err(SamOpError::BadLength { op: p.first().copied().unwrap_or(0), len: p.len() });
        }
        let op = p[0];
        let slot_id = u16::from_le_bytes([p[1], p[2]]);
        let bad_len = || SamOpError::BadLength { op, len: p.len() };
        let parsed = match op {
            SAM_OP_RENT => {
                if p.len() != SAM_RENT_PAYLOAD_LEN {
                    return Err(bad_len());
                }
                Self::Rent {
                    slot_id,
                    address: key_at(p, 3),
                    owner: key_at(p, 35),
                    self_assessed_value: u64_at(p, 67),
                    deposit: u64_at(p, 75),
                }
            }
            SAM_OP_REASSESS => {
                let address = match p.len() {
                    SAM_REASSESS_PAYLOAD_LEN => None,
                    SAM_REASSESS_WITH_ADDRESS_PAYLOAD_LEN => Some(key_at(p, 11)),
                    _ => return Err(bad_len()),
                };
                Self::Reassess { slot_id, self_assessed_value: u64_at(p, 3), address }
            }
            SAM_OP_RELEASE => {
                if p.len() != SAM_RELEASE_PAYLOAD_LEN {
                    return Err(bad_len());
                }
                Self::Release { slot_id, refund: u64_at(p, 3) }
            }
            SAM_OP_SET_META => {
                if p.len() < SAM_SET_META_HEADER_LEN {
                    return Err(bad_len());
                }
                let meta_len = u16::from_le_bytes([p[3], p[4]]) as usize;
                if p.len() != SAM_SET_META_HEADER_LEN + meta_len {
                    return Err(bad_len());
                }
                let meta = if meta_len == 0 {
                    None
                } else {
                    Some(p[SAM_SET_META_HEADER_LEN..].to_vec())
                };
                Self::SetMeta { slot_id, meta }
            }
            2 | 3 => return Err(SamOpError::NotYetActive(op)),
            _ => return Err(SamOpError::UnknownOp(op)),
        };
        parsed.check_shape()?;
        Ok(parsed)
    }
}

/// The operation of one transaction's extension slice, if any (SAR-5: at most one). `chain_id` and
/// `is_coinbase` apply the beacon-only, non-coinbase part of SAR-5/9.
pub fn find_sam_op(
    extensions: &[ExtensionRecord],
    chain_id: u16,
    is_coinbase: bool,
) -> Result<Option<SamOp>, SamOpError> {
    let mut found = None;
    for ext in extensions.iter().filter(|e| e.header.extension_type == CONSENSUS_EXT_SAM_OP) {
        if is_coinbase {
            return Err(SamOpError::OnCoinbase);
        }
        if chain_id != 0 {
            return Err(SamOpError::NotOnBeacon { chain_id });
        }
        if found.is_some() {
            return Err(SamOpError::MoreThanOneRecord);
        }
        found = Some(SamOp::parse(ext)?);
    }
    Ok(found)
}

/// TX-7 / TX-12 for a transaction that may carry an operation: the fee, or `None` when the outputs
/// and the deposit exceed the inputs and the refund (or a sum overflows).
pub fn fee_with_registry_flow(input_total: u64, output_total: u64, op: Option<&SamOp>) -> Option<u64> {
    let (into, out_of) = op.map(SamOp::registry_flow).unwrap_or((0, 0));
    input_total.checked_add(out_of)?.checked_sub(output_total.checked_add(into)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(seed: u8) -> [u8; 32] {
        let secp = secp256k1::Secp256k1::new();
        let sk = secp256k1::SecretKey::from_slice(&[seed; 32]).unwrap();
        sk.x_only_public_key(&secp).0.serialize()
    }

    fn rent(slot_id: u16) -> SamOp {
        SamOp::Rent { slot_id, address: key(1), owner: key(2), self_assessed_value: 1_000, deposit: 500 }
    }

    #[test]
    fn every_op_round_trips_with_its_exact_length() {
        let meta = SamProviderMeta {
            endpoint: "https://slot.example/sam".into(),
            terms_hash: [9u8; 32],
            schemes: vec![1, 2],
            label: "demo".into(),
        }
        .encode()
        .unwrap();
        let ops = [
            (rent(2), SAM_RENT_PAYLOAD_LEN),
            (SamOp::Reassess { slot_id: 9, self_assessed_value: 7, address: None }, SAM_REASSESS_PAYLOAD_LEN),
            (
                SamOp::Reassess { slot_id: 9, self_assessed_value: 7, address: Some(key(3)) },
                SAM_REASSESS_WITH_ADDRESS_PAYLOAD_LEN,
            ),
            (SamOp::Release { slot_id: 32_767, refund: 500 }, SAM_RELEASE_PAYLOAD_LEN),
            (SamOp::SetMeta { slot_id: 4, meta: None }, SAM_SET_META_HEADER_LEN),
            (
                SamOp::SetMeta { slot_id: 4, meta: Some(meta.clone()) },
                SAM_SET_META_HEADER_LEN + meta.len(),
            ),
        ];
        for (op, len) in ops {
            let ext = op.to_extension();
            assert_eq!(ext.payload.len(), len);
            assert_eq!(SamOp::parse(&ext).unwrap(), op);
        }
    }

    #[test]
    fn set_meta_shape_and_hash() {
        assert_eq!(SamOp::set_meta_hash(&None), EMPTY_SAM_SLOT_META_HASH);
        assert_eq!(SamOp::set_meta_hash(&Some(vec![])), EMPTY_SAM_SLOT_META_HASH);

        let good = SamProviderMeta {
            endpoint: "https://ok.example".into(),
            terms_hash: [1u8; 32],
            schemes: vec![1],
            label: String::new(),
        }
        .encode()
        .unwrap();
        let hash = meta_hash_of_encoded(&good);
        assert_eq!(SamOp::set_meta_hash(&Some(good.clone())), hash);
        assert!(SamOp::SetMeta { slot_id: 2, meta: Some(good) }.check_shape().is_ok());

        let bad = SamOp::SetMeta { slot_id: 2, meta: Some(vec![0xff; 8]) };
        assert!(matches!(SamOp::parse(&bad.to_extension()), Err(SamOpError::BadMeta(_))));
        let too_big = SamOp::SetMeta {
            slot_id: 2,
            meta: Some(vec![0; SAM_PROVIDER_META_MAX_LEN + 1]),
        };
        assert!(matches!(too_big.check_shape(), Err(SamOpError::BadMeta(_))));
    }

    #[test]
    fn shape_refusals() {
        let mut ext = rent(2).to_extension();
        ext.header.version = 2;
        assert_eq!(SamOp::parse(&ext), Err(SamOpError::WrongVersion(2)));

        let mut ext = rent(2).to_extension();
        ext.payload.push(0);
        assert!(matches!(SamOp::parse(&ext), Err(SamOpError::PayloadLengthMismatch { .. })));
        ext.header.payload_length += 1;
        assert!(matches!(SamOp::parse(&ext), Err(SamOpError::BadLength { op: SAM_OP_RENT, .. })));

        for op in [2u8, 3] {
            let mut ext = SamOp::Release { slot_id: 5, refund: 0 }.to_extension();
            ext.payload[0] = op;
            assert_eq!(SamOp::parse(&ext), Err(SamOpError::NotYetActive(op)));
        }
        let mut ext = SamOp::Release { slot_id: 5, refund: 0 }.to_extension();
        ext.payload[0] = 9;
        assert_eq!(SamOp::parse(&ext), Err(SamOpError::UnknownOp(9)));

        for slot in [0u16, 1, MAX_SAM_SLOTS, u16::MAX] {
            assert_eq!(SamOp::parse(&rent(slot).to_extension()), Err(SamOpError::ReservedSlot(slot)));
        }

        let bad = SamOp::Rent { slot_id: 2, address: [0; 32], owner: key(2), self_assessed_value: 0, deposit: 0 };
        assert_eq!(SamOp::parse(&bad.to_extension()), Err(SamOpError::InvalidKey { what: "address" }));
        let bad = SamOp::Reassess { slot_id: 2, self_assessed_value: 0, address: Some([0; 32]) };
        assert_eq!(SamOp::parse(&bad.to_extension()), Err(SamOpError::InvalidKey { what: "address" }));
    }

    #[test]
    fn find_applies_beacon_only_non_coinbase_and_one_record() {
        let one = [rent(2).to_extension()];
        assert_eq!(find_sam_op(&one, 0, false).unwrap(), Some(rent(2)));
        assert_eq!(find_sam_op(&one, 0, true), Err(SamOpError::OnCoinbase));
        assert_eq!(find_sam_op(&one, 3, false), Err(SamOpError::NotOnBeacon { chain_id: 3 }));
        let two = [rent(2).to_extension(), rent(3).to_extension()];
        assert_eq!(find_sam_op(&two, 0, false), Err(SamOpError::MoreThanOneRecord));
        assert_eq!(find_sam_op(&[], 0, false).unwrap(), None);
    }

    #[test]
    fn fee_counts_the_deposit_out_and_the_refund_in() {
        assert_eq!(fee_with_registry_flow(1_000, 400, Some(&rent(2))), Some(100));
        assert_eq!(fee_with_registry_flow(1_000, 600, Some(&rent(2))), None, "deposit not covered");
        let release = SamOp::Release { slot_id: 2, refund: 500 };
        assert_eq!(fee_with_registry_flow(100, 590, Some(&release)), Some(10), "refund pays outputs");
        assert_eq!(fee_with_registry_flow(100, 601, Some(&release)), None);
        assert_eq!(fee_with_registry_flow(100, 90, None), Some(10));
        assert_eq!(fee_with_registry_flow(u64::MAX, 0, Some(&SamOp::Release { slot_id: 2, refund: 1 })), None);
    }
}
