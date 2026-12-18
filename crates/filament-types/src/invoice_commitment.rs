//! Invoice commitment application extension (`0x1002`) for multi-shard invoice binding.
//!
//! Consensus does not interpret the payload; APPLICATION types pass through validation and
//! are included in txid (unlike the validity-window extension).

use crate::common::blocks::shard_block::ShardBlockBody;
use crate::transaction::{ExtensionHeader, ExtensionRecord, Transaction};

/// Application extension: 32-byte BLAKE3 invoice commitment on a payment tx.
pub const APPLICATION_EXT_INVOICE_COMMITMENT: u16 = 0x1002;

pub const INVOICE_COMMITMENT_VERSION: u16 = 1;

/// Fixed payload length (BLAKE3 digest).
pub const INVOICE_COMMITMENT_PAYLOAD_LEN: usize = 32;

/// Domain tag for the commitment preimage (UTF-8, no NUL).
pub const INVOICE_COMMITMENT_DOMAIN: &[u8] = b"shisha/invoice/v1";

/// Inputs to the commitment preimage (mission 6 / invoice v2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvoiceCommitmentInput {
    pub invoice_id: [u8; 16],
    pub merchant: [u8; 32],
    pub total_atoms: u64,
    /// Allowed shards; builder sorts and dedups before hashing.
    pub allowed_shards: Vec<u16>,
}

/// Sort + dedup shard ids; returns `None` if empty or more than 255 after dedup.
pub fn normalize_shards(shards: &[u16]) -> Option<Vec<u16>> {
    let mut v: Vec<u16> = shards.to_vec();
    v.sort_unstable();
    v.dedup();
    if v.is_empty() || v.len() > 255 {
        return None;
    }
    Some(v)
}

/// Canonical preimage bytes (domain ‖ fields), or `None` if shard list is invalid.
pub fn commitment_preimage(input: &InvoiceCommitmentInput) -> Option<Vec<u8>> {
    let shards = normalize_shards(&input.allowed_shards)?;
    let mut buf = Vec::with_capacity(
        INVOICE_COMMITMENT_DOMAIN.len() + 16 + 32 + 8 + 1 + shards.len() * 2,
    );
    buf.extend_from_slice(INVOICE_COMMITMENT_DOMAIN);
    buf.extend_from_slice(&input.invoice_id);
    buf.extend_from_slice(&input.merchant);
    buf.extend_from_slice(&input.total_atoms.to_le_bytes());
    buf.push(shards.len() as u8);
    for s in &shards {
        buf.extend_from_slice(&s.to_le_bytes());
    }
    Some(buf)
}

/// 32-byte commitment digest, or `None` if the input is invalid.
pub fn invoice_commitment_hash(input: &InvoiceCommitmentInput) -> Option<[u8; 32]> {
    let pre = commitment_preimage(input)?;
    Some(*blake3::hash(&pre).as_bytes())
}

/// Build the extension record, or `None` when the input is invalid.
pub fn build_invoice_commitment_extension(input: &InvoiceCommitmentInput) -> Option<ExtensionRecord> {
    let digest = invoice_commitment_hash(input)?;
    Some(ExtensionRecord {
        header: ExtensionHeader {
            extension_type: APPLICATION_EXT_INVOICE_COMMITMENT,
            version: INVOICE_COMMITMENT_VERSION,
            payload_length: INVOICE_COMMITMENT_PAYLOAD_LEN as u32,
        },
        payload: digest.to_vec(),
    })
}

/// Parse the 32-byte commitment from a transaction's extensions (first matching record).
pub fn parse_invoice_commitment(tx: &Transaction) -> Option<[u8; 32]> {
    for ext in &tx.extensions {
        if ext.header.extension_type != APPLICATION_EXT_INVOICE_COMMITMENT {
            continue;
        }
        if ext.header.version != INVOICE_COMMITMENT_VERSION {
            continue;
        }
        if ext.payload.len() != INVOICE_COMMITMENT_PAYLOAD_LEN {
            continue;
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(&ext.payload);
        return Some(out);
    }
    None
}

/// Find the commitment on a flat body at `tx_idx`.
pub fn find_invoice_commitment_for_tx(body: &ShardBlockBody, tx_idx: usize) -> Option<[u8; 32]> {
    let desc = body.descriptors.get(tx_idx)?;
    let start = desc.extension_start as usize;
    let end = start + desc.extension_len as usize;
    for ext in body.extensions.get(start..end)? {
        if ext.header.extension_type != APPLICATION_EXT_INVOICE_COMMITMENT {
            continue;
        }
        if ext.header.version != INVOICE_COMMITMENT_VERSION {
            continue;
        }
        if ext.payload.len() != INVOICE_COMMITMENT_PAYLOAD_LEN {
            continue;
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(&ext.payload);
        return Some(out);
    }
    None
}

/// True when `digest` equals the commitment for `input`.
pub fn verify_invoice_commitment(input: &InvoiceCommitmentInput, digest: &[u8; 32]) -> bool {
    match invoice_commitment_hash(input) {
        Some(h) => &h == digest,
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transaction::{TxInput, TxOutput, Transaction};

    fn sample_input() -> InvoiceCommitmentInput {
        InvoiceCommitmentInput {
            invoice_id: [0x11; 16],
            merchant: [0x22; 32],
            total_atoms: 1_000_000,
            allowed_shards: vec![3, 1, 1, 0], // unsorted + dup
        }
    }

    fn payment_tx(exts: Vec<ExtensionRecord>) -> Transaction {
        Transaction {
            version: 1,
            locktime: 0,
            expiration_height: 0,
            inputs: vec![TxInput {
                prev_height: 1,
                prev_output_idx: 0,
            }],
            outputs: vec![TxOutput {
                value: 100,
                recipient: [0xAA; 32],
            }],
            witnesses: vec![],
            extensions: exts,
        }
    }

    #[test]
    fn normalize_sorts_and_dedups() {
        assert_eq!(normalize_shards(&[3, 1, 1, 0]).as_deref(), Some(&[0, 1, 3][..]));
        assert!(normalize_shards(&[]).is_none());
    }

    #[test]
    fn hash_is_stable_under_shard_reorder() {
        let a = InvoiceCommitmentInput {
            allowed_shards: vec![0, 1, 3],
            ..sample_input()
        };
        let b = InvoiceCommitmentInput {
            allowed_shards: vec![3, 0, 1],
            ..sample_input()
        };
        assert_eq!(invoice_commitment_hash(&a), invoice_commitment_hash(&b));
    }

    #[test]
    fn build_parse_roundtrip() {
        let input = sample_input();
        let ext = build_invoice_commitment_extension(&input).unwrap();
        assert_eq!(ext.header.extension_type, APPLICATION_EXT_INVOICE_COMMITMENT);
        assert_eq!(ext.payload.len(), 32);
        let tx = payment_tx(vec![ext]);
        let dig = parse_invoice_commitment(&tx).unwrap();
        assert!(verify_invoice_commitment(&input, &dig));
    }

    #[test]
    fn commitment_changes_txid() {
        let input = sample_input();
        let plain = payment_tx(vec![]);
        let with = payment_tx(vec![build_invoice_commitment_extension(&input).unwrap()]);
        assert_ne!(plain.txid(0), with.txid(0));
    }

    #[test]
    fn wrong_merchant_fails_verify() {
        let input = sample_input();
        let dig = invoice_commitment_hash(&input).unwrap();
        let mut other = input.clone();
        other.merchant[0] ^= 1;
        assert!(!verify_invoice_commitment(&other, &dig));
    }
}
