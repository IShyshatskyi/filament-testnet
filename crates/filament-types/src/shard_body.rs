//! Shard block body: transaction leaves, the position-binding merkle root and output inclusion
//! proofs (clean-room port; checked against the node by the shared vectors).
//!
//! A body is five flat vectors plus one descriptor per transaction that says which slice of each
//! vector the transaction owns. The header commits to `tx_merkle_root`, a merkle tree over one leaf
//! per transaction. A light client proves that an output is in a block by receiving the owning
//! transaction's slices, recomputing its leaf, and walking a path to that root.

use crate::short_addr::{compact_flat_tx_size_bytes, find_short_addr_hints};
use crate::transaction_impl::{ExtensionRecord, FlatInput, FlatOutput, Transaction, WitnessEntry};
use crate::txid::{CONSENSUS_EXT_VALIDITY_WINDOW, VALIDITY_EXTENSION_PAYLOAD_LEN};
use serde::{Deserialize, Serialize};

/// Consensus extension type of the shard coinbase "rule amount" marker.
pub const CONSENSUS_EXT_RULE_AMOUNT: u16 = 0x0003;

/// True when one transaction's extension slice contains the rule-amount marker.
pub fn has_rule_amount_marker(extensions: &[ExtensionRecord]) -> bool {
    extensions.iter().any(|e| e.header.extension_type == CONSENSUS_EXT_RULE_AMOUNT)
}

/// Which slice of each flat vector one transaction owns.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransactionDescriptor {
    pub out_start: u32,
    pub out_len: u32,
    pub in_start: u32,
    pub in_len: u32,
    pub witness_start: u32,
    pub witness_len: u16,
    pub extension_start: u32,
    pub extension_len: u16,
}

impl TransactionDescriptor {
    pub const SIZE: usize = 28;

    pub fn to_bytes(self) -> [u8; 28] {
        let mut out = [0u8; 28];
        out[0..4].copy_from_slice(&self.out_start.to_le_bytes());
        out[4..8].copy_from_slice(&self.out_len.to_le_bytes());
        out[8..12].copy_from_slice(&self.in_start.to_le_bytes());
        out[12..16].copy_from_slice(&self.in_len.to_le_bytes());
        out[16..20].copy_from_slice(&self.witness_start.to_le_bytes());
        out[20..22].copy_from_slice(&self.witness_len.to_le_bytes());
        out[22..26].copy_from_slice(&self.extension_start.to_le_bytes());
        out[26..28].copy_from_slice(&self.extension_len.to_le_bytes());
        out
    }
}

/// Leaf of one transaction. A coinbase with no inputs that carries the rule-amount marker is hashed
/// with output 0's value and recipient as zero: the reward rule fixes the amount and the beacon
/// coinbase record fixes the recipient, so neither is part of the commitment.
pub fn tx_leaf_hash_from_parts(
    d: &TransactionDescriptor,
    inputs: &[FlatInput],
    outputs: &[FlatOutput],
    witnesses: &[WitnessEntry],
    extensions: &[ExtensionRecord],
) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    for inp in inputs {
        h.update(&inp.to_bytes());
    }
    let value_excluded = inputs.is_empty() && has_rule_amount_marker(extensions);
    for (i, out) in outputs.iter().enumerate() {
        if value_excluded && i == 0 {
            h.update(&FlatOutput { value: 0, recipient: [0u8; 32] }.to_bytes());
        } else {
            h.update(&out.to_bytes());
        }
    }
    for w in witnesses {
        h.update(&(w.witness_data.len() as u32).to_le_bytes());
        h.update(&w.witness_data);
    }
    for e in extensions {
        h.update(&e.header.extension_type.to_le_bytes());
        h.update(&e.header.version.to_le_bytes());
        h.update(&(e.payload.len() as u32).to_le_bytes());
        h.update(&e.payload);
    }
    h.update(&d.to_bytes());
    h.finalize().into()
}

/// Tree node of the leaf at position `idx`: `BLAKE3(idx_le32 ‖ leaf)`.
pub fn tx_merkle_node(idx: u32, tx_leaf_hash: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(&idx.to_le_bytes());
    h.update(tx_leaf_hash);
    h.finalize().into()
}

fn parent(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(left);
    h.update(right);
    h.finalize().into()
}

/// Check a merkle path from the leaf at `idx` to `root`.
pub fn verify_tx_merkle_path(idx: u32, tx_leaf_hash: &[u8; 32], path: &[[u8; 32]], root: &[u8; 32]) -> bool {
    let mut cur = tx_merkle_node(idx, tx_leaf_hash);
    let mut pos = idx;
    for sib in path {
        cur = if pos & 1 == 0 { parent(&cur, sib) } else { parent(sib, &cur) };
        pos >>= 1;
    }
    &cur == root
}

/// The five flat vectors and the descriptors of a shard block.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShardBlockBody {
    pub outputs: Vec<FlatOutput>,
    pub inputs: Vec<FlatInput>,
    pub witnesses: Vec<WitnessEntry>,
    pub extensions: Vec<ExtensionRecord>,
    pub descriptors: Vec<TransactionDescriptor>,
}

impl ShardBlockBody {
    /// Bytes one transaction adds to a compact block body; the minimum fee counts these. The validity
    /// window is a record of its own, and every input has a witness entry (empty when it is missing).
    pub fn tx_wire_size(tx: &Transaction) -> usize {
        let mut witnesses = tx.witnesses.clone();
        witnesses.resize_with(tx.inputs.len(), || WitnessEntry { witness_data: Vec::new() });
        let carried: Vec<_> =
            tx.extensions.iter().filter(|e| e.header.extension_type != CONSENSUS_EXT_VALIDITY_WINDOW).cloned().collect();
        let hints = find_short_addr_hints(&carried, tx.outputs.len()).ok().flatten();
        let window = tx.version != 1 || tx.locktime != 0 || tx.expiration_height != 0;
        let window_bytes = if window { ExtensionRecord::HEADER_SIZE + VALIDITY_EXTENSION_PAYLOAD_LEN } else { 0 };
        let rest = compact_flat_tx_size_bytes(
            tx.outputs.len() as u32, tx.inputs.len() as u32, &witnesses, &carried, hints.as_ref(),
        );
        rest as usize + window_bytes
    }

    /// Leaf of transaction `idx`. A slice that lies outside its vector hashes as if absent.
    pub fn tx_leaf_hash(&self, idx: usize) -> Option<[u8; 32]> {
        let d = self.descriptors.get(idx)?;
        let slice = |start: u32, len: usize| (start as usize, (start as usize).checked_add(len));
        let range = |(a, b): (usize, Option<usize>)| b.map(|b| a..b);
        let ins = range(slice(d.in_start, d.in_len as usize)).and_then(|r| self.inputs.get(r)).unwrap_or(&[]);
        let outs = range(slice(d.out_start, d.out_len as usize)).and_then(|r| self.outputs.get(r)).unwrap_or(&[]);
        let wits = range(slice(d.witness_start, d.witness_len as usize)).and_then(|r| self.witnesses.get(r)).unwrap_or(&[]);
        let exts = range(slice(d.extension_start, d.extension_len as usize)).and_then(|r| self.extensions.get(r)).unwrap_or(&[]);
        Some(tx_leaf_hash_from_parts(d, ins, outs, wits, exts))
    }

    /// The header's `tx_merkle_root`: zero for an empty body, else the tree over all tx leaves.
    pub fn calculate_tx_merkle_root(&self) -> [u8; 32] {
        let mut nodes = self.leaf_nodes();
        if nodes.is_empty() {
            return [0u8; 32];
        }
        while nodes.len() > 1 {
            nodes = Self::next_level(&nodes);
        }
        nodes[0]
    }

    fn leaf_nodes(&self) -> Vec<[u8; 32]> {
        (0..self.descriptors.len())
            .map(|i| tx_merkle_node(i as u32, &self.tx_leaf_hash(i).unwrap_or([0u8; 32])))
            .collect()
    }

    fn next_level(nodes: &[[u8; 32]]) -> Vec<[u8; 32]> {
        (0..nodes.len())
            .step_by(2)
            .map(|i| {
                let left = nodes[i];
                let right = if i + 1 < nodes.len() { nodes[i + 1] } else { left };
                parent(&left, &right)
            })
            .collect()
    }

    /// Sibling path of transaction `idx` (an unpaired node is its own sibling).
    pub fn tx_merkle_path(&self, idx: usize) -> Option<Vec<[u8; 32]>> {
        if idx >= self.descriptors.len() {
            return None;
        }
        let mut nodes = self.leaf_nodes();
        let mut pos = idx;
        let mut path = Vec::new();
        while nodes.len() > 1 {
            path.push(if pos ^ 1 < nodes.len() { nodes[pos ^ 1] } else { nodes[pos] });
            nodes = Self::next_level(&nodes);
            pos >>= 1;
        }
        Some(path)
    }

    /// Proof that output `output_idx` of this block exists, carried as its transaction's slices.
    pub fn tx_inclusion_proof(&self, height: u32, output_idx: u32) -> Option<TxInclusionProof> {
        let idx = self.descriptors.iter().position(|d| {
            output_idx >= d.out_start && (output_idx as u64) < d.out_start as u64 + d.out_len as u64
        })?;
        let d = self.descriptors[idx];
        let take = |start: u32, len: usize| (start as usize)..(start as usize + len);
        Some(TxInclusionProof {
            height,
            output_idx,
            tx_idx: idx as u32,
            descriptor: d,
            inputs: self.inputs.get(take(d.in_start, d.in_len as usize))?.to_vec(),
            outputs: self.outputs.get(take(d.out_start, d.out_len as usize))?.to_vec(),
            witnesses: self.witnesses.get(take(d.witness_start, d.witness_len as usize))?.to_vec(),
            extensions: self.extensions.get(take(d.extension_start, d.extension_len as usize))?.to_vec(),
            path: self.tx_merkle_path(idx)?,
        })
    }
}

/// An output of a shard block, with everything needed to check it against the block's `tx_merkle_root`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxInclusionProof {
    pub height: u32,
    pub output_idx: u32,
    pub tx_idx: u32,
    pub descriptor: TransactionDescriptor,
    pub inputs: Vec<FlatInput>,
    pub outputs: Vec<FlatOutput>,
    pub witnesses: Vec<WitnessEntry>,
    pub extensions: Vec<ExtensionRecord>,
    pub path: Vec<[u8; 32]>,
}

impl TxInclusionProof {
    /// The proven output.
    pub fn output(&self) -> Option<&FlatOutput> {
        let d = &self.descriptor;
        if self.output_idx < d.out_start {
            return None;
        }
        self.outputs.get((self.output_idx - d.out_start) as usize)
    }

    /// False for output 0 of a rule-amount coinbase: its value and recipient are not committed
    /// by the leaf, so a proof cannot vouch for them.
    pub fn value_is_committed(&self) -> bool {
        let first_output_of_marked_coinbase = self.inputs.is_empty()
            && has_rule_amount_marker(&self.extensions)
            && self.output_idx == self.descriptor.out_start;
        !first_output_of_marked_coinbase
    }

    /// Check the proof against a header's `tx_merkle_root`.
    pub fn verify(&self, tx_merkle_root: &[u8; 32]) -> bool {
        let d = &self.descriptor;
        if self.inputs.len() != d.in_len as usize
            || self.outputs.len() != d.out_len as usize
            || self.witnesses.len() != d.witness_len as usize
            || self.extensions.len() != d.extension_len as usize
            || self.output().is_none()
        {
            return false;
        }
        let leaf = tx_leaf_hash_from_parts(d, &self.inputs, &self.outputs, &self.witnesses, &self.extensions);
        verify_tx_merkle_path(self.tx_idx, &leaf, &self.path, tx_merkle_root)
    }
}

/// Proof that a beacon block's coinbase carries an epoch-parameters record (`0x0004`), against the
/// header's `tx_merkle_root`, which for height >= 1 is the beacon body root. The root must come from a
/// header whose proof-of-work was checked and whose place in the verifier's own chain was proved.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeaconEpochRecordProof {
    /// The record's 17-byte payload.
    pub payload: Vec<u8>,
    /// The SAM registry Merkle root from the same coinbase, when the block carries `0x0022`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sam_registry_root: Option<[u8; 32]>,
    /// Sibling path of leaf 0 (the coinbase slot, replaced by the extension leaf).
    pub path: Vec<[u8; 32]>,
}

impl BeaconEpochRecordProof {
    /// The record, when the payload parses and sits at leaf 0 under `body_root`.
    pub fn verify(&self, body_root: &[u8; 32]) -> Option<crate::beacon_epoch_record::BeaconEpochRecord> {
        let record = crate::beacon_epoch_record::BeaconEpochRecord::from_bytes(&self.payload)?;
        let leaf = crate::beacon_epoch_record::beacon_ext_leaf(Some(&self.payload), self.sam_registry_root.as_ref());
        verify_tx_merkle_path(0, &leaf, &self.path, body_root).then_some(record)
    }
}

#[cfg(test)]
mod beacon_epoch_record_proof_tests {
    use super::*;

    fn h32(s: &str) -> [u8; 32] {
        hex::decode(s).unwrap().try_into().unwrap()
    }

    /// Pinned from the node implementation (network-common `beacon_epoch_record_proof`, a coinbase
    /// with the record and four ordinary transactions).
    fn node_vector() -> (BeaconEpochRecordProof, [u8; 32]) {
        let proof = BeaconEpochRecordProof {
            payload: hex::decode("0700000000000109ffff00090600040003").unwrap(),
            sam_registry_root: None,
            path: [
                "2abd95278b1502f67059e31972dfc8ef7274da4f34ef42d22f00ec3ac6ada3cd",
                "20e64c355de1d83ed8c51dbfb9226ca1b724b90e3f48f3b30db2d6b5ea155b87",
                "14877c51fcb7e504f2d72ebde2dba89a8171f44bc5e424dca98e5ae46691d921",
            ]
            .map(h32)
            .to_vec(),
        };
        (proof, h32("6259da188b8775b133e9a2600f276f18ef03061bdf876775891badf828e608e0"))
    }

    #[test]
    fn the_nodes_proof_verifies_and_forgeries_do_not() {
        let (proof, root) = node_vector();
        let rec = proof.verify(&root).expect("the node's proof verifies");
        assert_eq!((rec.epoch_index, rec.active_shard_count, rec.prev_active_shard_count, rec.s_bits), (7, 6, 4, 3));
        let mut forged = proof.clone();
        forged.payload[12] = 60; // active_shard_count
        assert!(forged.verify(&root).is_none());
        let mut wrong_root = root;
        wrong_root[0] ^= 1;
        assert!(proof.verify(&wrong_root).is_none());
        let mut damaged = proof.clone();
        damaged.path[1][0] ^= 1;
        assert!(damaged.verify(&root).is_none());
        let mut short = proof;
        short.payload.pop();
        assert!(short.verify(&root).is_none());
    }
}

#[cfg(test)]
mod tx_size_tests {
    use super::*;
    use crate::short_addr::{ShortAddrHint, ShortAddrHints};
    use crate::transaction_impl::{TxInput, TxOutput};

    /// The same cases and numbers hold for the node's implementation.
    #[test]
    fn transaction_size_counts_every_byte_the_body_holds() {
        let tx = |outs: usize, ins: u32, signed: bool, locktime: u32| {
            let mut t = Transaction::new(1, locktime);
            for i in 0..ins {
                t.add_input(TxInput { prev_height: 1 + i, prev_output_idx: 0 });
                if signed {
                    t.witnesses.push(WitnessEntry { witness_data: vec![0; 65] });
                }
            }
            for _ in 0..outs {
                t.add_output(TxOutput { value: 5, recipient: [7; 32] });
            }
            t
        };
        let hint = |t: &mut Transaction| {
            t.extensions.push(ShortAddrHints::new(vec![ShortAddrHint { out_idx: 0, slot_id: 7 }]).unwrap().to_extension())
        };
        assert_eq!(ShardBlockBody::tx_wire_size(&tx(1, 1, true, 0)), 143);
        assert_eq!(ShardBlockBody::tx_wire_size(&tx(1, 1, true, 9)), 160, "validity window");
        assert_eq!(ShardBlockBody::tx_wire_size(&tx(1, 2, false, 0)), 88, "missing witnesses are empty entries");
        let mut hinted = tx(2, 1, true, 9);
        hint(&mut hinted);
        assert_eq!(ShardBlockBody::tx_wire_size(&hinted), 180);
        hint(&mut hinted); // two hint records are malformed: no output is short
        assert_eq!(ShardBlockBody::tx_wire_size(&hinted), 224);
    }
}
