//! SAM registry root (`0x0022`) and the fixed-depth Merkle tree over `S(e)`'s 2¹⁵ slots
//! (slice S4 / D-4; OQ-16 P-4 option A).
//!
//! The first beacon block of every governance epoch (`h = e·L`, `e ≥ 1`) carries this record in
//! its coinbase next to the epoch-parameters record (`0x0004`). Both ride in leaf 0 of the beacon
//! body root through [`crate::transaction::beacon_ext_leaf`], so the proof of work covers the root.
//! A light client then asks for a [`SamSlotProof`] (15 × 32 B) against that root.
//!
//! Each leaf commits `address` and a `meta_hash` (owner Dec 11, 2026: widen the leaf, one proof).
//! Until a slot publishes OQ-16 P-2 metadata (`SamOp::SetMeta`), every slot uses
//! [`EMPTY_SAM_SLOT_META_HASH`].

use crate::transaction::{
    short_addr::{SamSnapshot, SamSlotTable, MAX_SAM_SLOTS},
    ExtensionHeader, ExtensionRecord,
};

/// Consensus extension type: Merkle root of the short-address registry snapshot for this epoch.
/// Beacon coinbase only, epoch-start heights only (SAR-13).
pub const CONSENSUS_EXT_SAM_REGISTRY_ROOT: u16 = 0x0022;
pub const SAM_REGISTRY_ROOT_VERSION: u16 = 1;
pub const SAM_REGISTRY_ROOT_LEN: usize = 32;

/// Domain tag of each slot leaf under the registry Merkle tree (v2: address + meta_hash).
pub const SAM_SLOT_LEAF_TAG: &[u8] = b"shisha/sam-slot-leaf/v2";
/// Tree depth: `MAX_SAM_SLOTS == 2^SAM_SLOT_TREE_DEPTH`.
pub const SAM_SLOT_TREE_DEPTH: usize = 15;

/// Sentinel `meta_hash` when a slot has no on-chain metadata (every slot until OQ-16 P-2).
pub const EMPTY_SAM_SLOT_META_HASH: [u8; 32] = [0u8; 32];

const _: () = assert!(MAX_SAM_SLOTS as usize == 1 << SAM_SLOT_TREE_DEPTH);

/// One epoch's registry commitment: the Merkle root over all `MAX_SAM_SLOTS` leaves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SamRegistryRoot {
    pub root: [u8; 32],
}

impl SamRegistryRoot {
    pub fn to_bytes(&self) -> [u8; SAM_REGISTRY_ROOT_LEN] {
        self.root
    }

    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.len() != SAM_REGISTRY_ROOT_LEN {
            return None;
        }
        let mut root = [0u8; 32];
        root.copy_from_slice(b);
        Some(Self { root })
    }
}

/// Coinbase extension carrying the root.
pub fn build_sam_registry_root_extension(root: &SamRegistryRoot) -> ExtensionRecord {
    ExtensionRecord {
        header: ExtensionHeader {
            extension_type: CONSENSUS_EXT_SAM_REGISTRY_ROOT,
            version: SAM_REGISTRY_ROOT_VERSION,
            payload_length: SAM_REGISTRY_ROOT_LEN as u32,
        },
        payload: root.to_bytes().to_vec(),
    }
}

/// Shape check of one `0x0022` record (version, header length, payload length).
pub fn check_sam_registry_root_extension(ext: &ExtensionRecord) -> Result<SamRegistryRoot, String> {
    if ext.header.extension_type != CONSENSUS_EXT_SAM_REGISTRY_ROOT {
        return Err(format!(
            "not a SAM registry root (type 0x{:04x})",
            ext.header.extension_type
        ));
    }
    if ext.header.version != SAM_REGISTRY_ROOT_VERSION {
        return Err(format!(
            "SAM registry root version {} (expected {})",
            ext.header.version, SAM_REGISTRY_ROOT_VERSION
        ));
    }
    if ext.header.payload_length as usize != SAM_REGISTRY_ROOT_LEN || ext.payload.len() != SAM_REGISTRY_ROOT_LEN
    {
        return Err(format!(
            "SAM registry root payload must be {} bytes (header says {}, has {})",
            SAM_REGISTRY_ROOT_LEN,
            ext.header.payload_length,
            ext.payload.len()
        ));
    }
    SamRegistryRoot::from_bytes(&ext.payload)
        .ok_or_else(|| "SAM registry root unparseable".to_string())
}

/// The payload of the registry-root record among one transaction's extension slice, if present.
pub fn find_sam_registry_root(extensions: &[ExtensionRecord]) -> Option<&ExtensionRecord> {
    extensions
        .iter()
        .find(|e| e.header.extension_type == CONSENSUS_EXT_SAM_REGISTRY_ROOT)
}

/// Optional per-slot metadata commitment for the registry Merkle leaf (OQ-16 P-4 option A).
///
/// Until a table carries real metadata, implementations return [`EMPTY_SAM_SLOT_META_HASH`].
pub trait SamSlotMeta {
    fn meta_hash(&self, slot_id: u16) -> [u8; 32];
}

impl SamSlotMeta for SamSlotTable {
    fn meta_hash(&self, slot_id: u16) -> [u8; 32] {
        self.get(slot_id)
            .map(|s| s.meta_hash)
            .unwrap_or(EMPTY_SAM_SLOT_META_HASH)
    }
}

/// Leaf hash of slot `slot_id`: `BLAKE3(tag || slot_id_le16 || address || meta_hash)`.
/// A free slot uses the all-zero address and [`EMPTY_SAM_SLOT_META_HASH`].
pub fn sam_slot_leaf(slot_id: u16, address: &[u8; 32], meta_hash: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(SAM_SLOT_LEAF_TAG);
    h.update(&slot_id.to_le_bytes());
    h.update(address);
    h.update(meta_hash);
    h.finalize().into()
}

fn hash_pair(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(left);
    h.update(right);
    h.finalize().into()
}

fn leaf_for(table: &SamSlotTable, slot_id: u16) -> [u8; 32] {
    let empty_addr = [0u8; 32];
    let addr = table.hint_target(slot_id).unwrap_or(empty_addr);
    let meta = table.meta_hash(slot_id);
    sam_slot_leaf(slot_id, &addr, &meta)
}

/// Merkle root of `S(e)` over a dense 2¹⁵ tree. Empty slots are the zero-address /
/// empty-meta leaf.
pub fn registry_merkle_root(table: &SamSlotTable) -> [u8; 32] {
    // Bottom layer: 32 768 leaves. Sparse tables are the common case, so fill empties with the
    // constant empty-leaf hash rather than allocating per-slot address buffers.
    let mut level: Vec<[u8; 32]> = (0..MAX_SAM_SLOTS).map(|id| leaf_for(table, id)).collect();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len() / 2);
        for chunk in level.chunks_exact(2) {
            next.push(hash_pair(&chunk[0], &chunk[1]));
        }
        level = next;
    }
    level[0]
}

/// Proof that `slot_id` maps to `address` with `meta_hash` under a registry Merkle root (depth 15).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SamSlotProof {
    pub slot_id: u16,
    pub address: [u8; 32],
    /// Hash of the slot's on-chain metadata record, or [`EMPTY_SAM_SLOT_META_HASH`].
    pub meta_hash: [u8; 32],
    /// Sibling hashes from the leaf toward the root (exactly [`SAM_SLOT_TREE_DEPTH`] entries).
    pub path: [[u8; 32]; SAM_SLOT_TREE_DEPTH],
}

impl SamSlotProof {
    /// Recompute the root from this proof and compare it to `root`.
    pub fn verify(&self, root: &[u8; 32]) -> bool {
        if self.slot_id >= MAX_SAM_SLOTS {
            return false;
        }
        let mut cur = sam_slot_leaf(self.slot_id, &self.address, &self.meta_hash);
        let mut idx = self.slot_id as u32;
        for sib in &self.path {
            cur = if idx & 1 == 0 {
                hash_pair(&cur, sib)
            } else {
                hash_pair(sib, &cur)
            };
            idx >>= 1;
        }
        &cur == root
    }
}

/// Build a [`SamSlotProof`] for `slot_id` against `table`. `address` is the table's mapping, or
/// zeros when the slot is free; `meta_hash` comes from [`SamSlotMeta`] (empty until OQ-16 P-2).
/// Refuses an out-of-range id.
pub fn prove_sam_slot(table: &SamSlotTable, slot_id: u16) -> Result<SamSlotProof, String> {
    if slot_id >= MAX_SAM_SLOTS {
        return Err(format!("slot id {slot_id} is not below {MAX_SAM_SLOTS}"));
    }
    let empty_addr = [0u8; 32];
    let address = table.hint_target(slot_id).unwrap_or(empty_addr);
    let meta_hash = table.meta_hash(slot_id);

    // Build every level once so the sibling at each height is an index lookup.
    let mut levels: Vec<Vec<[u8; 32]>> = Vec::with_capacity(SAM_SLOT_TREE_DEPTH + 1);
    let mut level: Vec<[u8; 32]> = (0..MAX_SAM_SLOTS).map(|id| leaf_for(table, id)).collect();
    levels.push(level.clone());
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len() / 2);
        for chunk in level.chunks_exact(2) {
            next.push(hash_pair(&chunk[0], &chunk[1]));
        }
        levels.push(next.clone());
        level = next;
    }

    let mut path = [[0u8; 32]; SAM_SLOT_TREE_DEPTH];
    let mut idx = slot_id as usize;
    for (d, layer) in levels.iter().take(SAM_SLOT_TREE_DEPTH).enumerate() {
        let sib = idx ^ 1;
        path[d] = layer[sib];
        idx >>= 1;
    }
    Ok(SamSlotProof {
        slot_id,
        address,
        meta_hash,
        path,
    })
}

/// Convenience: root of an empty table (every leaf the zero-address / empty-meta sentinel).
pub fn empty_registry_merkle_root() -> [u8; 32] {
    registry_merkle_root(&SamSlotTable::from_entries([]).expect("empty table is valid"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use secp256k1::{Keypair, Secp256k1, SecretKey};

    fn addr(seed: u8) -> [u8; 32] {
        let secp = Secp256k1::new();
        let mut sk = [0u8; 32];
        sk[31] = seed.max(1);
        let kp = Keypair::from_secret_key(&secp, &SecretKey::from_slice(&sk).unwrap());
        kp.x_only_public_key().0.serialize()
    }

    #[test]
    fn root_extension_round_trip_and_shape() {
        let root = SamRegistryRoot {
            root: empty_registry_merkle_root(),
        };
        let ext = build_sam_registry_root_extension(&root);
        assert_eq!(check_sam_registry_root_extension(&ext).unwrap(), root);
        let mut bad_ver = ext.clone();
        bad_ver.header.version = 2;
        assert!(check_sam_registry_root_extension(&bad_ver).is_err());
        let mut bad_len = ext.clone();
        bad_len.payload.pop();
        bad_len.header.payload_length = 31;
        assert!(check_sam_registry_root_extension(&bad_len).is_err());
        assert!(find_sam_registry_root(std::slice::from_ref(&ext)).is_some());
        assert!(find_sam_registry_root(&[]).is_none());
    }

    #[test]
    fn empty_and_occupied_tables_differ_and_proofs_verify() {
        let empty = SamSlotTable::from_entries([]).unwrap();
        let r_empty = registry_merkle_root(&empty);
        assert_eq!(r_empty, empty_registry_merkle_root());

        let a = addr(7);
        let occupied = SamSlotTable::from_entries([(2, a)]).unwrap();
        let r_occ = registry_merkle_root(&occupied);
        assert_ne!(r_empty, r_occ);

        let proof = prove_sam_slot(&occupied, 2).unwrap();
        assert_eq!(proof.address, a);
        assert_eq!(proof.meta_hash, EMPTY_SAM_SLOT_META_HASH);
        assert!(proof.verify(&r_occ));
        assert!(!proof.verify(&r_empty));

        let free_proof = prove_sam_slot(&occupied, 3).unwrap();
        assert_eq!(free_proof.address, [0u8; 32]);
        assert_eq!(free_proof.meta_hash, EMPTY_SAM_SLOT_META_HASH);
        assert!(free_proof.verify(&r_occ));
    }

    #[test]
    fn remapping_a_slot_changes_the_root_and_invalidates_the_old_proof() {
        let a = addr(3);
        let b = addr(9);
        let t1 = SamSlotTable::from_entries([(2, a)]).unwrap();
        let t2 = SamSlotTable::from_entries([(2, b)]).unwrap();
        let r1 = registry_merkle_root(&t1);
        let r2 = registry_merkle_root(&t2);
        assert_ne!(r1, r2);
        let p1 = prove_sam_slot(&t1, 2).unwrap();
        assert!(p1.verify(&r1));
        assert!(!p1.verify(&r2));
    }

    #[test]
    fn a_different_meta_hash_changes_the_leaf_and_breaks_the_proof() {
        let a = addr(5);
        let table = SamSlotTable::from_entries([(2, a)]).unwrap();
        let root = registry_merkle_root(&table);
        let proof = prove_sam_slot(&table, 2).unwrap();
        assert!(proof.verify(&root));

        let mut with_meta = proof.clone();
        with_meta.meta_hash = [1u8; 32];
        assert!(!with_meta.verify(&root), "forged meta_hash must not verify under the address-only root");

        let leaf_empty = sam_slot_leaf(2, &a, &EMPTY_SAM_SLOT_META_HASH);
        let leaf_meta = sam_slot_leaf(2, &a, &[1u8; 32]);
        assert_ne!(leaf_empty, leaf_meta);
    }

    #[test]
    fn prove_refuses_out_of_range_slot() {
        let t = SamSlotTable::from_entries([]).unwrap();
        assert!(prove_sam_slot(&t, MAX_SAM_SLOTS).is_err());
    }
}
