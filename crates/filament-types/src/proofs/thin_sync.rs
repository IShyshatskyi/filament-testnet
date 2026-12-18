//! Light-client thin-sync JSON response shapes.

use serde::{Deserialize, Serialize};

use super::types::FullShardBlockData;
use super::weighted_mmr_range_proof::WeightedMMRRangeProof;

pub const MAX_SESSION_HEADERS: usize = 16;
pub const MAX_HEADERS_PER_REQUEST: usize = 64;
pub const MAX_SHARD_BLOCKS_PER_REQUEST: usize = 32;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThinTipResponse {
    pub height: Option<u32>,
    pub leaf_count: u32,
    pub root_hex: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThinHeadersResponse {
    pub from: u32,
    pub leaf_count: u32,
    pub headers_hex: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ThinSessionResponse {
    pub leaf_count: u32,
    pub root_hex: String,
    pub headers_hex: String,
    pub range_proof: Option<WeightedMMRRangeProof>,
}

pub fn encode_shard_blocks(blocks: &[FullShardBlockData]) -> Result<String, String> {
    if blocks.is_empty() {
        return Ok(String::new());
    }
    let bytes = bincode::serde::encode_to_vec(blocks, bincode::config::standard())
        .map_err(|e| format!("cannot encode shard blocks: {e}"))?;
    Ok(hex::encode(bytes))
}

pub fn decode_shard_blocks(blocks_hex: &str) -> Result<Vec<FullShardBlockData>, String> {
    if blocks_hex.is_empty() {
        return Ok(Vec::new());
    }
    let bytes = hex::decode(blocks_hex).map_err(|_| "shard blocks are not valid hex".to_string())?;
    let (blocks, used): (Vec<FullShardBlockData>, usize) =
        bincode::serde::decode_from_slice(&bytes, bincode::config::standard())
            .map_err(|e| format!("cannot decode shard blocks: {e}"))?;
    if used != bytes.len() {
        return Err("trailing bytes after the shard blocks".to_string());
    }
    Ok(blocks)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThinShardBlocksResponse {
    pub from: u32,
    pub leaf_count: u32,
    pub blocks_hex: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ThinShardSessionResponse {
    pub leaf_count: u32,
    pub root_hex: String,
    pub blocks_hex: String,
    pub range_proof: Option<WeightedMMRRangeProof>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ThinHeaderProofResponse {
    pub from: u32,
    pub leaf_count: u32,
    pub root_hex: String,
    pub headers_hex: String,
    pub range_proof: WeightedMMRRangeProof,
}

/// `GET /chain/epoch-record/{epoch}?at=LEAF_COUNT`: the beacon block that starts governance epoch
/// `epoch` as a one-header proof into the beacon MMR, and the proof that its coinbase carries the
/// epoch record under the header's beacon body root.
///
/// The same `record_proof` may carry `sam_registry_root` (coinbase `0x0022`), bound by the same
/// extension leaf. A light client then asks [`ThinSamSlotResponse`] for a slot against that root.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ThinEpochRecordResponse {
    pub epoch: u32,
    pub header_proof: ThinHeaderProofResponse,
    pub record_proof: crate::shard_body::BeaconEpochRecordProof,
}

/// `GET /sam/slots/{id}?epoch=N`: one slot's address under the published snapshot `S(e)`, with a
/// depth-15 Merkle proof against the registry root that epoch-start beacon coinbases commit.
/// Free slots answer with the zero address. The client must already trust `registry_root` from a
/// verified [`ThinEpochRecordResponse`].
///
/// When the published table stored a metadata preimage, `meta_hex` is set and must recompute to
/// `proof.meta_hash` (Filament verifies before using the endpoint).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ThinSamSlotResponse {
    pub epoch: u32,
    pub registry_root: [u8; 32],
    pub proof: crate::transaction::SamSlotProof,
    /// Encoded [`crate::transaction::SamProviderMeta`] hex, when the snapshot carries a preimage.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub meta_hex: Option<String>,
}

/// One occupied entry in `GET /sam/slots?epoch=N` (read-only listing; proofs are per-slot).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SamSlotListEntry {
    pub slot_id: u16,
    pub address_hex: String,
    /// A change of this slot is published in `S(e)` but not effective yet (it takes effect at the
    /// start of epoch `e + 1`). `address_hex` is the **published** address; hints still expand to the
    /// previous one during this epoch. A wallet then limits a hinted payment to this epoch (or pays
    /// without the hint). Advisory: the node's mempool enforces the same limit from its own data.
    #[serde(default)]
    pub pending: bool,
}

/// `GET /sam/slots?epoch=N`: occupied slots of snapshot `S(e)` plus the Merkle root Filament checks
/// slot proofs against.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SamSlotsListResponse {
    pub epoch: u32,
    pub registry_root: [u8; 32],
    pub slots: Vec<SamSlotListEntry>,
}

/// `GET /sam/working-slots/{id}`: live working-ledger fields for an occupied slot (not the published
/// snapshot). A Release refund uses `deposit_atoms`; discovery still goes through proven `S(e)`
/// listings.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SamWorkingSlotResponse {
    pub slot_id: u16,
    pub address_hex: String,
    pub owner_hex: String,
    pub self_assessed_value_atoms: u64,
    /// Coins the registry holds for this slot; a Release refund must equal this.
    pub deposit_atoms: u64,
    pub changed_in_epoch: u32,
}
