//! filament-types — minimal wire types and proof-verification primitives
//! for the Filament light client (clean-room; no private MMR engines).

pub mod expand_voting;
pub mod weighted_hash;
pub mod hash;
pub mod hash_sorting;
pub mod transaction_impl;
pub mod beacon_epoch_record;
pub mod tx_sighash;
pub mod txid;
pub mod relay_hash;
pub mod types;
pub mod genesis;
pub mod genesis_network;
pub mod verification;
pub mod proofs;
pub mod beacon_wire_header;
pub mod weighted_mmr_peaks;
pub mod mmr_math;
pub mod merged_mining_hash;
pub mod pow_target;
pub mod pow_check;
pub mod shard_body;
pub mod shard_header;
pub mod merged_mining_check;
pub mod crypto_escrow;
pub mod ipp;
pub mod invoice_commitment;
pub mod sam_op;
pub mod sam_provider_meta;
pub mod sam_registry_root;
pub mod short_addr;

/// `crypto::tx_sighash`, the path the node-side crate uses.
pub mod crypto {
    pub use crate::tx_sighash;
    pub mod escrow {
        pub use crate::crypto_escrow::*;
    }
}

pub mod common {
    pub mod crypto {
        pub use crate::hash;
        pub use crate::hash::{hash_pair, sha256d};
        pub use crate::tx_sighash;
        pub use crate::tx_sighash::{prevouts_hash, sighash_v2};
        pub use crate::weighted_hash;
        pub mod merged_mining_hash {
            pub use crate::merged_mining_hash::*;
        }
        pub mod difficulty {
            pub use crate::pow_target::hash_meets_target;
        }
        pub use crate::weighted_hash::{
            bag_peaks_weighted, bag_peaks_weighted_u128, hash_pair_weighted, rbits_add,
            rbits_to_u128_approx, u128_to_rbits, WeightedHash,
        };
        pub mod escrow {
            pub use crate::crypto_escrow::*;
        }
    }

    pub mod blocks {
        pub mod beacon_wire_header {
            pub use crate::beacon_wire_header::*;
        }
        pub use crate::genesis_network::BeaconBlock;
        pub mod shard_block {
            pub use crate::shard_body::{BeaconEpochRecordProof, ShardBlockBody, TransactionDescriptor, TxInclusionProof};
            pub use crate::shard_header::{BeaconHeader, Block, FullShardHeader};
        }
    }

    pub mod pow_check {
        pub use crate::pow_check::*;
    }

    pub mod merged_mining_check {
        pub use crate::merged_mining_check::*;
    }

    pub mod genesis {
        pub mod genesis_config {
            pub use crate::genesis::{BeaconGenesisConfig, NetworkId, PremineOutput, ShardGenesisConfig, SHARD_CALIBRATION_CONSTANT};
            pub use crate::genesis_network::NetworkGenesisConfig;
        }
        pub mod genesis {
            pub use crate::genesis_network::GenesisGenerator;
        }
        pub use crate::genesis_network::GenesisGenerator;
        pub use genesis_config::BeaconGenesisConfig;
    }

    pub mod mmr_math {
        pub use crate::mmr_math::*;
    }

    pub mod coinbase_maturity {
        pub use crate::genesis::{beacon_coinbase_maturity, is_coinbase_output_index, shard_coinbase_maturity};
    }

    pub use crate::expand_voting;
    pub use crate::ipp;
    pub use crate::proofs;
    pub use crate::relay_hash;
    pub use crate::relay_hash::relay_id;
    pub use crate::types;
    pub use crate::types::ChainType;
    pub use crate::verification;
}

/// `blocks::ShardBlockBody`, the path the node-side crate uses.
pub mod blocks {
    pub use crate::shard_body::ShardBlockBody;
}

pub mod transaction {
    pub use crate::transaction_impl::*;
    pub use crate::txid::{shard_chain_id, txid_from_parts, BEACON_CHAIN_ID, TXID_DOMAIN_TAG, VALIDITY_EXTENSION_PAYLOAD_LEN};
    pub use crate::beacon_epoch_record::*;
    pub use crate::shard_body::TransactionDescriptor;

    pub use crate::{invoice_commitment, sam_op, sam_provider_meta, sam_registry_root, short_addr};
    pub use crate::invoice_commitment::{
        build_invoice_commitment_extension, commitment_preimage, find_invoice_commitment_for_tx,
        invoice_commitment_hash, normalize_shards, parse_invoice_commitment, verify_invoice_commitment,
        InvoiceCommitmentInput, APPLICATION_EXT_INVOICE_COMMITMENT, INVOICE_COMMITMENT_DOMAIN,
        INVOICE_COMMITMENT_PAYLOAD_LEN, INVOICE_COMMITMENT_VERSION,
    };
    pub use crate::sam_op::{
        fee_with_registry_flow, find_sam_op, SamOp, SamOpError, CONSENSUS_EXT_SAM_OP, SAM_OP_VERSION,
    };
    pub use crate::sam_provider_meta::{
        meta_hash_of_encoded, verify_meta_preimage, SamProviderMeta, SamProviderMetaError,
        SAM_PROVIDER_META_MAX_LEN, SAM_PROVIDER_META_TAG, SAM_PROVIDER_META_VERSION,
        SAM_SCHEME_S0_NATIVE_ESCROW, SAM_SCHEME_S1_FLOAT_CLEARING, SAM_SCHEME_S2_POLICY_COSIGN,
        SAM_SCHEME_S3_EXTERNAL_INSTANT,
    };
    pub use crate::sam_registry_root::{
        build_sam_registry_root_extension, check_sam_registry_root_extension, empty_registry_merkle_root,
        find_sam_registry_root, prove_sam_slot, registry_merkle_root, sam_slot_leaf, SamRegistryRoot,
        SamSlotMeta, SamSlotProof, CONSENSUS_EXT_SAM_REGISTRY_ROOT, EMPTY_SAM_SLOT_META_HASH,
        SAM_REGISTRY_ROOT_LEN, SAM_REGISTRY_ROOT_VERSION, SAM_SLOT_LEAF_TAG, SAM_SLOT_TREE_DEPTH,
    };
    pub use crate::short_addr::{
        attach_short_addr_hints, check_hinted_flat_recipients, check_hinted_recipients,
        compact_flat_tx_size_bytes, expand_hints, expand_outputs, find_short_addr_hints, hint_epoch_of_height,
        hint_epoch_start_height, hint_horizon_height, plan_hint_expiry, HintChainGeometry, HintExpiry,
        MIN_HINT_WINDOW_BLOCKS, SamHintError,
        SamSlotTable, SamSnapshot, SamTableSlot, ShortAddrHint, ShortAddrHints,
        CONSENSUS_EXT_SHORT_ADDR_HINTS, COMPACT_OUTPUT_SIZE, FIRST_ASSIGNABLE_SAM_SLOT, MAX_SAM_SLOTS,
        SHORT_ADDR_HINTS_VERSION,
    };

    pub mod types {
        pub use crate::transaction_impl::*;
    }
}

pub use hash::hash_pair;
pub use relay_hash::relay_id;
pub use tx_sighash::{prevouts_hash, sighash_v2};
pub use types::ChainType;
pub use weighted_hash::{bag_peaks_weighted, rbits_to_u128_approx, WeightedHash};
