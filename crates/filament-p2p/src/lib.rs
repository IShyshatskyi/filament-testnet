//! Filament's P2P client for the ShishaNet protocol: only what a light client needs. It dials nodes, does the
//! handshake, registers watched addresses, receives the three payment notices, and delivers a pushed tip
//! header (`newblock`). The header is a wake for the HTTP sync. This crate does not verify a chain, hold a
//! mempool, or keep an address book.
//!
//! `messages::WIRE_VERSION` must follow the node's. The monorepo tests this crate against the node's own code.

pub mod framing;
pub mod messages;
pub mod peer_manager;
pub mod shard_mask;
pub mod tip_identity;

pub use framing::{magic_bytes_for_network, magic_for_network};
pub use messages::{
    tip_header_len, NetAddr, ShishaMessage, VersionMessage, BEACON_TIP_HEADER_LEN, GENESIS_HASH_LEN,
    MAX_RELAY_PAYLOAD, MIN_ACCEPTED_VERSION, RELAY_TTL_BLOCKS, SHARD_TIP_HEADER_LEN,
    UNKNOWN_GENESIS_HASH, WIRE_VERSION,
};
pub use peer_manager::{
    Capabilities, LightClientInboundNotif, PeerManager, ShishaProtocol, NODE_LIGHT, NODE_NETWORK,
};
pub use shard_mask::{mask_has_shard, shard_mask, ShardMask};
