// src/mmr_client/filament_server.rs — Filament HTTP API server (port 7380)
//
// All 14+ endpoints described in the app plan.
// Only compiled when the `server` feature is active (axum, tower-http).

#![cfg(feature = "server")]

use std::collections::{HashMap, VecDeque};
use std::convert::Infallible;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::{
        sse::{Event, KeepAlive, Sse},
        IntoResponse, Json,
    },
    routing::{delete, get, post, put},
    Router,
};
use futures_util::stream;
use log::{info, warn};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::{broadcast, RwLock};

use crate::mmr_client::alerts::{self, Alert};
use crate::mmr_client::chain_handler::{ChainState, ChainType};
use crate::mmr_client::filament_wallet::{FilamentWallet, MultiShardLegPlan, SendRequest};
use crate::mmr_client::keystone_submit;
use crate::mmr_client::app_page;
use crate::mmr_client::local_access;
use crate::mmr_client::multi_chain_client::{ChainSyncStatus, ClientEvent, MultiChainClient};

/// The name people read: shards are numbered from 1, though ids and the API's `shard_id` start at 0.
fn shard_label(shard_id: impl Into<u64>) -> String {
    format!("Shard {}", shard_id.into() + 1)
}

// ── Configuration ─────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FilamentNodeConfig {
    pub network: String,
    pub port: u16,
    pub node_endpoint: Option<String>,
    pub keystone_endpoint: Option<String>,
    /// MNT-1: additional Keystone REST endpoints to fan wallet-ops queries
    /// out to, alongside `keystone_endpoint`/`node_endpoint` (kept for
    /// backward compatibility with existing config files — see
    /// `all_keystone_endpoints()` for the merged, de-duplicated list
    /// actually used by the wallet). See
    /// the multi-node trust design.
    #[serde(default)]
    pub keystone_rest_endpoints: Vec<String>,
    pub data_dir: String,
    /// User-added ShishaNet dial targets: `(host, p2p_port)` — not REST ports.
    /// Prefer `keystone_endpoint` + `keystone_p2p_port` for Keystones that
    /// share a host with wallet REST; use this for explicit `shishanet://`
    /// / QR / `--manual-peer` peers.
    #[serde(default)]
    pub manual_peers: Vec<(String, u16)>,
    /// DNS seed hostnames for Layer 3 peer discovery.
    #[serde(default = "default_dns_seeds")]
    pub dns_seeds: Vec<String>,
    /// Live sync loop (MNT-2/3/4 wired to real peers): port of each configured
    /// Keystone's light-client API (`/chain/summary`, `/chain/tip`, …). `0`
    /// (default) uses each Keystone URL's own port: Keystone serves these routes
    /// on its main HTTP API (`mmr_light_client.port`), the same port as the
    /// wallet routes. A non-zero value replaces every URL's port, for a
    /// Keystone that runs the separate opt-in `mmr_light_client.summary_port`
    /// server. See `light_client_summary_url` and the multi-node trust design.
    #[serde(default = "default_light_client_summary_port")]
    pub light_client_summary_port: u16,
    /// Keystone wallet REST port used when converting discovery `(host, port)`
    /// tuples into `http://host:port` endpoint URLs (PD-INT-1). Discovery
    /// seeds advertise ShishaNet P2P ports; wallet ops use this port instead.
    #[serde(default = "default_keystone_rest_port")]
    pub keystone_rest_port: u16,
    /// ShishaNet listen port on each Keystone host derived from
    /// `all_keystone_endpoints()` (same host, this port). Default matches
    /// Keystone's common ShishaNet listen (`18334`). Override when the node
    /// uses a non-default P2P port (e.g. local smoke / testnet-stress).
    /// `0` skips those REST-host dials; pass `--manual-peer host:port` for
    /// a ShishaNet listen that is not the HTTP host (SC-4 fleet).
    #[serde(default = "default_keystone_p2p_port")]
    pub keystone_p2p_port: u16,
    /// When true (default), start a ShishaNet PeerManager, dial
    /// `manual_peers` + peer-cache + REST-derived Keystone hosts, and receive
    /// Path-2 notifs over P2P in addition to the HTTP `/light/notifications`
    /// poll. Live `POST /peers` / Tauri `add_peer` also dial when P2P is up.
    #[serde(default = "default_enable_p2p")]
    pub enable_p2p: bool,
    /// When true (default), Filament sets beacon bit 0 and receives beacon
    /// headers. `--no-listen-beacon` or `listen_beacon = false` clears the bit.
    /// The advertised mask is built when P2P starts, and the 5-second refresh
    /// keeps the bit in that state. A change takes effect on the next start.
    #[serde(default = "default_listen_beacon")]
    pub listen_beacon: bool,
    /// Bind address for Filament's light-client listener (`127.0.0.1:0` =
    /// ephemeral outbound-oriented bind).
    #[serde(default = "default_p2p_listen")]
    pub p2p_listen: String,
    /// Blocks after inclusion before an invoice becomes `Confirmed`
    /// (default 6). Lower only for local/smoke soaks.
    #[serde(default = "default_confirmation_depth")]
    pub confirmation_depth: u32,
    /// Optional 64-hex `bitcoin_anchor_hash` used to verify Path-2 inclusion
    /// MMR proofs when the local beacon chain is not yet initialized (common
    /// for HTTP-only / early-boot Filament). Must match the Keystone genesis
    /// the proofs were built against.
    #[serde(default)]
    pub bitcoin_anchor_hex: Option<String>,
    /// Optional path to a `NetworkGenesisConfig` TOML. When set, the beacon
    /// genesis Filament trusts is built from this file instead of the compiled-in
    /// preset for `network` — required for soak/devnet chains whose genesis
    /// time was patched at launch (the Keystones' own genesis file).
    #[serde(default)]
    pub genesis_file: Option<String>,
    /// Insecure development mode: accept a single Keystone's word for the
    /// shard tip used to confirm invoices. Off by default — confirmation then
    /// needs two distinct Keystones to agree on the tip.
    #[serde(default)]
    pub allow_single_keystone: bool,
    /// Thin beacon sync (the thin sync design): follow the
    /// beacon chain with a tip poll, one 16-header session summary and
    /// incremental headers instead of the 30 s full `GET /chain/summary`.
    /// Default off until it has run on a fleet.
    #[serde(default)]
    pub thin_sync: bool,
    /// Shards to follow with thin sync (needs `thin_sync`), in addition to the
    /// shards of invoices that are still open. Only shards listed in the
    /// network's genesis are supported; dynamically activated ones are reported
    /// as `unsupported`.
    #[serde(default)]
    pub thin_shards: Vec<u16>,
    /// TS-PORTAL-2f: optional path to a file holding this wallet's 32-byte
    /// spending secret key, hex-encoded (same shape as `faucet-server`'s
    /// `secret_key_file`). When set, the wallet address is derived from this
    /// key and `POST /wallet/sign-message` can sign a Testnet Portal auth
    /// challenge. Watch-only when unset. The env var `FILAMENT_SIGNING_KEY`
    /// (raw hex) takes precedence over the file.
    #[serde(default)]
    pub signing_key_file: Option<String>,
    /// Eratosthenes indexer REST endpoints (e.g. `http://127.0.0.1:8380`). Used to find the
    /// funding outputs of escrows (`/explorer/utxos?address=<P>`). Indexer-reported; the
    /// outputs are spent with consensus checks by Keystone either way.
    #[serde(default)]
    pub indexer_endpoints: Vec<String>,
    /// POL-2: HTTPS (or loopback http) mirrors that serve `GET {url}/epoch/{e}` policy blobs.
    /// Empty + empty issuer keys ⇒ policy channel inactive.
    #[serde(default)]
    pub sam_policy_urls: Vec<String>,
    /// POL-2: trusted Ed25519 issuer verifying keys (32-byte hex). Channel inactive when empty.
    #[serde(default)]
    pub sam_policy_issuer_pks: Vec<String>,
    /// POL-6: policy pack id (`free` / empty = public `/epoch/{e}`; else `/pack/{id}/epoch/{e}`).
    #[serde(default)]
    pub sam_policy_pack: String,
    /// POL-6: optional SaaS entitlement (Bearer token). Redacted on `GET /config`.
    #[serde(default)]
    pub sam_policy_entitlement: String,
    /// Testnet portal API base URL (`https://host[:port]`) whose run card (`GET /portal/scenario`) the
    /// Network view shows through `GET /network/run`. No default: Filament asks no portal unless set.
    #[serde(default)]
    pub portal_url: Option<String>,
}

/// No DNS seeds exist yet (see `crate::seeds`).
fn default_dns_seeds() -> Vec<String> {
    Vec::new()
}

fn default_light_client_summary_port() -> u16 { 0 }

#[cfg(test)]
mod quorum_tip_tests {
    use super::quorum_tip;
    #[test]
    fn one_liar_cannot_raise_the_tip() {
        assert_eq!(quorum_tip(&[100, 50], 2), Some(50));
        assert_eq!(quorum_tip(&[1_000_000, 50, 52], 2), Some(52));
    }
    #[test]
    fn too_few_reports_gives_none() {
        assert_eq!(quorum_tip(&[100], 2), None);
        assert_eq!(quorum_tip(&[], 1), None);
    }
    #[test]
    fn single_keystone_mode_takes_the_highest() {
        assert_eq!(quorum_tip(&[70], 1), Some(70));
        assert_eq!(quorum_tip(&[70, 10], 1), Some(70));
    }
}

#[cfg(test)]
mod beacon_genesis_init_tests {
    use super::*;
    use crate::mmr_client::multi_chain_client::MultiChainClient;
    use crate::mmr_client::storage::InMemoryStorage;

    #[test]
    fn known_networks_have_a_trusted_genesis_and_unknown_fails() {
        for n in ["mainnet", "testnet1", "testnet3", "testnet2", "devnet", "testnet-stress"] {
            let g = beacon_genesis_block_data(n, None).unwrap_or_else(|e| panic!("{n}: {e}"));
            assert_eq!(g.height(), 0, "{n}");
        }
        assert!(beacon_genesis_block_data("nope", None).is_err());
        assert!(beacon_genesis_block_data("testnet-stress", Some("/no/such/file.toml")).is_err());
    }

    #[test]
    fn network_info_reports_the_genesis_shard_count() {
        // Chains at genesis, as listed in the reference (section 5).
        for (n, count) in [("testnet1", 3), ("testnet2", 15), ("testnet3", 63), ("testnet-stress", 3)] {
            let v = network_info_json(n, None);
            assert_eq!(v["genesis_shard_count"], count, "{n}: {v}");
            assert_eq!(v["network"], n);
            assert_eq!(v["source"], "preset");
            assert!(v["epoch_length"].as_u64().unwrap_or(0) > 0, "{n}: {v}");
            let hash = v["genesis_hash"].as_str().unwrap_or_default();
            assert!(hash.len() == 64 && hash.bytes().all(|c| c.is_ascii_hexdigit()), "{n}: {v}");
            if let Some(pinned) = beacon_genesis_config(n, None).unwrap().expected_hash {
                assert_eq!(hash, hex::encode(pinned), "{n}: the published (pinned) form");
            }
        }
        // Unknown network or unreadable genesis file: an error field, no invented count.
        let bad = network_info_json("nope", None);
        assert!(bad.get("error").is_some() && bad.get("genesis_shard_count").is_none(), "{bad}");
        let missing = network_info_json("testnet2", Some("/no/such/file.toml"));
        assert!(missing.get("error").is_some() && missing.get("genesis_shard_count").is_none(), "{missing}");
    }

    #[test]
    fn portal_url_must_be_https_or_this_machine() {
        assert_eq!(portal_scenario_url("https://portal.hcrn.net").unwrap(), "https://portal.hcrn.net/portal/scenario");
        assert_eq!(portal_scenario_url(" https://203.0.113.5:8443/ ").unwrap(), "https://203.0.113.5:8443/portal/scenario");
        assert_eq!(portal_scenario_url("http://127.0.0.1:8090").unwrap(), "http://127.0.0.1:8090/portal/scenario");
        assert_eq!(portal_scenario_url("http://[::1]:8090").unwrap(), "http://[::1]:8090/portal/scenario");
        for bad in [
            "http://203.0.113.5:8090",
            "http://localhost.example.com",
            "ftp://portal.hcrn.net",
            "portal.hcrn.net",
            "https://portal.hcrn.net/portal/scenario",
            "https://u:p@portal.hcrn.net",
            "https://portal.hcrn.net?x=1",
            "https://",
        ] {
            assert!(portal_scenario_url(bad).is_err(), "{bad}");
        }
        if let Some(default) = DEFAULT_PORTAL_URL {
            let url = portal_scenario_url(default).expect("DEFAULT_PORTAL_URL must be a valid portal base");
            assert!(url.starts_with("https://") && url.contains(".hcrn.net/"), "{url}");
        }
    }

    #[tokio::test]
    async fn run_card_is_passed_through_and_failures_are_reported() {
        use axum::routing::get;
        let card = json!({ "title": "run", "status": "running", "genesis": { "hash": "ab".repeat(32) } });
        let served = card.clone();
        let app = axum::Router::new()
            .route("/portal/scenario", get(move || { let c = served.clone(); async move { Json(c) } }))
            .route("/bad/portal/scenario", get(|| async { "not json" }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let url = portal_scenario_url(&format!("http://127.0.0.1:{}", addr.port())).unwrap();
        assert_eq!(fetch_run_card(&url).await.unwrap(), card);
        let missing = format!("http://127.0.0.1:{}/nothing", addr.port());
        assert!(fetch_run_card(&missing).await.unwrap_err().contains("404"));
        let not_json = format!("http://127.0.0.1:{}/bad/portal/scenario", addr.port());
        assert!(fetch_run_card(&not_json).await.unwrap_err().contains("JSON"));
    }

    #[tokio::test]
    async fn init_creates_the_beacon_handler_once() {
        let mut client = MultiChainClient::new(Box::new(InMemoryStorage::new()));
        assert!(!client.has_beacon_chain());
        let cfg = FilamentNodeConfig { network: "testnet-stress".into(), ..FilamentNodeConfig::default() };
        init_beacon_for_config(&mut client, &cfg).await.unwrap();
        assert!(client.has_beacon_chain());
        init_beacon_for_config(&mut client, &cfg).await.unwrap(); // idempotent
        let bad = FilamentNodeConfig { network: "nope".into(), ..FilamentNodeConfig::default() };
        let mut c2 = MultiChainClient::new(Box::new(InMemoryStorage::new()));
        assert!(init_beacon_for_config(&mut c2, &bad).await.is_err());
    }
}

#[cfg(test)]
mod summary_url_port_zero_tests {
    use super::light_client_summary_url;
    #[test]
    fn port_zero_keeps_endpoint_port_and_nonzero_swaps() {
        assert_eq!(light_client_summary_url("http://127.0.0.1:18082", 0).as_deref(), Some("http://127.0.0.1:18082"));
        assert_eq!(light_client_summary_url("http://127.0.0.1:18082", 8080).as_deref(), Some("http://127.0.0.1:8080"));
    }

    #[test]
    fn trailing_slash_and_portless_urls_are_kept() {
        assert_eq!(light_client_summary_url("http://34.88.75.70:18180/", 0).as_deref(), Some("http://34.88.75.70:18180"));
        assert_eq!(light_client_summary_url("https://k1.hcrn.net", 0).as_deref(), Some("https://k1.hcrn.net"));
        assert_eq!(light_client_summary_url("https://k1.hcrn.net/", 443).as_deref(), Some("https://k1.hcrn.net:443"));
        assert_eq!(light_client_summary_url("http://[::1]:18180", 0).as_deref(), Some("http://[::1]:18180"));
        assert_eq!(light_client_summary_url("http://[::1]", 8080).as_deref(), Some("http://[::1]:8080"));
    }

    #[test]
    fn paths_and_bad_ports_are_skipped() {
        assert_eq!(light_client_summary_url("http://host:18180/api", 0), None);
        assert_eq!(light_client_summary_url("http://host:port", 0), None);
        assert_eq!(light_client_summary_url("http://", 0), None);
    }

    #[test]
    fn default_keeps_each_keystone_url_port() {
        let cfg = super::FilamentNodeConfig {
            keystone_endpoint: Some("http://34.88.75.70:18180".into()),
            keystone_rest_endpoints: vec!["http://34.88.250.206:18180/".into()],
            ..super::FilamentNodeConfig::default()
        };
        assert_eq!(cfg.light_client_summary_port, 0);
        assert_eq!(
            cfg.light_client_summary_urls(),
            vec!["http://34.88.250.206:18180".to_string(), "http://34.88.75.70:18180".to_string()]
        );
    }

    #[test]
    fn one_keystone_written_twice_counts_once() {
        let cfg = super::FilamentNodeConfig {
            keystone_endpoint: Some("http://34.88.75.70:18180".into()),
            keystone_rest_endpoints: vec!["http://34.88.75.70:18180/".into()],
            ..super::FilamentNodeConfig::default()
        };
        assert_eq!(cfg.light_client_summary_urls(), vec!["http://34.88.75.70:18180".to_string()]);
    }
}

fn default_keystone_rest_port() -> u16 { 7379 }

fn default_keystone_p2p_port() -> u16 { 18334 }

fn default_enable_p2p() -> bool { true }

fn default_listen_beacon() -> bool { true }

fn default_p2p_listen() -> String { "127.0.0.1:0".into() }

fn default_confirmation_depth() -> u32 { 6 }

/// The configured confirmation depth, or the library default when it is 0 (same rule as the invoice paths).
fn effective_confirmation_depth(configured: u32) -> u32 {
    if configured == 0 {
        crate::mmr_client::watch_notify::MIN_CONFIRMATION_DEPTH
    } else {
        configured
    }
}

/// What the FI-5 mempool watch tells the UI about one pending transaction (W-8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PendingTxEvent {
    /// `confirmations >= depth`: `tx_confirmed`, and the watch stops.
    Confirmed,
    /// In a block but not yet `depth` deep: `tx_pending` with height and confirmations.
    InBlock,
    /// In the wallet history with no block yet: `tx_mempool`, once.
    Mempool,
}

fn pending_tx_event(confirmations: u32, height: Option<u32>, depth: u32) -> PendingTxEvent {
    if confirmations >= depth {
        PendingTxEvent::Confirmed
    } else if confirmations >= 1 || height.is_some() {
        PendingTxEvent::InBlock
    } else {
        PendingTxEvent::Mempool
    }
}

/// Consecutive 5 s ticks a transaction that was in a block must be missing from a non-empty wallet history
/// before the UI is told it left the block. The history is refreshed every 6 ticks, so 12 spans two refreshes
/// (one lagging endpoint does not announce anything).
const MISSING_TICKS_BEFORE_LEFT_BLOCK: u32 = 12;

/// What the mempool watch does for one pending transaction on one tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WatchAction {
    /// Buried `confirmation_depth` deep: final notification, stop watching.
    Confirmed,
    /// First time seen in a block: "in a block" notification and `tx_pending`.
    EnteredBlock,
    /// Still in a block, confirmations or height changed: `tx_pending` only.
    Progress,
    /// Was in a block and is no longer seen in one: warning and `tx_left_block`; keep watching.
    LeftBlock,
    /// In the history with no block, not announced before: `tx_mempool`.
    Mempool,
    Quiet,
}

/// Per-transaction memory of the watch (not persisted: a restart forgets it).
#[derive(Debug, Default)]
struct PendingWatch {
    /// (confirmations, height) last announced for a transaction that is in a block.
    in_block: HashMap<String, (u32, Option<u32>)>,
    /// Consecutive ticks such a transaction has been missing from the history.
    missing: HashMap<String, u32>,
    /// For a transaction the history does not show: ticks since the indexer was asked about it, and its last answer.
    asked: HashMap<String, (u32, Option<StatusAnswer>)>,
}

/// The indexer's word on one payment: `Some((confirmations, height))` when it is in a block.
type StatusAnswer = Option<(u32, Option<u32>)>;

/// Ticks between two questions about the same payment (30 s, the pace of the history refresh).
const ASK_STATUS_EVERY: u32 = 6;

impl PendingWatch {
    /// `row` is the matching history row as (confirmations, height). `history_empty` marks a history with no
    /// rows at all, which a failed fetch also produces: it is no evidence that anything left a block.
    fn observe(
        &mut self,
        txid: &str,
        row: Option<(u32, Option<u32>)>,
        history_empty: bool,
        depth: u32,
        seen_in_mempool: bool,
    ) -> WatchAction {
        let Some((confirmations, height)) = row else {
            if history_empty || !self.in_block.contains_key(txid) {
                self.missing.remove(txid);
                return WatchAction::Quiet;
            }
            let ticks = self.missing.entry(txid.to_string()).or_insert(0);
            *ticks += 1;
            if *ticks >= MISSING_TICKS_BEFORE_LEFT_BLOCK {
                self.forget(txid);
                return WatchAction::LeftBlock;
            }
            return WatchAction::Quiet;
        };
        self.missing.remove(txid);
        match pending_tx_event(confirmations, height, depth) {
            PendingTxEvent::Confirmed => {
                self.forget(txid);
                WatchAction::Confirmed
            }
            PendingTxEvent::InBlock => match self.in_block.insert(txid.to_string(), (confirmations, height)) {
                None => WatchAction::EnteredBlock,
                Some(previous) if previous != (confirmations, height) => WatchAction::Progress,
                Some(_) => WatchAction::Quiet,
            },
            PendingTxEvent::Mempool => {
                if self.in_block.remove(txid).is_some() {
                    WatchAction::LeftBlock
                } else if !seen_in_mempool {
                    WatchAction::Mempool
                } else {
                    WatchAction::Quiet
                }
            }
        }
    }

    fn forget(&mut self, txid: &str) {
        self.in_block.remove(txid);
        self.missing.remove(txid);
        self.asked.remove(txid);
    }

    /// True when it is time to ask the indexer about `txid` again; counts the tick otherwise.
    fn ask_due(&mut self, txid: &str) -> bool {
        let (ticks, _) = self.asked.entry(txid.to_string()).or_insert((ASK_STATUS_EVERY, None));
        *ticks += 1;
        if *ticks > ASK_STATUS_EVERY {
            *ticks = 1;
            return true;
        }
        false
    }
}

impl Default for FilamentNodeConfig {
    fn default() -> Self {
        Self {
            network: "testnet1".into(),
            port: 7380,
            node_endpoint: None,
            keystone_endpoint: None,
            keystone_rest_endpoints: Vec::new(),
            data_dir: "./filament-data".into(),
            manual_peers: Vec::new(),
            dns_seeds: default_dns_seeds(),
            light_client_summary_port: default_light_client_summary_port(),
            keystone_rest_port: default_keystone_rest_port(),
            keystone_p2p_port: default_keystone_p2p_port(),
            enable_p2p: default_enable_p2p(),
            listen_beacon: default_listen_beacon(),
            p2p_listen: default_p2p_listen(),
            confirmation_depth: default_confirmation_depth(),
            bitcoin_anchor_hex: None,
            genesis_file: None,
            allow_single_keystone: false,
            thin_sync: false,
            thin_shards: Vec::new(),
            signing_key_file: None,
            indexer_endpoints: Vec::new(),
            sam_policy_urls: Vec::new(),
            sam_policy_issuer_pks: Vec::new(),
            sam_policy_pack: String::new(),
            sam_policy_entitlement: String::new(),
            portal_url: None,
        }
    }
}

impl FilamentNodeConfig {
    /// POL-2 / POL-6 policy channel settings (URLs, issuer keys, pack, entitlement).
    pub fn sam_policy_channel(&self) -> Result<crate::mmr_client::sam_policy_cache::SamPolicyChannel, String> {
        let entitlement = if self.sam_policy_entitlement.trim().is_empty() {
            None
        } else {
            Some(self.sam_policy_entitlement.clone())
        };
        crate::mmr_client::sam_policy_cache::SamPolicyChannel::from_config(
            self.sam_policy_urls.clone(),
            &self.sam_policy_issuer_pks,
            self.sam_policy_pack.clone(),
            entitlement,
        )
    }
}

/// Beacon genesis block Filament trusts as its verification anchor, derived
/// from a genesis config it already knows (the file, else the compiled-in
/// preset for `network`) — never from a Keystone's answer.
pub fn beacon_genesis_block_data(
    network: &str,
    genesis_file: Option<&str>,
) -> Result<network_common::common::proofs::BlockData, String> {
    use network_common::common::genesis::GenesisGenerator;
    let beacon = beacon_genesis_config(network, genesis_file)?;
    let block = GenesisGenerator::generate_beacon_genesis(&beacon)?;
    Ok(network_common::common::proofs::BlockData::from(&block))
}

/// The beacon genesis config Filament trusts (file, else the preset for `network`).
pub fn beacon_genesis_config(
    network: &str,
    genesis_file: Option<&str>,
) -> Result<network_common::common::genesis::genesis_config::BeaconGenesisConfig, String> {
    use network_common::common::genesis::genesis_config::{BeaconGenesisConfig, NetworkGenesisConfig};
    Ok(if let Some(path) = genesis_file {
        NetworkGenesisConfig::from_file(std::path::Path::new(path))?.beacon
    } else {
        match network {
            "mainnet" => BeaconGenesisConfig::mainnet(),
            "testnet1" => BeaconGenesisConfig::testnet1(),
            "testnet3" => BeaconGenesisConfig::testnet3(),
            "testnet2" => BeaconGenesisConfig::testnet2(),
            "devnet" => BeaconGenesisConfig::devnet(),
            "testnet-stress" => BeaconGenesisConfig::testnet_stress(),
            other => {
                return Err(format!(
                    "unknown network '{other}': no trusted beacon genesis (pass --genesis-file)"
                ))
            }
        }
    })
}

/// What the thin beacon sync checks headers against, from the same trusted
/// genesis source as [`beacon_genesis_block_data`] (never from a Keystone).
pub fn thin_sync_params(
    network: &str,
    genesis_file: Option<&str>,
) -> Result<crate::mmr_client::thin_sync::ThinSyncParams, String> {
    let g = beacon_genesis_config(network, genesis_file)?;
    Ok(crate::mmr_client::thin_sync::ThinSyncParams {
        bitcoin_anchor_hash: g.bitcoin_anchor_hash,
        initial_target: g.max_target,
        genesis_asserted_s_bits: g.asserted_s_bits,
        schedule: Some(network_common::expand_voting::ExpansionSchedule {
            initial_shard_count: g.shard_expansion.initial_shard_count,
            step_numerator: g.shard_expansion.step_numerator,
            step_denominator: g.shard_expansion.step_denominator,
            epoch_length: g.shard_expansion.epoch_length,
        }),
    })
}

/// Create the beacon chain handler from the trusted genesis (idempotent).
/// Without it no peer chain summary can be verified, so startup must fail
/// loudly rather than sit at "bootstrapping" forever.
pub async fn init_beacon_for_config(
    client: &mut MultiChainClient,
    config: &FilamentNodeConfig,
) -> Result<(), String> {
    if client.has_beacon_chain() {
        return Ok(());
    }
    let genesis = beacon_genesis_block_data(&config.network, config.genesis_file.as_deref())?;
    // Epoch length is a genesis parameter of this network (a Keystone never supplies it).
    let beacon_cfg = beacon_genesis_config(&config.network, config.genesis_file.as_deref())?;
    client.set_epoch_length(beacon_cfg.shard_expansion.epoch_length);
    client.set_shard_calibration(beacon_cfg.shard_calibration);
    client.init_beacon_chain(genesis).await
}

impl FilamentNodeConfig {
    /// Keystones that must agree on a shard tip before it can confirm an invoice.
    pub fn required_keystones(&self) -> usize {
        if self.allow_single_keystone { 1 } else { 2 }
    }

    /// Anchor used for Path-2 MMR proof verification: configured hex override,
    /// else zeros (caller should prefer live beacon state when available).
    pub fn configured_bitcoin_anchor(&self) -> Option<[u8; 32]> {
        let hex = self.bitcoin_anchor_hex.as_ref()?;
        let hex = hex.trim().trim_start_matches("0x").trim_start_matches("0X");
        if hex.len() != 64 {
            return None;
        }
        let Ok(bytes) = hex::decode(hex) else {
            return None;
        };
        if bytes.len() != 32 {
            return None;
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes);
        Some(out)
    }
}

impl FilamentNodeConfig {
    /// MNT-1: the full, de-duplicated list of Keystone REST endpoints this
    /// wallet should query — `keystone_rest_endpoints` plus the legacy
    /// single-URL `keystone_endpoint`/`node_endpoint` fields, so existing
    /// config files keep working unedited. `keystone_rest_endpoints` comes
    /// first (explicit multi-endpoint config takes priority ordering).
    pub fn all_keystone_endpoints(&self) -> Vec<String> {
        let mut eps = self.keystone_rest_endpoints.clone();
        for legacy in [&self.keystone_endpoint, &self.node_endpoint].into_iter().flatten() {
            if !eps.contains(legacy) {
                eps.push(legacy.clone());
            }
        }
        eps
    }

    /// PD-INT-1: configured Keystone REST endpoints plus any peers returned
    /// by `PeerDiscovery::resolve()` (cache → manual → hardcoded seeds).
    pub fn effective_keystone_endpoints(
        &self,
        cache: Option<&crate::peer_cache::PeerCache>,
    ) -> Vec<String> {
        let configured = self.all_keystone_endpoints();
        if let Some(cache) = cache {
            return crate::peer_discovery::merge_discovery_keystone_endpoints(
                &configured,
                cache,
                &self.manual_peers,
                &self.dns_seeds,
                &self.network,
                self.keystone_rest_port,
            );
        }
        if let Ok(cache) = crate::peer_cache::PeerCache::open(std::path::Path::new(&self.data_dir)) {
            return crate::peer_discovery::merge_discovery_keystone_endpoints(
                &configured,
                &cache,
                &self.manual_peers,
                &self.dns_seeds,
                &self.network,
                self.keystone_rest_port,
            );
        }
        configured
    }

    /// Live sync loop: every configured Keystone's light-client API URL,
    /// derived from `all_keystone_endpoints()`: the endpoint itself by
    /// default, or its host on `light_client_summary_port` when that is set
    /// (see the field doc). An endpoint with a path is skipped rather than
    /// guessed at.
    pub fn light_client_summary_urls(&self) -> Vec<String> {
        unique_summary_urls(self.all_keystone_endpoints(), self.light_client_summary_port)
    }

    /// PD-INT-1: light-client summary URLs derived from discovery-aware endpoints.
    pub fn effective_light_client_summary_urls(
        &self,
        cache: Option<&crate::peer_cache::PeerCache>,
    ) -> Vec<String> {
        unique_summary_urls(self.effective_keystone_endpoints(cache), self.light_client_summary_port)
    }

    /// PD-UI-4: record a user-added peer in `manual_peers` (idempotent).
    pub fn upsert_manual_peer(&mut self, host: impl Into<String>, port: u16) -> bool {
        let host = host.into();
        if self.manual_peers.iter().any(|(h, p)| h == &host && *p == port) {
            return false;
        }
        self.manual_peers.push((host, port));
        true
    }

    /// PD-UI-4: drop a user-added peer from `manual_peers`.
    pub fn drop_manual_peer(&mut self, host: &str, port: u16) -> bool {
        let before = self.manual_peers.len();
        self.manual_peers.retain(|(h, p)| !(h == host && *p == port));
        self.manual_peers.len() < before
    }
}

/// Parse `host:port` using the last `:` as the port separator.
pub fn parse_host_port(addr: &str) -> Result<(String, u16), String> {
    let addr = addr.trim();
    let Some((host, port_str)) = addr.rsplit_once(':') else {
        return Err(format!("invalid host:port address: {addr}"));
    };
    if host.is_empty() {
        return Err(format!("invalid host:port address: {addr}"));
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| format!("invalid port in address: {addr}"))?;
    Ok((host.to_string(), port))
}

/// Summary URLs of `endpoints`, each once: `http://h:1` and `http://h:1/` are one Keystone and must not
/// count twice toward the quorum.
fn unique_summary_urls(endpoints: Vec<String>, light_client_summary_port: u16) -> Vec<String> {
    let mut urls: Vec<String> = Vec::new();
    for url in endpoints.iter().filter_map(|ep| light_client_summary_url(ep, light_client_summary_port)) {
        if !urls.contains(&url) {
            urls.push(url);
        }
    }
    urls
}

/// See `FilamentNodeConfig::light_client_summary_urls`.
///
/// Port 0 keeps the endpoint as written (its own port, or the scheme's default port when it
/// has none, e.g. `https://k1.hcrn.net` behind a TLS proxy). A non-zero port replaces the
/// endpoint's port. A trailing `/` is ignored; an endpoint with a path is skipped.
fn light_client_summary_url(endpoint: &str, light_client_summary_port: u16) -> Option<String> {
    let endpoint = endpoint.trim().trim_end_matches('/');
    let (scheme, authority) = match endpoint.split_once("://") {
        Some((scheme, rest)) => (format!("{scheme}://"), rest),
        None => (String::new(), endpoint),
    };
    if authority.is_empty() || authority.contains('/') {
        return None;
    }
    // The last `:` is a port separator only outside an IPv6 literal (`[::1]` has no port).
    let host = match authority.rsplit_once(':') {
        Some((host, port)) if !port.contains(']') => {
            port.parse::<u16>().ok()?;
            host
        }
        _ => authority,
    };
    if host.is_empty() {
        return None;
    }
    if light_client_summary_port == 0 {
        return Some(format!("{scheme}{authority}"));
    }
    Some(format!("{scheme}{host}:{light_client_summary_port}"))
}

/// PD-INT-1: run peer discovery at startup — merge resolved peers into the
/// wallet's Keystone REST endpoint list so the sync loop can *try* them.
///
/// F2: does **not** insert discovery entries into `MultiChainClient`. Trust
/// (`/sync/trust`, `min_peers_for_trust`) only counts peers that have
/// answered a real summary/thin request (`PeerConnection.reached`). Guessed
/// REST URLs still get polled; a never-reached host cannot satisfy `required`.
pub async fn apply_startup_peer_discovery(
    config: &FilamentNodeConfig,
    wallet: &mut FilamentWallet,
    _client: &mut MultiChainClient,
) {
    let data_dir = std::path::Path::new(&config.data_dir);
    let cache = match crate::peer_cache::PeerCache::open(data_dir) {
        Ok(c) => c,
        Err(e) => {
            log::warn!("PeerCache::open failed ({}); skipping startup discovery", e);
            return;
        }
    };

    // Drop any retired-domain hosts left in an older peer cache file.
    let purged = cache.purge_retired_seed_hosts();
    if purged > 0 {
        info!("F2: purged {purged} retired-domain peer-cache entr(y/ies)");
    }

    // PD-INT-2: resolve DNS seeds into the cache before synchronous resolve().
    let dns_written = crate::dns_seeds::refresh_dns_seeds_into_cache(
        &cache,
        &config.dns_seeds,
        crate::dns_seeds::DEFAULT_DNS_SEED_PORT,
    )
    .await;
    if dns_written > 0 {
        info!("PD-INT-2: cached {dns_written} DNS seed peer(s) at startup");
    }

    // Operator-configured endpoints are used at once. The ones discovery added are guesses (a P2P host
    // with the default REST port): they stay out of the wallet's fee query and transaction submit until
    // a sync round has been answered by them (`promote_answered_wallet_endpoints`).
    let configured = config.all_keystone_endpoints();
    let discovered: Vec<String> = config
        .effective_keystone_endpoints(Some(&cache))
        .into_iter()
        .filter(|e| !configured.contains(e))
        .collect();
    wallet.set_keystone_endpoints(configured);
    wallet.set_discovered_keystone_endpoints(discovered);
}

/// After a sync round: every discovered endpoint whose chain-summary URL answered (is a reached peer in
/// the client) becomes usable for wallet requests. The reached set is keyed by the summary URL the sync
/// loop uses as peer id, so the endpoint is mapped to it the same way the loop derives it.
pub(crate) async fn promote_answered_wallet_endpoints(
    wallet: &RwLock<FilamentWallet>,
    client: &MultiChainClient,
    light_client_summary_port: u16,
) -> usize {
    if wallet.read().await.unreached_keystone_endpoints().is_empty() {
        return 0;
    }
    let reached: std::collections::HashSet<String> = client
        .get_peers()
        .await
        .into_iter()
        .filter(|p| p.reached)
        .map(|p| p.peer_id)
        .collect();
    wallet.write().await.promote_reached_keystone_endpoints(|ep| {
        reached.contains(ep)
            || light_client_summary_url(ep, light_client_summary_port).is_some_and(|u| reached.contains(&u))
    })
}

// ── Notification ring ─────────────────────────────────────────────────────────

pub use crate::mmr_client::alerts::{NotifRing, Notification};

// ── Log ring ──────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEntry {
    pub id: u64,
    pub ts: u64,
    pub level: String,
    pub msg: String,
    pub src: String,
}

pub struct LogRing {
    items: VecDeque<LogEntry>,
    next_id: u64,
}

impl LogRing {
    pub fn new() -> Self {
        Self { items: VecDeque::new(), next_id: 1 }
    }

    pub fn push(&mut self, level: &str, msg: &str, src: &str) {
        let id = self.next_id;
        self.next_id += 1;
        self.items.push_front(LogEntry {
            id, ts: now_ms(), level: level.into(), msg: msg.into(), src: src.into(),
        });
        if self.items.len() > 500 {
            self.items.pop_back();
        }
    }

    pub fn recent(&self, n: usize) -> Vec<LogEntry> {
        self.items.iter().take(n).cloned().collect()
    }
}

// ── FlyClient sync stats ──────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainSyncEntry {
    pub chain_id: u32,
    pub label: String,
    pub phase: String,
    pub height: u32,
    pub tip: u32,
    pub progress: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncStats {
    pub phase: String,
    pub progress: f64,
    pub tip_height: u32,
    pub synced_height: u32,
    pub sample_count: u32,
    pub sample_target: u32,
    pub peaks_count: u32,
    pub proof_bytes_rx: u64,
    pub spv_bytes_saved: u64,
    pub bandwidth_ratio: f64,
    pub confidence: f64,
    pub last_proof_ms: Option<f64>,
    pub chains: Vec<ChainSyncEntry>,
}

impl SyncStats {
    fn new() -> Self {
        Self {
            phase: "bootstrapping".into(),
            progress: 0.0,
            tip_height: 0,
            synced_height: 0,
            sample_count: 0,
            sample_target: 320,
            peaks_count: 18,
            proof_bytes_rx: 0,
            spv_bytes_saved: 0,
            bandwidth_ratio: 0.014,
            confidence: 0.0,
            last_proof_ms: None,
            chains: Vec::new(),
        }
    }

    fn update(&mut self, status: &ChainSyncStatus, tip: u32) {
        self.tip_height = tip;
        if is_genesis_only(status, tip) {
            self.phase = "genesis_only".into();
            self.progress = 0.0;
            self.synced_height = 0;
            return;
        }
        match status {
            ChainSyncStatus::Synced => {
                self.phase = "synced".into();
                self.progress = 1.0;
                self.synced_height = tip;
                self.sample_count = self.sample_target;
                self.confidence = 0.9999;
                self.proof_bytes_rx = 173_000;
                self.spv_bytes_saved = 12_000_000;
            }
            ChainSyncStatus::Syncing { current_height, target_height, progress_percent } => {
                self.phase = "syncing".into();
                self.progress = *progress_percent as f64 / 100.0;
                self.synced_height = *current_height;
                self.tip_height = *target_height;
                self.sample_count = (self.sample_target as f64 * self.progress) as u32;
                self.confidence = self.progress * 0.9999;
                self.proof_bytes_rx = (173_000.0 * self.progress) as u64;
                self.spv_bytes_saved = (12_000_000.0 * self.progress) as u64;
            }
            ChainSyncStatus::NotStarted => {
                self.phase = "bootstrapping".into();
                self.progress = 0.0;
            }
            ChainSyncStatus::Paused => {
                self.phase = "paused".into();
            }
            ChainSyncStatus::Error { .. } => {
                self.phase = "error".into();
            }
            // MNT-6: chain state may be current, but not enough independent
            // peers are connected to trust it — surfaced distinctly rather
            // than folded into "synced".
            ChainSyncStatus::InsufficientPeers { .. } => {
                self.phase = "insufficient_peers".into();
                self.confidence = 0.0;
            }
        }
    }
}

// ── Config persistence ────────────────────────────────────────────────────────

fn config_path(data_dir: &str) -> PathBuf {
    PathBuf::from(data_dir).join("config.toml")
}

async fn save_config_to_disk(cfg: &FilamentNodeConfig) {
    let path = config_path(&cfg.data_dir);
    let toml_str = match toml::to_string_pretty(cfg) {
        Ok(s) => s,
        Err(e) => { log::warn!("config serialize: {}", e); return; }
    };
    if let Some(parent) = path.parent() {
        let _ = tokio::fs::create_dir_all(parent).await;
    }
    if let Err(e) = tokio::fs::write(&path, toml_str).await {
        log::warn!("config write {:?}: {}", path, e);
    }
}

/// PD-UI-4: atomically persist `FilamentNodeConfig` to `<data_dir>/config.toml`.
pub async fn save_filament_config(cfg: &FilamentNodeConfig) {
    save_config_to_disk(cfg).await;
}

pub async fn load_config_from_disk(data_dir: &str) -> Option<FilamentNodeConfig> {
    let path = config_path(data_dir);
    let bytes = tokio::fs::read_to_string(&path).await.ok()?;
    toml::from_str(&bytes).ok()
}

// ── Pending TX watch (FI-5) ───────────────────────────────────────────────────

#[derive(Clone, Serialize)]
pub struct PendingTxMeta {
    txid:         String,
    shard_id:     u16,
    amount_atoms: u64,
    submitted_ms: u64,
    /// True once we see it in wallet history with confirmations == 0.
    seen_in_mempool: bool,
    /// Signed wire hex for advisory indexer stage (`POST /tx/status`, F-IDX-2).
    /// Empty when the caller did not hand us the record (e.g. escrow recover).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    tx_hex: String,
    /// Inputs this send spent (F-IDX-1). Indexer history has no txid, so FI-5
    /// matches spend rows by these outpoints instead.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    spent_outpoints: Vec<crate::mmr_client::filament_wallet::SpentOutpoint>,
    #[serde(default)]
    beacon: bool,
    /// Address of the sending account, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    owner: Option<String>,
}

/// No block took a payment whose last height was `expiry` (0: none), and `tip` is past the margin a reorg may need.
fn payment_expired(expiry: u32, tip: Option<u32>, in_block: bool) -> bool {
    expiry > 0 && !in_block && tip.is_some_and(|t| t > expiry.saturating_add(crate::mmr_client::coin_holds::EXPIRY_MARGIN))
}

/// Remember which account sent a watched payment, so that its alerts name the account.
fn set_owner(pending: &Mutex<HashMap<String, PendingTxMeta>>, txid: &str, owner: &str) {
    if let Some(meta) = pending.lock().ok().as_mut().and_then(|map| map.get_mut(txid)) {
        meta.owner = Some(owner.to_string());
    }
}

impl PendingTxMeta {
    fn new(
        txid: String,
        shard_id: u16,
        amount_atoms: u64,
        tx_hex: String,
        spent_outpoints: Vec<crate::mmr_client::filament_wallet::SpentOutpoint>,
        beacon: bool,
    ) -> Self {
        Self { txid, shard_id, amount_atoms, submitted_ms: now_ms(), seen_in_mempool: false, tx_hex, spent_outpoints, beacon, owner: None }
    }
}

/// The desktop app's alerts and the sends it still watches. The HTTP server keeps the same two in
/// [`FilamentAppState`].
#[derive(Clone)]
pub struct AlertCenter {
    pub notifs: Arc<Mutex<NotifRing>>,
    pending_txids: Arc<Mutex<HashMap<String, PendingTxMeta>>>,
}

impl Default for AlertCenter {
    fn default() -> Self {
        Self { notifs: Arc::new(Mutex::new(NotifRing::new())), pending_txids: Arc::default() }
    }
}

impl AlertCenter {
    pub fn alert(&self, a: Alert) {
        if let Ok(mut r) = self.notifs.lock() { r.alert(a); }
    }

    /// The account that sent a watched transaction.
    pub fn sent_by(&self, txid: &str, owner: &str) {
        set_owner(&self.pending_txids, txid, owner);
    }

    /// Watch a transaction this wallet sent: alerts when it enters a block, leaves it, and is confirmed.
    pub fn watch_outbound(
        &self,
        txid: String,
        shard_id: u16,
        amount_atoms: u64,
        tx_hex: String,
        spent_outpoints: Vec<crate::mmr_client::filament_wallet::SpentOutpoint>,
        beacon: bool,
    ) {
        if let Ok(mut map) = self.pending_txids.lock() {
            map.insert(txid.clone(), PendingTxMeta::new(txid, shard_id, amount_atoms, tx_hex, spent_outpoints, beacon));
        }
    }
}

/// F-IDX-1 / FI-5: does this history row belong to the watched send?
/// Prefer spent-outpoint identity (indexer rows have empty `txid`); fall back
/// to txid equality for legacy / local-only rows that still carry one.
fn pending_matches_history(
    meta: &PendingTxMeta,
    h: &crate::mmr_client::filament_wallet::TxHistoryEntry,
) -> bool {
    if !meta.spent_outpoints.is_empty() {
        if h.kind != "send" || h.beacon != meta.beacon {
            return false;
        }
        if !meta.beacon && h.shard_id != meta.shard_id {
            return false;
        }
        return meta
            .spent_outpoints
            .iter()
            .any(|op| h.is_outpoint(op.height, op.output_idx));
    }
    !meta.txid.is_empty() && h.txid == meta.txid
}

// ── F2F inbox ─────────────────────────────────────────────────────────────────

#[derive(Clone, Serialize)]
pub struct F2fInboxItem {
    pub from_address: String,
    pub msg_type:     String,
    pub received_ms:  u64,
    pub raw:          Value,
}

/// Subscribe to `ClientEvent::F2fReceived`, decrypt, decode, and append to `f2f_inbox`.
///
/// Shared by the HTTP server (`FilamentAppState`) and the Tauri desktop app.
/// Optional `notifs` / `sse_tx` hooks are used by the HTTP server only.
///
/// Path-2 item 11: inbound `PaymentProof` also calls `InvoiceStore::apply_hints`
/// so hybrid outpoint matching is live (not inbox-only).
pub async fn wire_f2f_inbox_subscription(
    client:    Arc<RwLock<MultiChainClient>>,
    wallet:    Arc<RwLock<FilamentWallet>>,
    f2f_inbox: Arc<Mutex<VecDeque<F2fInboxItem>>>,
    data_dir:  std::path::PathBuf,
    notifs:    Option<Arc<Mutex<NotifRing>>>,
    sse_tx:    Option<broadcast::Sender<String>>,
) {
    let f2f_seckey = wallet.read().await.f2f_seckey().to_owned();
    client.write().await.subscribe(Arc::new(move |event| {
        let ClientEvent::F2fReceived { recipient, payload } = event else { return; };
        use crate::mmr_client::f2f_crypto::f2f_decrypt;
        use crate::mmr_client::f2f::{f2f_decode, F2fMessage};
        let plain = match f2f_decrypt(&f2f_seckey, &payload) {
            Ok(p)  => p,
            Err(e) => {
                log::debug!("F2F decrypt failed for relay to {}: {}", hex::encode(recipient), e);
                return;
            }
        };
        let msg = match f2f_decode(&plain) {
            Ok(m)  => m,
            Err(e) => {
                log::warn!("F2F decode failed: {}", e);
                return;
            }
        };
        let (msg_type, raw) = match &msg {
            F2fMessage::InvoiceRequest(m) => (
                "invoice_request",
                json!({ "msg_id": hex::encode(m.msg_id) }),
            ),
            F2fMessage::PaymentProof(m) => {
                // Receiver side of hybrid matching: stamp outpoint hints before
                // the WatchAddress inclusion notif arrives.
                match crate::mmr_client::invoice::InvoiceStore::open(&data_dir) {
                    Ok(store) => {
                        if let Err(e) = store.apply_hints(
                            &m.invoice_id,
                            m.height_hint,
                            m.idx_hint,
                            m.txid,
                        ) {
                            log::warn!(
                                "F2F PaymentProof apply_hints for {}: {}",
                                hex::encode(m.invoice_id),
                                e
                            );
                        }
                    }
                    Err(e) => log::warn!("F2F PaymentProof: open InvoiceStore: {e}"),
                }
                (
                    "payment_proof",
                    json!({
                        "msg_id":     hex::encode(m.msg_id),
                        "invoice_id": hex::encode(m.invoice_id),
                        "txid":       hex::encode(m.txid),
                        "height_hint": m.height_hint,
                        "idx_hint":    m.idx_hint,
                    }),
                )
            }
            F2fMessage::PaymentAck(m) => (
                "payment_ack",
                json!({ "msg_id": hex::encode(m.msg_id), "invoice_id": hex::encode(m.invoice_id) }),
            ),
            F2fMessage::InvoiceCancel(m) => (
                "invoice_cancel",
                json!({ "msg_id": hex::encode(m.msg_id), "invoice_id": hex::encode(m.invoice_id), "reason": m.reason }),
            ),
            F2fMessage::Reject(m) => (
                "reject",
                json!({ "rejected_msg_id": hex::encode(m.rejected_msg_id), "reason": m.reason.to_string() }),
            ),
        };
        let item = F2fInboxItem {
            from_address: hex::encode(recipient),
            msg_type: msg_type.to_string(),
            received_ms: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64,
            raw,
        };
        if let Ok(mut inbox) = f2f_inbox.lock() {
            if inbox.len() >= 64 { inbox.pop_front(); }
            inbox.push_back(item);
        }
        if let Some(ref n) = notifs {
            if let Ok(mut ring) = n.lock() {
                ring.push("INFO", "f2f", "F2F message received",
                    &format!("Type: {}", msg_type), Some("messages"));
            }
        }
        if let Some(ref tx) = sse_tx {
            let _ = tx.send(json!({ "type": "f2f", "msg_type": msg_type }).to_string());
        }
    })).await;
}

// ── FUD-5: Watch notifications (LC-45..LC-47c) ─────────────────────────────

use std::sync::atomic::{AtomicU64, Ordering};

static HTTP_WATCH_SINCE: AtomicU64 = AtomicU64::new(0);

/// Stable token identifying this Filament instance to Keystone HTTP watch APIs.
pub fn watch_client_token(data_dir: &str, wallet_address: &str) -> Vec<u8> {
    format!("filament-watch:{data_dir}:{wallet_address}").into_bytes()
}

/// POST `/light/watch` to every configured Keystone when `watch_address` is called,
/// and also send ShishaNet `WatchAddress` over P2P when a PeerManager is live. The same connections carry
/// F2F relay messages both ways.
pub fn wire_watch_sender(
    client: &mut MultiChainClient,
    wallet: &FilamentWallet,
    config: &FilamentNodeConfig,
    p2p: Option<Arc<crate::mmr_client::filament_p2p::FilamentP2p>>,
) {
    let token = watch_client_token(&config.data_dir, wallet.address());
    let token_str = String::from_utf8_lossy(&token).into_owned();
    let endpoints = config.all_keystone_endpoints();
    if let Some(address) = hex::decode(wallet.address()).ok().and_then(|b| b.try_into().ok()) {
        client.set_relay_recipient(address);
    }
    if let Some(p2p) = p2p.clone() {
        client.set_relay_send_fn(Arc::new(move |recipient, payload| {
            let p2p = Arc::clone(&p2p);
            Box::pin(async move { p2p.send_relay_message(recipient, payload).await })
        }));
    }
    client.set_watch_address_fn(Arc::new(move |address, shard_id| {
        let body = json!({
            "address_hex": hex::encode(address),
            "shard_id": shard_id,
            "client_token": token_str,
        });
        for ep in &endpoints {
            let url = format!("{ep}/light/watch");
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                let url = url.clone();
                let body = body.clone();
                handle.spawn(async move {
                    let _ = reqwest::Client::new()
                        .post(&url)
                        .json(&body)
                        .send()
                        .await;
                });
            }
        }
        if let Some(ref p2p) = p2p {
            p2p.send_watch_address(address, shard_id);
        }
    }));
}

/// HTTP-only watch registration (no P2P PeerManager).
pub fn wire_http_watch_sender(
    client: &mut MultiChainClient,
    wallet: &FilamentWallet,
    config: &FilamentNodeConfig,
) {
    wire_watch_sender(client, wallet, config, None);
}

/// Start Filament P2P if enabled and dial targets exist (or always bind when
/// `enable_p2p` so inbound notifs work once peers connect later).
pub async fn maybe_start_filament_p2p(
    config: &FilamentNodeConfig,
    client: Arc<RwLock<MultiChainClient>>,
    peer_cache: Option<&crate::peer_cache::PeerCache>,
) -> Option<Arc<crate::mmr_client::filament_p2p::FilamentP2p>> {
    if !config.enable_p2p {
        return None;
    }
    let listen: std::net::SocketAddr = match config.p2p_listen.parse() {
        Ok(a) => a,
        Err(e) => {
            log::warn!("Filament P2P: bad p2p_listen {:?}: {e}", config.p2p_listen);
            return None;
        }
    };
    let dial = crate::mmr_client::filament_p2p::collect_p2p_dial_addrs(
        &config.manual_peers,
        peer_cache,
        &config.all_keystone_endpoints(),
        config.keystone_p2p_port,
    );
    match crate::mmr_client::filament_p2p::start_filament_p2p(
        &config.network,
        listen,
        dial,
        client,
        config.listen_beacon,
        // A network started from its own genesis file may reuse a known name, so the built-in hash does not apply.
        match config.genesis_file {
            Some(_) => None,
            None => crate::mmr_client::filament_p2p::genesis_hash_for_network(&config.network),
        },
    )
    .await
    {
        Ok(p2p) => {
            log::info!(
                "Filament P2P: listening on {} (manual+cache+REST-host dial; keystone_p2p_port={})",
                config.p2p_listen,
                config.keystone_p2p_port
            );
            Some(Arc::new(p2p))
        }
        Err(e) => {
            log::warn!("Filament P2P: failed to start: {e}");
            None
        }
    }
}

/// A pushed tip header starts the HTTP sync for that chain. The header itself is not the verified tip.
pub fn wire_tip_header_wake(
    p2p: &crate::mmr_client::filament_p2p::FilamentP2p,
    runtime: FilamentRuntime,
) {
    let wake = TipWake::new(runtime);
    p2p.set_tip_wake(Arc::new(move |chain_type, shard_id, header_bytes| {
        wake.on_header(chain_type, shard_id, header_bytes);
    }));
}

#[derive(Clone, Copy)]
struct AnnouncedTip {
    height: u32,
    parent: [u8; 32],
}

/// Shortest pause between two rounds started by pushed headers. A header is not verified before the round, so
/// without it one peer sending changing headers would keep this node polling every Keystone without a break.
/// Headers that arrive meanwhile are kept (the newest per chain) and served by the next round.
const TIP_WAKE_MIN_PAUSE: std::time::Duration = std::time::Duration::from_secs(2);

/// Coalesces tip-header pushes into HTTP rounds. One worker runs at a time.
struct TipWake {
    runtime: FilamentRuntime,
    beacon: Mutex<Option<AnnouncedTip>>,
    shards: Mutex<HashMap<u16, AnnouncedTip>>,
    running: std::sync::atomic::AtomicBool,
}

impl TipWake {
    fn new(runtime: FilamentRuntime) -> Arc<Self> {
        Arc::new(Self {
            runtime,
            beacon: Mutex::new(None),
            shards: Mutex::new(HashMap::new()),
            running: std::sync::atomic::AtomicBool::new(false),
        })
    }

    fn on_header(self: &Arc<Self>, chain_type: u8, shard_id: u16, header_bytes: Vec<u8>) {
        let Some((height, parent)) = crate::mmr_client::filament_p2p::announced_tip(chain_type, &header_bytes) else {
            return;
        };
        let this = Arc::clone(self);
        let Ok(handle) = tokio::runtime::Handle::try_current() else { return };
        handle.spawn(async move {
            if !this.needs_round(chain_type, shard_id, height, parent).await {
                return;
            }
            let announced = AnnouncedTip { height, parent };
            if chain_type == 0x00 {
                *this.beacon.lock().expect("tip wake beacon") = Some(announced);
            } else if chain_type == 0x01 {
                this.shards.lock().expect("tip wake shards").insert(shard_id, announced);
            } else {
                return;
            }
            this.kick();
        });
    }

    fn kick(self: &Arc<Self>) {
        use std::sync::atomic::Ordering;
        if self.running.compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst).is_err() {
            return;
        }
        let this = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                let beacon = this.beacon.lock().expect("tip wake beacon").take();
                let shards: Vec<(u16, AnnouncedTip)> = this.shards.lock().expect("tip wake shards").drain().collect();
                if beacon.is_none() && shards.is_empty() {
                    this.running.store(false, Ordering::SeqCst);
                    let again = this.beacon.lock().expect("tip wake beacon").is_some()
                        || !this.shards.lock().expect("tip wake shards").is_empty();
                    if again
                        && this.running.compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst).is_ok()
                    {
                        continue;
                    }
                    return;
                }
                this.run_pending(beacon, shards).await;
                tokio::time::sleep(TIP_WAKE_MIN_PAUSE).await;
            }
        });
    }

    async fn needs_round(&self, chain_type: u8, shard_id: u16, height: u32, parent: [u8; 32]) -> bool {
        use crate::mmr_client::filament_p2p::tip_push_needs_round;

        let thin = self.runtime.config.read().await.thin_sync;
        if chain_type == 0x01 && thin {
            let targets = self.runtime.thin_shard_targets().await;
            if !targets.contains(&shard_id) {
                return false;
            }
        }
        let client = self.runtime.client.read().await;
        if thin {
            let (tip_height, tip_parent) = if chain_type == 0x00 {
                held_thin_tip(client.thin_beacon_slot().as_ref().and_then(|slot| slot.state()))
            } else {
                held_thin_tip(client.thin_shard(shard_id).as_ref().and_then(|shard| shard.slot.state()))
            };
            return tip_push_needs_round(tip_height, tip_parent, height, parent);
        }
        // The summary path does not keep the tip header's parent. A re-announce of the height already held starts nothing.
        let tip = if chain_type == 0x00 {
            Some(client.beacon_tip_height().await)
        } else {
            client.get_shard_state(u32::from(shard_id)).await.ok().map(|state| state.height())
        };
        match tip {
            Some(held) if held == height => false,
            _ => true,
        }
    }

    async fn run_pending(&self, beacon: Option<AnnouncedTip>, shards: Vec<(u16, AnnouncedTip)>) {
        let _round = self.runtime.sync_round.lock().await;
        let (thin, data_dir, thin_args) = {
            let cfg = self.runtime.config.read().await;
            (
                cfg.thin_sync,
                cfg.data_dir.clone(),
                (cfg.network.clone(), cfg.genesis_file.clone(), cfg.required_keystones()),
            )
        };
        let cache = crate::peer_cache::PeerCache::open(std::path::Path::new(&data_dir)).ok();
        let urls = self
            .runtime
            .config
            .read()
            .await
            .effective_light_client_summary_urls(cache.as_ref());
        if urls.is_empty() {
            return;
        }
        if !thin {
            let still = match beacon {
                Some(ann) => self.needs_round(0x00, 0, ann.height, ann.parent).await,
                None => false,
            } || {
                let mut any = false;
                for (shard_id, ann) in &shards {
                    if self.needs_round(0x01, *shard_id, ann.height, ann.parent).await {
                        any = true;
                        break;
                    }
                }
                any
            };
            if still {
                let _ = self.runtime.sync_peer_chain_summaries_round(cache.as_ref()).await;
            }
            return;
        }
        let http = reqwest::Client::new();
        if let Some(ann) = beacon {
            if self.needs_round(0x00, 0, ann.height, ann.parent).await {
                self.runtime.thin_beacon_round(&http, &urls, thin_args.clone()).await;
            }
        }
        for (shard_id, ann) in shards {
            if self.needs_round(0x01, shard_id, ann.height, ann.parent).await {
                self.runtime
                    .thin_shard_rounds(&http, &urls, thin_args.clone(), Some(shard_id))
                    .await;
            }
        }
    }
}

fn held_thin_tip<S: crate::mmr_client::thin_chain::ThinState>(state: Option<&S>) -> (Option<u32>, Option<[u8; 32]>) {
    let Some(state) = state else { return (None, None) };
    let height = state.height();
    let parent = height
        .and_then(|height| state.prev_root_at(height))
        .map(<[u8; 32]>::from);
    (height, parent)
}

/// Re-register open invoices with Keystone after restart.
pub async fn restore_invoice_watch_registrations(
    client: &mut MultiChainClient,
    data_dir: &std::path::Path,
) {
    if let Ok(store) = crate::mmr_client::invoice::InvoiceStore::open(data_dir) {
        if let Ok(targets) = store.watch_registration_targets() {
            for (addr, shard_id) in targets {
                client.watch_address(addr, shard_id);
            }
        }
    }
}

/// IPP-WATCH-1: register `WatchAddress` for every shard escrow's policy hash, so Keystone pushes
/// the funding outputs (with inclusion proofs) without an indexer. Idempotent.
/// Watch the funding outputs of every escrow in `data_dir` and, when it is the process data dir, in every
/// account data folder under it.
pub fn register_escrow_watches(client: &mut MultiChainClient, data_dir: &std::path::Path) {
    for dir in crate::wallet::accounts::all_account_data_dirs(data_dir) {
        if let Ok(store) = crate::wallet::escrow::EscrowStore::open(&dir) {
            for (p, shard_id) in escrow_api::watch_targets(&store) {
                client.watch_address(p, shard_id);
            }
        }
    }
}

/// Highest tip that at least `required` of the reported tips reach (the
/// `required`-th largest value). `None` when fewer than `required` reports.
pub(crate) fn quorum_tip(reports: &[u32], required: usize) -> Option<u32> {
    let required = required.max(1);
    if reports.len() < required {
        return None;
    }
    let mut sorted = reports.to_vec();
    sorted.sort_unstable_by(|a, b| b.cmp(a));
    Some(sorted[required - 1])
}

/// Design §6 for a shard thin sync follows. `Confirmed` needs both:
/// 1. Filament's own verified tip (`status == synced`, i.e. a fresh Keystone quorum on a state it
///    checked block by block) at least `height + depth`; a Keystone's reported number counts for nothing;
/// 2. the paying block bound to that verified chain ([`bind_payment`], which includes the payment itself).
///
/// While the state is not `synced`, nothing advances.
/// Shards thin sync cannot follow (dynamically activated: no verified chain to bind to) get a
/// lower-assurance rule: depth from the Keystone tip *quorum*, and the paying output proved inside a
/// block record that at least `required` Keystones agree on. The invoice is labelled
/// `keystone_quorum`; see the design doc, "Dynamic shards".
async fn confirm_from_keystone_quorum(
    store: &crate::mmr_client::invoice::InvoiceStore,
    keystone_endpoints: &[String],
    sse_tx: Option<&broadcast::Sender<String>>,
    shard_id: u16,
    min_depth: u32,
    required: usize,
) {
    use crate::mmr_client::invoice::InvoiceState;
    use crate::mmr_client::thin_shard::{quorum_payment, Binding};

    let http = reqwest::Client::new();
    let mut reports: Vec<u32> = Vec::new();
    for ep in keystone_endpoints {
        let url = format!("{ep}/shard/{shard_id}/tip");
        let Ok(resp) = http.get(&url).send().await else { continue };
        let Ok(body) = resp.json::<serde_json::Value>().await else { continue };
        if let Some(h) = body.get("height").and_then(|v| v.as_u64()) {
            reports.push(h as u32);
        }
    }
    let Some(tip) = quorum_tip(&reports, required) else { return };
    let mut allowed: std::collections::HashSet<[u8; 16]> = std::collections::HashSet::new();
    for inv in store.list(None).unwrap_or_default() {
        if inv.is_multi_leg() {
            if !matches!(inv.state, InvoiceState::Partial | InvoiceState::Funded) {
                continue;
            }
            let Some(r) = inv.payment_refs.iter().find(|r| r.shard_id == shard_id && r.is_included()) else {
                continue;
            };
            let (Some(h), Some(idx)) = (r.height, r.output_idx) else { continue };
            if tip.saturating_sub(h) < min_depth {
                continue;
            }
            let atoms = if r.amount_atoms > 0 { r.amount_atoms } else { inv.amount_atoms };
            match quorum_payment(&http, keystone_endpoints, shard_id, h, idx, &inv.recipient, atoms, required).await {
                Binding::Bound => {
                    let _ = store.set_leg_assurance(
                        &inv.invoice_id,
                        shard_id,
                        crate::mmr_client::invoice::ASSURANCE_KEYSTONE_QUORUM,
                    );
                    allowed.insert(inv.invoice_id);
                }
                Binding::Unbound(why) => log::warn!("FUD-5: shard {shard_id}: multi invoice leg at height {h} not confirmed: {why}"),
            }
            continue;
        }
        if inv.shard_id != shard_id || !matches!(inv.state, InvoiceState::Pending(_)) {
            continue;
        }
        let (Some(h), Some(idx)) = (inv.height_hint, inv.idx_hint) else { continue };
        if tip.saturating_sub(h) < min_depth {
            continue;
        }
        match quorum_payment(&http, keystone_endpoints, shard_id, h, idx, &inv.recipient, inv.amount_atoms, required).await {
            Binding::Bound => {
                allowed.insert(inv.invoice_id);
            }
            Binding::Unbound(why) => log::warn!("FUD-5: shard {shard_id}: invoice at height {h} not confirmed: {why}"),
        }
    }
    if let Ok(confirmed) = store.advance_pending_confirmations_gated(shard_id, tip, min_depth, Some(&allowed)) {
        for id in confirmed {
            let _ = store.set_assurance(&id, crate::mmr_client::invoice::ASSURANCE_KEYSTONE_QUORUM);
            log::info!("FUD-5: invoice confirmed on shard {shard_id} at quorum tip {tip} (lower assurance: no verified chain)");
            if let Some(tx) = sse_tx {
                let _ = tx.send(json!({
                    "type": "tx_inclusion",
                    "state": "confirmed",
                    "shard_id": shard_id,
                    "invoice_id": crate::mmr_client::invoice::base64url_encode16(&id),
                    "tip_height": tip,
                    "assurance": crate::mmr_client::invoice::ASSURANCE_KEYSTONE_QUORUM,
                }).to_string());
            }
        }
    }
}

async fn confirm_from_thin_state(
    client: &Arc<RwLock<MultiChainClient>>,
    store: &crate::mmr_client::invoice::InvoiceStore,
    keystone_endpoints: &[String],
    sse_tx: Option<&broadcast::Sender<String>>,
    shard_id: u16,
    min_depth: u32,
) {
    use crate::mmr_client::invoice::InvoiceState;
    use crate::mmr_client::thin_chain::ThinState;
    use crate::mmr_client::thin_shard::{bind_payment, Binding};

    let Some(entry) = client.read().await.thin_shard(shard_id) else { return };
    if entry.slot.status(Instant::now()) != "synced" {
        log::debug!("FUD-5: shard {shard_id}: thin state not synced — not advancing invoices");
        return;
    }
    let Some(st) = entry.slot.state() else { return };
    let tip = st.height().unwrap_or(0);

    let http = reqwest::Client::new();
    let mut allowed: std::collections::HashSet<[u8; 16]> = std::collections::HashSet::new();
    for inv in store.list(None).unwrap_or_default() {
        if inv.is_multi_leg() {
            if !matches!(inv.state, InvoiceState::Partial | InvoiceState::Funded) {
                continue;
            }
            let Some(r) = inv.payment_refs.iter().find(|r| r.shard_id == shard_id && r.is_included()) else {
                continue;
            };
            let Some(h) = r.height else { continue };
            if tip.saturating_sub(h) < min_depth {
                continue;
            }
            let Some(idx) = r.output_idx else { continue };
            let atoms = if r.amount_atoms > 0 { r.amount_atoms } else { inv.amount_atoms };
            match bind_payment(
                &http,
                keystone_endpoints,
                st,
                shard_id,
                h,
                idx,
                &inv.recipient,
                atoms,
                r.mmr_proof_bytes.as_deref().unwrap_or(&[]),
            )
            .await
            {
                Binding::Bound => {
                    let _ = store.set_leg_assurance(
                        &inv.invoice_id,
                        shard_id,
                        crate::mmr_client::invoice::ASSURANCE_VERIFIED_CHAIN,
                    );
                    allowed.insert(inv.invoice_id);
                }
                Binding::Unbound(why) => {
                    log::warn!("FUD-5: shard {shard_id}: multi invoice leg at height {h} not confirmed: {why}");
                }
            }
            continue;
        }
        if inv.shard_id != shard_id || !matches!(inv.state, InvoiceState::Pending(_)) {
            continue;
        }
        let Some(h) = inv.height_hint else { continue };
        if tip.saturating_sub(h) < min_depth {
            continue;
        }
        let Some(idx) = inv.idx_hint else { continue };
        match bind_payment(
            &http,
            keystone_endpoints,
            st,
            shard_id,
            h,
            idx,
            &inv.recipient,
            inv.amount_atoms,
            inv.mmr_proof_bytes.as_deref().unwrap_or(&[]),
        )
        .await
        {
            Binding::Bound => {
                allowed.insert(inv.invoice_id);
            }
            Binding::Unbound(why) => {
                log::warn!("FUD-5: shard {shard_id}: invoice at height {h} not confirmed: {why}");
            }
        }
    }
    if let Ok(confirmed) = store.advance_pending_confirmations_gated(shard_id, tip, min_depth, Some(&allowed)) {
        for id in confirmed {
            let _ = store.set_assurance(&id, crate::mmr_client::invoice::ASSURANCE_VERIFIED_CHAIN);
            log::info!("FUD-5: invoice confirmed on shard {shard_id} at verified tip {tip}");
            if let Some(tx) = sse_tx {
                let _ = tx.send(json!({
                    "type": "tx_inclusion",
                    "state": "confirmed",
                    "shard_id": shard_id,
                    "invoice_id": crate::mmr_client::invoice::base64url_encode16(&id),
                    "tip_height": tip,
                }).to_string());
            }
        }
    }
}

/// Seconds between two indexer backfill rounds.
const BACKFILL_MIN_INTERVAL_SECS: u64 = 30;

/// The shard's tip now, for [`crate::mmr_client::invoice::Invoice::created_tip`]: Filament's own
/// verified tip when thin sync follows the shard and is synced, otherwise the highest tip at least
/// `required` Keystones reach. `None` when neither is available, so with fewer than `required`
/// answers too: one Keystone alone does not set the tip unless the config allows a single one.
pub async fn current_shard_tip(
    client: &Arc<RwLock<MultiChainClient>>,
    keystone_endpoints: &[String],
    shard_id: u16,
    required: usize,
) -> Option<u32> {
    use crate::mmr_client::thin_chain::ThinState;
    if let Some(entry) = client.read().await.thin_shard(shard_id) {
        if entry.slot.status(Instant::now()) == "synced" {
            if let Some(h) = entry.slot.state().and_then(|st| st.height()) {
                return Some(h);
            }
        }
    }
    let http = reqwest::Client::builder().timeout(Duration::from_secs(3)).build().ok()?;
    let mut reports: Vec<u32> = Vec::new();
    for ep in keystone_endpoints {
        let url = format!("{ep}/shard/{shard_id}/tip");
        let Ok(resp) = http.get(&url).send().await else { continue };
        let Ok(body) = resp.json::<serde_json::Value>().await else { continue };
        if let Some(h) = body.get("height").and_then(|v| v.as_u64()) {
            reports.push(h as u32);
        }
    }
    quorum_tip(&reports, required)
}

/// Store the tip of each of `shards` as invoice `id`'s creation tip there: the late-payment
/// backfill looks only on shards where it is known. A shard whose tip nobody reports is left out.
pub async fn record_creation_tips(
    client: &Arc<RwLock<MultiChainClient>>,
    cfg: &FilamentNodeConfig,
    store: &InvoiceStore,
    id: &[u8; 16],
    shards: &[u16],
) {
    let (endpoints, required) = (cfg.all_keystone_endpoints(), cfg.required_keystones());
    let tips = futures_util::future::join_all(
        shards.iter().map(|sid| current_shard_tip(client, &endpoints, *sid, required)),
    )
    .await;
    for (sid, tip) in shards.iter().zip(tips) {
        if let Some(tip) = tip {
            let _ = store.set_created_tip_on(id, *sid, tip);
        }
    }
}

/// Late-payment backfill from an indexer. A payment mined while Filament was not watching (the
/// app was closed for more than the Keystone's 64-block replay window, or the invoice was created
/// on another device) is never pushed to it. For every open invoice with a known creation tip, ask
/// the indexer which outputs already pay its address (`/explorer/utxos`; unspent ones only), and
/// claim the oldest at or after the creation tip, but only once the payment is PROVED:
///
/// * thin sync follows the shard and is synced: [`bind_payment`], i.e. the block is the one in the
///   chain Filament verified itself and a Keystone-supplied output proof shows the output in it,
///   paying the recipient at least the invoice amount;
/// * otherwise: [`quorum_payment`] (the output proved inside a block record that `required`
///   Keystones agree on).
///
/// A multi-leg invoice is looked up on each allowed shard whose creation tip is known, and each leg is claimed
/// with the amount proved for it; the largest payment on a shard is tried first.
///
/// The indexer is a hint, never evidence. A lying one can at most make the checks fail, so an
/// invoice is never moved to `Pending` on its word alone (a wrong `Pending` would also block the real
/// payment, which is never rematched). Returns the number of payments claimed.
pub async fn backfill_invoices_from_indexer(
    client: &Arc<RwLock<MultiChainClient>>,
    data_dir: &std::path::Path,
    keystone_endpoints: &[String],
    indexer_endpoints: &[String],
    required_keystones: usize,
    thin_sync: bool,
) -> usize {
    use crate::mmr_client::invoice::{InvoiceState, InvoiceStore};
    use crate::mmr_client::thin_shard::{bind_payment, quorum_payment, Binding};

    if indexer_endpoints.is_empty() || keystone_endpoints.is_empty() {
        return 0;
    }
    let Ok(store) = InvoiceStore::open(data_dir) else { return 0 };
    let all = store.list(None).unwrap_or_default();
    // An output that already pays one invoice does not pay a second one to the same address.
    let mut taken: HashMap<(u16, u32, u16), [u8; 16]> =
        all.iter().flat_map(|i| i.claimed_outpoints().into_iter().map(|o| (o, i.invoice_id))).collect();
    let http = reqwest::Client::new();
    let mut claimed = 0usize;
    for inv in all {
        let multi = inv.is_multi_leg();
        let open = matches!(inv.state, InvoiceState::Created | InvoiceState::Shared | InvoiceState::PaymentSent);
        let shards = if multi {
            // One payment per shard. A leg can be missing after others arrived, or after a reorg.
            if !open && !matches!(inv.state, InvoiceState::Partial | InvoiceState::ReorgReverted) {
                continue;
            }
            inv.effective_allowed_shards()
        } else if open && !inv.has_outpoint_hints() {
            vec![inv.shard_id]
        } else {
            continue;
        };
        for shard_id in shards {
            if inv.created_tip_on(shard_id).is_none() {
                continue;
            }
            let recipient = hex::encode(inv.recipient);
            let mut outs = match escrow_api::indexer_outputs(&http, indexer_endpoints, &recipient, Some(shard_id)).await {
                Ok((outs, _indexed)) => outs,
                Err(e) => {
                    log::debug!("invoice backfill: shard {shard_id}: indexer: {e}");
                    continue;
                }
            };
            outs.retain(|o| {
                !inv.predated_by(shard_id, o.height)
                    && taken.get(&(shard_id, o.height, o.output_idx)).is_none_or(|id| *id == inv.invoice_id)
                    && if multi { o.value_atoms > 0 && inv.takes_leg(shard_id, o.value_atoms) } else { o.value_atoms >= inv.amount_atoms }
            });
            if multi {
                // The largest first: a leg takes one payment, and a tiny one must not stand in for the real one.
                outs.sort_by_key(|o| (std::cmp::Reverse(o.value_atoms), o.height, o.output_idx));
            } else {
                outs.sort_by_key(|o| (o.height, o.output_idx));
            }
            let mut funded = false;
            for o in outs {
                // What the proof must show at least; the indexer's own figure is not evidence.
                let atoms = if multi { o.value_atoms } else { inv.amount_atoms };
                let followed = if thin_sync {
                    client.read().await.thin_shard(shard_id).filter(|t| t.followable())
                } else {
                    None
                };
                let binding = match followed {
                    Some(entry) => {
                        if entry.slot.status(Instant::now()) != "synced" {
                            Binding::Unbound("thin state not synced".into())
                        } else if let Some(st) = entry.slot.state() {
                            bind_payment(&http, keystone_endpoints, st, shard_id, o.height, o.output_idx, &inv.recipient, atoms, &[]).await
                        } else {
                            Binding::Unbound("no thin state yet".into())
                        }
                    }
                    None => {
                        quorum_payment(&http, keystone_endpoints, shard_id, o.height, o.output_idx, &inv.recipient, atoms, required_keystones).await
                    }
                };
                if let Binding::Unbound(why) = binding {
                    log::debug!("invoice backfill: shard {shard_id}: output at height {} not proved: {why}", o.height);
                    continue;
                }
                let state = if multi {
                    store.claim_leg(&inv.invoice_id, shard_id, o.height, o.output_idx, atoms)
                } else {
                    store
                        .on_watch_inclusion(shard_id, o.height, o.output_idx, inv.recipient, atoms, Vec::new())
                        .map(|id| id.map(|_| InvoiceState::Pending(0)))
                };
                match state {
                    Ok(Some(state)) => {
                        claimed += 1;
                        taken.insert((shard_id, o.height, o.output_idx), inv.invoice_id);
                        log::info!(
                            "invoice backfill: shard {shard_id}: output at ({}, {}) pays an open invoice, proved; {state:?}",
                            o.height, o.output_idx
                        );
                        funded = state == InvoiceState::Funded;
                    }
                    Ok(None) => {}
                    Err(e) => log::warn!("invoice backfill: {e}"),
                }
                break;
            }
            if funded {
                break;
            }
        }
    }
    claimed
}

/// [`backfill_invoices_from_indexer`] at most once per [`BACKFILL_MIN_INTERVAL_SECS`] for the whole process.
pub async fn backfill_invoices_throttled(
    client: &Arc<RwLock<MultiChainClient>>,
    data_dir: &std::path::Path,
    cfg: &FilamentNodeConfig,
) {
    static LAST: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    if cfg.indexer_endpoints.is_empty() {
        return;
    }
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let last = LAST.load(std::sync::atomic::Ordering::Relaxed);
    if now.saturating_sub(last) < BACKFILL_MIN_INTERVAL_SECS
        || LAST.compare_exchange(last, now, std::sync::atomic::Ordering::Relaxed, std::sync::atomic::Ordering::Relaxed).is_err()
    {
        return;
    }
    backfill_invoices_from_indexer(
        client,
        data_dir,
        &cfg.all_keystone_endpoints(),
        &cfg.indexer_endpoints,
        cfg.required_keystones(),
        cfg.thin_sync,
    )
    .await;
}

#[doc(hidden)]
pub async fn advance_watch_invoice_confirmations(
    client: &Arc<RwLock<MultiChainClient>>,
    data_dir: &std::path::Path,
    keystone_endpoints: &[String],
    sse_tx: Option<&broadcast::Sender<String>>,
    confirmation_depth: u32,
    required_keystones: usize,
    thin_sync: bool,
) {
    let Ok(store) = crate::mmr_client::invoice::InvoiceStore::open(data_dir) else {
        return;
    };
    let min_depth = if confirmation_depth == 0 {
        crate::mmr_client::watch_notify::MIN_CONFIRMATION_DEPTH
    } else {
        confirmation_depth
    };
    // Prefer open-invoice shards so we advance even when Filament has no local
    // MultiChainClient shard state yet (common for HTTP-only light clients).
    let mut shard_ids: Vec<u16> = store
        .list(None)
        .unwrap_or_default()
        .into_iter()
        .flat_map(|inv| inv.confirming_shards())
        .collect();
    shard_ids.sort_unstable();
    shard_ids.dedup();
    if shard_ids.is_empty() {
        let c = client.read().await;
        shard_ids = c.shard_ids().into_iter().map(|id| id as u16).collect();
    }
    // Design §6: a shard that thin sync follows (every shard but a known-unsupported one, also
    // before its first round) is confirmed only from Filament's own verified state (below). The
    // Keystone-reported tip quorum is for the other shards.
    let mut thin_followed: Vec<u16> = Vec::new();
    if thin_sync {
        let c = client.read().await;
        for &shard_id in &shard_ids {
            if c.thin_shard(shard_id).map_or(true, |t| t.followable()) {
                thin_followed.push(shard_id);
            }
        }
    }
    shard_ids.retain(|id| !thin_followed.contains(id));
    for &shard_id in &thin_followed {
        confirm_from_thin_state(client, &store, keystone_endpoints, sse_tx, shard_id, min_depth).await;
    }
    if thin_sync {
        // What is left are shards thin sync cannot follow. T-CS1 F-4: a shard the verified
        // rules say is **not open** (`awaiting_activation`) must never confirm via
        // `keystone_quorum`. Quorum remains only for an open shard Filament cannot follow
        // (e.g. resource / unsupported), labelled lower assurance.
        let client_r = client.read().await;
        let mut quorum_ok: Vec<u16> = Vec::new();
        for shard_id in std::mem::take(&mut shard_ids) {
            let note = client_r.thin_shard(shard_id).and_then(|t| t.note);
            if matches!(note, Some("awaiting_activation")) {
                log::debug!(
                    "FUD-5: shard {shard_id}: awaiting_activation — refusing keystone_quorum confirm"
                );
                continue;
            }
            quorum_ok.push(shard_id);
        }
        drop(client_r);
        for shard_id in quorum_ok {
            confirm_from_keystone_quorum(&store, keystone_endpoints, sse_tx, shard_id, min_depth, required_keystones).await;
        }
    }
    let mut tips: Vec<(u16, u32)> = Vec::new();
    {
        let c = client.read().await;
        for &shard_id in &shard_ids {
            if let Ok(st) = c.get_shard_state(shard_id as u32).await {
                tips.push((shard_id, st.tip.height()));
            }
        }
    }
    // Keystone-reported tips are only trusted as a quorum: the highest value
    // that at least `required` distinct Keystones claim to have reached. One
    // Keystone (or fewer than `required` answers) can never confirm an invoice.
    // A tip from Filament's own verified shard state, when present, stands alone.
    if !keystone_endpoints.is_empty() {
        let http = reqwest::Client::new();
        for &shard_id in &shard_ids {
            let mut reports: Vec<u32> = Vec::new();
            for ep in keystone_endpoints {
                let url = format!("{ep}/shard/{shard_id}/tip");
                let Ok(resp) = http.get(&url).send().await else { continue };
                let Ok(body) = resp.json::<serde_json::Value>().await else { continue };
                if let Some(h) = body.get("height").and_then(|v| v.as_u64()) {
                    reports.push(h as u32);
                }
            }
            let Some(q) = quorum_tip(&reports, required_keystones) else {
                log::debug!(
                    "FUD-5: shard {shard_id}: {} Keystone tip report(s), need {} — not advancing",
                    reports.len(),
                    required_keystones
                );
                continue;
            };
            if let Some(slot) = tips.iter_mut().find(|(s, _)| *s == shard_id) {
                if q > slot.1 {
                    slot.1 = q;
                }
            } else {
                tips.push((shard_id, q));
            }
        }
    }
    if tips.is_empty() {
        return;
    }
    for (shard_id, tip) in tips {
        if let Ok(confirmed) = store.advance_pending_confirmations(
            shard_id,
            tip,
            min_depth,
        ) {
            for id in confirmed {
                let _ = store.set_assurance(&id, crate::mmr_client::invoice::ASSURANCE_KEYSTONE_TIP);
                log::info!("FUD-5: invoice confirmed on shard {shard_id} at tip {tip} (weakest assurance: Keystone-reported tip)");
                if let Some(tx) = sse_tx {
                    let _ = tx.send(json!({
                        "type": "tx_inclusion",
                        "state": "confirmed",
                        "shard_id": shard_id,
                        "invoice_id": crate::mmr_client::invoice::base64url_encode16(&id),
                        "tip_height": tip,
                    }).to_string());
                }
            }
        }
    }
}

/// Poll Keystone `/light/notifications` and dispatch into `MultiChainClient` events.
pub async fn poll_keystone_watch_notifications(
    client: &Arc<RwLock<MultiChainClient>>,
    wallet: &FilamentWallet,
    config: &FilamentNodeConfig,
) {
    let token = watch_client_token(&config.data_dir, wallet.address());
    let token_str = String::from_utf8_lossy(&token);
    let since = HTTP_WATCH_SINCE.load(Ordering::Relaxed);
    let http = reqwest::Client::new();
    let mut max_id = since;

    for ep in config.all_keystone_endpoints() {
        let url = format!("{ep}/light/notifications?since={since}&client_token={token_str}");
        let Ok(resp) = http.get(&url).send().await else { continue };
        let Ok(body) = resp.json::<serde_json::Value>().await else { continue };
        let Some(items) = body.get("notifications").and_then(|v| v.as_array()) else {
            continue;
        };
        if let Some(last) = body.get("last_id").and_then(|v| v.as_u64()) {
            max_id = max_id.max(last);
        }
        for item in items {
            let Some(kind) = item.get("type").and_then(|v| v.as_str()) else { continue };
            match kind {
                "inclusion" => {
                    let shard_id = item.get("shard_id").and_then(|v| v.as_u64()).unwrap_or(0) as u16;
                    let height = item.get("height").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
                    let output_idx = item.get("output_idx").and_then(|v| v.as_u64()).unwrap_or(0) as u16;
                    let value_atoms = item.get("value_atoms").and_then(|v| v.as_u64()).unwrap_or(0);
                    let address_hex = item.get("address").and_then(|v| v.as_str()).unwrap_or("");
                    let proof_b64 = item.get("mmr_proof_base64").and_then(|v| v.as_str()).unwrap_or("");
                    let Ok(addr_bytes) = hex::decode(address_hex.trim_start_matches("0x")) else { continue };
                    if addr_bytes.len() != 32 { continue }
                    let mut address = [0u8; 32];
                    address.copy_from_slice(&addr_bytes);
                    use base64::Engine as _;
                    let mmr_proof_bytes = base64::engine::general_purpose::STANDARD
                        .decode(proof_b64)
                        .unwrap_or_default();
                    client.read().await.handle_tx_inclusion_notif(
                        shard_id, height, output_idx, value_atoms, address, mmr_proof_bytes,
                    ).await;
                }
                "spent" => {
                    let shard_id = item.get("shard_id").and_then(|v| v.as_u64()).unwrap_or(0) as u16;
                    let spend_height = item.get("spend_height").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
                    let output_height = item.get("output_height").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
                    let output_idx = item.get("output_idx").and_then(|v| v.as_u64()).unwrap_or(0) as u16;
                    client.read().await.handle_tx_spent_notif(
                        shard_id, spend_height, output_height, output_idx,
                    ).await;
                }
                "revert" => {
                    let shard_id = item.get("shard_id").and_then(|v| v.as_u64()).unwrap_or(0) as u16;
                    let height = item.get("height").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
                    let output_idx = item.get("output_idx").and_then(|v| v.as_u64()).unwrap_or(0) as u16;
                    client.read().await.handle_tx_revert_notif(shard_id, height, output_idx).await;
                }
                _ => {}
            }
        }
    }
    HTTP_WATCH_SINCE.store(max_id, Ordering::Relaxed);
}

/// Subscribe to watch notification events; verify proofs, update invoice FSM + UTXO map.
///
/// `confirmation_depth` overrides the default [`MIN_CONFIRMATION_DEPTH`] when > 0.
/// `configured_anchor` is used when the local beacon chain is not yet initialized
/// (zeros from [`MultiChainClient::genesis_anchor_hash`]).
pub async fn wire_watch_notify_subscription(
    client:    Arc<RwLock<MultiChainClient>>,
    data_dir:  std::path::PathBuf,
    notifs:    Option<Arc<Mutex<NotifRing>>>,
    sse_tx:    Option<broadcast::Sender<String>>,
    confirmation_depth: u32,
    configured_anchor: Option<[u8; 32]>,
    // Base URLs for Keystone's always-on main REST API (same list used for
    // wallet ops — `FilamentNodeConfig::all_keystone_endpoints()`), used to
    // fetch a shard's own genesis anchor on demand (`fetch_shard_genesis_anchor`).
    // Deliberately *not* `light_client_summary_urls()` — that targets the
    // separate opt-in `mmr_light_client.summary_port` server most real
    // deployments never enable, and `/shard/{id}/genesis-anchor` lives on
    // the main API instead (see that route's own doc comment on the
    // Keystone side).
    keystone_rest_endpoints: Vec<String>,
) {
    let client_for_sub = Arc::clone(&client);
    let min_depth = if confirmation_depth == 0 {
        crate::mmr_client::watch_notify::MIN_CONFIRMATION_DEPTH
    } else {
        confirmation_depth
    };
    // FUD-5: per-shard anchor cache (shard_id -> genesis anchor). A shard's
    // own anchor is dynamic (CV-23) and unrelated to the beacon's — see
    // `fetch_shard_genesis_anchor`'s own doc comment. No production path
    // ever calls `MultiChainClient::add_shard_chain` (it exists only as a
    // doc example / test helper — confirmed by grep), so `get_shard_state`
    // never succeeds for a light client that only tracks the beacon chain;
    // this lightweight cache is what actually makes `TxInclusionNotif`
    // verification work without a full per-shard header sync.
    let shard_anchor_cache: Arc<tokio::sync::Mutex<std::collections::HashMap<u16, [u8; 32]>>> =
        Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new()));
    let keystone_rest_endpoints = Arc::new(keystone_rest_endpoints);
    client.write().await.subscribe(Arc::new(move |event| {
        let client = Arc::clone(&client_for_sub);
        let data_dir = data_dir.clone();
        let notifs = notifs.clone();
        let sse_tx = sse_tx.clone();
        let configured_anchor = configured_anchor;
        let min_depth = min_depth;
        let shard_anchor_cache = Arc::clone(&shard_anchor_cache);
        let keystone_rest_endpoints = Arc::clone(&keystone_rest_endpoints);

        let handle = match tokio::runtime::Handle::try_current() {
            Ok(h) => h,
            Err(_) => return,
        };

        match event {
            ClientEvent::TxInclusionReceived {
                shard_id, height, output_idx, value_atoms, address, mmr_proof_bytes,
            } => {
                handle.spawn(async move {
                    use crate::mmr_client::watch_notify::{
                        process_inclusion_notif, InclusionApplyResult,
                    };

                    // FUD-5 fix: a shard's own MMR is constructed with its own
                    // dynamic per-shard genesis anchor (CV-23: the beacon chain's
                    // `current_mmr_root` at the shard's activation height), not
                    // the beacon chain's own — structurally unrelated — genesis
                    // anchor. `TxInclusionNotif` is exclusively a shard-watch
                    // message (see P10W-7 / `build_shard_watch_notify`), so the
                    // anchor to verify against must always come from that same
                    // shard's own `ChainState` (its own genesis block's
                    // `prev_mmr_root`, populated in `shard_handler.rs`) —
                    // never `genesis_anchor_hash()`, which is unconditionally
                    // the beacon's. Verifying a shard proof against the beacon's
                    // anchor fails `verify_with_anchor` for every single shard
                    // block, unconditionally, which is exactly what was observed
                    // (100% "invalid MMR proof" rejection rate on shard chains).
                    // Thin sync derives the anchor from beacon data it verified itself:
                    // preferred over asking a Keystone for it.
                    let local_anchor = {
                        let c = client.read().await;
                        match c.thin_shard_anchor(shard_id) {
                            Some(a) => Some(a),
                            None => c.get_shard_state(shard_id as u32).await.map(|s| s.anchor_hash()).ok(),
                        }
                    };
                    let anchor = match local_anchor {
                        Some(a) => a,
                        None => {
                            // No full per-shard header sync (`add_shard_chain`
                            // has no production caller) — fall back to a
                            // lightweight, cached fetch of just the anchor via
                            // the light-client HTTP API (`GET
                            // /shard/{id}/genesis-anchor`), rather than
                            // silently reusing the beacon's own — structurally
                            // unrelated — anchor.
                            match fetch_shard_genesis_anchor(
                                &shard_anchor_cache,
                                &keystone_rest_endpoints,
                                shard_id,
                            ).await {
                                Some(a) => a,
                                None => {
                                    log::warn!(
                                        "FUD-5: could not resolve shard {shard_id}'s genesis \
                                         anchor (no local ChainState, no light-client API \
                                         endpoint reachable) — dropping inclusion notif"
                                    );
                                    return;
                                }
                            }
                        }
                    };
                    let _ = configured_anchor; // beacon-only fallback; not applicable to shard proofs
                    let Ok(store) = crate::mmr_client::invoice::InvoiceStore::open(&data_dir) else {
                        return;
                    };
                    // Scope the std MutexGuard so it cannot cross an await (Send).
                    let result = {
                        let c = client.read().await;
                        let mut watch = c.watch_state().lock().unwrap();
                        process_inclusion_notif(
                            &mut watch,
                            &store,
                            shard_id,
                            height,
                            output_idx,
                            value_atoms,
                            address,
                            mmr_proof_bytes,
                            anchor,
                        )
                    };
                    match result {
                        Ok((InclusionApplyResult::Accepted, invoice_id)) => {
                            // IPP-WATCH-1: the proof verified, so an output paying an escrow's
                            // policy hash is a funding output of that escrow.
                            for es in crate::wallet::accounts::all_account_data_dirs(&data_dir).iter().filter_map(|d| crate::wallet::escrow::EscrowStore::open(d).ok()) {
                                match escrow_api::apply_reported_inclusion(&es, &reqwest::Client::new(), &keystone_rest_endpoints, shard_id, height, output_idx, value_atoms, &address).await {
                                    Ok(ids) => {
                                        for id in ids {
                                            log::info!("IPP-WATCH-1: escrow {id} funded: {value_atoms} atoms at ({shard_id}, {height}, {output_idx}), inclusion proof verified");
                                            if let Some(ref tx) = sse_tx {
                                                let _ = tx.send(json!({
                                                    "type": "escrow_funding", "escrow_id": id, "shard_id": shard_id,
                                                    "height": height, "output_idx": output_idx, "value_atoms": value_atoms,
                                                }).to_string());
                                            }
                                        }
                                    }
                                    Err(e) => log::warn!("IPP-WATCH-1: escrow funding update failed: {e}"),
                                }
                            }
                            let msg = format!(
                                "{value_atoms} atoms pending on shard {shard_id} at height {height}"
                            );
                            if let Some(ref n) = notifs {
                                if let Ok(mut ring) = n.lock() {
                                    ring.push("INFO", "wallet", "Payment pending", &msg, Some("wallet"));
                                }
                            }
                            if let Some(ref tx) = sse_tx {
                                let mut payload = json!({
                                    "type": "tx_inclusion",
                                    "state": "pending",
                                    "shard_id": shard_id,
                                    "height": height,
                                    "output_idx": output_idx,
                                    "value_atoms": value_atoms,
                                    "address": hex::encode(address),
                                });
                                if let Some(id) = invoice_id {
                                    payload["invoice_id"] = json!(
                                        crate::mmr_client::invoice::base64url_encode16(&id)
                                    );
                                }
                                let _ = tx.send(payload.to_string());
                            }
                            if let Ok(st) = client.read().await.get_shard_state(shard_id as u32).await {
                                let confirmed = store.advance_pending_confirmations(
                                    shard_id,
                                    st.tip.height(),
                                    min_depth,
                                );
                                if let (Ok(ids), Some(ref tx)) = (confirmed, &sse_tx) {
                                    for id in ids {
                                        let _ = tx.send(json!({
                                            "type": "tx_inclusion",
                                            "state": "confirmed",
                                            "shard_id": shard_id,
                                            "invoice_id": crate::mmr_client::invoice::base64url_encode16(&id),
                                            "tip_height": st.tip.height(),
                                        }).to_string());
                                    }
                                }
                            }
                        }
                        Ok((InclusionApplyResult::InvalidProof, _)) => {
                            log::warn!(
                                "FUD-5: rejected inclusion notif — invalid MMR proof \
                                 (invalidating shard {shard_id} genesis-anchor cache)"
                            );
                            shard_anchor_cache.lock().await.remove(&shard_id);
                        }
                        Err(e) => log::warn!("FUD-5: inclusion processing error: {e}"),
                    }
                });
            }
            ClientEvent::TxSpentReceived {
                shard_id, output_height, output_idx, ..
            } => {
                handle.spawn(async move {
                    if client.read().await.watch_state().lock().unwrap()
                        .apply_spent(shard_id, output_height, output_idx)
                    {
                        log::debug!("FUD-5: UTXO spent ({shard_id}, {output_height}, {output_idx})");
                    }
                    // IPP-WATCH-1: a spent escrow output (payment or recovery in a block).
                    for es in crate::wallet::accounts::all_account_data_dirs(&data_dir).iter().filter_map(|d| crate::wallet::escrow::EscrowStore::open(d).ok()) {
                        if let Ok(ids) = escrow_api::apply_outpoint_gone(&es, shard_id, output_height, output_idx) {
                            for id in ids {
                                log::info!("IPP-WATCH-1: escrow {id} output ({shard_id}, {output_height}, {output_idx}) spent");
                            }
                        }
                    }
                });
            }
            ClientEvent::TxRevertReceived { shard_id, height, output_idx } => {
                handle.spawn(async move {
                    if client.read().await.watch_state().lock().unwrap()
                        .apply_revert(shard_id, height, output_idx)
                    {
                        log::debug!("FUD-5: UTXO reverted ({shard_id}, {height}, {output_idx})");
                    }
                    // IPP-WATCH-1: the block that created an escrow funding output was reverted.
                    for es in crate::wallet::accounts::all_account_data_dirs(&data_dir).iter().filter_map(|d| crate::wallet::escrow::EscrowStore::open(d).ok()) {
                        if let Ok(ids) = escrow_api::apply_outpoint_gone(&es, shard_id, height, output_idx) {
                            for id in ids {
                                log::warn!("IPP-WATCH-1: escrow {id} output ({shard_id}, {height}, {output_idx}) reverted by a reorg");
                            }
                        }
                    }
                    let Ok(store) = crate::mmr_client::invoice::InvoiceStore::open(&data_dir) else {
                        return;
                    };
                    if let Ok(reverted) = store.on_watch_revert(shard_id, height, output_idx) {
                        if !reverted.is_empty() {
                            if let Some(ref n) = notifs {
                                if let Ok(mut ring) = n.lock() {
                                    ring.push(
                                        "WARN", "wallet", "Payment reverted",
                                        "Chain reorg reverted a payment",
                                        Some("wallet"),
                                    );
                                }
                            }
                            if let Some(ref tx) = sse_tx {
                                for id in &reverted {
                                    let _ = tx.send(json!({
                                        "type": "tx_revert",
                                        "shard_id": shard_id,
                                        "height": height,
                                        "output_idx": output_idx,
                                        "invoice_id": crate::mmr_client::invoice::base64url_encode16(id),
                                    }).to_string());
                                }
                            }
                        }
                    }
                });
            }
            _ => {}
        }
    })).await;
}

// ── Shared state ──────────────────────────────────────────────────────────────

#[derive(Clone)]
pub struct FilamentAppState {
    pub client:     Arc<RwLock<MultiChainClient>>,
    pub wallet:     Arc<RwLock<FilamentWallet>>,
    pub config:     Arc<RwLock<FilamentNodeConfig>>,
    pub notifs:     Arc<Mutex<NotifRing>>,
    pub logs:       Arc<Mutex<LogRing>>,
    pub sse_tx:     broadcast::Sender<String>,
    pub sync_stats: Arc<RwLock<SyncStats>>,
    pub start_time: Instant,
    /// Inbound decrypted F2F messages (newest last, capped at 64 entries).
    pub f2f_inbox:  Arc<Mutex<VecDeque<F2fInboxItem>>>,
    /// Pending tx watch set (FI-5): maps txid hex → metadata.
    pub pending_txids: Arc<Mutex<HashMap<String, PendingTxMeta>>>,
    /// What was sent, persisted (`<data_dir>/sent_txs.json`).
    pub sent: Arc<Mutex<crate::mmr_client::sent_txs::SentStore>>,
    /// See [`crate::mmr_client::sent_api::SentBook::invoice_sends`].
    pub invoice_sends: Arc<tokio::sync::Mutex<()>>,
    /// Optional ShishaNet PeerManager for Path-2 P2P inbound notifs.
    pub p2p: Arc<RwLock<Option<Arc<crate::mmr_client::filament_p2p::FilamentP2p>>>>,
    /// Serializes HTTP sync rounds so a tip-header wake and the 30 s poll do not write the thin state together.
    pub sync_round: Arc<tokio::sync::Mutex<()>>,
    /// FIL-ACCOUNTS-1: the extra accounts of this process (`main` is `wallet`).
    pub accounts: Arc<RwLock<crate::wallet::accounts::AccountBook>>,
    /// POL-2: adopted SAM client policies (`<data_dir>/sam_policies.json`).
    pub sam_policy: Arc<RwLock<crate::mmr_client::sam_policy_cache::SamPolicyStore>>,
    /// Which web origins may sign in. The portal may not list accounts, so sign-in
    /// chooses the account here when Main has no address.
    pub access: local_access::LocalAccessPolicy,
}

impl FilamentAppState {
    pub fn new(client: MultiChainClient, wallet: FilamentWallet, config: FilamentNodeConfig) -> Self {
        let (sse_tx, _) = broadcast::channel(256);
        let mut notifs = NotifRing::new();
        let mut logs = LogRing::new();

        notifs.push("INFO", "system", "Filament started",
            &format!("Light client online — network: {}", config.network), Some("settings"));
        logs.push("INFO", &format!("Filament light client started; network={}", config.network), "filament");
        if config.network != "mainnet" {
            let note = format!("'{}' is a test network: its coins have no value", config.network);
            log::info!("Filament: {note}");
            logs.push("INFO", &note, "filament");
        }
        if let Some(ep) = &config.keystone_endpoint {
            logs.push("INFO", &format!("Keystone delegate: {}", ep), "filament");
        }

        let template = crate::wallet::accounts::AccountTemplate {
            keystone_endpoints: wallet.keystone_endpoints().to_vec(),
            indexer_endpoints: wallet.indexer_endpoints().to_vec(),
        };
        let sent_dir = std::path::PathBuf::from(&config.data_dir);
        wallet.coin_holds().keep_in(&sent_dir.join("coin_holds.json"));
        let wallet = Arc::new(RwLock::new(wallet));
        let accounts_dir = std::path::Path::new(&config.data_dir).join("accounts");
        let accounts = crate::wallet::accounts::AccountBook::open(&accounts_dir, Arc::clone(&wallet), template.clone())
            .unwrap_or_else(|e| {
                logs.push("WARN", &format!("accounts: {e}; starting with the main account only"), "filament");
                crate::wallet::accounts::AccountBook::open(std::path::Path::new("/nonexistent-accounts"), Arc::clone(&wallet), template)
                    .expect("an empty account book always opens")
            });
        let mut sam_policy = {
            let dir = std::path::Path::new(&config.data_dir);
            let _ = std::fs::create_dir_all(dir);
            match crate::mmr_client::sam_policy_cache::SamPolicyStore::open(dir) {
                Ok(s) => s,
                Err(e) => {
                    logs.push("WARN", &format!("sam policy store: {e}"), "filament");
                    crate::mmr_client::sam_policy_cache::SamPolicyStore::open(dir)
                        .expect("sam policy store opens after create_dir_all")
                }
            }
        };
        match config.sam_policy_channel() {
            Ok(ch) => {
                if let Err(e) = sam_policy.reload(&ch) {
                    logs.push("WARN", &format!("sam policy reload: {e}"), "filament");
                }
            }
            Err(e) => logs.push("WARN", &format!("sam policy config: {e}"), "filament"),
        }
        Self {
            client:     Arc::new(RwLock::new(client)),
            wallet,
            config:     Arc::new(RwLock::new(config)),
            notifs:     Arc::new(Mutex::new(notifs)),
            logs:       Arc::new(Mutex::new(logs)),
            sse_tx,
            sync_stats: Arc::new(RwLock::new(SyncStats::new())),
            start_time: Instant::now(),
            f2f_inbox:  Arc::new(Mutex::new(VecDeque::with_capacity(64))),
            sent: Arc::new(Mutex::new(crate::mmr_client::sent_txs::SentStore::open(&sent_dir))),
            invoice_sends: Arc::new(tokio::sync::Mutex::new(())),
            pending_txids: Arc::new(Mutex::new(HashMap::new())),
            p2p: Arc::new(RwLock::new(None)),
            sync_round: Arc::new(tokio::sync::Mutex::new(())),
            accounts: Arc::new(RwLock::new(accounts)),
            sam_policy: Arc::new(RwLock::new(sam_policy)),
            access: local_access::LocalAccessPolicy::from_env(),
        }
    }

    pub(crate) fn sent_book(&self) -> crate::mmr_client::sent_api::SentBook {
        crate::mmr_client::sent_api::SentBook {
            sent: Arc::clone(&self.sent),
            client: Arc::clone(&self.client),
            wallet: Arc::clone(&self.wallet),
            invoice_sends: Arc::clone(&self.invoice_sends),
        }
    }

    /// The network in use (beacon genesis hash, hex, and the time of that genesis in Unix seconds): coins of
    /// payments sent on another one are not held here.
    pub async fn on_network(&self, genesis_hash: &str, genesis_secs: u64) {
        let (epoch_length, calibration) = {
            let client = self.client.read().await;
            (client.epoch_length(), client.shard_calibration())
        };
        {
            let wallet = self.wallet.read().await;
            wallet.coin_holds().on_network(genesis_hash);
            wallet.coin_holds().set_maturity(epoch_length, calibration);
        }
        if let Ok(mut sent) = self.sent.lock() {
            sent.on_network(genesis_hash, genesis_secs);
        }
    }

    pub fn log(&self, level: &str, msg: &str, src: &str) {
        if let Ok(mut r) = self.logs.lock() { r.push(level, msg, src); }
    }

    pub fn notify(&self, severity: &str, category: &str, title: &str, body: &str, hint: Option<&str>) {
        if let Ok(mut r) = self.notifs.lock() { r.push(severity, category, title, body, hint); }
    }

    fn alert(&self, a: Alert) {
        if let Ok(mut r) = self.notifs.lock() { r.alert(a); }
    }

    /// The account that sent a watched transaction.
    pub fn sent_by(&self, txid: &str, owner: &str) {
        set_owner(&self.pending_txids, txid, owner);
    }

    /// FI-5: register a txid for mempool/confirmation tracking and emit `tx_pending` SSE.
    ///
    /// Pass empty `tx_hex` when unknown — stage lookup then fails until the caller
    /// supplies the record via `POST /wallet/tx/stage` (F-IDX-2).
    pub fn watch_tx(&self, txid: String, shard_id: u16, amount_atoms: u64) {
        self.watch_outbound(txid, shard_id, amount_atoms, String::new(), Vec::new(), false);
    }

    /// FI-5 + F-IDX-1 + F-IDX-2: register a send with spent outpoints (history match)
    /// and the signed wire record when known (advisory stage).
    pub fn watch_outbound(
        &self,
        txid: String,
        shard_id: u16,
        amount_atoms: u64,
        tx_hex: String,
        spent_outpoints: Vec<crate::mmr_client::filament_wallet::SpentOutpoint>,
        beacon: bool,
    ) {
        if let Ok(mut map) = self.pending_txids.lock() {
            map.insert(txid.clone(), PendingTxMeta::new(
                txid.clone(), shard_id, amount_atoms, tx_hex, spent_outpoints, beacon,
            ));
        }
        let _ = self.sse_tx.send(json!({
            "type":         "tx_pending",
            "txid":         txid,
            "shard_id":     shard_id,
            "amount_atoms": amount_atoms,
            "beacon":       beacon,
        }).to_string());
    }

    #[doc(hidden)] // used by the monorepo-only tests (crates/filament-tests)
    pub fn runtime(&self) -> FilamentRuntime {
        FilamentRuntime {
            client: Arc::clone(&self.client),
            wallet: Arc::clone(&self.wallet),
            config: Arc::clone(&self.config),
            accounts: Some(Arc::clone(&self.accounts)),
            sam_policy: Arc::clone(&self.sam_policy),
            sync_round: Arc::clone(&self.sync_round),
        }
    }
}

/// Shared client/wallet/config handles for HTTP server and Tauri desktop.
#[derive(Clone)]
pub struct FilamentRuntime {
    pub client: Arc<RwLock<MultiChainClient>>,
    pub wallet: Arc<RwLock<FilamentWallet>>,
    pub config: Arc<RwLock<FilamentNodeConfig>>,
    /// FIL-ACCOUNTS-1: extra accounts to refresh together with the main wallet (None = main only).
    pub accounts: Option<Arc<RwLock<crate::wallet::accounts::AccountBook>>>,
    /// POL-2 adopted SAM client policies.
    pub sam_policy: Arc<RwLock<crate::mmr_client::sam_policy_cache::SamPolicyStore>>,
    /// Shared with [`FilamentAppState::sync_round`].
    pub sync_round: Arc<tokio::sync::Mutex<()>>,
}

impl FilamentRuntime {
    /// 5 s maintenance loop: wallet refresh + chain-summary sync (30 s),
    /// invoice prune (5 min), DNS/cache upkeep (10 min).
    pub async fn run_background_loop(
        self,
        peer_cache: Arc<RwLock<Option<crate::peer_cache::PeerCache>>>,
        alert_center: AlertCenter,
    ) {
        let mut interval = tokio::time::interval(Duration::from_secs(5));
        let mut wallet_tick: u32 = 0;
        let mut sync_peer_tick: u32 = 0;
        let mut watch = PendingWatch::default();
        loop {
            interval.tick().await;

            wallet_tick += 1;
            if wallet_tick >= 6 {
                wallet_tick = 0;
                let refreshed = self.refresh_wallet_from_keystone().await;
                if let (Ok(outcome), Ok(mut r)) = (&refreshed, alert_center.notifs.lock()) {
                    r.alert_while("wallet-endpoints", outcome.disagreement, alerts::wallet_endpoints_disagree());
                }
                let cfg = self.config.read().await.clone();
                let data_dir = std::path::PathBuf::from(&cfg.data_dir);
                let wallet = self.wallet.read().await;
                poll_keystone_watch_notifications(
                    &self.client,
                    &wallet,
                    &cfg,
                ).await;
                drop(wallet);
                backfill_invoices_throttled(&self.client, &data_dir, &cfg).await;
                advance_watch_invoice_confirmations(
                    &self.client,
                    &data_dir,
                    &cfg.all_keystone_endpoints(),
                    None,
                    cfg.confirmation_depth,
                    cfg.required_keystones(),
                    cfg.thin_sync,
                ).await;
                self.check_held_payments(&data_dir, &alert_center.notifs).await;
            }
            self.watch_pending_txs(&alert_center.pending_txids, &alert_center.notifs, &mut watch, |_| {}).await;

            sync_peer_tick += 1;
            if sync_peer_tick >= 6 {
                sync_peer_tick = 0;
                let cache = peer_cache.read().await;
                let results = self
                    .sync_peer_chain_summaries(cache.as_ref())
                    .await;
                drop(cache);
                for (label, result) in results {
                    if let (Ok(outcome), Ok(mut r)) = (&result, alert_center.notifs.lock()) {
                        r.alert_while(&format!("peers:{label}"), outcome.disagreement, alerts::chain_peers_disagree(&label));
                    }
                    log_reconciliation_tracing(&label, result);
                }
            }

            {
                static INVOICE_TICK: std::sync::atomic::AtomicU32 =
                    std::sync::atomic::AtomicU32::new(0);
                let t = INVOICE_TICK.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if t % 60 == 0 {
                    self.prune_expired_invoices().await;
                }
            }

            {
                static PEER_TICK: std::sync::atomic::AtomicU32 =
                    std::sync::atomic::AtomicU32::new(0);
                let t = PEER_TICK.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if t % 120 == 0 {
                    let cache_guard = peer_cache.read().await;
                    if let Some(cache) = cache_guard.as_ref() {
                        self.maintain_peer_cache(cache).await;
                    }
                }
            }
        }
    }

    /// FI-5: compare the sends still watched with the wallet history, raise alerts for what changed and hand
    /// each change to `event` (the HTTP server streams them).
    async fn watch_pending_txs(
        &self,
        pending_txids: &Mutex<HashMap<String, PendingTxMeta>>,
        notifs: &Mutex<NotifRing>,
        watch: &mut PendingWatch,
        event: impl Fn(Value),
    ) {
        const STALE_MS: u64 = 86_400_000; // 24 h
        let pending: Vec<PendingTxMeta> =
            pending_txids.lock().map(|g| g.values().cloned().collect()).unwrap_or_default();
        if pending.is_empty() {
            return;
        }
        let depth = effective_confirmation_depth(self.config.read().await.confirmation_depth);
        let mut history = self.wallet.read().await.history().to_vec();
        if let Some(accounts) = &self.accounts {
            for w in accounts.read().await.extra_wallets() {
                history.extend(w.read().await.history().iter().cloned());
            }
        }
        let alert = |a: Alert| {
            if let Ok(mut r) = notifs.lock() { r.alert(a); }
        };
        let now = now_ms();
        let mut done: Vec<String> = Vec::new();
        let mut in_mempool: Vec<String> = Vec::new();

        for meta in &pending {
            if now.saturating_sub(meta.submitted_ms) > STALE_MS {
                done.push(meta.txid.clone());
                watch.forget(&meta.txid);
                continue;
            }
            // F-IDX-1: indexer history has empty txid — match spend rows by
            // the outpoints this send spent. Fall back to txid for legacy /
            // local-only rows that still carry one.
            let entry = history.iter().find(|h| pending_matches_history(meta, h));
            // W-8: do not call 1-conf "confirmed". Entering a block is announced once, progress goes
            // out as `tx_pending`, and "confirmed" waits for `confirmation_depth`.
            let mut row = entry.map(|e| (e.confirmations, e.height));
            // F9: the indexer gives the 100 highest rows of an address over all its shards. A wallet that mines on many
            // shards fills them, and a payment in a slower shard is never among them, so ask about the payment itself.
            let mut answered = false;
            if row.is_some() {
                watch.asked.remove(&meta.txid);
            } else if !meta.tx_hex.is_empty() {
                if watch.ask_due(&meta.txid) {
                    let r = fetch_indexer_tx_status(&self.wallet, &meta.tx_hex, meta.shard_id, meta.beacon, false).await;
                    if let (Ok(v), Some(slot)) = (r, watch.asked.get_mut(&meta.txid)) {
                        slot.1 = Some((v["status"] == "included").then(|| {
                            (v["confirmations"].as_u64().unwrap_or(0) as u32, v["height"].as_u64().map(|h| h as u32))
                        }));
                    }
                }
                if let Some(answer) = watch.asked.get(&meta.txid).and_then(|a| a.1) {
                    (row, answered) = (answer, true);
                }
            }
            let owner = meta.owner.as_deref().unwrap_or_default();
            // An empty history is also what a failed fetch leaves: no evidence that no block took the payment.
            if row.is_none() && (answered || (!history.is_empty() && meta.tx_hex.is_empty())) {
                let expiry = crate::mmr_client::sent_txs::decode(&meta.tx_hex).map_or(0, |tx| tx.expiration_height);
                let chain = (!meta.beacon).then_some(meta.shard_id);
                let tip = crate::mmr_client::escrow_api::local_tip(&*self.client.read().await, chain).await;
                if payment_expired(expiry, tip, watch.in_block.contains_key(&meta.txid)) {
                    done.push(meta.txid.clone());
                    watch.forget(&meta.txid);
                    alert(alerts::tx_expired(&meta.txid, expiry).of(owner));
                    event(json!({ "type": "tx_expired", "txid": meta.txid, "shard_id": meta.shard_id }));
                    continue;
                }
            }
            // An empty history, or no answer about a payment that could be asked about: nothing says it left a block.
            let no_evidence = !answered && (history.is_empty() || !meta.tx_hex.is_empty());
            let action = watch.observe(&meta.txid, row, no_evidence, depth, meta.seen_in_mempool);
            let (confirmations, height) = row.unwrap_or((0, None));
            let progress = |kind: &str| {
                json!({
                    "type":          kind,
                    "txid":          meta.txid,
                    "shard_id":      meta.shard_id,
                    "confirmations": confirmations,
                    "height":        height,
                })
            };
            match action {
                WatchAction::Confirmed => {
                    done.push(meta.txid.clone());
                    alert(alerts::tx_confirmed(&meta.txid, confirmations).of(owner));
                    event(progress("tx_confirmed"));
                }
                WatchAction::EnteredBlock => {
                    alert(alerts::tx_in_block(&meta.txid, confirmations, depth).of(owner));
                    event(progress("tx_pending"));
                }
                WatchAction::Progress => event(progress("tx_pending")),
                WatchAction::LeftBlock => {
                    alert(alerts::tx_left_block(&meta.txid).of(owner));
                    event(progress("tx_left_block"));
                }
                WatchAction::Mempool => {
                    in_mempool.push(meta.txid.clone());
                    event(json!({ "type": "tx_mempool", "txid": meta.txid, "shard_id": meta.shard_id }));
                }
                WatchAction::Quiet => {}
            }
        }

        if let Ok(mut map) = pending_txids.lock() {
            for id in &done { map.remove(id); }
            for id in &in_mempool {
                if let Some(m) = map.get_mut(id) { m.seen_in_mempool = true; }
            }
        }
    }

    /// Raise alerts for held payments of every account that are late, at risk or never settled, without
    /// anyone opening the Providers screen. The chain client is not held while the nodes are asked. While
    /// nodes are configured and none answers, a payment is not judged: it may have settled already.
    async fn check_held_payments(&self, data_dir: &std::path::Path, notifs: &Mutex<NotifRing>) {
        let (http, endpoints) = {
            let w = self.wallet.read().await;
            (w.http_client().clone(), w.keystone_endpoints().to_vec())
        };
        for dir in crate::wallet::accounts::all_account_data_dirs(data_dir) {
            let Ok(store) = EscrowStore::open(&dir) else { continue };
            let mut views = match escrow_api::list(&store, &self.client, &http, &[]).await {
                Ok(v) => v,
                Err(e) => {
                    log::warn!("held payments: {e}");
                    continue;
                }
            };
            for v in &mut views {
                let unanswered = escrow_api::refresh_from_nodes(v, &http, &endpoints).await;
                v.payments.retain(|p| !unanswered.contains(&p.payment.payment_request_id));
            }
            if let Ok(mut r) = notifs.lock() { r.alert_held_payments(&views); }
        }
    }

    /// MNT-7: refresh wallet state from all configured Keystone REST endpoints.
    pub async fn refresh_wallet_from_keystone(
        &self,
    ) -> Result<crate::mmr_client::filament_wallet::RefreshOutcome, String> {
        let main = self.wallet.write().await.refresh_from_keystone().await;
        refresh_extra_accounts(self.accounts.as_ref()).await;
        main
    }

    /// G-4: prune expired invoices using the current beacon tip.
    pub async fn prune_expired_invoices(&self) {
        let tip = {
            let client = self.client.read().await;
            client.beacon_tip_height().await
        };
        if tip == 0 {
            return;
        }
        let data_dir = std::path::PathBuf::from(&self.config.read().await.data_dir);
        if let Ok(store) = crate::mmr_client::invoice::InvoiceStore::open(&data_dir) {
            match store.prune_expired(tip) {
                Ok(n) if n > 0 => log::info!("Pruned {n} expired invoice(s) at height {tip}"),
                Err(e) => log::warn!("Invoice prune error: {e}"),
                _ => {}
            }
        }
    }

    /// PD-3/PD-4: evict stale cache entries, refresh DNS seeds, preserve manual peers.
    /// Returns the number of new DNS seed peers written to the cache.
    pub async fn maintain_peer_cache(&self, cache: &crate::peer_cache::PeerCache) -> usize {
        let (seeds, manual_peers) = {
            let cfg = self.config.read().await;
            (cfg.dns_seeds.clone(), cfg.manual_peers.clone())
        };
        cache.evict_stale();
        for (host, port) in &manual_peers {
            cache.mark_seen(host, *port);
        }
        let dns_written = crate::dns_seeds::refresh_dns_seeds_into_cache(
            cache,
            &seeds,
            crate::dns_seeds::DEFAULT_DNS_SEED_PORT,
        )
        .await;
        if dns_written > 0 {
            log::info!("DNS seeds: cached {dns_written} peer(s)");
        }
        dns_written
    }

    /// POL-2: fetch + adopt `Π(trusted_epoch)` when the policy channel is configured.
    async fn refresh_sam_policy(&self, http: &reqwest::Client, trusted_epoch: u32) {
        let cfg = self.config.read().await;
        let channel = match cfg.sam_policy_channel() {
            Ok(ch) => ch,
            Err(e) => {
                log::warn!("sam policy config: {e}");
                return;
            }
        };
        if !channel.is_active() || channel.urls.is_empty() {
            return;
        }
        drop(cfg);
        if !self.sam_policy.read().await.refresh_due(&channel, trusted_epoch) {
            return;
        }
        let mut store = self.sam_policy.write().await;
        match crate::mmr_client::sam_policy_cache::refresh_for_trusted_epoch(
            http,
            &mut store,
            &channel,
            trusted_epoch,
        )
        .await
        {
            Ok(gate) => log::debug!("sam policy gate after refresh: {gate:?}"),
            Err(e) => log::warn!("sam policy refresh: {e}"),
        }
    }

    /// One thin beacon sync round (`thin_sync.rs`): tip poll, headers or one
    /// session per Keystone, quorum over the verified states. The state lives
    /// in the client; the client lock is not held across the HTTP calls.
    async fn thin_beacon_round(
        &self,
        http: &reqwest::Client,
        urls: &[String],
        (network, genesis_file, required): (String, Option<String>, usize),
    ) {
        let params = match thin_sync_params(&network, genesis_file.as_deref()) {
            Ok(p) => p,
            Err(e) => {
                log::warn!("thin sync: no trusted genesis: {e}");
                return;
            }
        };
        let mut slot = self.client.read().await.thin_beacon_slot().unwrap_or_default();
        let report = crate::mmr_client::thin_sync::thin_round(http, urls, &params, required, &mut slot).await;
        // R-39 Option 2: the verified record of the tip's epoch tightens the asserted-count bound to EX-7.
        let mut tip_record = None;
        if let (Some(st), Some(sch)) = (slot.state_mut(), params.schedule) {
            match crate::mmr_client::thin_epoch::ensure_tip_epoch_record(
                http,
                urls,
                st,
                params.bitcoin_anchor_hash,
                sch.epoch_length,
            )
            .await
            {
                Ok(rec) => tip_record = rec,
                Err(e) => log::debug!("thin sync: tip epoch record not verified yet: {e}"),
            }
        }
        let mut client = self.client.write().await;
        if let Some(rec) = tip_record {
            client.set_adopted_beacon_epoch(rec);
        }
        client.set_thin_bitcoin_anchor(params.bitcoin_anchor_hash);
        // POL-2: after a thin round, refresh the client policy for the newest trusted epoch.
        let trusted_epoch = {
            use crate::mmr_client::thin_chain::ThinState;
            let el = client.epoch_length();
            slot
                .state()
                .map(|st| crate::mmr_client::thin_epoch::newest_trusted_epoch(st, el))
        };
        client.set_thin_beacon_slot(slot);
        // F2 review fix: thin sync never went through `add_peer`, so with the ghost entries gone `/sync/trust`
        // would read 0 connected forever. Every endpoint that answered this round (even one whose answer was
        // rejected: it was reached) is registered as reached.
        register_reached_endpoints(&mut client, urls, &report.unreachable).await;
        drop(client);
        if let Some(e) = trusted_epoch {
            self.refresh_sam_policy(http, e).await;
        }
        self.settle_or_escalate(
            http,
            crate::mmr_client::divergence_escalation::EscalationChain::Beacon,
            params.bitcoin_anchor_hash,
            report,
        )
        .await;
    }

    /// After a thin round: tell the user about Keystones on different chains and check the heaviest
    /// tip, or take the message back when they agree.
    async fn settle_or_escalate(
        &self,
        http: &reqwest::Client,
        chain: crate::mmr_client::divergence_escalation::EscalationChain,
        genesis_anchor: [u8; 32],
        report: crate::mmr_client::thin_sync::RoundReport,
    ) {
        use crate::mmr_client::divergence_escalation::EscalationChain;
        use crate::mmr_client::thin_chain::ThinState;
        fn tip<S: ThinState>(s: &S) -> (u32, Option<[u8; 32]>) {
            (s.height().unwrap_or(0), Some(s.root().into()))
        }
        let mut client = self.client.write().await;
        let Some(verified) = report.disagreement else {
            if report.quorum {
                client.disagreement_over(chain, "peers agree").await;
            }
            return;
        };
        let local = match chain {
            EscalationChain::Beacon => client.thin_beacon_slot().and_then(|s| s.state().map(tip)),
            EscalationChain::Shard(id) => client.thin_shard(id).and_then(|e| e.slot.state().map(tip)),
        };
        let run = client
            .note_disagreement(chain, verified, &report.disagreement_roots, local.unwrap_or((0, None)))
            .await;
        drop(client);
        if run {
            self.run_divergence_escalation_http(http, chain, genesis_anchor).await;
        }
    }

    /// Drive one I/O step of the tip-divergence ladder for `chain`.
    /// Events go through `ClientEvent` (SSE / Tauri subscribers pick them up).
    ///
    /// The requests go to the Keystone in question, which may not answer: they run on a copy of the
    /// state, without the client lock (CR-159).
    async fn run_divergence_escalation_http(
        &self,
        http: &reqwest::Client,
        chain: crate::mmr_client::divergence_escalation::EscalationChain,
        genesis_anchor: [u8; 32],
    ) {
        let Some(mut state) = self.client.write().await.divergence_escalation_mut().get(chain).cloned() else {
            return;
        };
        if state.is_terminal() {
            return;
        }
        let outcome =
            crate::mmr_client::divergence_escalation::execute_planned_action(http, &mut state, genesis_anchor).await;
        self.client.write().await.finish_divergence_step(state, outcome).await;
    }

    /// Shards thin sync follows this tick, each with why: `added` by the user (the configured ones), `invoice` (one that
    /// is not finished yet), `coin` (an account holds one there, and a send needs that shard's verified tip).
    async fn thin_shard_reasons(&self) -> std::collections::BTreeMap<u16, Vec<&'static str>> {
        use crate::mmr_client::invoice::InvoiceState;
        let (added, data_dir) = {
            let cfg = self.config.read().await;
            (cfg.thin_shards.clone(), cfg.data_dir.clone())
        };
        let mut ids: Vec<(u16, &'static str)> = added.into_iter().map(|id| (id, "added")).collect();
        if let Ok(store) = crate::mmr_client::invoice::InvoiceStore::open(&data_dir) {
            if let Ok(all) = store.list(None) {
                ids.extend(
                    all.iter()
                        .filter(|i| !matches!(i.state, InvoiceState::Confirmed | InvoiceState::Expired | InvoiceState::Archived))
                        .flat_map(|i| i.effective_allowed_shards())
                        .map(|id| (id, "invoice")),
                );
            }
        }
        let mut wallets = vec![self.wallet.clone()];
        if let Some(accounts) = &self.accounts {
            wallets.extend(accounts.read().await.extra_wallets());
        }
        for w in wallets {
            ids.extend(w.read().await.utxos().iter().filter(|u| !u.beacon).map(|u| (u.shard_id, "coin")));
        }
        let mut out = std::collections::BTreeMap::<u16, Vec<&'static str>>::new();
        for (id, why) in ids {
            let reasons = out.entry(id).or_default();
            if !reasons.contains(&why) {
                reasons.push(why);
            }
        }
        out
    }

    /// Shards thin sync follows this tick, in order.
    #[doc(hidden)] // used by the monorepo-only tests (crates/filament-tests)
    pub async fn thin_shard_targets(&self) -> Vec<u16> {
        self.thin_shard_reasons().await.into_keys().collect()
    }

    /// One thin sync round for each followed shard: derive the anchor from the verified
    /// beacon state when it is missing, then tip poll / blocks / session against every Keystone.
    /// `only_shard` limits the round to one shard after a tip-header push.
    async fn thin_shard_rounds(
        &self,
        http: &reqwest::Client,
        urls: &[String],
        (network, genesis_file, required): (String, Option<String>, usize),
        only_shard: Option<u16>,
    ) {
        use crate::mmr_client::thin_epoch::{discover_dynamic_activation, ensure_epoch_counts};
        use crate::mmr_client::thin_shard::{anchor_from_header_proof, discover_anchor, ThinShardParams};
        use crate::mmr_client::thin_sync::ShardThin;

        let targets = self.thin_shard_targets().await;
        if targets.is_empty() {
            return;
        }
        let genesis = match beacon_genesis_config(&network, genesis_file.as_deref()) {
            Ok(g) => g,
            Err(e) => {
                log::warn!("thin shard sync: no trusted genesis: {e}");
                return;
            }
        };
        // R-39 Option 2: epoch counts are facts of the beacon chain, the same for every shard. They
        // live in one table on the thin beacon state (verified against its chain); each shard reads
        // it, fetches only what its held blocks still miss, and what it fetched goes back to the
        // table while the beacon is still on the chain it was verified against.
        let beacon_slot = self.client.read().await.thin_beacon_slot();
        // A shard that waits for the beacon chain shows what keeps the beacon chain from syncing.
        let beacon_problem = beacon_slot.as_ref().and_then(|s| s.problem.clone());
        let beacon = beacon_slot.and_then(|s| s.state().cloned());
        let mut shared: Vec<(u32, u16)> = beacon.as_ref().map(|b| b.verified_epoch_counts()).unwrap_or_default();
        for shard_id in targets {
            if only_shard.is_some_and(|only| only != shard_id) {
                continue;
            }
            let mut params = ThinShardParams::from_genesis(&genesis, shard_id);
            let mut entry: ShardThin = self.client.read().await.thin_shard(shard_id).unwrap_or_default();
            params.dynamic_activation = entry.dynamic_activation;
            if beacon.is_some() {
                entry.epoch_counts = shared.clone();
            }
            params.epoch_counts = entry.epoch_counts.clone();
            // DYN-1: a shard an expand vote opened is found from verified epoch records, never guessed.
            if params.is_dynamic() && params.activation_height().is_none() {
                let Some(beacon) = beacon.as_ref() else {
                    entry.note = Some("awaiting_activation");
                    entry.problem = beacon_problem.clone();
                    self.client.write().await.set_thin_shard(shard_id, entry);
                    continue;
                };
                match discover_dynamic_activation(http, urls, beacon, genesis.bitcoin_anchor_hash, &params, &mut entry.epoch_counts).await {
                    Ok(Some(h)) => {
                        log::info!("thin shard sync: shard {shard_id} activates at beacon height {h} (from verified epoch records)");
                        entry.dynamic_activation = Some(h);
                        params.dynamic_activation = Some(h);
                    }
                    Ok(None) => {}
                    Err(e) => log::warn!("thin shard sync: shard {shard_id} activation: {e}"),
                }
                shared = entry.epoch_counts.clone();
                params.epoch_counts = entry.epoch_counts.clone();
            }
            let Some(activation) = params.activation_height() else {
                entry.note = Some("awaiting_activation");
                entry.problem = beacon_problem.clone();
                self.client.write().await.set_thin_shard(shard_id, entry);
                continue;
            };
            if entry.anchor.is_none() {
                let Some(beacon) = beacon.as_ref() else {
                    entry.note = Some("awaiting_anchor");
                    entry.problem = beacon_problem.clone();
                    self.client.write().await.set_thin_shard(shard_id, entry);
                    continue;
                };
                entry.anchor = discover_anchor(beacon, &params);
                if entry.anchor.is_none() && beacon.leaf_count() > activation + 1 {
                    for url in urls {
                        let at = beacon.leaf_count();
                        let resp: Result<network_common::common::proofs::ThinHeaderProofResponse, String> =
                            crate::mmr_client::thin_sync::fetch_json(
                                http,
                                &format!("{url}/chain/header-proof/{activation}?count=2&at={at}"),
                            )
                            .await;
                        match resp.map_err(|e| e.to_string()).and_then(|r| {
                            anchor_from_header_proof(beacon, genesis.bitcoin_anchor_hash, &params, &r).map_err(|e| e.to_string())
                        }) {
                            Ok(a) => {
                                entry.anchor = Some(a);
                                break;
                            }
                            Err(e) => log::warn!("thin shard sync: anchor proof from {url}: {e}"),
                        }
                    }
                }
            }
            let Some(anchor) = entry.anchor else {
                entry.note = Some("awaiting_anchor");
                entry.problem = beacon_problem.clone();
                self.client.write().await.set_thin_shard(shard_id, entry);
                continue;
            };
            // V7 / DAA-C1: the epoch counts the admissible range of this shard's blocks needs.
            if let Some(beacon) = beacon.as_ref() {
                // The oldest block this round can check: the start of the held window (a new session
                // brings the newest blocks, so with no state the beacon's current epoch is the guess).
                let oldest_block_epoch = {
                    use crate::mmr_client::thin_chain::ThinState;
                    entry
                        .slot
                        .state()
                        .and_then(|st| st.height())
                        .and_then(|h| params.epoch_of_shard_height(h.saturating_sub(crate::mmr_client::thin_shard::RECENT_BLOCKS as u32)))
                };
                if let Err(e) = ensure_epoch_counts(
                    http,
                    urls,
                    beacon,
                    genesis.bitcoin_anchor_hash,
                    &params,
                    oldest_block_epoch,
                    &mut entry.epoch_counts,
                )
                .await
                {
                    log::warn!("thin shard sync: shard {shard_id} epoch records: {e}");
                }
                params.epoch_counts = entry.epoch_counts.clone();
                shared = entry.epoch_counts.clone();
            }
            entry.note = None;
            let report =
                crate::mmr_client::thin_sync::thin_shard_round(http, urls, &params, anchor, required, &mut entry.slot).await;
            entry.problem = report.problem.clone();
            let mut client = self.client.write().await;
            client.set_thin_shard(shard_id, entry);
            let anchor = client.thin_shard_anchor(shard_id).unwrap_or(genesis.bitcoin_anchor_hash);
            drop(client);
            self.settle_or_escalate(
                http,
                crate::mmr_client::divergence_escalation::EscalationChain::Shard(shard_id),
                anchor,
                report,
            )
            .await;
        }
        // Counts fetched this round were verified against `beacon`; keep them only if the beacon held
        // now is that state or extends it.
        if let Some(mut verified_on) = beacon {
            verified_on.merge_verified_counts(&shared);
            let mut client = self.client.write().await;
            if let Some(mut slot) = client.thin_beacon_slot() {
                if let Some(st) = slot.state_mut() {
                    st.inherit_verified_counts(&verified_on);
                }
                client.set_thin_beacon_slot(slot);
            }
        }
    }

    /// MNT-2/3/4: fetch light-client chain summaries and reconcile trust state.
    /// Returns `(label, result)` pairs for optional HTTP notification wiring.
    pub async fn sync_peer_chain_summaries(
        &self,
        peer_cache: Option<&crate::peer_cache::PeerCache>,
    ) -> Vec<(String, Result<crate::mmr_client::multi_chain_client::ReconciliationOutcome, String>)> {
        let _round = self.sync_round.lock().await;
        let outcomes = self.sync_peer_chain_summaries_round(peer_cache).await;
        // Endpoints that discovery added and that answered this round may now receive wallet requests.
        let port = self.config.read().await.light_client_summary_port;
        let client = self.client.read().await;
        let n = promote_answered_wallet_endpoints(&self.wallet, &client, port).await;
        if n > 0 {
            log::info!("wallet: {n} discovered Keystone endpoint(s) answered a sync round and are now used for wallet requests");
        }
        outcomes
    }

    async fn sync_peer_chain_summaries_round(
        &self,
        peer_cache: Option<&crate::peer_cache::PeerCache>,
    ) -> Vec<(String, Result<crate::mmr_client::multi_chain_client::ReconciliationOutcome, String>)> {
        use crate::mmr_client::multi_chain_client::{
            PeerCapabilities, PeerChainSummaryResponse, PeerConnection,
        };

        let mut outcomes: Vec<(String, Result<crate::mmr_client::multi_chain_client::ReconciliationOutcome, String>)> =
            Vec::new();

        let urls = self
            .config
            .read()
            .await
            .effective_light_client_summary_urls(peer_cache);
        if urls.is_empty() {
            return outcomes;
        }

        let http = reqwest::Client::new();

        // Thin sync replaces the beacon full-summary poll (never requested while it is on).
        let (thin, thin_args) = {
            let cfg = self.config.read().await;
            (
                cfg.thin_sync,
                (cfg.network.clone(), cfg.genesis_file.clone(), cfg.required_keystones()),
            )
        };
        if thin {
            self.thin_beacon_round(&http, &urls, thin_args.clone()).await;
            self.thin_shard_rounds(&http, &urls, thin_args, None).await;
        }

        let mut beacon_responses: Vec<PeerChainSummaryResponse> = Vec::new();
        for url in urls.iter().filter(|_| !thin) {
            match fetch_chain_summary(&http, &format!("{url}/chain/summary")).await {
                Ok(summary) => {
                    beacon_responses.push(PeerChainSummaryResponse {
                        peer_id: url.clone(),
                        summary,
                    });
                }
                Err(e) => log::warn!("Beacon chain summary from {url}: {e}"),
            }
        }

        if !beacon_responses.is_empty() {
            let mut client = self.client.write().await;
            let known: std::collections::HashSet<String> = client
                .get_peers()
                .await
                .into_iter()
                .map(|p| p.peer_id)
                .collect();
            for resp in &beacon_responses {
                if known.contains(&resp.peer_id) {
                    client.mark_peer_reached(&resp.peer_id).await;
                    continue;
                }
                let now_s = now_ms() / 1000;
                let _ = client
                    .add_peer(PeerConnection {
                        peer_id: resp.peer_id.clone(),
                        address: resp.peer_id.clone(),
                        capabilities: PeerCapabilities {
                            beacon_proofs: true,
                            shard_proofs: false,
                            tracked_shards: Vec::new(),
                            fast_sync: false,
                            archive_node: false,
                        },
                        connected_at: now_s,
                        last_seen: now_s,
                        // Successful summary fetch = reached (F2).
                        reached: true,
                    })
                    .await;
            }
            let reconcile_result = client.reconcile_beacon_summaries(beacon_responses).await;
            let disagreed = reconcile_result
                .as_ref()
                .map(|o| o.disagreement)
                .unwrap_or(false);
            drop(client);
            if disagreed {
                if let Ok(anchor) = thin_sync_params(
                    &self.config.read().await.network,
                    self.config.read().await.genesis_file.as_deref(),
                ) {
                    self.run_divergence_escalation_http(
                        &http,
                        crate::mmr_client::divergence_escalation::EscalationChain::Beacon,
                        anchor.bitcoin_anchor_hash,
                    )
                    .await;
                }
            }
            outcomes.push(("beacon".into(), reconcile_result));
        }

        let shard_ids = self.client.read().await.shard_ids();
        for shard_id in shard_ids {
            let mut shard_responses: Vec<PeerChainSummaryResponse> = Vec::new();
            for url in &urls {
                let summary_url = format!("{url}/shard/{shard_id}/chain/summary");
                match fetch_chain_summary(&http, &summary_url).await {
                    Ok(summary) => {
                        shard_responses.push(PeerChainSummaryResponse {
                            peer_id: url.clone(),
                            summary,
                        });
                    }
                    Err(e) => {
                        log::warn!("Shard {shard_id} chain summary from {url}: {e}");
                    }
                }
            }
            if shard_responses.is_empty() {
                continue;
            }
            let mut client = self.client.write().await;
            for resp in &shard_responses {
                client.mark_peer_shard_capable(&resp.peer_id, shard_id).await;
            }
            let reconcile_result = client
                .reconcile_shard_summaries(shard_id, shard_responses)
                .await;
            let disagreed = reconcile_result
                .as_ref()
                .map(|o| o.disagreement)
                .unwrap_or(false);
            let shard_anchor = client.thin_shard_anchor(shard_id as u16);
            drop(client);
            if disagreed {
                let sid = shard_id as u16;
                let anchor = if let Some(a) = shard_anchor {
                    a
                } else if let Ok(p) = thin_sync_params(
                    &self.config.read().await.network,
                    self.config.read().await.genesis_file.as_deref(),
                ) {
                    p.bitcoin_anchor_hash
                } else {
                    continue;
                };
                self.run_divergence_escalation_http(
                    &http,
                    crate::mmr_client::divergence_escalation::EscalationChain::Shard(sid),
                    anchor,
                )
                .await;
            }
            outcomes.push((format!("shard {shard_id}"), reconcile_result));
        }

        outcomes
    }
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64
}

// ── Chain serialization ───────────────────────────────────────────────────────

/// `/chain/beacon` and the beacon entry of `/chain/all` while thin sync is on:
/// height, tip hash, weight and status all come from the locally verified state.
fn thin_beacon_json(slot: &crate::mmr_client::thin_sync::ThinBeaconSlot) -> Value {
    let now = Instant::now();
    let status = slot.status(now);
    let (height, tip_hash, root, weight) = match slot.state() {
        Some(st) => (
            st.height().unwrap_or(0),
            st.tip().map(|h| hex::encode(h.pow_hash())).unwrap_or_else(|| "0".repeat(64)),
            hex::encode(<[u8; 32]>::from(st.root())),
            st.weight().to_string(),
        ),
        None => (0, "0".repeat(64), "0".repeat(64), "0".to_string()),
    };
    json!({
        "chain_id": 0, "label": "Beacon", "color": "var(--c-beacon)", "is_beacon": true,
        "height": height,
        "tip_hash": tip_hash,
        "mmr_root": root,
        "chain_weight": weight,
        "status": status,
        "lag_blocks": 0,
        "proof_status": if status == "synced" { "verified" } else { "pending" },
        "last_proof_at": height,
        "source": "thin_sync",
    })
}

/// A thin-synced shard in the same shape as [`chain_to_json`]; `status` is the
/// slot's quorum status, or why the shard is not followed.
fn thin_shard_json(shard_id: u16, t: &crate::mmr_client::thin_sync::ShardThin) -> Value {
    let now = Instant::now();
    let st = t.slot.state();
    let height = st.and_then(|s| crate::mmr_client::thin_chain::ThinState::height(s)).unwrap_or(0);
    let status_str = if t.note == Some("unsupported_dynamic_shard") {
        "unsupported"
    } else if t.note == Some("awaiting_activation") {
        "awaiting_activation"
    } else if t.note == Some("awaiting_anchor") {
        "bootstrapping"
    } else {
        t.slot.status(now)
    };
    json!({
        "chain_id": u32::from(shard_id) + 1,
        "label": shard_label(shard_id),
        "color": "var(--c-shard)",
        "is_beacon": false,
        "height": height,
        "tip_hash": st.and_then(|s| s.tip_hash()).map(hex::encode).unwrap_or_else(|| "0".repeat(64)),
        "mmr_root": st.map(|s| hex::encode(<[u8; 32]>::from(crate::mmr_client::thin_chain::ThinState::root(s)))).unwrap_or_else(|| "0".repeat(64)),
        "chain_weight": st.map(|s| crate::mmr_client::thin_chain::ThinState::weight(s).to_string()).unwrap_or_else(|| "0".into()),
        "status": status_str,
        "note": t.note,
        "lag_blocks": 0,
        "proof_status": if status_str == "synced" { "verified" } else { "pending" },
        "last_proof_at": height,
        "source": "thin_sync",
    })
}

/// FIL-GENESIS-3: a chain handler starts out `Synced` at its genesis block, before
/// any summary has been verified. At height 0 nothing past genesis is known, so the
/// app reports "genesis only" instead of "synced".
fn is_genesis_only(status: &ChainSyncStatus, tip: u32) -> bool {
    matches!(status, ChainSyncStatus::Synced) && tip == 0
}

fn chain_to_json(state: &ChainState, sync: ChainSyncStatus) -> Value {
    let height = state.tip.height();
    let is_beacon = state.chain_id == 0;
    let shard_idx = state.chain_id.saturating_sub(1);
    let genesis_only = is_genesis_only(&sync, height);
    let status_str = match &sync {
        _ if genesis_only => "genesis_only",
        ChainSyncStatus::Synced => "synced",
        ChainSyncStatus::Syncing { .. } => "syncing",
        ChainSyncStatus::NotStarted => "bootstrapping",
        ChainSyncStatus::Paused => "paused",
        ChainSyncStatus::Error { .. } => "error",
        ChainSyncStatus::InsufficientPeers { .. } => "insufficient_peers",
    };
    let lag: u32 = if let ChainSyncStatus::Syncing { current_height, target_height, .. } = &sync {
        target_height.saturating_sub(*current_height)
    } else { 0 };
    json!({
        "chain_id": state.chain_id,
        "label": if is_beacon { "Beacon".to_string() } else { shard_label(shard_idx) },
        "color": if is_beacon { "var(--c-beacon)" } else { "var(--c-shard)" },
        "is_beacon": is_beacon,
        "height": height,
        "tip_hash": hex::encode(state.tip.block_hash()),
        "mmr_root": hex::encode(state.tip.mmr_root_bytes()),
        "chain_weight": state.chain_weight.to_string(),
        "status": status_str,
        "lag_blocks": lag,
        "proof_status": if matches!(sync, ChainSyncStatus::Synced) && !genesis_only { "verified" } else { "pending" },
        "last_proof_at": height,
    })
}

// ── Handlers ──────────────────────────────────────────────────────────────────

async fn health(State(s): State<FilamentAppState>) -> impl IntoResponse {
    Json(json!({
        "status": "healthy",
        "uptime_secs": s.start_time.elapsed().as_secs(),
        "version": env!("CARGO_PKG_VERSION"),
    }))
}

async fn wallet_address(
    State(s): State<FilamentAppState>,
    headers: axum::http::HeaderMap,
    uri: axum::http::Uri,
    WalletSel(wallet): WalletSel,
) -> axum::response::Response {
    let wallet = match wallet_for_sign_in(&s, &headers, &uri, wallet).await {
        Ok(w) => w,
        Err(r) => return r,
    };
    let w = wallet.read().await;
    Json(json!({ "address": w.address() })).into_response()
}

/// A wallet started without a key has Main's address as 64 zeros. The portal cannot
/// list accounts, so a portal sign-in with no named account uses the first unlocked
/// account that has a key. The wallet page and a named account stay on the account
/// the caller asked for.
async fn wallet_for_sign_in(
    state: &FilamentAppState,
    headers: &axum::http::HeaderMap,
    uri: &axum::http::Uri,
    selected: Arc<RwLock<FilamentWallet>>,
) -> Result<Arc<RwLock<FilamentWallet>>, axum::response::Response> {
    if named_account(uri, headers).is_some() || !portal_caller(state, headers) {
        return Ok(selected);
    }
    {
        let main = selected.read().await;
        if main.has_signing_key() && !blank_address(main.address()) {
            return Ok(Arc::clone(&selected));
        }
    }
    let book = state.accounts.read().await;
    let list = book.list().await;
    let mut keyed = false;
    for account in &list {
        if account.id == "main" || account.watch_only {
            continue;
        }
        keyed = true;
        if account.unlocked {
            return book.wallet(Some(&account.id)).map_err(account_err);
        }
    }
    if keyed {
        return Err((StatusCode::BAD_REQUEST, Json(json!({ "error": "WALLET_LOCKED" }))).into_response());
    }
    Ok(selected)
}

fn portal_caller(state: &FilamentAppState, headers: &axum::http::HeaderMap) -> bool {
    headers
        .get(axum::http::header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|origin| state.access.is_portal_origin(origin))
}

fn named_account(uri: &axum::http::Uri, headers: &axum::http::HeaderMap) -> Option<String> {
    let from_query = uri.query().and_then(|q| {
        q.split('&').find_map(|kv| kv.strip_prefix("account=").map(|v| v.to_string()))
    });
    let from_header = headers.get("x-filament-account").and_then(|v| v.to_str().ok()).map(|v| v.to_string());
    from_query.or(from_header)
}

fn blank_address(address: &str) -> bool {
    address.is_empty() || address.bytes().all(|b| b == b'0')
}

async fn wallet_balance(WalletSel(wallet): WalletSel) -> impl IntoResponse {
    let w = wallet.read().await;
    Json(w.balance())
}

async fn wallet_utxos(WalletSel(wallet): WalletSel) -> impl IntoResponse {
    let w = wallet.read().await;
    Json(w.utxos().to_vec())
}

async fn wallet_history(WalletSel(wallet): WalletSel) -> impl IntoResponse {
    let w = wallet.read().await;
    Json(w.history().to_vec())
}

#[derive(Deserialize)]
struct FeeEstimateQuery { size_bytes: Option<u64> }

async fn wallet_fee_estimate(
    State(s): State<FilamentAppState>,
    Query(q): Query<FeeEstimateQuery>,
) -> impl IntoResponse {
    let tx_size = q.size_bytes.unwrap_or(250); // typical P2PKH-style tx
    let w = s.wallet.read().await;
    let est = w.estimate_fee(tx_size).await;
    drop(w);
    Json(est)
}

// ── SAM-12c: a hinted payment must expire before its slot can change hands ────────────────────────────────────
// The limit is the same number the node's pool
// enforces (`network_common::transaction::hint_horizon_height`); when there is not enough room before it, or
// Filament cannot tell, the payment is signed WITHOUT the hint: the full recipient the user confirmed is already
// in the transaction, so nothing else changes. No notification of a dropped payment is needed, there is no drop.

/// What `wallet_send` does with a requested short-address hint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HintPlan {
    /// Keep the hint (`false`: sign without it).
    pub keep: bool,
    /// `expiration_height` upper bound for a kept hint.
    pub expiry_cap: Option<u32>,
    /// One plain line for the user, when something is worth saying.
    pub notice: Option<String>,
}

/// Decide from what is known at signing time. `geometry` is `None` when the chain's epoch geometry cannot be derived
/// (a dynamically opened shard); `slot_known` is whether a node listed the slot as registered; `pending` is the
/// node's flag for a visible change (assumed `true` when no node answered).
pub(crate) fn plan_send_hint(
    tip: u32,
    epoch_length: u32,
    geometry: Option<network_common::transaction::HintChainGeometry>,
    slot_known: bool,
    pending: bool,
) -> HintPlan {
    use network_common::transaction::{hint_epoch_of_height, hint_horizon_height, plan_hint_expiry, HintExpiry};
    let unhinted = |why: &str| HintPlan {
        keep: false,
        expiry_cap: None,
        notice: Some(format!("{why}; this payment was sent with the full address.")),
    };
    let Some(geo) = geometry else {
        return unhinted("Filament cannot tell when this recipient's short address can change");
    };
    if !slot_known {
        return unhinted("This short address is not registered (any more)");
    }
    let epoch = hint_epoch_of_height(tip, epoch_length, geo);
    let horizon = hint_horizon_height(epoch, pending, epoch_length, geo);
    match plan_hint_expiry(tip, 144, horizon) {
        HintExpiry::Unhinted => unhinted(if pending {
            "This recipient's short address is changing soon"
        } else {
            "The short address cannot be relied on this late in the epoch"
        }),
        HintExpiry::Expire(at) => HintPlan {
            keep: true,
            expiry_cap: Some(at),
            notice: pending.then(|| {
                format!("This recipient's short address is changing: the payment is valid until block {at} and is sent with the short address only until then.")
            }),
        },
    }
}

/// SAM-12c for both front ends (the HTTP server and the desktop app): if `req` asks for a short-address hint,
/// derive the chain geometry from the trusted genesis, ask the Keystones whether the slot's change is pending, and
/// either keep the hint with an expiry cap or clear `req.short_slot_id` (sign without it). Returns the cap and the
/// one-line notice for the user.
pub async fn prepare_hinted_send(
    network: &str,
    genesis_file: Option<&str>,
    req: &mut SendRequest,
    tip: u32,
    endpoints: &[String],
) -> (Option<u32>, Option<String>) {
    let Some(slot) = req.short_slot_id else { return (None, None) };
    let (epoch_length, geometry) = match beacon_genesis_config(network, genesis_file) {
        Ok(g) => {
            let geo = if req.beacon {
                Some(network_common::transaction::HintChainGeometry::Beacon)
            } else if req.shard_id < g.shard_expansion.initial_shard_count {
                // A genesis shard is anchored at its activation block (`activation_delay`).
                Some(network_common::transaction::HintChainGeometry::Shard {
                    beacon_anchor_height: g.shard_expansion.activation_delay,
                    shard_calibration: g.shard_calibration,
                })
            } else {
                None
            };
            (g.shard_expansion.epoch_length, geo)
        }
        Err(_) => (1, None),
    };
    let asked = slot_pending_from_nodes(&reqwest::Client::new(), endpoints, slot).await;
    // No answer: assume a change is pending (the shorter, safe limit).
    let (known, pending) = asked.unwrap_or((true, true));
    let plan = plan_send_hint(tip, epoch_length, geometry, known, pending);
    if !plan.keep {
        req.short_slot_id = None;
    }
    (plan.expiry_cap, plan.notice)
}

/// Ask the Keystones (first that answers) whether `slot_id` is registered and whether its change is pending.
/// `Some((registered, pending))`, or `None` when no node answered.
async fn slot_pending_from_nodes(http: &reqwest::Client, endpoints: &[String], slot_id: u16) -> Option<(bool, bool)> {
    for ep in endpoints {
        let url = format!("{}/sam/slots", ep.trim_end_matches('/'));
        let Ok(r) = http.get(&url).timeout(std::time::Duration::from_secs(5)).send().await else { continue };
        if !r.status().is_success() {
            continue;
        }
        let Ok(v) = r.json::<serde_json::Value>().await else { continue };
        let Some(slots) = v.get("slots").and_then(|x| x.as_array()) else { continue };
        return Some(match slots.iter().find(|e| e.get("slot_id").and_then(|x| x.as_u64()) == Some(slot_id as u64)) {
            Some(e) => (true, e.get("pending").and_then(|x| x.as_bool()).unwrap_or(false)),
            None => (false, false),
        });
    }
    None
}

async fn wallet_send(
    State(s): State<FilamentAppState>,
    WalletSel(sel_wallet): WalletSel,
    Json(body): Json<SendBody>,
) -> axum::response::Response {
    let (to, amount_atoms) = (body.req.to.clone(), body.req.amount_atoms);
    let owner = sel_wallet.read().await.address().to_string();
    let reply = send_payment(s.clone(), sel_wallet, body).await;
    announce_failure(&s, reply, &owner, &to, amount_atoms).await
}

/// Raise "Payment not sent" with the reason when `reply` is an error; the reply itself is unchanged.
async fn announce_failure(
    s: &FilamentAppState,
    reply: axum::response::Response,
    owner: &str,
    to: &str,
    amount_atoms: u64,
) -> axum::response::Response {
    if reply.status().is_success() {
        return reply;
    }
    let (parts, body) = reply.into_parts();
    let bytes = axum::body::to_bytes(body, usize::MAX).await.unwrap_or_default();
    let answer: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    // Some legs of a multi-shard payment went through: that has its own alert.
    if answer["partial"] != json!(true) {
        let error = answer["error"].as_str().map_or_else(|| parts.status.to_string(), String::from);
        s.alert(alerts::tx_failed(amount_atoms, to, &error).of(owner));
    }
    axum::response::Response::from_parts(parts, axum::body::Body::from(bytes))
}

async fn send_payment(
    s: FilamentAppState,
    sel_wallet: Arc<RwLock<FilamentWallet>>,
    body: SendBody,
) -> axum::response::Response {
    let SendBody { req, keystones, invoice_id, f2f_pubkey_hex, secret_key_hex, repeat } = body;
    let one_time_key = match secret_key_hex.as_deref().map(str::trim).filter(|k| !k.is_empty()) {
        Some(k) => match sel_wallet.read().await.key_for_this_address(k) {
            Ok(k) => Some(k),
            Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
        },
        None => None,
    };

    // Paying an invoice binds APPLICATION_EXT_INVOICE_COMMITMENT (0x1002) before signing.
    let invoice = {
        let store = InvoiceStore::open(&invoice_store_path(&*s.config.read().await)).ok();
        match crate::mmr_client::sent_api::invoice_payment(
            &req, invoice_id.as_deref(), f2f_pubkey_hex.as_deref(), store.as_ref(),
        ) {
            Ok(invoice) => invoice,
            Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
        }
    };
    // One such payment at a time: the lock is held until this one is recorded.
    let book = s.sent_book();
    let _one_at_a_time = match crate::mmr_client::sent_api::check_repeat(&book, &sel_wallet, &req, invoice.as_ref(), repeat).await {
        Ok(lock) => lock,
        Err(refusal) => return (StatusCode::CONFLICT, Json(refusal)).into_response(),
    };

    let named = match crate::mmr_client::sent_api::parse_nodes(&keystones) {
        Ok(n) => n,
        Err(r) => return r,
    };
    let (shard_id, amount_atoms) = (req.shard_id, req.amount_atoms);
    // FIL-BEACON-1: `beacon: true` sends beacon coins. The tip stamped into the transaction's expiry
    // must be the verified beacon tip (thin height under `--thin-sync`), see `verified_beacon_tip`.
    let tip_of = (!req.beacon).then_some(shard_id);
    let Some(tip) = crate::mmr_client::escrow_api::local_tip(&*s.client.read().await, tip_of).await else {
        let what = if req.beacon { "the beacon chain".to_string() } else { format!("shard {}", shard_id + 1) };
        let problem = {
            let client = s.client.read().await;
            if req.beacon { client.thin_beacon_slot().and_then(|t| t.problem) } else { client.thin_shard(shard_id).and_then(|t| t.problem) }
        };
        return (StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": format!("{what} not synced yet — a send needs its verified tip"), "problem": problem }))).into_response();
    };
    if let Err(e) = admit_hint(&s, req.short_slot_id, &req.to).await {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response();
    }
    // SAM-12c: a hinted payment expires before its slot can change hands, or is signed without the hint.
    let mut req = req;
    let (expiry_cap, hint_notice) = if req.short_slot_id.is_some() {
        let (network, genesis_file) = {
            let cfg = s.config.read().await;
            (cfg.network.clone(), cfg.genesis_file.clone())
        };
        let endpoints = if named.is_empty() { sel_wallet.read().await.keystone_endpoints().to_vec() } else { named.clone() };
        prepare_hinted_send(&network, genesis_file.as_deref(), &mut req, tip, &endpoints).await
    } else {
        (None, None)
    };
    let (signed, configured, owner) = {
        let wallet = sel_wallet.read().await;
        crate::mmr_client::sent_api::hold_sent_coins(&s.sent_book(), &wallet);
        (
            wallet.sign_send_held_with(&req, tip, invoice.as_ref().map(|i| &i.commitment), expiry_cap, one_time_key),
            wallet.keystone_endpoints().to_vec(),
            wallet.address().to_string(),
        )
    };
    let (signed, held) = match signed {
        Ok(signed) => signed,
        Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    };

    // Named nodes: those and no other. Otherwise the configured list, first accept wins.
    let http = reqwest::Client::new();
    let chain = (!req.beacon).then_some(shard_id);
    let (answer, results) = if named.is_empty() {
        keystone_submit::submit_first_accept(&http, &configured, chain, &signed.bytes).await
    } else {
        let results = keystone_submit::submit_each(&http, &named, chain, signed.bytes.clone()).await;
        let answer = results.iter().find_map(|r| r.answer.clone().filter(|_| r.ok));
        (answer.ok_or_else(|| keystone_submit::no_accept(&results)), results)
    };
    let mut entry = crate::mmr_client::sent_txs::SentTx::record(
        &signed.tx,
        signed.txid.clone(),
        &owner,
        shard_id,
        req.beacon,
        signed.input_atoms.clone(),
        tip,
        crate::mmr_client::sent_api::now_ms(),
    );
    if let Some(invoice) = invoice {
        entry.payment_proof = invoice.proof;
        entry.invoice_leg = Some(invoice.leg);
    }
    crate::mmr_client::sent_api::record_send(&s.sent_book(), entry, &results);
    if answer.is_ok() {
        held.accepted();
    }

    match answer {
        Ok(answer) => {
            let resp = signed.response(&req, &answer);
            if !known_payee(&s, &req.to).await {
                s.alert(alerts::tx_to_stranger(amount_atoms, &req.to).of(&owner));
            }
            s.alert(alerts::tx_submitted(amount_atoms, &req.to).of(&owner));
            // FI-5 + F-IDX-1/2: spent outpoints for history match; signed record for stage.
            s.watch_outbound(
                resp.txid.clone(),
                shard_id,
                amount_atoms,
                resp.tx_hex.clone(),
                resp.spent_outpoints.clone(),
                req.beacon,
            );
            s.sent_by(&resp.txid, &owner);
            let mut reply = json!(resp);
            if !named.is_empty() {
                reply["results"] = json!(results);
            }
            if let Some(n) = &hint_notice {
                reply["hint_notice"] = json!(n);
            }
            (StatusCode::OK, Json(reply)).into_response()
        }
        Err(e) => {
            let mut reply = json!({ "error": e });
            if !named.is_empty() {
                reply["results"] = json!(results);
            }
            (StatusCode::BAD_REQUEST, Json(reply)).into_response()
        }
    }
}

/// `POST /wallet/send`: a [`SendRequest`] plus, optionally, the only nodes to send it to.
#[derive(Deserialize)]
struct SendBody {
    #[serde(flatten)]
    req: SendRequest,
    #[serde(default)]
    keystones: Vec<String>,
    /// When paying a `shisha:` invoice: base64url (or 32-hex) invoice id.
    /// Attaches `APPLICATION_EXT_INVOICE_COMMITMENT` (`0x1002`) before signing.
    /// Together with `f2f_pubkey_hex`, also schedules an automatic F2F `PaymentProof`
    /// once the send is included.
    #[serde(default)]
    invoice_id: Option<String>,
    /// Merchant F2F public key (66 hex chars) from the invoice URI's `f2f=` param.
    #[serde(default)]
    f2f_pubkey_hex: Option<String>,
    /// Key of a watch-only account (64 hex), used for this payment only and never kept or logged.
    #[serde(default)]
    secret_key_hex: Option<String>,
    /// `from_link`, `pay_again`: whether an earlier payment of the same thing stops this one.
    #[serde(flatten)]
    repeat: crate::mmr_client::sent_api::Repeat,
}

/// `POST /wallet/send-multi`: Wave C multi-shard invoice pay (≥2 legs, one shared 0x1002).
#[derive(Deserialize)]
struct SendMultiBody {
    /// Merchant / recipient (32-byte x-only pubkey hex).
    to: String,
    /// Invoice total in atoms (commitment binds this; sum of leg amounts equals it).
    total_atoms: u64,
    /// Fee charged on **each** leg from that shard's UTXOs.
    fee_atoms: u64,
    /// Shards the payer may draw from; empty → every shard with confirmed UTXOs.
    #[serde(default)]
    allowed_shards: Vec<u16>,
    /// Required: binds `APPLICATION_EXT_INVOICE_COMMITMENT` on every leg.
    invoice_id: String,
    #[serde(default)]
    keystones: Vec<String>,
    /// Optional F2F merchant pubkey; schedules PaymentProof on the first accepted leg.
    #[serde(default)]
    f2f_pubkey_hex: Option<String>,
}

async fn wallet_send_multi(
    State(s): State<FilamentAppState>,
    WalletSel(sel_wallet): WalletSel,
    Json(body): Json<SendMultiBody>,
) -> axum::response::Response {
    let (to, total_atoms) = (body.to.clone(), body.total_atoms);
    let owner = sel_wallet.read().await.address().to_string();
    let reply = send_multi_payment(s.clone(), sel_wallet, body).await;
    announce_failure(&s, reply, &owner, &to, total_atoms).await
}

async fn send_multi_payment(
    s: FilamentAppState,
    sel_wallet: Arc<RwLock<FilamentWallet>>,
    body: SendMultiBody,
) -> axum::response::Response {
    let SendMultiBody {
        to,
        total_atoms,
        fee_atoms,
        allowed_shards,
        invoice_id,
        keystones,
        f2f_pubkey_hex,
    } = body;

    if total_atoms == 0 {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "total_atoms must be > 0" }))).into_response();
    }

    let invoice_id_bytes = match parse_invoice_id_bytes(&invoice_id) {
        Ok(b) => b,
        Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    };

    let to_bytes = match hex::decode(&to) {
        Ok(b) if b.len() == 32 => b,
        _ => {
            return (StatusCode::BAD_REQUEST, Json(json!({ "error": "invalid recipient hex" }))).into_response();
        }
    };
    let mut merchant = [0u8; 32];
    merchant.copy_from_slice(&to_bytes);

    // Local invoice: it decides the recipient, the total and the shard set the commitment binds. A mismatch is
    // refused before anything is signed; an invoice that already has a submitted leg is never paid a second time.
    let mut allowed_shards = allowed_shards;
    {
        let data_dir = invoice_store_path(&*s.config.read().await);
        if let Ok(store) = InvoiceStore::open(&data_dir) {
            if let Ok(inv) = store.load(&invoice_id_bytes) {
                match check_stored_invoice_for_multi_send(&inv, &merchant, total_atoms, &allowed_shards) {
                    Ok(set) => allowed_shards = set,
                    Err((code, msg)) => {
                        return (code, Json(json!({ "error": msg }))).into_response();
                    }
                }
            }
        }
    }

    // The payer's own record: normally only the merchant holds the invoice, so the check above does not see an
    // earlier attempt of this payer. The lock is held until every leg of this one is recorded.
    let _one_invoice_send = s.invoice_sends.lock().await;
    if let Some(refusal) = crate::mmr_client::sent_api::refuse_repeated_invoice(
        &s.sent_book(), &sel_wallet, &hex::encode(invoice_id_bytes), &hex::encode(merchant), total_atoms,
    )
    .await
    {
        return (StatusCode::CONFLICT, Json(refusal)).into_response();
    }

    let pending_proof = match f2f_pubkey_hex.as_deref() {
        Some(pk) if !pk.is_empty() => {
            if decode_hex33(pk).is_err() {
                return (StatusCode::BAD_REQUEST, Json(json!({ "error": "invalid f2f_pubkey_hex" }))).into_response();
            }
            Some(crate::mmr_client::sent_txs::PendingPaymentProof {
                invoice_id_hex: hex::encode(invoice_id_bytes),
                to_hex: to.to_ascii_lowercase(),
                f2f_pubkey_hex: pk.to_ascii_lowercase(),
                payee_output_idx: 0,
            })
        }
        _ => None,
    };

    let named = match crate::mmr_client::sent_api::parse_nodes(&keystones) {
        Ok(n) => n,
        Err(r) => return r,
    };

    let legs: Vec<MultiShardLegPlan> = {
        let wallet = sel_wallet.read().await;
        crate::mmr_client::sent_api::hold_sent_coins(&s.sent_book(), &wallet);
        match wallet.plan_multi_shard_pay(total_atoms, fee_atoms, &allowed_shards) {
            Ok(l) => l,
            Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
        }
    };

    // Commitment binds the invoice allowed set (caller list, else the planned leg shards).
    let commit_shards: Vec<u16> = if allowed_shards.is_empty() {
        let mut v: Vec<u16> = legs.iter().map(|l| l.shard_id).collect();
        v.sort_unstable();
        v.dedup();
        v
    } else {
        let mut v = allowed_shards.clone();
        v.sort_unstable();
        v.dedup();
        v
    };
    for leg in &legs {
        if !commit_shards.contains(&leg.shard_id) {
            return (StatusCode::BAD_REQUEST, Json(json!({
                "error": format!("planned leg shard {} not in allowed_shards", leg.shard_id)
            }))).into_response();
        }
    }

    let commitment = network_common::transaction::invoice_commitment::InvoiceCommitmentInput {
        invoice_id: invoice_id_bytes,
        merchant,
        total_atoms,
        allowed_shards: commit_shards.clone(),
    };
    let Some(commitment_digest) =
        network_common::transaction::invoice_commitment::invoice_commitment_hash(&commitment)
    else {
        return (StatusCode::BAD_REQUEST, Json(json!({
            "error": "invalid allowed_shards for invoice commitment"
        }))).into_response();
    };
    let commitment_hex = hex::encode(commitment_digest);

    let http = reqwest::Client::new();

    // Preflight: the verified tip and the signature of EVERY leg before the first broadcast. The two failures a payer
    // can hit before any money moves (a shard not synced yet, no spendable inputs) now stop the whole send with
    // nothing on the network, instead of leaving the first legs paid and the rest not.
    let mut prepared = Vec::with_capacity(legs.len());
    for leg in &legs {
        let tip = match crate::mmr_client::escrow_api::local_tip(&*s.client.read().await, Some(leg.shard_id)).await {
            Some(t) => t,
            None => {
                let err = format!("{} not synced yet — a send needs its verified tip", shard_label(leg.shard_id));
                return multi_send_preflight_failure(&legs, leg.shard_id, err, &commitment_hex, total_atoms, &commit_shards);
            }
        };
        let req = SendRequest {
            to: to.clone(),
            amount_atoms: leg.amount_atoms,
            fee_atoms,
            shard_id: leg.shard_id,
            beacon: false,
            short_slot_id: None,
        };
        let (signed, configured, owner) = {
            let wallet = sel_wallet.read().await;
            (
                wallet.sign_send_held(&req, tip, Some(&commitment), None),
                wallet.keystone_endpoints().to_vec(),
                wallet.address().to_string(),
            )
        };
        match signed {
            Ok((signed, held)) => prepared.push((leg, tip, req, signed, held, configured, owner)),
            Err(e) => {
                return multi_send_preflight_failure(&legs, leg.shard_id, e, &commitment_hex, total_atoms, &commit_shards);
            }
        }
    }

    let mut leg_results: Vec<Value> = Vec::with_capacity(legs.len());
    let mut first_failure: Option<String> = None;
    let mut accepted_shards: Vec<u16> = Vec::new();

    for (leg, tip, req, signed, held, configured, owner) in prepared {
        if first_failure.is_some() {
            leg_results.push(json!({
                "shard_id": leg.shard_id,
                "amount_atoms": leg.amount_atoms,
                "status": "skipped",
                "error": "earlier leg failed",
            }));
            continue;
        }

        let chain = Some(leg.shard_id);
        let (answer, results) = if named.is_empty() {
            keystone_submit::submit_first_accept(&http, &configured, chain, &signed.bytes).await
        } else {
            let results = keystone_submit::submit_each(&http, &named, chain, signed.bytes.clone()).await;
            let answer = results.iter().find_map(|r| r.answer.clone().filter(|_| r.ok));
            (answer.ok_or_else(|| keystone_submit::no_accept(&results)), results)
        };

        let mut entry = crate::mmr_client::sent_txs::SentTx::record(
            &signed.tx,
            signed.txid.clone(),
            &owner,
            leg.shard_id,
            false,
            signed.input_atoms.clone(),
            tip,
            crate::mmr_client::sent_api::now_ms(),
        );
        // Wave C: schedule a PaymentProof for every accepted leg (merchant applies per-leg hints).
        entry.payment_proof = pending_proof.clone();
        entry.invoice_leg = Some(crate::mmr_client::sent_txs::InvoiceLegRef {
            invoice_id_hex: hex::encode(invoice_id_bytes),
            merchant_hex: to.to_ascii_lowercase(),
            total_atoms,
            allowed_shards: commit_shards.clone(),
        });
        crate::mmr_client::sent_api::record_send(&s.sent_book(), entry, &results);
        if answer.is_ok() {
            held.accepted();
        }

        match answer {
            Ok(answer) => {
                // Local merchant store: record the leg against the invoice, only now that it was accepted. A refused
                // leg used to be recorded too, which moved the invoice to PaymentSent for a payment that never left.
                {
                    let data_dir = invoice_store_path(&*s.config.read().await);
                    if let Ok(store) = InvoiceStore::open(&data_dir) {
                        if let Ok(raw) = hex::decode(&signed.txid) {
                            if raw.len() == 32 {
                                let mut tid = [0u8; 32];
                                tid.copy_from_slice(&raw);
                                let _ = store.record_leg_submission(
                                    &invoice_id_bytes,
                                    leg.shard_id,
                                    leg.amount_atoms,
                                    tid,
                                );
                            }
                        }
                    }
                }
                accepted_shards.push(leg.shard_id);
                let resp = signed.response(&req, &answer);
                s.watch_outbound(
                    resp.txid.clone(),
                    leg.shard_id,
                    leg.amount_atoms,
                    resp.tx_hex.clone(),
                    resp.spent_outpoints.clone(),
                    false,
                );
                let mut row = json!({
                    "shard_id": leg.shard_id,
                    "amount_atoms": leg.amount_atoms,
                    "txid": resp.txid,
                    "status": resp.status,
                    "tx_hex": resp.tx_hex,
                    "spent_outpoints": resp.spent_outpoints,
                });
                if !named.is_empty() {
                    row["results"] = json!(results);
                }
                leg_results.push(row);
            }
            Err(e) => {
                first_failure = Some(e.clone());
                let mut row = json!({
                    "shard_id": leg.shard_id,
                    "amount_atoms": leg.amount_atoms,
                    "txid": signed.txid,
                    "status": "error",
                    "error": e,
                    "tx_hex": hex::encode(&signed.bytes),
                    "spent_outpoints": signed.spent_outpoints,
                });
                if !named.is_empty() {
                    row["results"] = json!(results);
                }
                leg_results.push(row);
            }
        }
    }

    let mut reply = json!({
        "legs": leg_results,
        "commitment_hex": commitment_hex,
        "total_atoms": total_atoms,
        "allowed_shards": commit_shards,
        "claim_bundle_path": format!("/wallet/claim-bundle/{}", hex::encode(invoice_id_bytes)),
    });
    match first_failure {
        None => {
            let preview = &to[..8.min(to.len())];
            s.notify(
                "INFO",
                "wallet",
                "Multi-shard invoice submitted",
                &format!("Sent {} atoms across {} legs to {}…", total_atoms, legs.len(), preview),
                Some("wallet"),
            );
            (StatusCode::OK, Json(reply)).into_response()
        }
        Some(e) => {
            reply["error"] = json!(e);
            // Money may already have moved: say so plainly, and name the legs that were accepted.
            let partial = !accepted_shards.is_empty();
            reply["partial"] = json!(partial);
            reply["accepted_shards"] = json!(accepted_shards);
            if partial {
                s.notify(
                    "WARN",
                    "wallet",
                    "Multi-shard invoice only partly sent",
                    &format!(
                        "Legs on shards {accepted_shards:?} were accepted; the rest were not. Do not send again: \
                         that would pay those legs twice. Cancel the invoice or ask the merchant."
                    ),
                    Some("wallet"),
                );
            }
            (StatusCode::BAD_REQUEST, Json(reply)).into_response()
        }
    }
}

/// Checks a locally stored invoice against a `POST /wallet/send-multi` before anything is signed.
///
/// Returns the shard set to commit to: the invoice's own set. A request that names shards must name exactly that
/// set (a different set changes the commitment digest, which the portal and the merchant then refuse); a request
/// that names none takes the invoice's. Refused: a different recipient or total, an invoice that is not multi-shard,
/// and an invoice that already has a submitted leg (paying again would pay that leg twice).
fn check_stored_invoice_for_multi_send(
    inv: &crate::mmr_client::invoice::Invoice,
    merchant: &[u8; 32],
    total_atoms: u64,
    body_allowed: &[u16],
) -> Result<Vec<u16>, (StatusCode, String)> {
    let bad = |m: &str| Err((StatusCode::BAD_REQUEST, m.to_string()));
    if inv.recipient != *merchant {
        return bad("invoice recipient does not match send `to`");
    }
    if inv.amount_atoms != 0 && inv.amount_atoms != total_atoms {
        return bad("invoice amount does not match total_atoms");
    }
    if !inv.is_multi_leg() {
        return bad("this invoice accepts one shard only; it is not a multi-shard invoice");
    }
    let sent: Vec<u16> = inv.payment_refs.iter().filter(|r| r.txid.is_some()).map(|r| r.shard_id).collect();
    if !sent.is_empty() {
        return Err((
            StatusCode::CONFLICT,
            format!(
                "this invoice already has legs submitted on shards {sent:?}; sending again would pay them twice \
                 (cancel the invoice to start over)"
            ),
        ));
    }
    let set = inv.effective_allowed_shards();
    if !body_allowed.is_empty() {
        let mut given = body_allowed.to_vec();
        given.sort_unstable();
        given.dedup();
        if given != set {
            return bad(&format!(
                "allowed_shards {given:?} differ from the invoice's {set:?}: the commitment would not match"
            ));
        }
    }
    Ok(set)
}

/// A preflight failure of `POST /wallet/send-multi`: nothing was broadcast.
fn multi_send_preflight_failure(
    legs: &[MultiShardLegPlan],
    failed_shard: u16,
    err: String,
    commitment_hex: &str,
    total_atoms: u64,
    allowed: &[u16],
) -> axum::response::Response {
    let rows: Vec<Value> = legs
        .iter()
        .map(|l| {
            if l.shard_id == failed_shard {
                json!({ "shard_id": l.shard_id, "amount_atoms": l.amount_atoms, "status": "error", "error": err })
            } else {
                json!({
                    "shard_id": l.shard_id,
                    "amount_atoms": l.amount_atoms,
                    "status": "not_sent",
                    "error": "nothing was broadcast: another leg failed its preflight",
                })
            }
        })
        .collect();
    (
        StatusCode::BAD_REQUEST,
        Json(json!({
            "legs": rows,
            "commitment_hex": commitment_hex,
            "total_atoms": total_atoms,
            "allowed_shards": allowed,
            "error": err,
            "broadcast": false,
            "partial": false,
        })),
    )
        .into_response()
}

/// F-IDX-2: advisory transaction stage from a configured Eratosthenes indexer.
/// Looks up the signed record Filament kept after send/broadcast and POSTs it to
/// `POST /tx/status`. Never drives invoice confirmation (trust rule).
async fn wallet_tx_stage_get(
    State(s): State<FilamentAppState>,
    Path(txid): Path<String>,
) -> axum::response::Response {
    let meta = {
        let map = match s.pending_txids.lock() {
            Ok(m) => m,
            Err(_) => {
                return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": "pending map poisoned" }))).into_response();
            }
        };
        map.get(&txid).cloned()
    };
    let Some(meta) = meta else {
        return (StatusCode::NOT_FOUND, Json(json!({
            "error": "unknown txid — send or broadcast first, or POST /wallet/tx/stage with tx_hex",
            "txid": txid,
        }))).into_response();
    };
    if meta.tx_hex.is_empty() {
        return (StatusCode::CONFLICT, Json(json!({
            "error": "no signed record stored for this txid — POST /wallet/tx/stage with tx_hex",
            "txid": txid,
        }))).into_response();
    }
    query_indexer_tx_status(&s, &meta.tx_hex, meta.shard_id, meta.beacon, &meta.txid).await
}

#[derive(Deserialize)]
struct StageRequest {
    /// Look up a previously sent/broadcast txid Filament still holds.
    #[serde(default)]
    txid: Option<String>,
    /// Or supply the signed wire hex directly (also registers it for later GET).
    #[serde(default)]
    tx_hex: Option<String>,
    #[serde(default)]
    shard_id: u16,
    #[serde(default)]
    beacon: bool,
}

async fn wallet_tx_stage_post(
    State(s): State<FilamentAppState>,
    Json(req): Json<StageRequest>,
) -> axum::response::Response {
    let (tx_hex, shard_id, beacon, txid_hint) = if let Some(hex) = req.tx_hex.filter(|h| !h.is_empty()) {
        (hex, req.shard_id, req.beacon, req.txid)
    } else if let Some(txid) = req.txid.filter(|t| !t.is_empty()) {
        let meta = s.pending_txids.lock().ok().and_then(|m| m.get(&txid).cloned());
        let Some(meta) = meta else {
            return (StatusCode::NOT_FOUND, Json(json!({
                "error": "unknown txid — send/broadcast first, or include tx_hex",
                "txid": txid,
            }))).into_response();
        };
        if meta.tx_hex.is_empty() {
            return (StatusCode::CONFLICT, Json(json!({
                "error": "no signed record stored for this txid — include tx_hex",
                "txid": txid,
            }))).into_response();
        }
        (meta.tx_hex, meta.shard_id, meta.beacon, Some(txid))
    } else {
        return (StatusCode::BAD_REQUEST, Json(json!({
            "error": "provide txid (of a kept send) or tx_hex",
        }))).into_response();
    };

    match fetch_indexer_tx_status(&s.wallet, &tx_hex, shard_id, beacon, true).await {
        Ok(mut out) => {
            let reported = out.get("txid").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let store_id = match txid_hint {
                Some(t) if !t.is_empty() => t,
                _ => reported,
            };
            if !store_id.is_empty() {
                s.watch_outbound(store_id, shard_id, 0, tx_hex, Vec::new(), beacon);
            }
            if let Some(obj) = out.as_object_mut() {
                obj.insert("advisory".into(), json!(true));
                obj.insert("source".into(), json!("indexer"));
            }
            (StatusCode::OK, Json(out)).into_response()
        }
        Err((code, err)) => (code, Json(json!({
            "error": err,
            "txid": txid_hint.unwrap_or_default(),
            "advisory": true,
            "source": "indexer",
        }))).into_response(),
    }
}

async fn query_indexer_tx_status(
    s: &FilamentAppState,
    tx_hex: &str,
    shard_id: u16,
    beacon: bool,
    txid_hint: &str,
) -> axum::response::Response {
    match fetch_indexer_tx_status(&s.wallet, tx_hex, shard_id, beacon, true).await {
        Ok(mut out) => {
            if let Some(obj) = out.as_object_mut() {
                obj.insert("advisory".into(), json!(true));
                obj.insert("source".into(), json!("indexer"));
            }
            (StatusCode::OK, Json(out)).into_response()
        }
        Err((code, err)) => (code, Json(json!({
            "error": err,
            "txid": txid_hint,
            "advisory": true,
            "source": "indexer",
        }))).into_response(),
    }
}

/// `admit = false` asks an indexer to answer from what it knows and not to take the transaction into
/// its mempool (which would relay it again).
pub(crate) async fn fetch_indexer_tx_status(
    wallet: &RwLock<FilamentWallet>,
    tx_hex: &str,
    shard_id: u16,
    beacon: bool,
    admit: bool,
) -> Result<Value, (StatusCode, String)> {
    let endpoints = wallet.read().await.indexer_endpoints().to_vec();
    if endpoints.is_empty() {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "no indexer configured — set indexer_endpoints / --indexer".into(),
        ));
    }
    let clean = tx_hex.trim().trim_start_matches("0x").trim_start_matches("0X");
    let bytes = hex::decode(clean)
        .ok()
        .filter(|b| !b.is_empty())
        .ok_or((StatusCode::BAD_REQUEST, "tx_hex is not valid hex".into()))?;
    let mut qs = if beacon {
        "chain=beacon".to_string()
    } else {
        format!("shard={shard_id}")
    };
    if !admit {
        qs.push_str("&admit=false");
    }
    let http = reqwest::Client::new();
    let mut last_err = String::from("all indexer endpoints failed");
    for ep in &endpoints {
        let url = format!("{}/tx/status?{qs}", ep.trim_end_matches('/'));
        match http.post(&url).body(bytes.clone()).timeout(Duration::from_secs(5)).send().await {
            Ok(r) => {
                let status = r.status();
                let body: Value = r.json().await.unwrap_or(Value::Null);
                if status.is_success() && body.get("status").is_some() {
                    return Ok(body);
                }
                last_err = body
                    .get("error")
                    .and_then(|e| e.as_str())
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| format!("indexer HTTP {}", status.as_u16()));
            }
            Err(e) => last_err = e.to_string(),
        }
    }
    Err((StatusCode::BAD_GATEWAY, last_err))
}

/// FA-13: Build and sign a transaction with a caller-supplied Schnorr key.
/// Body: { to, amount_atoms, fee_atoms, shard_id, secret_key_hex, current_height }
/// Returns: { txid, witness_hex: ["<hex>", ...], status }
/// The witnesses are the serialised WitnessEntry items for ShardBlockBody::witnesses[].
/// NOTE: This endpoint is intentionally local-only (no login; web pages are limited by
/// `local_access`) — the server must never be exposed to the internet; it is for
/// desktop/CLI use only.
#[derive(Deserialize)]
struct SignRequest {
    to: String,
    amount_atoms: u64,
    fee_atoms: u64,
    #[serde(default)]
    shard_id: u16,
    /// Sign a beacon-chain transaction (FIL-BEACON-1); `shard_id` is then ignored.
    #[serde(default)]
    beacon: bool,
    /// Optional short-address hint for payment output 0 (SAM-11); see [`SendRequest::short_slot_id`].
    #[serde(default)]
    short_slot_id: Option<u16>,
    secret_key_hex: String,
    #[serde(default)]
    current_height: u32,
}

async fn wallet_sign(
    State(s): State<FilamentAppState>,
    WalletSel(sel_wallet): WalletSel,
    Json(req): Json<SignRequest>,
) -> axum::response::Response {
    let send_req = SendRequest {
        to: req.to.clone(),
        amount_atoms: req.amount_atoms,
        fee_atoms: req.fee_atoms,
        shard_id: req.shard_id,
        beacon: req.beacon,
        short_slot_id: req.short_slot_id,
    };

    if let Err(e) = admit_hint(&s, req.short_slot_id, &req.to).await {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response();
    }

    // Select UTXOs from the wallet's cached UTXO set
    let wallet = sel_wallet.read().await;
    crate::mmr_client::sent_api::hold_sent_coins(&s.sent_book(), &wallet);
    let picked = if req.beacon {
        wallet.select_beacon_utxos(req.amount_atoms, req.fee_atoms)
    } else {
        wallet.select_utxos_for_amount(req.amount_atoms, req.fee_atoms, Some(req.shard_id))
    };
    let selected = match picked {
        Ok(v) => v,
        Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    };

    match wallet.build_signed_transaction(&send_req, &selected, &req.secret_key_hex, req.current_height) {
        Ok((tx, witnesses)) => {
            // VF-3: the one transaction id, on the shard's chain (shard N → N+1) or the beacon's (0).
            let txid = hex::encode(tx.txid(send_req.chain_id()).0);
            let witness_hex: Vec<String> = witnesses.iter()
                .map(|w| hex::encode(&w.witness_data))
                .collect();
            s.alert(alerts::tx_signed(&txid, &req.to).of(wallet.address()));
            (StatusCode::OK, Json(json!({
                "txid": txid,
                "witness_hex": witness_hex,
                "status": "signed"
            }))).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

/// TS-PORTAL-2f: sign a Testnet Portal auth challenge with the wallet's
/// **held** key. The key is never accepted in the body and never returned —
/// this is the difference from `/wallet/sign`. Requires Filament to have been
/// started with a signing key (`--signing-key-file` / `FILAMENT_SIGNING_KEY`).
/// Local-only, like every route on this server.
///
/// Body: `{ "domain": "shisha:testnet-portal:auth:v1", "nonce": "<64hex>" }`
/// 200:  `{ "signature": "<128hex>", "address": "<64hex>" }`
///
/// `domain` is validated against a one-item allowlist so a compromised page
/// can't coax a signature over arbitrary content. Filament builds the
/// domain-separated BLAKE3 digest itself (see `FilamentWallet::sign_portal_auth`).
#[derive(Deserialize)]
struct SignMessageRequest {
    #[serde(default)]
    domain: String,
    nonce: String,
}

/// Canonical portal auth domain without the trailing newline — the newline is
/// added by `FilamentWallet::sign_portal_auth` / `PORTAL_AUTH_DOMAIN`.
const PORTAL_AUTH_DOMAIN_STR: &str = "shisha:testnet-portal:auth:v1";

async fn wallet_sign_message(
    State(s): State<FilamentAppState>,
    headers: axum::http::HeaderMap,
    uri: axum::http::Uri,
    WalletSel(sel_wallet): WalletSel,
    Json(req): Json<SignMessageRequest>,
) -> axum::response::Response {
    if !req.domain.is_empty()
        && req.domain.trim_end_matches('\n') != PORTAL_AUTH_DOMAIN_STR
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "unsupported signing domain" })),
        )
            .into_response();
    }
    let nonce = match hex::decode(req.nonce.trim()) {
        Ok(b) if b.len() == 32 => {
            let mut a = [0u8; 32];
            a.copy_from_slice(&b);
            a
        }
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "nonce must be 64 hex chars" })),
            )
                .into_response()
        }
    };
    let sel_wallet = match wallet_for_sign_in(&s, &headers, &uri, sel_wallet).await {
        Ok(w) => w,
        Err(r) => return r,
    };
    let wallet = sel_wallet.read().await;
    match wallet.sign_portal_auth(&nonce) {
        Ok(out) => {
            s.alert(alerts::portal_signed(&out.address).of(&out.address));
            (
                StatusCode::OK,
                Json(json!({ "signature": out.signature, "address": out.address })),
            )
                .into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

#[doc(hidden)]
pub async fn chain_all(State(s): State<FilamentAppState>) -> impl IntoResponse {
    let client = s.client.read().await;
    let mut chains: Vec<Value> = Vec::new();

    if s.config.read().await.thin_sync {
        chains.push(thin_beacon_json(&client.thin_beacon_slot().unwrap_or_default()));
    } else {
    match client.get_beacon_state().await {
        Ok(state) => {
            // MNT-6: trust-aware — a beacon that's otherwise "synced" but
            // backed by too few independent peers shows insufficient_peers.
            let sync = client.get_trusted_sync_status(ChainType::Beacon, 0).await;
            chains.push(chain_to_json(state, sync));
        }
        Err(_) => {
            chains.push(json!({
                "chain_id": 0, "label": "Beacon", "is_beacon": true,
                "height": 0,
                "tip_hash": "0".repeat(64),
                "mmr_root": "0".repeat(64),
                "chain_weight": "0",
                "status": "bootstrapping",
                "lag_blocks": 0, "proof_status": "pending", "last_proof_at": 0,
            }));
        }
    }
    }

    for shard_id in client.shard_ids() {
        if let Ok(state) = client.get_shard_state(shard_id).await {
            // MNT-6 (shard precision fix): per-shard trust, not the
            // blanket-capability beacon check.
            let sync = client.get_trusted_sync_status_for_shard(shard_id).await;
            chains.push(chain_to_json(state, sync));
        }
    }

    if s.config.read().await.thin_sync {
        for id in client.thin_shard_ids() {
            if let Some(t) = client.thin_shard(id) {
                chains.push(thin_shard_json(id, &t));
            }
        }
    }

    Json(chains)
}

#[doc(hidden)]
pub async fn chain_beacon(State(s): State<FilamentAppState>) -> axum::response::Response {
    let client = s.client.read().await;
    if s.config.read().await.thin_sync {
        return (StatusCode::OK, Json(thin_beacon_json(&client.thin_beacon_slot().unwrap_or_default()))).into_response();
    }
    match client.get_beacon_state().await {
        Ok(state) => {
            let sync = client.get_trusted_sync_status(ChainType::Beacon, 0).await;
            (StatusCode::OK, Json(chain_to_json(state, sync))).into_response()
        }
        Err(e) => (StatusCode::SERVICE_UNAVAILABLE, Json(json!({ "error": e }))).into_response(),
    }
}

#[doc(hidden)]
pub async fn chain_shard(
    State(s): State<FilamentAppState>,
    Path(shard_id): Path<u32>,
) -> axum::response::Response {
    let client = s.client.read().await;
    if s.config.read().await.thin_sync {
        if let Some(t) = u16::try_from(shard_id).ok().and_then(|id| client.thin_shard(id).map(|t| (id, t))) {
            return (StatusCode::OK, Json(thin_shard_json(t.0, &t.1))).into_response();
        }
    }
    match client.get_shard_state(shard_id).await {
        Ok(state) => {
            let sync = client.get_trusted_sync_status_for_shard(shard_id).await;
            (StatusCode::OK, Json(chain_to_json(state, sync))).into_response()
        }
        Err(e) => (StatusCode::NOT_FOUND, Json(json!({ "error": e }))).into_response(),
    }
}

async fn sync_status(State(s): State<FilamentAppState>) -> impl IntoResponse {
    Json(s.sync_stats.read().await.clone())
}

/// `GET /sync/shards`: the shards thin sync follows, why, and how far each one is.
async fn followed_shards(State(s): State<FilamentAppState>) -> Json<Value> {
    let reasons = s.runtime().thin_shard_reasons().await;
    let client = s.client.read().await;
    let now = Instant::now();
    let shards: Vec<Value> = reasons
        .into_iter()
        .map(|(id, because)| {
            let held = client.thin_shard(id);
            let mut row = json!({
                "shard_id": id,
                "because": because,
                "status": held.as_ref().map_or("bootstrapping", |t| t.status(now)),
                "height": held.as_ref().map_or(0, |t| t.slot.tip_height()),
            });
            if let Some(p) = held.as_ref().and_then(|t| t.problem.as_ref()) {
                row["problem"] = json!(p);
            }
            row
        })
        .collect();
    Json(json!({ "thin_sync": s.config.read().await.thin_sync, "shards": shards }))
}

#[derive(Deserialize)]
struct FollowShardBody {
    shard_id: u16,
    /// Stop following it. Only what the user added goes: a shard with a coin or an open invoice stays followed.
    #[serde(default)]
    remove: bool,
}

/// Shard ids the wire format can name; a shard below it that is not open yet reads `awaiting_activation`.
const MAX_FOLLOWED_SHARD_ID: u16 = 1023;

/// `POST /sync/shards`: follow a shard from now on (kept over a restart) and start a sync round. For a shard that is
/// followed already it only starts the round. Nothing is started while a round runs; the next one comes within 30 s.
async fn follow_shard(State(s): State<FilamentAppState>, Json(body): Json<FollowShardBody>) -> axum::response::Response {
    if body.shard_id > MAX_FOLLOWED_SHARD_ID {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "no such shard" }))).into_response();
    }
    if !s.config.read().await.thin_sync {
        return (StatusCode::CONFLICT, Json(json!({ "error": "shards are followed one by one only in thin-sync mode" }))).into_response();
    }
    if body.remove {
        let cfg = {
            let mut cfg = s.config.write().await;
            cfg.thin_shards.retain(|id| *id != body.shard_id);
            cfg.clone()
        };
        save_config_to_disk(&cfg).await;
        return followed_shards(State(s)).await.into_response();
    }
    if !s.runtime().thin_shard_targets().await.contains(&body.shard_id) {
        let cfg = {
            let mut cfg = s.config.write().await;
            cfg.thin_shards.push(body.shard_id);
            cfg.clone()
        };
        save_config_to_disk(&cfg).await;
    }
    if s.sync_round.try_lock().is_ok() {
        let s = s.clone();
        tokio::spawn(async move { sync_peer_chain_summaries(&s).await });
    }
    followed_shards(State(s)).await.into_response()
}

/// The facts of `network` that come from its genesis (a file, else the compiled-in preset): how many
/// shards exist from block 0 and the governance epoch length. The count can only grow later (shard
/// expansion votes), so it is "at genesis", never "now".
/// `genesis_hash` is the weighted beacon genesis hash, the form `genesis_miner` prints and the run
/// manifest and the portal card publish, so the Network view can compare them.
pub fn network_info_json(network: &str, genesis_file: Option<&str>) -> Value {
    use network_common::common::genesis::GenesisGenerator;
    match beacon_genesis_config(network, genesis_file) {
        Ok(g) => json!({
            "network": network,
            "genesis_shard_count": g.shard_expansion.initial_shard_count,
            "epoch_length": g.shard_expansion.epoch_length,
            "genesis_hash": GenesisGenerator::beacon_genesis_hash(&g).ok().map(hex::encode),
            "source": if genesis_file.is_some() { "genesis_file" } else { "preset" },
        }),
        Err(e) => json!({ "network": network, "error": e }),
    }
}

/// The network a genesis file is for, spelled as in the config (`testnet2`, `testnet-stress`, …).
pub fn genesis_file_network(path: &str) -> Option<String> {
    beacon_genesis_config("", Some(path)).ok().map(|g| g.network_id.as_str().to_string())
}

/// `GET /network` — the network this Filament was started for and its genesis shard count. The UI uses
/// the count to say how many shards exist when only some are followed (L-UI-3, L-UI-4).
async fn network_info(State(s): State<FilamentAppState>) -> impl IntoResponse {
    let cfg = s.config.read().await;
    Json(network_info_json(&cfg.network, cfg.genesis_file.as_deref()))
}

/// The portal API `GET /network/run` reads when `portal_url` is not set at all; an empty `portal_url`
/// turns the run card off. `portal-api.hcrn.net` is the API (a Cloudflare Worker in front of Render);
/// `portal.hcrn.net` is the hub web app, whose `/portal/scenario` answers HTML.
pub const DEFAULT_PORTAL_URL: Option<&str> = Some("https://portal-api.hcrn.net");

const RUN_CARD_MAX_BYTES: usize = 256 * 1024;
const RUN_CARD_CACHE_SECS: u64 = 30;

/// `<portal_url>/portal/scenario`. https only; plain http only to this machine (a local portal).
fn portal_scenario_url(base: &str) -> Result<String, String> {
    let base = base.trim();
    let (rest, https) = match (base.strip_prefix("https://"), base.strip_prefix("http://")) {
        (Some(r), _) => (r, true),
        (_, Some(r)) => (r, false),
        _ => return Err(format!("portal_url {base:?} must start with https://")),
    };
    let authority = rest.strip_suffix('/').unwrap_or(rest);
    if authority.is_empty()
        || authority.contains(['/', '?', '#', '@'])
        || authority.chars().any(char::is_whitespace)
    {
        return Err(format!("portal_url {base:?} must be a base URL (scheme and host, no path)"));
    }
    if !https {
        let host = match authority.strip_prefix('[') {
            Some(v6) => v6.split(']').next().unwrap_or(""),
            None => authority.rsplit_once(':').map_or(authority, |(h, _)| h),
        };
        if !matches!(host, "127.0.0.1" | "localhost" | "::1") {
            return Err(format!("portal_url {base:?}: plain http is only allowed to this machine"));
        }
    }
    Ok(format!("{}/portal/scenario", base.trim_end_matches('/')))
}

/// The portal's card, as it answered (an object), or why not.
async fn fetch_run_card(url: &str) -> Result<Value, String> {
    let http = reqwest::Client::builder()
        // A hosted portal that sleeps when idle can take most of a minute to answer the first request.
        .timeout(Duration::from_secs(60))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| e.to_string())?;
    let resp = http.get(url).send().await.map_err(|e| format!("portal unreachable: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("portal answered HTTP {}", resp.status().as_u16()));
    }
    if resp.content_length().is_some_and(|n| n as usize > RUN_CARD_MAX_BYTES) {
        return Err("portal answer too large".into());
    }
    let body = resp.bytes().await.map_err(|e| format!("portal answer unreadable: {e}"))?;
    if body.len() > RUN_CARD_MAX_BYTES {
        return Err("portal answer too large".into());
    }
    match serde_json::from_slice::<Value>(&body) {
        Ok(v) if v.is_object() => Ok(v),
        _ => Err("portal answer is not a JSON object".into()),
    }
}

/// `GET /network/run` — the run card of the configured portal (`portal_url`), for the Network view.
/// `{ "configured": false }` without one; errors are reported, never replaced by sample values.
async fn network_run(State(s): State<FilamentAppState>) -> impl IntoResponse {
    use std::sync::OnceLock;
    static CACHE: OnceLock<Mutex<Option<(String, Instant, Value)>>> = OnceLock::new();

    let base = match s.config.read().await.portal_url.clone() {
        Some(b) => Some(b).filter(|b| !b.trim().is_empty()),
        None => DEFAULT_PORTAL_URL.map(str::to_string),
    };
    let Some(base) = base else {
        return Json(json!({ "configured": false }));
    };
    let url = match portal_scenario_url(&base) {
        Ok(u) => u,
        Err(e) => return Json(json!({ "configured": true, "error": e })),
    };
    let cache = CACHE.get_or_init(|| Mutex::new(None));
    let hit = cache.lock().ok().and_then(|c| {
        c.as_ref()
            .filter(|(u, at, _)| *u == url && at.elapsed() < Duration::from_secs(RUN_CARD_CACHE_SECS))
            .map(|(_, _, v)| v.clone())
    });
    if let Some(v) = hit {
        return Json(v);
    }
    let fetched_at = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let answer = match fetch_run_card(&url).await {
        Ok(card) => json!({ "configured": true, "source": url, "fetched_at": fetched_at, "card": card }),
        Err(e) => json!({ "configured": true, "source": url, "fetched_at": fetched_at, "error": e }),
    };
    if let Ok(mut c) = cache.lock() {
        *c = Some((url, Instant::now(), answer.clone()));
    }
    Json(answer)
}

/// `GET /sync/trust` — MNT-5: surfaces the multi-node trust state
/// `MultiChainClient` tracks (MNT-2/6) for the beacon chain — how many
/// reputable, capability-matching peers are connected, whether that meets
/// the configured minimum, and each qualifying peer's own reputation.
/// See the multi-node trust design.
async fn sync_trust(State(s): State<FilamentAppState>) -> impl IntoResponse {
    let snapshot = beacon_peer_trust_snapshot(&*s.client.read().await).await;
    Json(json!({
        "connected": snapshot.connected,
        "required": snapshot.required,
        "trusted": snapshot.trusted,
        "peers": snapshot.peers,
    }))
}

/// `GET /sync/proof-latency` — TS-F-3: recent `verify_with_anchor` samples
/// from Path-2 inclusion processing (microseconds, oldest first, cap 64).
async fn sync_proof_latency(State(s): State<FilamentAppState>) -> impl IntoResponse {
    let samples = {
        let c = s.client.read().await;
        let samples = c.watch_state().lock().unwrap().proof_verify_samples_us();
        samples
    };
    let n = samples.len();
    let last_us = samples.last().copied();
    let avg_us = if n == 0 {
        None
    } else {
        Some(samples.iter().sum::<u64>() / n as u64)
    };
    Json(json!({
        "samples_us": samples,
        "count": n,
        "last_us": last_us,
        "avg_us": avg_us,
    }))
}

/// Register the endpoints that answered a round as reached peers (F2). `unreachable` are the ones that did
/// not answer. Known peers (by the URL the sync loop uses as id) are marked reached; unknown ones are added.
pub(crate) async fn register_reached_endpoints(
    client: &mut MultiChainClient,
    urls: &[String],
    unreachable: &[String],
) {
    use crate::mmr_client::multi_chain_client::{PeerCapabilities, PeerConnection};
    let known: std::collections::HashSet<String> =
        client.get_peers().await.into_iter().map(|p| p.peer_id).collect();
    let now_s = now_ms() / 1000;
    for url in urls.iter().filter(|u| !unreachable.contains(u)) {
        if known.contains(url) {
            client.mark_peer_reached(url).await;
            continue;
        }
        let _ = client
            .add_peer(PeerConnection {
                peer_id: url.clone(),
                address: url.clone(),
                capabilities: PeerCapabilities {
                    beacon_proofs: true,
                    shard_proofs: false,
                    tracked_shards: Vec::new(),
                    fast_sync: false,
                    archive_node: false,
                },
                connected_at: now_s,
                last_seen: now_s,
                reached: true,
            })
            .await;
    }
}

/// MNT-5 / PD-INT verification: beacon trust floor snapshot shared by HTTP
/// `GET /sync/trust`, Tauri `get_peer_trust`, and integration tests.
///
/// F2: `connected` / `trusted` only count peers with `reached == true`
/// (`get_top_peers` filters that). Discovery or manual inserts that have
/// never answered do not appear here and cannot satisfy `required`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BeaconPeerTrustSnapshot {
    pub connected: usize,
    pub required: usize,
    pub trusted: bool,
    pub peers: Vec<Value>,
}

pub async fn beacon_peer_trust_snapshot(client: &MultiChainClient) -> BeaconPeerTrustSnapshot {
    let required = client.min_peers_for_trust();
    let top = client.get_top_peers(ChainType::Beacon, usize::MAX).await;
    let all_peers = client.get_peers().await;
    let peers: Vec<Value> = all_peers
        .into_iter()
        .filter(|p| top.contains(&p.peer_id))
        .map(|p| {
            let score = client.peer_score(&p.peer_id);
            let since = now_ms().saturating_sub(p.connected_at.saturating_mul(1000)) / 1000;
            json!({
                "peer_id": p.peer_id,
                "addr": p.address,
                "score": score,
                "beacon_proofs": p.capabilities.beacon_proofs,
                "shard_proofs": p.capabilities.shard_proofs,
                "connected_since_secs": since,
                "reached": p.reached,
            })
        })
        .collect();
    let connected = peers.len();
    BeaconPeerTrustSnapshot {
        connected,
        required,
        trusted: connected >= required,
        peers,
    }
}

async fn peers_list(State(s): State<FilamentAppState>) -> impl IntoResponse {
    let client = s.client.read().await;
    let raw = client.get_peers().await;
    drop(client);
    let peers: Vec<Value> = raw.into_iter().map(|p| {
        let since = now_ms().saturating_sub(p.connected_at.saturating_mul(1000)) / 1000;
        json!({
            "peer_id": p.peer_id,
            "addr": p.address,
            "latency_ms": 0,
            "version": "Keystone/0.6.0",
            "height": 0,
            "connected_since_secs": since,
            "protocol": "ShishaNet/v7",
            "capabilities": {
                "beacon_proofs": p.capabilities.beacon_proofs,
                "shard_proofs": p.capabilities.shard_proofs,
                "archive": p.capabilities.archive_node,
            },
        })
    }).collect();
    Json(peers)
}

#[derive(Deserialize)]
struct AddPeerRequest { addr: String }

async fn peers_add(
    State(s): State<FilamentAppState>,
    Json(req): Json<AddPeerRequest>,
) -> axum::response::Response {
    use crate::mmr_client::multi_chain_client::{PeerCapabilities, PeerConnection};

    let (host, port) = match parse_host_port(&req.addr) {
        Ok(v) => v,
        Err(e) => {
            return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response();
        }
    };

    if let Ok(cache) = crate::peer_cache::PeerCache::open(std::path::Path::new(
        &s.config.read().await.data_dir,
    )) {
        cache.mark_seen(&host, port);
    }

    {
        let mut cfg = s.config.write().await;
        cfg.upsert_manual_peer(&host, port);
        save_config_to_disk(&cfg).await;
    }

    if crate::seeds::is_retired_seed_host(&host) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "retired seed domain is not accepted" })),
        )
            .into_response();
    }

    let now_s = now_ms() / 1000;
    let peer = PeerConnection {
        peer_id: format!("manual-{}", req.addr),
        address: req.addr.clone(),
        capabilities: PeerCapabilities {
            beacon_proofs: true,
            shard_proofs: true,
            tracked_shards: Vec::new(),
            fast_sync: true,
            archive_node: false,
        },
        connected_at: now_s,
        last_seen: now_s,
        // Not yet contacted — must not satisfy /sync/trust until a summary lands.
        reached: false,
    };
    let mut client = s.client.write().await;
    match client.add_peer(peer).await {
        Ok(()) => {
            s.log("INFO", &format!("Peer added: {}", req.addr), "peers");
            drop(client);
            // Live dial when Path-2 P2P is already running (startup-only dial
            // would miss peers added after boot).
            if let Some(p2p) = s.p2p.read().await.as_ref() {
                let p2p = Arc::clone(p2p);
                let host = host.clone();
                tokio::spawn(async move {
                    p2p.dial_peer(&host, port).await;
                });
            }
            (StatusCode::OK, Json(json!({ "status": "added", "addr": req.addr }))).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn forget_manual_peer(s: &FilamentAppState, host: &str, port: u16) {
    if let Ok(cache) = crate::peer_cache::PeerCache::open(std::path::Path::new(
        &s.config.read().await.data_dir,
    )) {
        cache.remove(host, port);
    }
    let mut cfg = s.config.write().await;
    cfg.drop_manual_peer(host, port);
    save_config_to_disk(&cfg).await;
}

async fn peers_remove(
    State(s): State<FilamentAppState>,
    Path(peer_id): Path<String>,
) -> axum::response::Response {
    let address = s
        .client
        .read()
        .await
        .get_peers()
        .await
        .into_iter()
        .find(|p| p.peer_id == peer_id)
        .map(|p| p.address);

    let mut client = s.client.write().await;
    match client.remove_peer(&peer_id).await {
        Ok(()) => {
            drop(client);
            if let Some(addr) = address {
                if let Ok((host, port)) = parse_host_port(&addr) {
                    forget_manual_peer(&s, &host, port).await;
                }
            }
            (StatusCode::OK, Json(json!({ "status": "removed" }))).into_response()
        }
        Err(e) => (StatusCode::NOT_FOUND, Json(json!({ "error": e }))).into_response(),
    }
}

/// B5, shared by the HTTP route and the desktop app: verify one shard output against the Keystones
/// in `cfg`. A shard Filament follows and has synced is checked against its own verified chain; any
/// other (or thin sync off) falls back to the Keystone quorum, and the verdict says which.
/// T-CS1: a shard still `awaiting_activation` (not open under verified rules) is refused — never
/// labelled `keystone_quorum`.
pub async fn verify_output_with_config(
    client: &Arc<RwLock<MultiChainClient>>,
    cfg: &FilamentNodeConfig,
    shard_id: u16,
    height: u32,
    output_idx: u16,
    recipient: Option<[u8; 32]>,
    amount_atoms: Option<u64>,
) -> crate::mmr_client::thin_shard::ProofVerdict {
    let endpoints = cfg.all_keystone_endpoints();
    let required = cfg.required_keystones();
    if cfg.thin_sync {
        let entry = client.read().await.thin_shard(shard_id);
        if entry.as_ref().and_then(|t| t.note) == Some("awaiting_activation") {
            return crate::mmr_client::thin_shard::ProofVerdict {
                valid: false,
                assurance: "not_open",
                shard_id,
                height,
                output_idx,
                tx_merkle_root: None,
                recipient: None,
                value_atoms: None,
                value_committed: None,
                checks: vec![crate::mmr_client::thin_shard::VerifyCheck {
                    name: "shard_open_under_verified_rules",
                    ok: false,
                }],
                keystones_asked: 0,
                keystones_agreeing: 0,
                reason: Some(
                    "shard is awaiting_activation: verified beacon rules say it is not open yet; \
                     refusing keystone_quorum"
                        .into(),
                ),
            };
        }
        let followed = entry.filter(|t| t.followable());
        let http = reqwest::Client::new();
        let state = followed
            .as_ref()
            .filter(|e| e.slot.status(Instant::now()) == "synced")
            .and_then(|e| e.slot.state());
        return crate::mmr_client::thin_shard::verify_output(
            &http, &endpoints, state, shard_id, height, output_idx, recipient, amount_atoms, required,
        )
        .await;
    }
    let http = reqwest::Client::new();
    crate::mmr_client::thin_shard::verify_output(
        &http, &endpoints, None, shard_id, height, output_idx, recipient, amount_atoms, required,
    )
    .await
}

/// `recipient` of a verify request: 64 hex characters (a `0x` prefix is allowed).
pub fn parse_recipient_hex(h: &str) -> Result<[u8; 32], String> {
    match hex::decode(h.trim().trim_start_matches("0x")) {
        Ok(b) if b.len() == 32 => {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&b);
            Ok(arr)
        }
        _ => Err("recipient must be 64 hex chars".into()),
    }
}

/// `POST /proofs/verify` (B5). Proofs here are positional (there is no txid index anywhere), so the
/// request names the output: `{shard_id, height, output_idx, recipient?, amount_atoms?}`. `recipient`
/// is 64 hex characters. A request that still carries only a `txid` is refused with the reason.
#[doc(hidden)]
#[derive(Deserialize)]
pub struct VerifyRequest {
    #[serde(default)]
    txid: Option<String>,
    shard_id: u16,
    #[serde(default)]
    height: Option<u32>,
    #[serde(default)]
    output_idx: Option<u16>,
    #[serde(default)]
    recipient: Option<String>,
    #[serde(default)]
    amount_atoms: Option<u64>,
}

#[doc(hidden)]
pub async fn proofs_verify(
    State(s): State<FilamentAppState>,
    Json(req): Json<VerifyRequest>,
) -> axum::response::Response {
    let (Some(height), Some(output_idx)) = (req.height, req.output_idx) else {
        let why = if req.txid.is_some() {
            "a txid cannot be located: proofs are positional. Send {shard_id, height, output_idx} \
             (the indexer's POST /tx/status gives the height of a transaction you hold)"
        } else {
            "send {shard_id, height, output_idx, recipient?, amount_atoms?}"
        };
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": why }))).into_response();
    };
    let recipient = match req.recipient.as_deref().map(parse_recipient_hex).transpose() {
        Ok(r) => r,
        Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    };

    let verdict = {
        let cfg = s.config.read().await;
        verify_output_with_config(&s.client, &cfg, req.shard_id, height, output_idx, recipient, req.amount_atoms).await
    };
    s.alert(alerts::proof_checked(verdict.valid, req.shard_id, height, output_idx, verdict.assurance));
    (StatusCode::OK, Json(verdict)).into_response()
}

#[derive(Deserialize)]
struct NotifsQuery {
    since: Option<u64>,
    n: Option<usize>,
    severity: Option<String>,
}

async fn notifications(
    State(s): State<FilamentAppState>,
    Query(q): Query<NotifsQuery>,
) -> impl IntoResponse {
    let page = s.notifs.lock().unwrap().page(q.since.unwrap_or(0), q.n.unwrap_or(50), q.severity.as_deref());
    Json(page)
}

#[derive(Deserialize)]
struct LogsQuery { n: Option<usize> }

async fn logs(State(s): State<FilamentAppState>, Query(q): Query<LogsQuery>) -> impl IntoResponse {
    let ring = s.logs.lock().unwrap();
    let items = ring.recent(q.n.unwrap_or(200));
    drop(ring);
    Json(items)
}

async fn config_get(State(s): State<FilamentAppState>) -> impl IntoResponse {
    // POL-6: never echo the SaaS entitlement token on the wire.
    let mut cfg = s.config.read().await.clone();
    cfg.sam_policy_entitlement.clear();
    Json(cfg)
}

async fn config_set(
    State(s): State<FilamentAppState>,
    Json(mut new_cfg): Json<FilamentNodeConfig>,
) -> impl IntoResponse {
    // Preserve entitlement when the UI round-trips a redacted GET /config.
    if new_cfg.sam_policy_entitlement.trim().is_empty() {
        new_cfg.sam_policy_entitlement = s.config.read().await.sam_policy_entitlement.clone();
    }
    let eps = new_cfg.effective_keystone_endpoints(None);
    let eps_for_accounts = eps.clone();
    let indexers = new_cfg.indexer_endpoints.clone();
    let policy_channel = new_cfg.sam_policy_channel();
    save_config_to_disk(&new_cfg).await;
    *s.config.write().await = new_cfg;
    {
        let mut w = s.wallet.write().await;
        w.set_keystone_endpoints(eps);
        // FIL-TAURI-CFG-1: wallet refresh / balance / escrow funding watch read these.
        w.set_indexer_endpoints(indexers.clone());
    }
    s.accounts.write().await.set_template(crate::wallet::accounts::AccountTemplate {
        keystone_endpoints: eps_for_accounts,
        indexer_endpoints: indexers,
    }).await;
    // POL-5 Settings: adopt new issuer URLs / pack / keys without a process restart.
    match policy_channel {
        Ok(ch) => {
            if let Err(e) = s.sam_policy.write().await.reload(&ch) {
                s.log("WARN", &format!("sam policy reload after config: {e}"), "config");
            }
        }
        Err(e) => s.log("WARN", &format!("sam policy config: {e}"), "config"),
    }
    s.log("INFO", "Config updated and persisted to disk", "config");
    Json(json!({ "ok": true }))
}

// ── /wallet/broadcast ───────────��─────────────────────────────────────────────

#[derive(Deserialize)]
struct BroadcastRequest {
    tx_hex:   String,
    /// Send to these nodes only (every one of them); empty = the configured list, first accept wins.
    #[serde(default)]
    keystones: Vec<String>,
    #[serde(default)]
    shard_id: u16,
    /// Broadcast on the beacon chain (`/mempool/submit/beacon`); `shard_id` is then ignored.
    #[serde(default)]
    beacon:   bool,
}

/// MNT-7: broadcasts to every configured Keystone endpoint for propagation
/// redundancy — a reliability improvement, not a trust check. The first
/// endpoint to accept wins; the rest aren't waited on.
async fn wallet_broadcast(
    State(s): State<FilamentAppState>,
    WalletSel(sel_wallet): WalletSel,
    Json(req): Json<BroadcastRequest>,
) -> axum::response::Response {
    // FIL-BCAST-1: raw bytes to Keystone POST /mempool/submit (there is no Keystone
    // /wallet/broadcast route; this used to forward JSON there and always failed).
    let named = match crate::mmr_client::sent_api::parse_nodes(&req.keystones) {
        Ok(n) => n,
        Err(r) => return r,
    };
    let (bytes, tx) = match keystone_submit::parse_signed(&req.tx_hex) {
        Ok(parsed) => parsed,
        Err(e) => return (StatusCode::BAD_GATEWAY, Json(json!({ "error": e }))).into_response(),
    };
    let target = (!req.beacon).then_some(req.shard_id);
    let chain_id = match target {
        Some(shard) => network_common::transaction::shard_chain_id(shard),
        None => network_common::transaction::BEACON_CHAIN_ID,
    };
    let txid = hex::encode(tx.txid(chain_id).0);
    let http = reqwest::Client::new();
    let (answer, results) = if named.is_empty() {
        let endpoints = s.config.read().await.effective_keystone_endpoints(None);
        keystone_submit::submit_first_accept(&http, &endpoints, target, &bytes).await
    } else {
        let results = keystone_submit::submit_each(&http, &named, target, bytes).await;
        let answer = results.iter().find_map(|r| r.answer.clone().filter(|_| r.ok));
        (answer.ok_or_else(|| keystone_submit::no_accept(&results)), results)
    };
    let owner = sel_wallet.read().await.address().to_string();
    let tip = crate::mmr_client::escrow_api::local_tip(&*s.client.read().await, target).await.unwrap_or(0);
    // Input values are unknown for a transaction Filament did not build: it can be sent again, not replaced.
    let entry = crate::mmr_client::sent_txs::SentTx::record(
        &tx,
        txid.clone(),
        &owner,
        req.shard_id,
        req.beacon,
        Vec::new(),
        tip,
        crate::mmr_client::sent_api::now_ms(),
    );
    crate::mmr_client::sent_api::record_send(&s.sent_book(), entry, &results);

    match answer {
        Ok(mut json) => {
            if let Some(obj) = json.as_object_mut() {
                obj.entry("txid").or_insert(Value::String(txid.clone()));
                if !named.is_empty() {
                    obj.insert("results".into(), json!(results));
                }
            }
            let txid = json.get("txid").and_then(|v| v.as_str()).unwrap_or(&txid).to_string();
            s.alert(alerts::tx_broadcast(&txid));
            s.watch_outbound(txid, req.shard_id, 0, req.tx_hex.clone(), Vec::new(), req.beacon);
            (StatusCode::OK, Json(json)).into_response()
        }
        Err(e) => {
            let mut reply = json!({ "error": e });
            if !named.is_empty() {
                reply["results"] = json!(results);
            }
            (StatusCode::BAD_GATEWAY, Json(reply)).into_response()
        }
    }
}

// ── Accounts (FIL-ACCOUNTS-1) ────────────────────────────────────────────────
//
// `main` is the account the process started with. Every wallet route above (`/wallet/address`, `balance`, `utxos`,
// `history`, `send`, `sign`, `sign-message`) takes `?account=<id>` (or the header `x-filament-account`) and acts on
// that account's wallet; without it they act on `main`. Escrow, IPP and the merchant inbox and agreements take the
// same selector (`Acct`) and keep their files in that account's data folder. Invoices and the address book stay
// on `main`.
// Like every route on this server these are local-only (loopback, no login; web pages are limited by
// `local_access`): passwords travel in request bodies.

/// The wallet a request addresses (see above).
pub struct WalletSel(pub Arc<RwLock<FilamentWallet>>);

impl axum::extract::FromRequestParts<FilamentAppState> for WalletSel {
    type Rejection = axum::response::Response;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        state: &FilamentAppState,
    ) -> Result<Self, Self::Rejection> {
        let id = requested_account(parts);
        match state.accounts.read().await.wallet(id.as_deref()) {
            Ok(w) => Ok(WalletSel(w)),
            Err(e) => Err((StatusCode::NOT_FOUND, Json(json!({ "error": e }))).into_response()),
        }
    }
}

fn requested_account(parts: &axum::http::request::Parts) -> Option<String> {
    let from_query = parts.uri.query().and_then(|q| {
        q.split('&').find_map(|kv| kv.strip_prefix("account=").map(|v| v.to_string()))
    });
    let from_header = parts.headers.get("x-filament-account").and_then(|v| v.to_str().ok()).map(|v| v.to_string());
    from_query.or(from_header)
}

/// The account an escrow, IPP or merchant request addresses: its wallet and its payment-data folder
/// (`accounts::account_data_dir`). Same selection as [`WalletSel`].
pub struct Acct {
    pub wallet: Arc<RwLock<FilamentWallet>>,
    pub dir: std::path::PathBuf,
}

impl axum::extract::FromRequestParts<FilamentAppState> for Acct {
    type Rejection = axum::response::Response;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        state: &FilamentAppState,
    ) -> Result<Self, Self::Rejection> {
        let id = requested_account(parts);
        let not_found = |e: String| (StatusCode::NOT_FOUND, Json(json!({ "error": e }))).into_response();
        let wallet = state.accounts.read().await.wallet(id.as_deref()).map_err(not_found)?;
        let data_dir = std::path::PathBuf::from(&state.config.read().await.data_dir);
        let dir = crate::wallet::accounts::account_data_dir(&data_dir, id.as_deref()).map_err(not_found)?;
        Ok(Acct { wallet, dir })
    }
}

fn account_err(e: String) -> axum::response::Response {
    (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response()
}

async fn accounts_list(State(s): State<FilamentAppState>) -> impl IntoResponse {
    Json(json!({ "accounts": s.accounts.read().await.list().await }))
}

#[derive(Deserialize)]
struct AccountCreateBody { label: String, password: String }

async fn accounts_create(State(s): State<FilamentAppState>, Json(b): Json<AccountCreateBody>) -> axum::response::Response {
    match s.accounts.write().await.create(&b.label, &b.password).await {
        Ok(a) => {
            s.log("INFO", &format!("account '{}' created ({}…)", a.label, &a.address[..8]), "accounts");
            (StatusCode::OK, Json(json!(a))).into_response()
        }
        Err(e) => account_err(e),
    }
}

#[derive(Deserialize)]
struct AccountImportBody { label: String, private_key_hex: String, password: String }

async fn accounts_import(State(s): State<FilamentAppState>, Json(b): Json<AccountImportBody>) -> axum::response::Response {
    match s.accounts.write().await.import(&b.label, &b.private_key_hex, &b.password).await {
        Ok(a) => {
            s.log("INFO", &format!("account '{}' imported ({}…)", a.label, &a.address[..8]), "accounts");
            (StatusCode::OK, Json(json!(a))).into_response()
        }
        Err(e) => account_err(e),
    }
}

#[derive(Deserialize)]
struct AccountWatchBody { label: String, address: String }

async fn accounts_watch(State(s): State<FilamentAppState>, Json(b): Json<AccountWatchBody>) -> axum::response::Response {
    match s.accounts.write().await.add_watch(&b.label, &b.address).await {
        Ok(a) => (StatusCode::OK, Json(json!(a))).into_response(),
        Err(e) => account_err(e),
    }
}

#[derive(Deserialize)]
struct PasswordBody { password: String }

async fn accounts_unlock(
    State(s): State<FilamentAppState>,
    axum::extract::Path(id): axum::extract::Path<String>,
    Json(b): Json<PasswordBody>,
) -> axum::response::Response {
    match s.accounts.read().await.unlock(&id, &b.password).await {
        Ok(()) => (StatusCode::OK, Json(json!({ "ok": true }))).into_response(),
        Err(e) => account_err(e),
    }
}

async fn accounts_lock(
    State(s): State<FilamentAppState>,
    axum::extract::Path(id): axum::extract::Path<String>,
) -> axum::response::Response {
    match s.accounts.read().await.lock(&id).await {
        Ok(()) => (StatusCode::OK, Json(json!({ "ok": true }))).into_response(),
        Err(e) => account_err(e),
    }
}

#[derive(Deserialize)]
struct RenameBody { label: String }

async fn accounts_rename(
    State(s): State<FilamentAppState>,
    axum::extract::Path(id): axum::extract::Path<String>,
    Json(b): Json<RenameBody>,
) -> axum::response::Response {
    match s.accounts.write().await.rename(&id, &b.label) {
        Ok(()) => (StatusCode::OK, Json(json!({ "ok": true }))).into_response(),
        Err(e) => account_err(e),
    }
}

/// The encrypted key file as JSON text (needs the password; contains no secret in the clear).
async fn accounts_backup(
    State(s): State<FilamentAppState>,
    axum::extract::Path(id): axum::extract::Path<String>,
    Json(b): Json<PasswordBody>,
) -> axum::response::Response {
    match s.accounts.read().await.backup(&id, &b.password) {
        Ok(text) => (StatusCode::OK, Json(json!({ "backup": text }))).into_response(),
        Err(e) => account_err(e),
    }
}

/// `DELETE /accounts/{id}?confirm=yes` forgets the account and deletes its key file.
async fn accounts_remove(
    State(s): State<FilamentAppState>,
    axum::extract::Path(id): axum::extract::Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> axum::response::Response {
    if q.get("confirm").map(String::as_str) != Some("yes") {
        return account_err("removing an account deletes its key file: repeat with ?confirm=yes after backing it up".into());
    }
    let indexers = s.config.read().await.indexer_endpoints.clone();
    if let Err(e) = escrow_api::refresh_before_removal(&s.accounts, &id, &indexers, &s.client).await {
        return account_err(e);
    }
    match s.accounts.write().await.remove(&id) {
        Ok(()) => {
            s.log("WARN", &format!("account {id} removed"), "accounts");
            (StatusCode::OK, Json(json!({ "ok": true }))).into_response()
        }
        Err(e) => account_err(e),
    }
}

/// The account and per-account wallet routes (FIL-ACCOUNTS-1), shared by the server and its tests.
pub fn wallet_account_routes() -> Router<FilamentAppState> {
    Router::new()
        .route("/accounts",         get(accounts_list).post(accounts_create))
        .route("/accounts/import",  post(accounts_import))
        .route("/accounts/watch",   post(accounts_watch))
        .route("/accounts/{id}",    delete(accounts_remove))
        .route("/accounts/{id}/unlock", post(accounts_unlock))
        .route("/accounts/{id}/lock",   post(accounts_lock))
        .route("/accounts/{id}/rename", post(accounts_rename))
        .route("/accounts/{id}/backup", post(accounts_backup))
        .route("/wallet/address",   get(wallet_address))
        .route("/wallet/balance",   get(wallet_balance))
        .route("/wallet/utxos",     get(wallet_utxos))
        .route("/wallet/history",   get(wallet_history))
        .route("/wallet/send",      post(wallet_send))
        .route("/wallet/send-multi", post(wallet_send_multi))
        .route("/wallet/tx/{txid}/stage", get(wallet_tx_stage_get))
        .route("/wallet/tx/stage",  post(wallet_tx_stage_post))
        .route("/wallet/fee",       get(wallet_fee_estimate))
        .route("/wallet/sign",      post(wallet_sign))
        .route("/wallet/sign-message", post(wallet_sign_message))
}

/// SAM discovery + operator publish routes (slots list, Rent/Reassess/Release/SetMeta).
pub fn sam_publish_routes() -> Router<FilamentAppState> {
    Router::new()
        .route("/sam/slots", get(sam_slots_list))
        .route("/sam/working-slots/{id}", get(sam_working_slot))
        .route("/sam/set-meta", post(sam_set_meta))
        .route("/sam/rent", post(sam_rent))
        .route("/sam/reassess", post(sam_reassess))
        .route("/sam/release", post(sam_release))
}

/// Refresh the extra accounts' wallets (called with the main wallet's refresh).
async fn refresh_extra_accounts(accounts: Option<&Arc<RwLock<crate::wallet::accounts::AccountBook>>>) {
    let Some(accounts) = accounts else { return };
    let wallets = accounts.read().await.extra_wallets();
    for w in wallets {
        let _ = w.write().await.refresh_from_keystone().await;
    }
}

// ── Invoice routes ───────────��────────────────────────────────────────────────

use crate::mmr_client::invoice::{
    InvoiceStore, InvoiceState, InvoiceError, decode_hex32, decode_hex33, encode_hex32, encode_hex33,
    base64url_encode16, base64url_decode16,
};
use crate::mmr_client::shisha_uri::ShishaUri;

/// Shared invoice store — lazily created from `config.data_dir`.
fn invoice_store_path(cfg: &FilamentNodeConfig) -> std::path::PathBuf {
    std::path::PathBuf::from(&cfg.data_dir)
}

#[derive(Deserialize)]
struct CreateInvoiceBody {
    recipient_hex:  String,
    amount_atoms:   u64,
    #[serde(default)]
    shard_id:       u16,
    /// Wave C multi-leg: when ≥2 shards, watches and Path-2 track each.
    #[serde(default)]
    allowed_shards: Vec<u16>,
    #[serde(default)]
    memo:           String,
    /// A beacon height. The page sends `expiry_blocks` instead.
    #[serde(default)]
    expiry_height:  u32,
    #[serde(default)]
    expiry_blocks:  Option<u32>,
}

/// The beacon height at which an invoice ends: `blocks` from now (0: never), or the given `height` when no number of
/// blocks is given. An error before the beacon chain is synced, when "from now" has no height.
pub async fn invoice_expiry_height(
    client: &RwLock<MultiChainClient>,
    blocks: Option<u32>,
    height: u32,
) -> Result<u32, String> {
    match blocks {
        None => Ok(height),
        Some(0) => Ok(0),
        Some(blocks) => match client.read().await.beacon_tip_height().await {
            0 => Err("beacon chain not synced yet — an invoice that expires needs the verified beacon tip".into()),
            tip => Ok(tip.saturating_add(blocks)),
        },
    }
}

async fn invoice_create(
    State(s): State<FilamentAppState>,
    Json(body): Json<CreateInvoiceBody>,
) -> axum::response::Response {
    let data_dir = invoice_store_path(&*s.config.read().await);
    let store = match InvoiceStore::open(&data_dir) {
        Ok(s) => s,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    };
    let recipient = match decode_hex32(&body.recipient_hex) {
        Ok(r) => r,
        Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response(),
    };
    let expiry_height = match invoice_expiry_height(&s.client, body.expiry_blocks, body.expiry_height).await {
        Ok(h) => h,
        Err(e) => return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({ "error": e }))).into_response(),
    };
    match store.create_with_shards(
        recipient,
        body.amount_atoms,
        body.shard_id,
        &body.allowed_shards,
        body.memo,
        expiry_height,
        now_ms(),
    ) {
        Ok(id) => {
            let inv = store.load(&id).ok();
            let watch_shards: Vec<u16> = inv
                .as_ref()
                .map(|i| i.effective_allowed_shards())
                .unwrap_or_else(|| vec![body.shard_id]);
            // The shard tip now: outputs mined before it do not pay this invoice. Before the watch below, whose
            // first notices are the last blocks again.
            {
                let cfg = s.config.read().await.clone();
                record_creation_tips(&s.client, &cfg, &store, &id, &watch_shards).await;
            }
            // FUD-5: register WatchAddress on every allowed shard.
            {
                let mut client = s.client.write().await;
                for sid in &watch_shards {
                    client.watch_address(recipient, *sid);
                }
            }
            // A6.3: shared URIs carry `f2f=` so the payer can encrypt a PaymentProof.
            let f2f_hex = encode_hex33(s.wallet.read().await.f2f_pubkey());
            let _ = store.set_f2f_pubkey_hex(&id, f2f_hex);
            let mut reply = json!({ "invoice_id": base64url_encode16(&id) });
            if let Some(i) = inv {
                if i.is_multi_leg() {
                    reply["allowed_shards"] = json!(i.allowed_shards);
                    reply["uri"] = json!(ShishaUri::from_invoice(&i).encode());
                }
            }
            (StatusCode::OK, Json(reply)).into_response()
        }
        Err(e) => {
            let code = if matches!(e, InvoiceError::DuplicateUnhintedInFlight { .. }) {
                StatusCode::CONFLICT
            } else {
                StatusCode::INTERNAL_SERVER_ERROR
            };
            (code, Json(json!({ "error": e.to_string() }))).into_response()
        }
    }
}

async fn invoice_list(State(s): State<FilamentAppState>) -> axum::response::Response {
    let data_dir = invoice_store_path(&*s.config.read().await);
    match InvoiceStore::open(&data_dir) {
        Ok(store) => match store.list(None) {
            Ok(invs) => {
                let uris: Vec<String> = invs.iter().map(|i| ShishaUri::from_invoice(i).encode()).collect();
                (StatusCode::OK, Json(json!(uris))).into_response()
            }
            Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
        },
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

/// Body of `GET /invoice/{id}` (also the desktop app's `get_invoice`).
pub fn invoice_detail_json(b64_id: &str, inv: &crate::mmr_client::invoice::Invoice) -> serde_json::Value {
    json!({
        "invoice_id": b64_id,
        "uri": ShishaUri::from_invoice(inv).encode(),
        "state": format!("{:?}", inv.state),
        "amount_atoms": inv.amount_atoms,
        "shard_id": inv.shard_id,
        "allowed_shards": inv.effective_allowed_shards(),
        "payment_refs": inv.payment_refs.iter().map(|r| json!({
            "shard_id": r.shard_id,
            "amount_atoms": r.amount_atoms,
            "height": r.height,
            "output_idx": r.output_idx,
            "included": r.is_included(),
            "txid": r.txid.as_ref().map(hex::encode),
            "depth": r.depth,
            "assurance": r.assurance,
        })).collect::<Vec<_>>(),
        "memo": inv.memo,
        "height_hint": inv.height_hint,
        "idx_hint": inv.idx_hint,
        // How strongly a Confirmed invoice was checked (`verified_chain`, `keystone_quorum`,
        // `keystone_tip`); null until confirmed.
        "assurance": inv.assurance,
    })
}

async fn invoice_get(
    State(s): State<FilamentAppState>,
    Path(b64_id): Path<String>,
) -> axum::response::Response {
    let data_dir = invoice_store_path(&*s.config.read().await);
    let store = match InvoiceStore::open(&data_dir) {
        Ok(s) => s,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    };
    let id = match base64url_decode16(&b64_id) {
        Ok(id) => id,
        Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response(),
    };
    match store.load(&id) {
        Ok(inv) => {
            (StatusCode::OK, Json(invoice_detail_json(&b64_id, &inv))).into_response()
        }
        Err(e) => (StatusCode::NOT_FOUND, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

async fn invoice_cancel(
    State(s): State<FilamentAppState>,
    Path(b64_id): Path<String>,
) -> axum::response::Response {
    let data_dir = invoice_store_path(&*s.config.read().await);
    let store = match InvoiceStore::open(&data_dir) {
        Ok(s) => s,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    };
    let id = match base64url_decode16(&b64_id) {
        Ok(id) => id,
        Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response(),
    };
    match store.update_state(&id, InvoiceState::Archived) {
        Ok(()) => (StatusCode::OK, Json(json!({ "ok": true }))).into_response(),
        Err(e) => (StatusCode::NOT_FOUND, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

#[derive(Deserialize)]
struct ApplyHintsBody {
    height_hint: u32,
    idx_hint:    u16,
    txid_hex:    String,
}

/// `POST /invoice/{id}/hints` — stamp outpoint hints (Path-2 hybrid match).
/// Used by F2F PaymentProof receivers via the inbox path, and by API/manual senders.
async fn invoice_apply_hints(
    State(s): State<FilamentAppState>,
    Path(b64_id): Path<String>,
    Json(body): Json<ApplyHintsBody>,
) -> axum::response::Response {
    let data_dir = invoice_store_path(&*s.config.read().await);
    let store = match InvoiceStore::open(&data_dir) {
        Ok(s) => s,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    };
    let id = match base64url_decode16(&b64_id) {
        Ok(id) => id,
        Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response(),
    };
    let txid = match decode_hex32(&body.txid_hex) {
        Ok(t) => t,
        Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response(),
    };
    match store.apply_hints(&id, body.height_hint, body.idx_hint, txid) {
        Ok(()) => (StatusCode::OK, Json(json!({ "ok": true }))).into_response(),
        Err(e) => (StatusCode::NOT_FOUND, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

#[derive(Deserialize)]
struct ParseUriQuery { uri: String }

async fn invoice_parse(_state: State<FilamentAppState>, Query(q): Query<ParseUriQuery>) -> axum::response::Response {
    match ShishaUri::parse(&q.uri) {
        Ok(p) => (StatusCode::OK, Json(json!({
            "recipient_hex":  encode_hex32(&p.recipient),
            "amount_atoms":   p.amount_atoms,
            "shard_id":       p.shard_id,
            "memo":           p.memo,
            "expiry_height":  p.expiry_height,
            "invoice_id":     p.invoice_id.map(|id| base64url_encode16(&id)),
            "relay_node":     p.relay_node,
            "f2f_pubkey_hex": p.f2f_pubkey.as_ref().map(encode_hex33),
        }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

// ── Contact / address-book routes ─────────────────────────────────────────────

use crate::mmr_client::contact_store::{ContactStore, ContactError};

fn contact_store_open(cfg: &FilamentNodeConfig) -> Result<ContactStore, ContactError> {
    let path = std::path::PathBuf::from(&cfg.data_dir);
    let _ = std::fs::create_dir_all(&path);
    ContactStore::open(&path)
}

/// Is `to` a contact or an account of this wallet? True when the address book cannot be read: no false warning.
async fn known_payee(s: &FilamentAppState, to: &str) -> bool {
    if s.wallet.read().await.address().eq_ignore_ascii_case(to) {
        return true;
    }
    let own: Vec<_> = s.accounts.read().await.extra_wallets().into_iter().collect();
    for w in own {
        if w.read().await.address().eq_ignore_ascii_case(to) {
            return true;
        }
    }
    match contact_store_open(&*s.config.read().await).and_then(|c| c.find_by_address(to)) {
        Ok(found) => found.is_some(),
        Err(e) => {
            log::warn!("contacts not read: {e}");
            true
        }
    }
}

fn contact_routes() -> Router<FilamentAppState> {
    Router::new()
        .route("/contacts",        get(contacts_list).post(contacts_add))
        .route("/contacts/import", post(contacts_import))
        .route("/contacts/{id}",   get(contacts_get).put(contacts_update).delete(contacts_delete))
}

#[derive(Deserialize)]
struct AddContactBody {
    name:        String,
    address_hex: String,
    #[serde(default)]
    shard_id:    u16,
    #[serde(default)]
    notes:       String,
}

async fn contacts_list(State(s): State<FilamentAppState>) -> axum::response::Response {
    match contact_store_open(&*s.config.read().await) {
        Ok(store) => match store.list() {
            Ok(cs) => (StatusCode::OK, Json(json!(cs))).into_response(),
            Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
        },
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

async fn contacts_add(
    State(s): State<FilamentAppState>,
    Json(b): Json<AddContactBody>,
) -> axum::response::Response {
    match contact_store_open(&*s.config.read().await) {
        Ok(store) => match store.add(b.name, b.address_hex, b.shard_id, b.notes) {
            Ok(c)  => (StatusCode::OK, Json(json!(c))).into_response(),
            Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response(),
        },
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

async fn contacts_get(
    State(s): State<FilamentAppState>,
    Path(id): Path<String>,
) -> axum::response::Response {
    match contact_store_open(&*s.config.read().await) {
        Ok(store) => match store.find_by_id(&id) {
            Ok(c)  => (StatusCode::OK, Json(json!(c))).into_response(),
            Err(e) => (StatusCode::NOT_FOUND, Json(json!({ "error": e.to_string() }))).into_response(),
        },
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

async fn contacts_delete(
    State(s): State<FilamentAppState>,
    Path(id): Path<String>,
) -> axum::response::Response {
    match contact_store_open(&*s.config.read().await) {
        Ok(store) => match store.delete(&id) {
            Ok(()) => (StatusCode::OK, Json(json!({ "ok": true }))).into_response(),
            Err(e) => (StatusCode::NOT_FOUND, Json(json!({ "error": e.to_string() }))).into_response(),
        },
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

#[derive(Deserialize)]
struct UpdateContactBody {
    name:        Option<String>,
    address_hex: Option<String>,
    shard_id:    Option<u16>,
    notes:       Option<String>,
}

#[derive(Deserialize)]
struct ImportContactBody {
    uri: String,
}

/// `POST /contacts/import` — add the contact on a `shisha:?addr=…` card (scanned or pasted).
async fn contacts_import(
    State(s): State<FilamentAppState>,
    Json(b): Json<ImportContactBody>,
) -> axum::response::Response {
    let card = match crate::AddressCard::parse(&b.uri) {
        Ok(c)  => c,
        Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response(),
    };
    contacts_add(State(s), Json(AddContactBody {
        name:        card.name,
        address_hex: hex::encode(card.address),
        shard_id:    card.shard_id,
        notes:       String::new(),
    })).await
}

async fn contacts_update(
    State(s): State<FilamentAppState>,
    Path(id): Path<String>,
    Json(b): Json<UpdateContactBody>,
) -> axum::response::Response {
    match contact_store_open(&*s.config.read().await) {
        Ok(store) => match store.update(&id, b.name, b.address_hex, b.shard_id, b.notes) {
            Ok(c)  => (StatusCode::OK, Json(json!(c))).into_response(),
            Err(e @ (ContactError::InvalidAddress | ContactError::NameTooLong | ContactError::NotesTooLong)) =>
                (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response(),
            Err(e) => (StatusCode::NOT_FOUND, Json(json!({ "error": e.to_string() }))).into_response(),
        },
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

// ── Escrow routes (IPP D14) ───────────────────────────────────────────────────
//
// Thin wrappers over `escrow_api` (shared with the Tauri commands). Heights come from
// the light client's verified chain state; signing uses the wallet's hot key.

use crate::mmr_client::escrow_api::{self, EscrowApiError};
use crate::mmr_client::ipp_api;
use crate::wallet::escrow::{EscrowOutpoint, EscrowStore};

fn escrow_error(e: EscrowApiError) -> axum::response::Response {
    let code = match e {
        EscrowApiError::NotFound(_) => StatusCode::NOT_FOUND,
        EscrowApiError::BadRequest(_) => StatusCode::BAD_REQUEST,
        EscrowApiError::Unavailable(_) => StatusCode::SERVICE_UNAVAILABLE,
        EscrowApiError::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    (code, Json(json!({ "error": e.to_string() }))).into_response()
}

fn escrow_store(a: &Acct) -> Result<EscrowStore, axum::response::Response> {
    EscrowStore::open(&a.dir).map_err(|e| escrow_error(e.into()))
}

fn escrow_reply<T: Serialize>(r: Result<T, EscrowApiError>) -> axum::response::Response {
    match r {
        Ok(v) => (StatusCode::OK, Json(json!(v))).into_response(),
        Err(e) => escrow_error(e),
    }
}

async fn escrow_list(
    State(s): State<FilamentAppState>,
    a: Acct,) -> axum::response::Response {
    let store = match escrow_store(&a) { Ok(st) => st, Err(r) => return r };
    let indexers = s.config.read().await.indexer_endpoints.clone();
    for w in escrow_api::sync_outpoints(&store, &reqwest::Client::new(), &indexers).await {
        log::warn!("escrow funding watch: {w}");
    }
    let (http, endpoints) = {
        let w = a.wallet.read().await;
        (w.http_client().clone(), w.keystone_endpoints().to_vec())
    };
    let r = escrow_api::list(&store, &s.client, &http, &endpoints).await;
    if let Ok(views) = &r {
        if let Ok(mut r) = s.notifs.lock() { r.alert_held_payments(views); }
    }
    escrow_reply(r)
}

/// POL-3: what a policy admit check needs from AppState. A channel error (e.g. a mistyped issuer
/// key) is passed on, so that the check refuses instead of being skipped.
async fn policy_admit_ctx(
    s: &FilamentAppState,
) -> (Result<crate::mmr_client::sam_policy_cache::SamPolicyChannel, String>, u32) {
    let channel = s.config.read().await.sam_policy_channel();
    if let Err(e) = &channel {
        log::warn!("sam policy config: {e}");
    }
    let trusted = {
        let client = s.client.read().await;
        escrow_api::trusted_beacon_epoch(&client)
    };
    (channel, trusted)
}

/// The client policy's word on a payment that carries a short address; nothing to ask without one.
async fn admit_hint(s: &FilamentAppState, slot: Option<u16>, to_hex: &str) -> Result<(), String> {
    let Some(slot) = slot else { return Ok(()) };
    let (channel, trusted_epoch) = policy_admit_ctx(s).await;
    let store = s.sam_policy.read().await;
    let ctx = crate::mmr_client::sam_policy_cache::PolicyAdmitCtx {
        store: &*store,
        channel: channel.as_ref().map_err(String::as_str),
        trusted_epoch,
    };
    crate::mmr_client::sam_policy_cache::admit_hint(&ctx, slot, to_hex)
}

/// `GET /sam/policy` — POL-5 status for the Providers banner / open dialog.
async fn sam_policy_status(State(s): State<FilamentAppState>) -> impl IntoResponse {
    let cfg = s.config.read().await;
    let channel = match cfg.sam_policy_channel() {
        Ok(ch) => ch,
        Err(e) => {
            return Json(crate::mmr_client::sam_policy_cache::policy_misconfigured_json(&e));
        }
    };
    drop(cfg);
    let trusted = {
        let client = s.client.read().await;
        escrow_api::trusted_beacon_epoch(&client)
    };
    let store = s.sam_policy.read().await;
    Json(crate::mmr_client::sam_policy_cache::policy_status_json(
        &store, &channel, trusted,
    ))
}

/// `GET /sam/slots` — occupied short-address slots under the trusted beacon epoch (discovery).
///
/// Proxies Keystone's list after checking the registry root against Filament's verified epoch
/// coinbase. Entries are address-only; open still proves each slot individually.
async fn sam_slots_list(
    State(s): State<FilamentAppState>,
    WalletSel(sel_wallet): WalletSel,
) -> axum::response::Response {
    use crate::mmr_client::thin_chain::ThinState;
    use crate::mmr_client::thin_sam::list_provider_slots;
    let (beacon, anchor, epoch_length, urls, http) = {
        let client = s.client.read().await;
        let wallet = sel_wallet.read().await;
        let beacon = match client.thin_beacon_slot().and_then(|slot| slot.state().cloned()) {
            Some(b) => b,
            None => {
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(json!({
                        "error": "thin beacon sync is required to list SAM slots — wait for sync"
                    })),
                )
                    .into_response();
            }
        };
        let anchor = match client.thin_bitcoin_anchor() {
            Some(a) => a,
            None => {
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(json!({
                        "error": "thin sync has not recorded the genesis bitcoin anchor yet"
                    })),
                )
                    .into_response();
            }
        };
        let urls = wallet.keystone_endpoints().to_vec();
        if urls.is_empty() {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({ "error": "no Keystone endpoints configured — cannot list SAM slots" })),
            )
                .into_response();
        }
        (
            beacon,
            anchor,
            client.epoch_length(),
            urls,
            wallet.http_client().clone(),
        )
    };
    match list_provider_slots(&http, &urls, &beacon, anchor, epoch_length).await {
        Ok(body) => {
            let (channel, trusted_epoch) = policy_admit_ctx(&s).await;
            let store = s.sam_policy.read().await;
            let ctx = crate::mmr_client::sam_policy_cache::PolicyAdmitCtx {
                store: &*store,
                channel: channel.as_ref().map_err(String::as_str),
                trusted_epoch,
            };
            (StatusCode::OK, Json(crate::mmr_client::sam_policy_cache::slots_with_policy(&body, &ctx))).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

/// Query `dry_run` that accepts `1`/`0`/`true`/`false` (UI uses `?dry_run=1`).
fn deserialize_query_bool<'de, D: serde::Deserializer<'de>>(d: D) -> Result<bool, D::Error> {
    use serde::de::{Error, Visitor};
    struct V;
    impl<'de> Visitor<'de> for V {
        type Value = bool;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("a bool or 0/1")
        }
        fn visit_bool<E: Error>(self, v: bool) -> Result<bool, E> {
            Ok(v)
        }
        fn visit_u64<E: Error>(self, v: u64) -> Result<bool, E> {
            match v {
                0 => Ok(false),
                1 => Ok(true),
                _ => Err(E::custom("expected 0 or 1")),
            }
        }
        fn visit_str<E: Error>(self, v: &str) -> Result<bool, E> {
            match v {
                "1" | "true" | "TRUE" | "yes" => Ok(true),
                "0" | "false" | "FALSE" | "no" | "" => Ok(false),
                _ => Err(E::custom(format!("invalid bool {v:?}"))),
            }
        }
    }
    d.deserialize_any(V)
}

#[derive(Deserialize)]
struct SamSetMetaQuery {
    /// When true, sign only — return `tx_hex` without submitting to Keystone.
    #[serde(default, deserialize_with = "deserialize_query_bool")]
    dry_run: bool,
}

/// `POST /sam/set-meta` — sign and submit a beacon `SamOp::SetMeta` (OQ-16 P-2 publish path).
///
/// The selected account's hot key must own the slot. After the next epoch boundary Keystone
/// serves the preimage as `meta_hex` and Filament can open without a pasted URL.
/// `?dry_run=1` returns the signed bytes without broadcasting.
async fn sam_set_meta(
    State(s): State<FilamentAppState>,
    WalletSel(sel_wallet): WalletSel,
    Query(q): Query<SamSetMetaQuery>,
    Json(req): Json<crate::mmr_client::sam_publish::SamSetMetaRequest>,
) -> axum::response::Response {
    let Some(tip) = crate::mmr_client::escrow_api::local_tip(&*s.client.read().await, None).await else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "beacon chain not synced yet — SetMeta needs the verified beacon tip" })),
        )
            .into_response();
    };
    let (signed, endpoints, owner) = {
        let wallet = sel_wallet.read().await;
        crate::mmr_client::sent_api::hold_sent_coins(&s.sent_book(), &wallet);
        (
            wallet.sign_sam_set_meta(&req, tip),
            wallet.keystone_endpoints().to_vec(),
            wallet.address().to_string(),
        )
    };
    let signed = match signed {
        Ok(s) => s,
        Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    };
    if q.dry_run {
        let mut body = serde_json::to_value(&signed).unwrap_or_else(|_| json!({}));
        if let Some(obj) = body.as_object_mut() {
            obj.insert("status".into(), json!("signed"));
            obj.insert("dry_run".into(), json!(true));
            obj.insert("beacon_tip".into(), json!(tip));
        }
        return (StatusCode::OK, Json(body)).into_response();
    }
    if endpoints.is_empty() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "no Keystone endpoints configured — cannot submit SetMeta" })),
        )
            .into_response();
    }
    let http = reqwest::Client::new();
    match keystone_submit::submit_raw_tx(&http, &endpoints, None, signed.bytes.clone()).await {
        Ok(answer) => {
            sel_wallet.read().await.hold_accepted(&signed.tx_hex, None);
            s.alert(alerts::sam_set_meta(signed.slot_id, &signed.meta_hash_hex, &owner));
            s.watch_outbound(
                signed.txid.clone(),
                0,
                0,
                signed.tx_hex.clone(),
                signed.spent_outpoints.clone(),
                true,
            );
            let mut body = serde_json::to_value(&signed).unwrap_or_else(|_| json!({}));
            if let Some(obj) = body.as_object_mut() {
                obj.insert(
                    "status".into(),
                    json!(answer.get("status").and_then(|v| v.as_str()).unwrap_or("accepted")),
                );
                obj.insert("beacon_tip".into(), json!(tip));
            }
            (StatusCode::OK, Json(body)).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

#[derive(Debug, Deserialize)]
struct SamRentQuery {
    /// When true, sign only — return `tx_hex` without submitting to Keystone.
    #[serde(default, deserialize_with = "deserialize_query_bool")]
    dry_run: bool,
}

/// `POST /sam/rent` — sign and submit a beacon `SamOp::Rent` (take a free assignable slot).
///
/// The selected account's hot key becomes the slot owner. Deposit leaves the transaction
/// value and is held by the registry until `Release`. `?dry_run=1` returns signed bytes only.
async fn sam_rent(
    State(s): State<FilamentAppState>,
    WalletSel(sel_wallet): WalletSel,
    Query(q): Query<SamRentQuery>,
    Json(req): Json<crate::mmr_client::sam_publish::SamRentRequest>,
) -> axum::response::Response {
    let Some(tip) = crate::mmr_client::escrow_api::local_tip(&*s.client.read().await, None).await else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "beacon chain not synced yet — Rent needs the verified beacon tip" })),
        )
            .into_response();
    };
    let (signed, endpoints, owner) = {
        let wallet = sel_wallet.read().await;
        crate::mmr_client::sent_api::hold_sent_coins(&s.sent_book(), &wallet);
        (
            wallet.sign_sam_rent(&req, tip),
            wallet.keystone_endpoints().to_vec(),
            wallet.address().to_string(),
        )
    };
    let signed = match signed {
        Ok(s) => s,
        Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    };
    if q.dry_run {
        let mut body = serde_json::to_value(&signed).unwrap_or_else(|_| json!({}));
        if let Some(obj) = body.as_object_mut() {
            obj.insert("status".into(), json!("signed"));
            obj.insert("dry_run".into(), json!(true));
            obj.insert("beacon_tip".into(), json!(tip));
        }
        return (StatusCode::OK, Json(body)).into_response();
    }
    if endpoints.is_empty() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "no Keystone endpoints configured — cannot submit Rent" })),
        )
            .into_response();
    }
    let http = reqwest::Client::new();
    match keystone_submit::submit_raw_tx(&http, &endpoints, None, signed.bytes.clone()).await {
        Ok(answer) => {
            sel_wallet.read().await.hold_accepted(&signed.tx_hex, None);
            s.alert(alerts::sam_rent(signed.slot_id, signed.deposit_atoms, &owner));
            s.watch_outbound(
                signed.txid.clone(),
                0,
                0,
                signed.tx_hex.clone(),
                signed.spent_outpoints.clone(),
                true,
            );
            let mut body = serde_json::to_value(&signed).unwrap_or_else(|_| json!({}));
            if let Some(obj) = body.as_object_mut() {
                obj.insert(
                    "status".into(),
                    json!(answer.get("status").and_then(|v| v.as_str()).unwrap_or("accepted")),
                );
                obj.insert("beacon_tip".into(), json!(tip));
            }
            (StatusCode::OK, Json(body)).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

/// `GET /sam/working-slots/:id` — proxy Keystone's live working-ledger slot (deposit for Release).
async fn sam_working_slot(
    WalletSel(sel_wallet): WalletSel,
    Path(slot_id): Path<u16>,
) -> axum::response::Response {
    let (endpoints, http) = {
        let wallet = sel_wallet.read().await;
        (wallet.keystone_endpoints().to_vec(), wallet.http_client().clone())
    };
    if endpoints.is_empty() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "no Keystone endpoints configured — cannot look up the slot deposit" })),
        )
            .into_response();
    }
    match crate::mmr_client::thin_sam::fetch_working_slot(&http, &endpoints, slot_id).await {
        Ok(body) => (StatusCode::OK, Json(body)).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

/// `POST /sam/reassess` — owner restates a slot's value and optionally points it at a new address.
/// `?dry_run=1` returns the signed bytes without broadcasting.
async fn sam_reassess(
    State(s): State<FilamentAppState>,
    WalletSel(sel_wallet): WalletSel,
    Query(q): Query<SamRentQuery>,
    Json(req): Json<crate::mmr_client::sam_publish::SamReassessRequest>,
) -> axum::response::Response {
    sam_owner_op(s, sel_wallet, q.dry_run, "Reassess", move |w, tip| w.sign_sam_reassess(&req, tip)).await
}

/// `POST /sam/release` — owner frees a slot; refund is resolved from Keystone's working ledger
/// (SAR-10). Optional `refund_atoms` must match that live deposit. `?dry_run=1` signs only.
async fn sam_release(
    State(s): State<FilamentAppState>,
    WalletSel(sel_wallet): WalletSel,
    Query(q): Query<SamRentQuery>,
    Json(req): Json<crate::mmr_client::sam_publish::SamReleaseRequest>,
) -> axum::response::Response {
    let (endpoints, http) = {
        let wallet = sel_wallet.read().await;
        (wallet.keystone_endpoints().to_vec(), wallet.http_client().clone())
    };
    let refund = match crate::mmr_client::thin_sam::resolve_release_refund(
        &http,
        &endpoints,
        req.slot_id,
        req.refund_atoms,
    )
    .await
    {
        Ok(r) => r,
        Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    };
    sam_owner_op(s, sel_wallet, q.dry_run, "Release", move |w, tip| {
        w.sign_sam_release(&req, refund, tip)
    })
    .await
}

async fn sam_owner_op(
    s: FilamentAppState,
    sel_wallet: Arc<RwLock<FilamentWallet>>,
    dry_run: bool,
    what: &str,
    sign: impl FnOnce(&FilamentWallet, u32) -> Result<crate::mmr_client::sam_publish::SamOwnerOpSigned, String>,
) -> axum::response::Response {
    let Some(tip) = crate::mmr_client::escrow_api::local_tip(&*s.client.read().await, None).await else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": format!("beacon chain not synced yet — {what} needs the verified beacon tip") })),
        )
            .into_response();
    };
    let (signed, endpoints, owner) = {
        let wallet = sel_wallet.read().await;
        crate::mmr_client::sent_api::hold_sent_coins(&s.sent_book(), &wallet);
        (sign(&wallet, tip), wallet.keystone_endpoints().to_vec(), wallet.address().to_string())
    };
    let signed = match signed {
        Ok(s) => s,
        Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    };
    let mut body = serde_json::to_value(&signed).unwrap_or_else(|_| json!({}));
    if dry_run {
        if let Some(obj) = body.as_object_mut() {
            obj.insert("status".into(), json!("signed"));
            obj.insert("dry_run".into(), json!(true));
            obj.insert("beacon_tip".into(), json!(tip));
        }
        return (StatusCode::OK, Json(body)).into_response();
    }
    if endpoints.is_empty() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": format!("no Keystone endpoints configured — cannot submit {what}") })),
        )
            .into_response();
    }
    let http = reqwest::Client::new();
    match keystone_submit::submit_raw_tx(&http, &endpoints, None, signed.bytes.clone()).await {
        Ok(answer) => {
            sel_wallet.read().await.hold_accepted(&signed.tx_hex, None);
            s.alert(alerts::sam_owner_op(what, signed.slot_id, &owner));
            s.watch_outbound(signed.txid.clone(), 0, 0, signed.tx_hex.clone(), signed.spent_outpoints.clone(), true);
            if let Some(obj) = body.as_object_mut() {
                obj.insert(
                    "status".into(),
                    json!(answer.get("status").and_then(|v| v.as_str()).unwrap_or("accepted")),
                );
                obj.insert("beacon_tip".into(), json!(tip));
            }
            (StatusCode::OK, Json(body)).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

/// Shared POL-7 archive proxy: first configured `sam_policy_urls` mirror that answers.
async fn sam_policy_archive_proxy(
    s: &FilamentAppState,
    path_and_query: String,
) -> axum::response::Response {
    let cfg = s.config.read().await;
    let channel = match cfg.sam_policy_channel() {
        Ok(ch) => ch,
        Err(e) => {
            return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response();
        }
    };
    drop(cfg);
    if channel.urls.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "no sam_policy_urls configured" })),
        )
            .into_response();
    }
    let http = reqwest::Client::new();
    match crate::mmr_client::sam_policy_cache::fetch_archive_json(&http, &channel, &path_and_query)
        .await
    {
        Ok(v) => Json(v).into_response(),
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

/// `GET /sam/policy/archive` — POL-7 list proxy (`?after=&limit=`).
async fn sam_policy_archive_list(
    State(s): State<FilamentAppState>,
    Query(q): Query<HashMap<String, String>>,
) -> axum::response::Response {
    let after = q.get("after").and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
    let limit = q
        .get("limit")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(32)
        .min(256);
    sam_policy_archive_proxy(&s, format!("archive?after={after}&limit={limit}")).await
}

/// `GET /sam/policy/archive/head` — POL-7 head proxy.
async fn sam_policy_archive_head(State(s): State<FilamentAppState>) -> axum::response::Response {
    sam_policy_archive_proxy(&s, "archive/head".into()).await
}

/// `POST /sam/policy/refresh` — fetch + adopt `Π(trusted)` (and grace) from configured URLs.
async fn sam_policy_refresh(State(s): State<FilamentAppState>) -> axum::response::Response {
    let cfg = s.config.read().await;
    let channel = match cfg.sam_policy_channel() {
        Ok(ch) => ch,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": e })),
            )
                .into_response();
        }
    };
    drop(cfg);
    if !channel.is_active() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": "SAM policy channel is inactive — set sam_policy_issuer_pks (and usually sam_policy_urls)"
            })),
        )
            .into_response();
    }
    if channel.urls.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "no sam_policy_urls configured" })),
        )
            .into_response();
    }
    let trusted = {
        let client = s.client.read().await;
        escrow_api::trusted_beacon_epoch(&client)
    };
    let http = reqwest::Client::new();
    let mut store = s.sam_policy.write().await;
    match crate::mmr_client::sam_policy_cache::refresh_for_trusted_epoch(
        &http, &mut store, &channel, trusted,
    )
    .await
    {
        Ok(_gate) => {
            let status = crate::mmr_client::sam_policy_cache::policy_status_json(
                &store, &channel, trusted,
            );
            (StatusCode::OK, Json(status)).into_response()
        }
        Err(crate::mmr_client::sam_policy_cache::SamPolicyCacheError::Entitlement(e)) => (
            StatusCode::FORBIDDEN,
            Json(json!({
                "error": e,
                "state": "entitlement",
                "pack": channel.pack_id(),
                "entitlement_configured": channel.entitlement_configured(),
            })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn escrow_open(
    State(s): State<FilamentAppState>,
    a: Acct,
    Json(req): Json<escrow_api::OpenEscrowRequest>,
) -> axum::response::Response {
    let store = match escrow_store(&a) { Ok(st) => st, Err(r) => return r };
    let (channel, trusted_epoch) = policy_admit_ctx(&s).await;
    let r = {
        let wallet = a.wallet.read().await.request_copy();
        let policy_store = s.sam_policy.read().await.clone();
        let ctx = crate::mmr_client::sam_policy_cache::PolicyAdmitCtx {
            store: &policy_store,
            channel: channel.as_ref().map_err(String::as_str),
            trusted_epoch,
        };
        escrow_api::open(&store, &wallet, &s.client, &req, Some(&ctx)).await
    };
    if let Ok(v) = &r {
        s.alert(alerts::escrow_stored(&v.record.id));
        // IPP-WATCH-1: have Keystone push the funding outputs of this escrow.
        register_escrow_watches(&mut *s.client.write().await, &a.dir);
    }
    escrow_reply(r)
}

// ── Instant payment provider (IPP-MSG-1 wiring; `ipp_api`) ───────────────────

/// `POST /ipp/open` — open a balance with a provider; stores the escrow with its endpoint and session.
async fn ipp_open(
    State(s): State<FilamentAppState>,
    a: Acct,
    Json(req): Json<ipp_api::IppOpenRequest>,
) -> axum::response::Response {
    let store = match escrow_store(&a) { Ok(st) => st, Err(r) => return r };
    let (channel, trusted_epoch) = policy_admit_ctx(&s).await;
    let r = {
        let wallet = a.wallet.read().await.request_copy();
        let policy_store = s.sam_policy.read().await.clone();
        let ctx = crate::mmr_client::sam_policy_cache::PolicyAdmitCtx {
            store: &policy_store,
            channel: channel.as_ref().map_err(String::as_str),
            trusted_epoch,
        };
        ipp_api::open(&store, &wallet, &s.client, &req, Some(&ctx)).await
    };
    if let Ok(v) = &r {
        s.alert(alerts::provider_balance_opened(&v.record.id, &v.record.policy_hash_hex));
        register_escrow_watches(&mut *s.client.write().await, &a.dir);
    }
    escrow_reply(r)
}

/// `POST /ipp/escrow/{id}/funding` — tell the provider the funding is in a block.
async fn ipp_funding(
    State(s): State<FilamentAppState>,
    a: Acct,
    Path(id): Path<String>,
    Json(req): Json<ipp_api::IppFundingRequest>,
) -> axum::response::Response {
    let store = match escrow_store(&a) { Ok(st) => st, Err(r) => return r };
    let wallet = a.wallet.read().await.request_copy();
    escrow_reply(ipp_api::funding(&wallet, &store, &id, &req).await)
}

/// `POST /ipp/escrow/{id}/pay` — sign the payer's half, hand it to the provider, return the commitment.
async fn ipp_pay(
    State(s): State<FilamentAppState>,
    a: Acct,
    Path(id): Path<String>,
    Json(req): Json<ipp_api::IppPayRequest>,
) -> axum::response::Response {
    let store = match escrow_store(&a) { Ok(st) => st, Err(r) => return r };
    let wallet = a.wallet.read().await.request_copy();
    let r = ipp_api::pay(&store, &wallet, &s.client, &id, &req).await;
    if let Ok(v) = &r {
        s.alert(alerts::provider_committed(&v.txid));
    }
    escrow_reply(r)
}

/// `POST /ipp/delivery-confirm` — merchant: confirm delivery of a payment in the merchant inbox;
/// the provider completes and broadcasts, and the row records its txid.
async fn ipp_delivery_confirm(
    State(s): State<FilamentAppState>,
    a: Acct,
    Json(req): Json<ipp_api::IppDeliveryRequest>,
) -> axum::response::Response {
    let dir = a.dir.clone();
    let wallet = a.wallet.read().await.request_copy();
    escrow_reply(ipp_api::delivery_confirm_recorded(&wallet, &s.client, &req, &dir).await)
}

/// `GET /ipp/merchant/inbox` — verified merchant commitments (local store), each with what this
/// wallet's nodes say about its payment.
async fn ipp_merchant_inbox(
    State(s): State<FilamentAppState>,
    a: Acct,) -> axum::response::Response {
    let wallet = a.wallet.read().await.request_copy();
    escrow_reply(ipp_api::merchant_inbox(&wallet, &s.client, &a.dir).await)
}

/// `GET /ipp/merchant/agreements` — list Accept & settlement rows.
async fn ipp_merchant_agreements_list(
    State(s): State<FilamentAppState>,
    a: Acct,) -> axum::response::Response {
    match crate::mmr_client::merchant_agreements::MerchantAgreementStore::open(&a.dir) {
        Ok(store) => match store.list() {
            Ok(rows) => (StatusCode::OK, Json(json!(rows))).into_response(),
            Err(e) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": e.to_string() })),
            )
                .into_response(),
        },
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

/// `PUT /ipp/merchant/agreements` — upsert one agreement.
async fn ipp_merchant_agreements_put(
    State(s): State<FilamentAppState>,
    a: Acct,
    Json(body): Json<crate::mmr_client::merchant_agreements::MerchantAgreementUpsert>,
) -> axum::response::Response {
    match crate::mmr_client::merchant_agreements::MerchantAgreementStore::open(&a.dir) {
        Ok(store) => match store.upsert(body) {
            Ok(row) => (StatusCode::OK, Json(json!(row))).into_response(),
            Err(crate::mmr_client::merchant_agreements::MerchantAgreementError::BadRequest(msg)) => {
                (StatusCode::BAD_REQUEST, Json(json!({ "error": msg }))).into_response()
            }
            Err(e) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": e.to_string() })),
            )
                .into_response(),
        },
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

/// `DELETE /ipp/merchant/agreements/{id}`
async fn ipp_merchant_agreements_delete(
    State(s): State<FilamentAppState>,
    a: Acct,
    Path(id): Path<String>,
) -> axum::response::Response {
    match crate::mmr_client::merchant_agreements::MerchantAgreementStore::open(&a.dir) {
        Ok(store) => match store.delete(&id) {
            Ok(()) => (StatusCode::OK, Json(json!({ "ok": true }))).into_response(),
            Err(crate::mmr_client::merchant_agreements::MerchantAgreementError::NotFound) => {
                (StatusCode::NOT_FOUND, Json(json!({ "error": "agreement not found" }))).into_response()
            }
            Err(e) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": e.to_string() })),
            )
                .into_response(),
        },
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

/// `POST /ipp/escrow/{id}/dispute` — payer: open a dispute before the window ends.
async fn ipp_dispute(
    State(s): State<FilamentAppState>,
    a: Acct,
    Path(id): Path<String>,
    Json(req): Json<ipp_api::IppDisputeRequest>,
) -> axum::response::Response {
    let store = match escrow_store(&a) { Ok(st) => st, Err(r) => return r };
    let r = {
        let wallet = a.wallet.read().await.request_copy();
        ipp_api::dispute(&wallet, &store, &s.client, &id, &req).await
    };
    if let Ok(v) = &r {
        s.alert(alerts::dispute_opened(&v.payment_request_id, &v.case_ref));
    }
    escrow_reply(r)
}

/// `GET /ipp/escrow/{id}/offer/{request_id}` — payer: the offer to hand the merchant again.
async fn ipp_offer(
    State(s): State<FilamentAppState>,
    a: Acct,
    Path((id, request_id)): Path<(String, String)>,
) -> axum::response::Response {
    let store = match escrow_store(&a) { Ok(st) => st, Err(r) => return r };
    escrow_reply(ipp_api::offer(&store, &id, &request_id))
}

/// `POST /ipp/merchant-check` — merchant: check a payer's offer through this wallet's nodes.
/// The provider key must be accepted under Accept & settlement (or the request asks for a
/// one-off unlisted check); a passed check lands in the local merchant inbox.
async fn ipp_merchant_check(
    State(s): State<FilamentAppState>,
    a: Acct,
    Json(req): Json<ipp_api::MerchantCheckRequest>,
) -> axum::response::Response {
    let dir = a.dir.clone();
    let wallet = a.wallet.read().await.request_copy();
    escrow_reply(ipp_api::merchant_check_recorded(&wallet, &s.client, &req, &dir).await)
}

async fn escrow_outpoint_add(
    State(s): State<FilamentAppState>,
    a: Acct,
    Path(id): Path<String>,
    Json(o): Json<EscrowOutpoint>,
) -> axum::response::Response {
    let store = match escrow_store(&a) { Ok(st) => st, Err(r) => return r };
    escrow_reply(escrow_api::add_outpoint(&store, &id, o))
}

async fn escrow_outpoint_remove(
    State(s): State<FilamentAppState>,
    a: Acct,
    Path((id, height, idx)): Path<(String, u32, u16)>,
) -> axum::response::Response {
    let store = match escrow_store(&a) { Ok(st) => st, Err(r) => return r };
    escrow_reply(escrow_api::remove_outpoint(&store, &id, height, idx))
}

async fn escrow_backup_export(
    State(s): State<FilamentAppState>,
    a: Acct,) -> axum::response::Response {
    let store = match escrow_store(&a) { Ok(st) => st, Err(r) => return r };
    escrow_reply(escrow_api::export_backup(&store))
}

async fn escrow_backup_import(
    State(s): State<FilamentAppState>,
    a: Acct,
    Json(backup): Json<Value>,
) -> axum::response::Response {
    let store = match escrow_store(&a) { Ok(st) => st, Err(r) => return r };
    let r = escrow_api::import_backup(&store, &backup).map(|added| json!({ "added": added }));
    if r.is_ok() {
        register_escrow_watches(&mut *s.client.write().await, &a.dir);
    }
    escrow_reply(r)
}

async fn escrow_pay(
    State(s): State<FilamentAppState>,
    a: Acct,
    Path(id): Path<String>,
    Json(req): Json<escrow_api::PayRequest>,
) -> axum::response::Response {
    let store = match escrow_store(&a) { Ok(st) => st, Err(r) => return r };
    let wallet = a.wallet.read().await;
    let client = s.client.read().await;
    let r = escrow_api::pay(&store, &wallet, &client, &id, &req).await;
    if let Ok(v) = &r {
        s.alert(alerts::escrow_half_signed(&v.txid));
    }
    escrow_reply(r)
}

async fn escrow_recover(
    State(s): State<FilamentAppState>,
    a: Acct,
    Path(id): Path<String>,
    Json(req): Json<escrow_api::RecoverRequest>,
) -> axum::response::Response {
    let store = match escrow_store(&a) { Ok(st) => st, Err(r) => return r };
    let built = {
        let wallet = a.wallet.read().await;
        let client = s.client.read().await;
        escrow_api::recover(&store, &wallet, &client, &id, &req).await
    };
    let (mut resp, bytes) = match built { Ok(v) => v, Err(e) => return escrow_error(e) };
    if req.broadcast {
        let endpoints = s.config.read().await.effective_keystone_endpoints(None);
        match escrow_api::submit_raw_tx(&reqwest::Client::new(), &endpoints, resp.shard_id, bytes).await {
            Ok(v) => {
                if let Some(shard) = resp.shard_id {
                    s.watch_tx(resp.txid.clone(), shard, 0);
                }
                s.alert(alerts::escrow_recovered(&resp.txid, resp.value_atoms));
                resp.broadcast = Some(v);
            }
            Err(e) => return escrow_error(e),
        }
    }
    (StatusCode::OK, Json(json!(resp))).into_response()
}

async fn sse_events(
    State(s): State<FilamentAppState>,
) -> Sse<impl futures_util::Stream<Item = Result<Event, Infallible>>> {
    let rx = s.sse_tx.subscribe();
    let stream = stream::unfold(rx, |mut rx| async move {
        match rx.recv().await {
            Ok(msg) => Some((Ok(Event::default().data(msg)), rx)),
            Err(broadcast::error::RecvError::Lagged(_)) => {
                Some((Ok(Event::default().comment("lagged")), rx))
            }
            Err(_) => None,
        }
    });
    Sse::new(stream).keep_alive(KeepAlive::default())
}

// ── F2F HTTP handlers (F2F-2 transport) ──────────────────────────────────────

/// GET /f2f/pubkey — returns this wallet's F2F public key (compressed, hex).
async fn f2f_pubkey(State(s): State<FilamentAppState>) -> impl IntoResponse {
    let wallet = s.wallet.read().await;
    Json(json!({ "pubkey": hex::encode(wallet.f2f_pubkey()) }))
}

/// GET /f2f/messages — returns decrypted inbound F2F messages (newest last).
async fn f2f_messages(State(s): State<FilamentAppState>) -> impl IntoResponse {
    let inbox = s.f2f_inbox.lock()
        .map(|g| g.iter().cloned().collect::<Vec<_>>())
        .unwrap_or_default();
    Json(json!({ "messages": inbox }))
}

#[derive(Deserialize)]
struct F2fSendBody {
    /// Recipient wallet address (32-byte hex).
    to: String,
    /// Recipient's F2F public key (33-byte compressed secp256k1, hex).
    recipient_pubkey: String,
    /// Raw plaintext F2F message bytes (hex) — pre-encoded by the frontend
    /// using the F2F wire format.
    payload_hex: String,
}

/// POST /f2f/send — encrypt and relay an F2F message to a recipient.
async fn f2f_send(
    State(s): State<FilamentAppState>,
    Json(body): Json<F2fSendBody>,
) -> axum::response::Response {
    let to_bytes = match hex::decode(&body.to).ok().and_then(|b| b.try_into().ok()) {
        Some(b) => b,
        None => return (StatusCode::BAD_REQUEST, Json(json!({ "error": "invalid to address" }))).into_response(),
    };
    let recip_pk: [u8; 33] = match hex::decode(&body.recipient_pubkey).ok().and_then(|b| b.try_into().ok()) {
        Some(b) => b,
        None => return (StatusCode::BAD_REQUEST, Json(json!({ "error": "invalid recipient_pubkey" }))).into_response(),
    };
    let plaintext = match hex::decode(&body.payload_hex) {
        Ok(b) => b,
        Err(_) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": "invalid payload_hex" }))).into_response(),
    };

    match encrypt_and_relay_f2f(&s, to_bytes, &recip_pk, &plaintext).await {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::SERVICE_UNAVAILABLE, Json(json!({ "error": e }))).into_response(),
    }
}

#[derive(Deserialize)]
struct PaymentProofBody {
    /// Merchant address (32-byte hex) — F2F relay recipient.
    to: String,
    /// Merchant F2F public key (33-byte hex), from the invoice URI `f2f=` param.
    recipient_pubkey: String,
    /// Invoice id: base64url (22 chars) or 32 hex chars.
    invoice_id: String,
    /// Paying transaction id (64 hex).
    txid: String,
    height_hint: u32,
    idx_hint: u16,
}

/// Encrypt `plaintext` to `recip_pk` and hand it to Keystone's F2F relay for `to`.
async fn encrypt_and_relay_f2f(
    s: &FilamentAppState,
    to: [u8; 32],
    recip_pk: &[u8; 33],
    plaintext: &[u8],
) -> Result<(), String> {
    let encrypted = crate::mmr_client::f2f_crypto::f2f_encrypt(recip_pk, plaintext)
        .map_err(|e| e.to_string())?;
    s.client.read().await.send_relay_message(to, encrypted).await
}

/// The invoice id of a `/wallet/send` body; absent or empty means a send without an invoice.
pub(crate) fn send_invoice_id(id: Option<&str>) -> Result<Option<[u8; 16]>, String> {
    id.filter(|id| !id.is_empty()).map(parse_invoice_id_bytes).transpose()
}

pub(crate) fn parse_invoice_id_bytes(s: &str) -> Result<[u8; 16], String> {
    // Hex first and by exact length: `base64url_decode16` reads only the first 22 characters and every hex digit is a
    // valid base64url character, so trying base64url first turned any 32-hex id into a different, wrong id.
    if s.len() == 32 && s.bytes().all(|c| c.is_ascii_hexdigit()) {
        let mut out = [0u8; 16];
        for (i, chunk) in s.as_bytes().chunks(2).enumerate() {
            let hi = (chunk[0] as char).to_digit(16).ok_or("bad hex")? as u8;
            let lo = (chunk[1] as char).to_digit(16).ok_or("bad hex")? as u8;
            out[i] = (hi << 4) | lo;
        }
        return Ok(out);
    }
    // base64url of 16 bytes is exactly 22 characters (a padded form adds `==`); anything else is not an id.
    let t = s.trim_end_matches('=');
    if t.len() == 22 {
        if let Ok(b) = base64url_decode16(t) {
            return Ok(b);
        }
    }
    Err("invalid invoice_id (want base64url or 32 hex)".into())
}

/// `POST /f2f/payment-proof` — build a hint-only `PaymentProof` and relay it to the merchant
/// (A6.3 / Path-2 residual). The merchant stamps the invoice via the inbox path; a partition
/// referee records the payment. The MMR proof field is left empty (relay size limit).
async fn f2f_payment_proof(
    State(s): State<FilamentAppState>,
    Json(body): Json<PaymentProofBody>,
) -> axum::response::Response {
    let to: [u8; 32] = match decode_hex32(&body.to) {
        Ok(b) => b,
        Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response(),
    };
    let recip_pk = match decode_hex33(&body.recipient_pubkey) {
        Ok(b) => b,
        Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response(),
    };
    let invoice_id = match parse_invoice_id_bytes(&body.invoice_id) {
        Ok(b) => b,
        Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    };
    let txid = match decode_hex32(&body.txid) {
        Ok(b) => b,
        Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response(),
    };
    let proof = crate::mmr_client::f2f::payment_proof_hints(invoice_id, txid, body.height_hint, body.idx_hint);
    let plaintext = crate::mmr_client::f2f::f2f_encode(&crate::mmr_client::f2f::F2fMessage::PaymentProof(proof.clone()));
    match encrypt_and_relay_f2f(&s, to, &recip_pk, &plaintext).await {
        Ok(()) => (StatusCode::OK, Json(json!({
            "ok": true,
            "msg_id": hex::encode(proof.msg_id),
            "invoice_id": base64url_encode16(&proof.invoice_id),
            "height_hint": proof.height_hint,
            "idx_hint": proof.idx_hint,
        }))).into_response(),
        Err(e) => (StatusCode::SERVICE_UNAVAILABLE, Json(json!({ "error": e }))).into_response(),
    }
}

// ── Background task ───────────────────────────────────────────────────────────

fn sync_status_parts(status: &ChainSyncStatus, tip: u32) -> (String, u32, f64) {
    if is_genesis_only(status, tip) {
        return ("genesis_only".into(), 0, 0.0);
    }
    match status {
        ChainSyncStatus::Synced =>
            ("synced".into(), tip, 1.0),
        ChainSyncStatus::Syncing { current_height, target_height: _, progress_percent } =>
            ("syncing".into(), *current_height, *progress_percent as f64 / 100.0),
        ChainSyncStatus::NotStarted =>
            ("bootstrapping".into(), 0, 0.0),
        ChainSyncStatus::Paused =>
            ("paused".into(), tip, 0.0),
        ChainSyncStatus::Error { .. } =>
            ("error".into(), tip, 0.0),
        ChainSyncStatus::InsufficientPeers { .. } =>
            ("insufficient_peers".into(), tip, 0.0),
    }
}

/// Live multi-node sync (MNT-2/3/4, wired to a real transport): fetch chain
/// summaries from every configured Keystone's light-client API
/// (`FilamentNodeConfig::light_client_summary_urls`: the wallet-ops
/// endpoints, by default on their own port — see that method's doc) and
/// reconcile the responses via `MultiChainClient::reconcile_beacon_summaries`/
/// `reconcile_shard_summaries` — every response is verified independently,
/// only the max independently-verified weight is adopted, and disagreement
/// is surfaced rather than silently resolved. Covers the beacon chain and
/// every shard chain Filament already tracks locally (`client.shard_ids()`)
/// — Keystone's light-client API now serves both
/// (`GET /chain/summary` and `GET /shard/{id}/chain/summary`). See
/// the multi-node trust design.
///
/// Each endpoint that answers the beacon fetch is registered as a peer
/// (MNT-2's `get_top_peers` candidate pool) if not already known, using the
/// endpoint URL as `peer_id` — this is what makes `has_min_trusted_peers`/
/// `get_trusted_sync_status` (MNT-6) see real peers instead of staying
/// permanently at zero. Shard fetches reuse the same peer set; they don't
/// register peers on their own (a peer that can't serve shards but can serve
/// beacon is still a real, useful peer).
async fn sync_peer_chain_summaries(s: &FilamentAppState) {
    let cache = crate::peer_cache::PeerCache::open(std::path::Path::new(
        &s.config.read().await.data_dir,
    ))
    .ok();
    let results = s
        .runtime()
        .sync_peer_chain_summaries(cache.as_ref())
        .await;
    for (label, result) in results {
        log_reconciliation_result(s, "sync", &label, result);
    }
}

/// Agree on a shard genesis anchor from one or more Keystone answers.
///
/// All-zero answers are skipped (inactive-shard defense in depth — Keystone
/// already 503s those). Returns `None` when nothing usable remains or when
/// any two non-zero answers disagree — caller must not cache a split vote.
pub(crate) fn consensus_shard_anchor(found: &[[u8; 32]]) -> Option<[u8; 32]> {
    let nonzero: Vec<[u8; 32]> = found
        .iter()
        .copied()
        .filter(|a| *a != [0u8; 32])
        .collect();
    let first = nonzero.first().copied()?;
    if nonzero.iter().any(|a| *a != first) {
        return None;
    }
    Some(first)
}

/// Fetch a shard's genesis MMR anchor from Keystone's main REST API
/// (`GET /shard/{id}/genesis-anchor`). A shard's own genesis anchor is its
/// `current_mmr_root` at the shard's activation height — dynamic and
/// unrelated to the beacon's own genesis anchor.
///
/// Queries every configured Keystone REST endpoint and caches only when
/// every usable (non-zero) answer agrees. A single success is enough to
/// cache. Disagreement is logged and **not** cached, so a later retry can
/// still converge. An `InvalidProof` on a subsequent inclusion invalidates
/// that `shard_id` so a shard reactivation with a new anchor can refetch
/// (P0-3 / P1-6). `keystone_rest_endpoints` is Keystone's always-on main
/// API list (`FilamentNodeConfig::all_keystone_endpoints()`), not the
/// separate opt-in light-client summary API.
async fn fetch_shard_genesis_anchor(
    cache: &tokio::sync::Mutex<std::collections::HashMap<u16, [u8; 32]>>,
    keystone_rest_endpoints: &[String],
    shard_id: u16,
) -> Option<[u8; 32]> {
    if let Some(a) = cache.lock().await.get(&shard_id) {
        return Some(*a);
    }
    let http = reqwest::Client::new();
    let mut found = Vec::new();
    for base in keystone_rest_endpoints {
        let url = format!("{base}/shard/{shard_id}/genesis-anchor");
        let Ok(resp) = http.get(&url).send().await else { continue };
        if !resp.status().is_success() {
            continue;
        }
        let Ok(body) = resp.json::<serde_json::Value>().await else { continue };
        let Some(hex_str) = body.get("anchor_hash").and_then(|v| v.as_str()) else { continue };
        let Ok(bytes) = hex::decode(hex_str) else { continue };
        let Ok(anchor): Result<[u8; 32], _> = bytes.try_into() else { continue };
        found.push(anchor);
    }
    match consensus_shard_anchor(&found) {
        Some(a) => {
            cache.lock().await.insert(shard_id, a);
            Some(a)
        }
        None => {
            let nonzero = found.iter().filter(|a| **a != [0u8; 32]).count();
            if nonzero > 1 {
                warn!(
                    "FUD-5: shard {shard_id} genesis-anchor disagreement among \
                     {nonzero} Keystone answers — not caching"
                );
            }
            None
        }
    }
}

/// Fetch and JSON-decode a `MMRChainSummary` from a light-client API URL
/// (beacon or shard). Shared by both fetch loops in `sync_peer_chain_summaries`.
async fn fetch_chain_summary(
    http: &reqwest::Client,
    url: &str,
) -> Result<network_common::common::proofs::MMRChainSummary, String> {
    let resp = http.get(url).send().await.map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status()));
    }
    resp.json::<network_common::common::proofs::MMRChainSummary>().await
        .map_err(|e| format!("bad response body: {}", e))
}

/// Log a reconciliation outcome via `log` (HTTP server ring + stderr).
fn log_reconciliation_tracing(
    label: &str,
    result: Result<crate::mmr_client::multi_chain_client::ReconciliationOutcome, String>,
) {
    match result {
        Ok(outcome) if outcome.disagreement => {
            log::warn!(
                "{label} chain summary reconciliation: disagreement among {} verified peer(s)",
                outcome.verified_peers.len()
            );
        }
        Ok(outcome) if !outcome.rejected_peers.is_empty() => {
            log::warn!(
                "{label} chain summary reconciliation: rejected invalid response(s) from {:?}",
                outcome.rejected_peers
            );
        }
        Ok(_) => {}
        Err(e) if e != "Beacon chain not initialized" && !e.ends_with("not found") => {
            log::warn!("{label} chain summary reconciliation failed: {e}");
        }
        Err(_) => {}
    }
}

/// HTTP-only: also push to notification ring + log buffer.
fn log_reconciliation_result(
    s: &FilamentAppState,
    category: &str,
    label: &str,
    result: Result<crate::mmr_client::multi_chain_client::ReconciliationOutcome, String>,
) {
    if let (Ok(outcome), Ok(mut r)) = (&result, s.notifs.lock()) {
        r.alert_while(&format!("peers:{label}"), outcome.disagreement, alerts::chain_peers_disagree(label));
    }
    match &result {
        Ok(outcome) if outcome.disagreement => {
            s.log(
                "WARN",
                &format!(
                    "{label} chain summary reconciliation: disagreement among {} verified peer(s)",
                    outcome.verified_peers.len()
                ),
                category,
            );
        }
        Ok(outcome) if !outcome.rejected_peers.is_empty() => {
            s.log(
                "WARN",
                &format!(
                    "{label} chain summary reconciliation: rejected invalid response(s) from {:?}",
                    outcome.rejected_peers
                ),
                category,
            );
        }
        Ok(_) => {}
        Err(e) if *e != "Beacon chain not initialized" && !e.ends_with("not found") => {
            s.log(
                "WARN",
                &format!("{label} chain summary reconciliation failed: {e}"),
                category,
            );
        }
        Err(_) => {}
    }
}

/// Check held payments every 30 s, apart from [`background_task`]: a slow node must not hold up the sync.
async fn held_payment_task(s: FilamentAppState) {
    let mut interval = tokio::time::interval(Duration::from_secs(30));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        interval.tick().await;
        let data_dir = std::path::PathBuf::from(&s.config.read().await.data_dir);
        s.runtime().check_held_payments(&data_dir, &s.notifs).await;
    }
}

async fn background_task(s: FilamentAppState) {
    let mut interval = tokio::time::interval(Duration::from_secs(5));
    let mut wallet_tick: u32 = 0;
    let mut sync_peer_tick: u32 = 0;
    // W-8: what has been announced per pending txid, so events and notifications go out on changes only.
    let mut watch = PendingWatch::default();
    loop {
        interval.tick().await;

        // Refresh sync stats (FA-11: real per-chain breakdown)
        {
            let client = s.client.read().await;
            // MNT-6: trust-aware status for the beacon headline — "synced"
            // only counts if enough independent peers back it up.
            let beacon_status = if s.config.read().await.thin_sync {
                let required = s.config.read().await.required_keystones();
                let slot = client.thin_beacon_slot().unwrap_or_default();
                match slot.status(Instant::now()) {
                    "synced" => ChainSyncStatus::Synced,
                    "insufficient_peers" => ChainSyncStatus::InsufficientPeers { connected: 0, required },
                    _ => ChainSyncStatus::NotStarted,
                }
            } else {
                client.get_trusted_sync_status(ChainType::Beacon, 0).await
            };
            let beacon_tip = client.beacon_tip_height().await;

            // Build per-chain entries for the UI chain table
            let mut chain_entries: Vec<ChainSyncEntry> = Vec::new();
            let (b_phase, b_height, b_progress) = sync_status_parts(&beacon_status, beacon_tip);
            chain_entries.push(ChainSyncEntry {
                chain_id: 0,
                label: "Beacon".into(),
                phase: b_phase,
                height: b_height,
                tip: beacon_tip,
                progress: b_progress,
            });
            for shard_id in client.shard_ids() {
                // MNT-6 (shard precision fix): per-shard trust — a shard is
                // only "synced" here if peers proven capable of *this*
                // shard specifically meet the trust floor, which is exactly
                // what F2F shard-transaction confirmation needs to rely on.
                let shard_status = client.get_trusted_sync_status_for_shard(shard_id).await;
                let shard_tip = client.get_shard_state(shard_id).await
                    .map(|st| st.tip.height()).unwrap_or(0);
                let (s_phase, s_height, s_progress) = sync_status_parts(&shard_status, shard_tip);
                chain_entries.push(ChainSyncEntry {
                    chain_id: shard_id + 1,
                    label: shard_label(shard_id),
                    phase: s_phase,
                    height: s_height,
                    tip: shard_tip,
                    progress: s_progress,
                });
            }
            if s.config.read().await.thin_sync {
                let required = s.config.read().await.required_keystones();
                for id in client.thin_shard_ids() {
                    let Some(t) = client.thin_shard(id) else { continue };
                    let status = match t.status(Instant::now()) {
                        "synced" => ChainSyncStatus::Synced,
                        "insufficient_peers" => ChainSyncStatus::InsufficientPeers { connected: 0, required },
                        _ => ChainSyncStatus::NotStarted,
                    };
                    let tip = t.slot.tip_height();
                    let (phase, height, progress) = sync_status_parts(&status, tip);
                    chain_entries.push(ChainSyncEntry {
                        chain_id: u32::from(id) + 1,
                        label: shard_label(id),
                        phase,
                        height,
                        tip,
                        progress,
                    });
                }
            }
            drop(client);

            let mut stats = s.sync_stats.write().await;
            stats.update(&beacon_status, beacon_tip);
            stats.chains = chain_entries;
        }

        let stats = s.sync_stats.read().await.clone();
        let _ = s.sse_tx.send(json!({ "type": "sync_progress", "data": stats }).to_string());

        // Beacon chain_update
        {
            let client = s.client.read().await;
            if s.config.read().await.thin_sync {
                let chain = thin_beacon_json(&client.thin_beacon_slot().unwrap_or_default());
                drop(client);
                let _ = s.sse_tx.send(json!({ "type": "chain_update", "data": chain }).to_string());
            } else if let Ok(state) = client.get_beacon_state().await {
                let sync = client.get_trusted_sync_status(ChainType::Beacon, 0).await;
                let chain = chain_to_json(state, sync);
                drop(client);
                let _ = s.sse_tx.send(json!({ "type": "chain_update", "data": chain }).to_string());
            }
        }

        // Wallet refresh every 30 s
        wallet_tick += 1;
        if wallet_tick >= 6 {
            wallet_tick = 0;
            let refreshed = s.runtime().refresh_wallet_from_keystone().await;
            if let (Ok(outcome), Ok(mut r)) = (&refreshed, s.notifs.lock()) {
                r.alert_while("wallet-endpoints", outcome.disagreement, alerts::wallet_endpoints_disagree());
            }
            match refreshed {
                Ok(outcome) if outcome.disagreement => {
                    s.log("WARN", &format!(
                        "Wallet refresh: {} endpoint(s) responded, disagreement detected",
                        outcome.responded.len()), "wallet");
                }
                Ok(outcome) if !outcome.failed.is_empty() => {
                    s.log("WARN", &format!(
                        "Wallet refresh: {} endpoint(s) failed: {:?}",
                        outcome.failed.len(), outcome.failed), "wallet");
                }
                Ok(_) => {}
                Err(e) => {
                    s.log("WARN", &format!("Wallet refresh: {e}"), "wallet");
                }
            }
            let cfg = s.config.read().await.clone();
            let data_dir = std::path::PathBuf::from(&cfg.data_dir);
            {
                let wallet = s.wallet.read().await;
                poll_keystone_watch_notifications(
                    &s.client,
                    &wallet,
                    &cfg,
                ).await;
            }
            backfill_invoices_throttled(&s.client, &data_dir, &cfg).await;
            advance_watch_invoice_confirmations(
                &s.client,
                &data_dir,
                &cfg.all_keystone_endpoints(),
                Some(&s.sse_tx),
                cfg.confirmation_depth,
                cfg.required_keystones(),
                cfg.thin_sync,
            ).await;
        }

        // Live multi-node chain-summary sync every 30 s (MNT-2/3/4)
        sync_peer_tick += 1;
        if sync_peer_tick >= 6 {
            sync_peer_tick = 0;
            sync_peer_chain_summaries(&s).await;
        }

        // FI-5: mempool watch — compare pending txids against wallet history every tick.
        s.runtime().watch_pending_txs(
            &s.pending_txids,
            &s.notifs,
            &mut watch,
            |event| { let _ = s.sse_tx.send(event.to_string()); },
        ).await;

        // G-4: invoice expiry pruning every 5 min (60 ticks × 5 s)
        {
            static INVOICE_TICK: std::sync::atomic::AtomicU32 =
                std::sync::atomic::AtomicU32::new(0);
            let t = INVOICE_TICK.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if t % 60 == 0 {
                s.runtime().prune_expired_invoices().await;
            }
        }

        // PD-3: DNS seed resolution + PD-4: peer-cache eviction every 10 min
        {
            static PEER_TICK: std::sync::atomic::AtomicU32 =
                std::sync::atomic::AtomicU32::new(0);
            let t = PEER_TICK.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if t % 120 == 0 {
                let data_dir = s.config.read().await.data_dir.clone();
                if let Ok(cache) =
                    crate::peer_cache::PeerCache::open(std::path::Path::new(&data_dir))
                {
                    let dns_written = s.runtime().maintain_peer_cache(&cache).await;
                    if dns_written > 0 {
                        s.log(
                            "INFO",
                            &format!("DNS seeds: cached {dns_written} peer(s)"),
                            "peers",
                        );
                    }
                }
            }
        }
    }
}

// ── Server startup ─────────────────────────────────────────────────────────────

pub async fn start_server(
    client: MultiChainClient,
    wallet: FilamentWallet,
    config: FilamentNodeConfig,
) -> Result<(), Box<dyn std::error::Error>> {
    let port = config.port;
    let data_dir = std::path::PathBuf::from(&config.data_dir);

    let mut client = client;
    let mut wallet = wallet;
    init_beacon_for_config(&mut client, &config)
        .await
        .map_err(|e| format!("cannot initialise beacon chain: {e}"))?;
    apply_startup_peer_discovery(&config, &mut wallet, &mut client).await;

    let state = FilamentAppState::new(client, wallet, config);
    let cfg = state.config.read().await.clone();
    if let Some(path) = &cfg.genesis_file {
        let (hash, _) = MultiChainClient::genesis_file_identity(std::path::Path::new(path))?;
        let made_at = beacon_genesis_config(&cfg.network, Some(path))?.timestamp;
        state.on_network(&hex::encode(hash), made_at).await;
    }
    let cache = crate::peer_cache::PeerCache::open(std::path::Path::new(&cfg.data_dir)).ok();
    let p2p = maybe_start_filament_p2p(
        &cfg,
        Arc::clone(&state.client),
        cache.as_ref(),
    )
    .await;
    {
        let mut c = state.client.write().await;
        let wallet = state.wallet.read().await;
        wire_watch_sender(&mut c, &wallet, &cfg, p2p.clone());
        restore_invoice_watch_registrations(&mut c, &data_dir).await;
        register_escrow_watches(&mut c, &data_dir);
    }
    if let Some(p2p) = p2p.as_ref() {
        wire_tip_header_wake(p2p, state.runtime());
    }
    *state.p2p.write().await = p2p;

    // FUD-5: watch notifications → invoice FSM (LC-45..LC-47c).
    wire_watch_notify_subscription(
        Arc::clone(&state.client),
        data_dir.clone(),
        Some(Arc::clone(&state.notifs)),
        Some(state.sse_tx.clone()),
        cfg.confirmation_depth,
        cfg.configured_bitcoin_anchor(),
        cfg.all_keystone_endpoints(),
    ).await;

    // F2F-2/3: subscribe to F2fReceived — decrypt + dispatch to inbox
    // (+ Path-2 item 11: PaymentProof → apply_hints).
    wire_f2f_inbox_subscription(
        Arc::clone(&state.client),
        Arc::clone(&state.wallet),
        Arc::clone(&state.f2f_inbox),
        data_dir.clone(),
        Some(Arc::clone(&state.notifs)),
        Some(state.sse_tx.clone()),
    ).await;

    // MNT-4 + tip-divergence escalation: surface disagreement / ladder to the UI via SSE.
    {
        let sse_tx = state.sse_tx.clone();
        state.client.write().await.subscribe(Arc::new(move |event| {
            match event {
                ClientEvent::PeerDisagreement { chain_type, verified_peers } => {
                    let verified: Vec<Value> = verified_peers
                        .iter()
                        .map(|(id, weight, height)| {
                            json!({
                                "peer_id": id,
                                "weight": weight.to_string(),
                                "height": height,
                            })
                        })
                        .collect();
                    let _ = sse_tx.send(json!({
                        "type": "peer_disagreement",
                        "chain_type": chain_type,
                        "verified_peers": verified,
                    }).to_string());
                }
                ClientEvent::DivergenceEscalation {
                    chain_label,
                    phase,
                    reason,
                    heaviest_peer,
                    heaviest_height,
                } => {
                    let _ = sse_tx.send(json!({
                        "type": "divergence_escalation",
                        "chain_label": chain_label,
                        "phase": phase,
                        "reason": reason,
                        "heaviest_peer": heaviest_peer,
                        "heaviest_height": heaviest_height,
                    }).to_string());
                }
                ClientEvent::DivergencePowChecked {
                    chain_label,
                    reason,
                    heaviest_peer,
                    heaviest_height,
                } => {
                    let _ = sse_tx.send(json!({
                        "type": "divergence_pow_checked",
                        "chain_label": chain_label,
                        "reason": reason,
                        "heaviest_peer": heaviest_peer,
                        "heaviest_height": heaviest_height,
                    }).to_string());
                }
                ClientEvent::PeerDisagreementCleared { chain_label, reason } => {
                    let _ = sse_tx.send(json!({
                        "type": "peer_disagreement_cleared",
                        "chain_label": chain_label,
                        "reason": reason,
                    }).to_string());
                }
                _ => {}
            }
        })).await;
    }

    tokio::spawn(background_task(state.clone()));
    tokio::spawn(held_payment_task(state.clone()));

    let app = Router::new()
        .route("/health",           get(health))
        .merge(wallet_account_routes())
        .merge(crate::mmr_client::sent_api::sent_routes())
        .route("/chain/all",        get(chain_all))
        .route("/chain/beacon",     get(chain_beacon))
        .route("/chain/shard/{id}", get(chain_shard))
        .route("/network",          get(network_info))
        .route("/network/run",      get(network_run))
        .route("/sync/status",      get(sync_status))
        .route("/sync/shards",      get(followed_shards).post(follow_shard))
        .route("/sync/trust",       get(sync_trust))
        .route("/sync/proof-latency", get(sync_proof_latency))
        .route("/peers",            get(peers_list).post(peers_add))
        .route("/peers/{id}",       delete(peers_remove))
        .route("/proofs/verify",    post(proofs_verify))
        .route("/notifications",    get(notifications))
        .route("/logs",             get(logs))
        .route("/config",                  get(config_get).post(config_set))
        .route("/events",                  get(sse_events))
        .route("/wallet/broadcast",        post(wallet_broadcast))
        .route("/invoice/create",          post(invoice_create))
        .route("/invoice/list",            get(invoice_list))
        .route("/invoice/parse",           get(invoice_parse))
        .route("/invoice/{id}",            get(invoice_get))
        .route("/invoice/{id}/cancel",     post(invoice_cancel))
        .route("/invoice/{id}/hints",      post(invoice_apply_hints))
        .merge(contact_routes())
        .route("/escrow",                  get(escrow_list))
        .route("/escrow/open",             post(escrow_open))
        .route("/ipp/open",                post(ipp_open))
        .route("/ipp/escrow/{id}/funding", post(ipp_funding))
        .route("/ipp/escrow/{id}/pay",     post(ipp_pay))
        .route("/ipp/delivery-confirm",    post(ipp_delivery_confirm))
        .route("/ipp/escrow/{id}/dispute", post(ipp_dispute))
        .route("/ipp/escrow/{id}/offer/{request_id}", get(ipp_offer))
        .route("/ipp/merchant-check",      post(ipp_merchant_check))
        .route("/ipp/merchant/inbox",      get(ipp_merchant_inbox))
        .route("/ipp/merchant/agreements", get(ipp_merchant_agreements_list).put(ipp_merchant_agreements_put))
        .route("/ipp/merchant/agreements/{id}", delete(ipp_merchant_agreements_delete))
        .route("/escrow/backup",           get(escrow_backup_export).post(escrow_backup_import))
        .route("/escrow/{id}/outpoints",   post(escrow_outpoint_add))
        .route("/escrow/{id}/outpoints/{height}/{idx}", delete(escrow_outpoint_remove))
        .route("/escrow/{id}/pay",         post(escrow_pay))
        .route("/escrow/{id}/recover",     post(escrow_recover))
        .route("/sam/policy",              get(sam_policy_status))
        .route("/sam/policy/refresh",      post(sam_policy_refresh))
        .route("/sam/policy/archive",      get(sam_policy_archive_list))
        .route("/sam/policy/archive/head", get(sam_policy_archive_head))
        .merge(sam_publish_routes())
        .route("/f2f/pubkey",              get(f2f_pubkey))
        .route("/f2f/messages",            get(f2f_messages))
        .route("/f2f/send",                post(f2f_send))
        .route("/f2f/payment-proof",       post(f2f_payment_proof))
        .with_state(state);
    // Every route: refuse web pages that are not allowed to use this wallet.
    let policy = local_access::LocalAccessPolicy::from_env();
    let app = local_access::protect(app.merge(app_page::routes(&policy)), policy);

    let addr = format!("127.0.0.1:{}", port);
    info!("Filament HTTP server listening on http://{}", addr);
    let listener = tokio::net::TcpListener::bind(&addr).await?;
    if app_page::included() {
        info!("Open http://{} in a browser on this computer to use the wallet", addr);
    }
    axum::serve(listener, app).await?;
    Ok(())
}

#[cfg(test)]
mod shard_label_tests {
    use super::shard_label;

    #[test]
    fn shard_names_count_from_one() {
        assert_eq!(shard_label(0u16), "Shard 1");
        assert_eq!(shard_label(14u32), "Shard 15");
    }
}

#[cfg(test)]
mod pd_ui_4_tests {
    use super::*;

    #[test]
    fn pd_ui_4_parse_host_port() {
        assert_eq!(
            parse_host_port("peer.example.com:8334").unwrap(),
            ("peer.example.com".into(), 8334)
        );
        assert_eq!(
            parse_host_port(" 127.0.0.1:7379 ").unwrap(),
            ("127.0.0.1".into(), 7379)
        );
        assert!(parse_host_port("no-port").is_err());
        assert!(parse_host_port(":8334").is_err());
    }

    #[test]
    fn pd_ui_4_manual_peer_upsert_drop() {
        let mut cfg = FilamentNodeConfig::default();
        assert!(cfg.upsert_manual_peer("node.test", 8334));
        assert!(!cfg.upsert_manual_peer("node.test", 8334));
        assert_eq!(cfg.manual_peers.len(), 1);
        assert!(cfg.drop_manual_peer("node.test", 8334));
        assert!(cfg.manual_peers.is_empty());
        assert!(!cfg.drop_manual_peer("node.test", 8334));
    }

    #[test]
    fn pd_ui_4_manual_peers_toml_roundtrip() {
        let mut cfg = FilamentNodeConfig::default();
        cfg.upsert_manual_peer("keystone-a.test", 7379);
        cfg.upsert_manual_peer("keystone-b.test", 8334);
        let toml_str = toml::to_string_pretty(&cfg).unwrap();
        let loaded: FilamentNodeConfig = toml::from_str(&toml_str).unwrap();
        assert!(loaded
            .manual_peers
            .contains(&("keystone-a.test".into(), 7379)));
        assert!(loaded
            .manual_peers
            .contains(&("keystone-b.test".into(), 8334)));
    }

    #[test]
    fn consensus_shard_anchor_empty_is_none() {
        assert_eq!(consensus_shard_anchor(&[]), None);
    }

    #[test]
    fn consensus_shard_anchor_all_zeros_is_none() {
        assert_eq!(consensus_shard_anchor(&[[0u8; 32], [0u8; 32]]), None);
    }

    #[test]
    fn consensus_shard_anchor_one_valid() {
        let a = [0xAAu8; 32];
        assert_eq!(consensus_shard_anchor(&[a]), Some(a));
    }

    #[test]
    fn consensus_shard_anchor_two_same() {
        let a = [0xBBu8; 32];
        assert_eq!(consensus_shard_anchor(&[a, a]), Some(a));
    }

    #[test]
    fn consensus_shard_anchor_two_different_is_none() {
        let a = [0x01u8; 32];
        let b = [0x02u8; 32];
        assert_eq!(consensus_shard_anchor(&[a, b]), None);
    }

    #[test]
    fn consensus_shard_anchor_valid_plus_zero_keeps_valid() {
        let a = [0xCCu8; 32];
        assert_eq!(consensus_shard_anchor(&[[0u8; 32], a]), Some(a));
    }
}

#[cfg(test)]
mod f2_trust_tests {
    use super::*;

    /// Review fix: in thin-sync mode the endpoints that answered must count toward `/sync/trust`.
    #[tokio::test]
    async fn thin_round_answering_endpoints_count_toward_trust() {
        let mut client = MultiChainClient::new(Box::new(crate::mmr_client::storage::InMemoryStorage::new()));
        let urls = vec!["http://k1:8080".to_string(), "http://k2:8080".to_string(), "http://k3:8080".to_string()];
        let unreachable = vec!["http://k3:8080".to_string()];
        register_reached_endpoints(&mut client, &urls, &unreachable).await;
        let snap = beacon_peer_trust_snapshot(&client).await;
        assert_eq!(snap.connected, 2, "the two that answered count, the unreachable one does not");
        assert!(snap.trusted);
        // a second round with k2 now unreachable keeps k1 reached and does not re-add k3
        register_reached_endpoints(&mut client, &urls, &["http://k2:8080".to_string(), "http://k3:8080".to_string()]).await;
        assert_eq!(client.get_peers().await.len(), 2);
    }

    /// Review finding: discovered endpoints are promoted into the wallet's usable list only when their
    /// chain-summary URL (the sync loop's peer id) is a reached peer.
    #[tokio::test]
    async fn promote_uses_the_summary_url_the_sync_loop_registered() {
        let mut client = MultiChainClient::new(Box::new(crate::mmr_client::storage::InMemoryStorage::new()));
        let mut wallet = FilamentWallet::new("addr".into(), None);
        wallet.set_keystone_endpoints(vec!["http://cfg:18081".into()]);
        wallet.set_discovered_keystone_endpoints(vec!["http://seed-a:7379".into(), "http://seed-b:7379".into()]);
        let wallet = RwLock::new(wallet);

        // Nothing answered yet: nothing is promoted.
        assert_eq!(promote_answered_wallet_endpoints(&wallet, &client, 8080).await, 0);
        assert_eq!(wallet.read().await.keystone_endpoints(), ["http://cfg:18081".to_string()]);

        // The sync loop polls the summary URL (same host, summary port); seed-a answered, seed-b did not.
        let urls = vec!["http://seed-a:8080".to_string(), "http://seed-b:8080".to_string()];
        register_reached_endpoints(&mut client, &urls, &["http://seed-b:8080".to_string()]).await;
        assert_eq!(promote_answered_wallet_endpoints(&wallet, &client, 8080).await, 1);
        let w = wallet.read().await;
        assert_eq!(w.keystone_endpoints(), ["http://cfg:18081".to_string(), "http://seed-a:7379".to_string()]);
        assert_eq!(w.unreached_keystone_endpoints(), ["http://seed-b:7379".to_string()]);
    }

    /// Review finding, end to end through the real startup function: a peer that discovery adds (here a
    /// manual peer, whose REST URL is a guess) must receive no wallet request before it has answered a
    /// sync round, while the operator-configured endpoint is usable at once.
    #[tokio::test]
    async fn startup_discovery_holds_back_unanswered_peers_from_wallet_requests() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let hits = std::sync::Arc::new(AtomicUsize::new(0));
        let h = std::sync::Arc::clone(&hits);
        tokio::spawn(async move {
            while let Ok((sock, _)) = l.accept().await {
                h.fetch_add(1, Ordering::SeqCst);
                drop(sock);
            }
        });
        let dir = tempfile::TempDir::new().unwrap();
        let mut cfg = FilamentNodeConfig::default();
        cfg.data_dir = dir.path().to_string_lossy().into_owned();
        cfg.keystone_rest_endpoints = vec!["http://cfg.example:18081".into()];
        cfg.manual_peers = vec![("127.0.0.1".into(), 8334)];
        cfg.keystone_rest_port = port;
        cfg.dns_seeds = Vec::new();
        let mut wallet = FilamentWallet::new("addr".into(), None);
        let mut client = MultiChainClient::new(Box::new(crate::mmr_client::storage::InMemoryStorage::new()));
        apply_startup_peer_discovery(&cfg, &mut wallet, &mut client).await;

        let guessed = format!("http://127.0.0.1:{port}");
        assert_eq!(wallet.keystone_endpoints(), ["http://cfg.example:18081".to_string()]);
        assert!(wallet.unreached_keystone_endpoints().contains(&guessed), "the guessed endpoint waits");
        // Fee query goes to the configured endpoint only (it does not resolve, so it falls back); the guessed
        // one is never contacted.
        let _ = wallet.estimate_fee(250).await;
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        assert_eq!(hits.load(Ordering::SeqCst), 0, "an endpoint that never answered must not be contacted");
    }

    use network_common::common::proofs::types::{BeaconBlockData, BlockData};

    /// Startup discovery must not insert never-reached peers into the trust set
    /// (private-devnet F2: `/sync/trust` reported seed hosts as connected).
    #[tokio::test]
    async fn apply_startup_discovery_does_not_inflate_trust() {
        let dir = tempfile::TempDir::new().unwrap();
        let cache = crate::peer_cache::PeerCache::open(dir.path()).unwrap();
        cache.mark_seen("ghost.example.com", 8333);
        cache.mark_seen("seed1.shishanet.io", 8333); // retired — purged

        let mut config = FilamentNodeConfig {
            data_dir: dir.path().to_string_lossy().into_owned(),
            dns_seeds: Vec::new(),
            ..FilamentNodeConfig::default()
        };
        config.upsert_manual_peer("manual.example.com", 8333);

        let mut client = MultiChainClient::new(Box::new(crate::mmr_client::storage::InMemoryStorage::new()));
        client
            .init_beacon_chain(BlockData::Beacon(BeaconBlockData {
                height: 0,
                block_hash: Default::default(),
                prev_mmr_root: Default::default(),
                current_mmr_root: Default::default(),
                version: 1,
                delta: 0,
                difficulty: 1,
                bits: 0x1d10_0000,
                nonce: 0,
                tx_merkle_root: [0u8; 32],
                merged_mining_root: [0u8; 32],
            }))
            .await
            .unwrap();
        let mut wallet = FilamentWallet::new("ab".repeat(32), None);

        apply_startup_peer_discovery(&config, &mut wallet, &mut client).await;

        assert!(
            client.get_peers().await.is_empty(),
            "discovery must not register MultiChainClient peers before contact"
        );
        let snap = beacon_peer_trust_snapshot(&client).await;
        assert_eq!(snap.connected, 0);
        assert!(!snap.trusted);
        assert!(cache.live_peers().iter().all(|(h, _)| !crate::seeds::is_retired_seed_host(h)));
        // Guessed REST URLs are still polled by the sync loop (it takes its URLs from the config), but the
        // wallet holds them back from fee queries and submits until one has answered a round.
        assert!(
            wallet
                .unreached_keystone_endpoints()
                .iter()
                .any(|ep| ep.contains("ghost.example.com") || ep.contains("manual.example.com")),
            "discovered hosts should wait in the held-back list: {:?}",
            wallet.unreached_keystone_endpoints()
        );
        assert!(
            wallet
                .keystone_endpoints()
                .iter()
                .all(|ep| !ep.contains("ghost.example.com") && !ep.contains("manual.example.com")),
            "a guessed host must not be in the usable wallet list before it answered: {:?}",
            wallet.keystone_endpoints()
        );
    }
}

#[cfg(test)]
mod status_tests {
    use super::*;

    /// FIL-GENESIS-3: a handler that only holds genesis is not reported as synced.
    #[test]
    fn genesis_only_until_first_summary() {
        assert!(is_genesis_only(&ChainSyncStatus::Synced, 0));
        assert!(!is_genesis_only(&ChainSyncStatus::Synced, 1));
        assert!(!is_genesis_only(&ChainSyncStatus::NotStarted, 0));
        assert_eq!(sync_status_parts(&ChainSyncStatus::Synced, 0).0, "genesis_only");
        assert_eq!(sync_status_parts(&ChainSyncStatus::Synced, 7).0, "synced");
    }
}

#[cfg(test)]
mod invoice_json_tests {
    use super::*;
    use crate::mmr_client::invoice::{InvoiceStore, ASSURANCE_KEYSTONE_TIP};

    /// `GET /invoice/{id}` must carry `assurance`: null while pending, the label once set.
    #[test]
    fn invoice_detail_carries_assurance() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = InvoiceStore::open(dir.path()).unwrap();
        let id = store.create([1u8; 32], 100, 0, "x", 0, 0).unwrap();
        let b64 = crate::mmr_client::invoice::base64url_encode16(&id);

        let pending = invoice_detail_json(&b64, &store.load(&id).unwrap());
        assert!(pending.get("assurance").is_some_and(|v| v.is_null()), "{pending}");

        store.set_assurance(&id, ASSURANCE_KEYSTONE_TIP).unwrap();
        let confirmed = invoice_detail_json(&b64, &store.load(&id).unwrap());
        assert_eq!(confirmed["assurance"], ASSURANCE_KEYSTONE_TIP);
    }

    /// CR-78: the number of blocks in the form counts from the verified beacon tip, so a new invoice stays open.
    #[tokio::test]
    async fn an_invoice_ends_the_given_number_of_blocks_from_now() {
        use network_common::common::proofs::types::{BeaconBlockData, BlockData};
        let dir = tempfile::TempDir::new().unwrap();
        let client = MultiChainClient::new(Box::new(crate::mmr_client::storage::InMemoryStorage::new()));
        let config = FilamentNodeConfig { data_dir: dir.path().to_string_lossy().into_owned(), ..Default::default() };
        let state = FilamentAppState::new(client, FilamentWallet::new("0".repeat(64), None), config);
        let create = |recipient: u8, extra: Value| {
            let mut body = json!({ "recipient_hex": hex::encode([recipient; 32]), "amount_atoms": 5 });
            body.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
            let state = state.clone();
            async move {
                let r = invoice_create(State(state), Json(serde_json::from_value(body).unwrap())).await;
                let code = r.status();
                let body = axum::body::to_bytes(r.into_body(), 1 << 16).await.unwrap();
                (code, serde_json::from_slice::<Value>(&body).unwrap())
            }
        };
        let (code, body) = create(1, json!({ "expiry_blocks": 144 })).await;
        assert_eq!(code, StatusCode::SERVICE_UNAVAILABLE, "no tip yet: {body}");
        assert_eq!(create(2, json!({ "expiry_blocks": 0 })).await.0, StatusCode::OK, "no end needs no tip");

        let tip = BeaconBlockData {
            height: 5_000,
            block_hash: Default::default(),
            prev_mmr_root: Default::default(),
            current_mmr_root: Default::default(),
            version: 1,
            delta: 0,
            difficulty: 1,
            bits: 0x1d10_0000,
            nonce: 0,
            tx_merkle_root: [0u8; 32],
            merged_mining_root: [0u8; 32],
        };
        state.client.write().await.init_beacon_chain(BlockData::Beacon(tip)).await.unwrap();
        let (code, body) = create(3, json!({ "expiry_blocks": 144 })).await;
        assert_eq!(code, StatusCode::OK, "{body}");
        create(4, json!({ "expiry_height": 144 })).await;

        let store = InvoiceStore::open(dir.path()).unwrap();
        state.runtime().prune_expired_invoices().await;
        let seen = |recipient: u8| {
            let inv = store.list(None).unwrap().into_iter().find(|i| i.recipient == [recipient; 32]).unwrap();
            (inv.expiry_height, inv.state == crate::mmr_client::invoice::InvoiceState::Expired)
        };
        assert_eq!(seen(2), (0, false));
        assert_eq!(seen(3), (5_144, false));
        assert_eq!(seen(4), (144, true), "a height that has passed");
    }
}

#[cfg(test)]
mod escrow_route_tests {
    use super::*;

    async fn acct(s: &FilamentAppState, id: Option<&str>) -> Acct {
        let wallet = s.accounts.read().await.wallet(id).unwrap();
        let data_dir = std::path::PathBuf::from(&s.config.read().await.data_dir);
        Acct { wallet, dir: crate::wallet::accounts::account_data_dir(&data_dir, id).unwrap() }
    }
    use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey};
    use network_common::common::proofs::types::{BeaconBlockData, BlockData};

    fn xonly(sk: &SecretKey) -> String {
        hex::encode(Keypair::from_secret_key(&Secp256k1::new(), sk).x_only_public_key().0.serialize())
    }

    /// App state with a beacon chain at height 0, a hot key, and a temp data dir.
    async fn state(dir: &std::path::Path, with_key: bool) -> FilamentAppState {
        let storage = Box::new(crate::mmr_client::storage::InMemoryStorage::new());
        let mut client = MultiChainClient::new(storage);
        let genesis = BlockData::Beacon(BeaconBlockData {
            height: 0,
            block_hash: Default::default(),
            prev_mmr_root: Default::default(),
            current_mmr_root: Default::default(),
            version: 1,
            delta: 0,
            difficulty: 1,
            bits: 0x1d10_0000,
            nonce: 0,
            tx_merkle_root: [0u8; 32],
            merged_mining_root: [0u8; 32],
        });
        client.init_beacon_chain(genesis).await.unwrap();
        let payer = SecretKey::from_slice(&[0x61; 32]).unwrap();
        let mut wallet = FilamentWallet::new(xonly(&payer), None);
        if with_key {
            wallet.set_signing_key(payer);
        }
        let config = FilamentNodeConfig {
            data_dir: dir.to_string_lossy().into_owned(),
            dns_seeds: Vec::new(),
            ..FilamentNodeConfig::default()
        };
        FilamentAppState::new(client, wallet, config)
    }

    async fn body(r: axum::response::Response) -> (StatusCode, Value) {
        let code = r.status();
        let bytes = axum::body::to_bytes(r.into_body(), usize::MAX).await.unwrap();
        (code, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }

    fn open_req(h: u32) -> escrow_api::OpenEscrowRequest {
        escrow_api::OpenEscrowRequest {
            provider_pk_hex: xonly(&SecretKey::from_slice(&[0x62; 32]).unwrap()),
            provider_slot_id: None,
            unlock_height: h,
            shard_id: None,
            provider_label: "Northwind Pay".into(),
            min_lead_blocks: None,
            bypass_sam_policy: false,
        }
    }

    /// A peer that keeps sending changing headers gets one round now and the next one after the pause.
    #[tokio::test]
    async fn changing_pushed_headers_do_not_start_rounds_back_to_back() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let hits = Arc::new(AtomicUsize::new(0));
        let app = {
            let hits = Arc::clone(&hits);
            axum::Router::new().fallback(move || {
                hits.fetch_add(1, Ordering::SeqCst);
                async { StatusCode::SERVICE_UNAVAILABLE }
            })
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let dir = tempfile::tempdir().unwrap();
        let s = state(dir.path(), false).await;
        {
            let mut cfg = s.config.write().await;
            cfg.keystone_rest_endpoints = vec![url];
            cfg.light_client_summary_port = 0;
        }
        let wake = TipWake::new(s.runtime());
        let header = |height: u32| {
            let mut h = vec![0u8; 150];
            h[48..52].copy_from_slice(&height.to_le_bytes());
            h
        };
        wake.on_header(0x00, 0, header(100));
        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
        let first = hits.load(Ordering::SeqCst);
        assert!(first > 0, "the first header starts a round at once");
        for i in 0..40 {
            wake.on_header(0x00, 0, header(101 + i));
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert_eq!(hits.load(Ordering::SeqCst), first, "no further round inside the pause");
        tokio::time::sleep(TIP_WAKE_MIN_PAUSE).await;
        assert_eq!(hits.load(Ordering::SeqCst), 2 * first, "the waiting headers get one round after it");
    }

    #[tokio::test]
    async fn open_fund_pay_backup_and_early_recover() {
        let dir = tempfile::tempdir().unwrap();
        let s = state(dir.path(), true).await;

        // H too close to the verified tip (0 + 144 lead) is refused.
        let (code, _) = body(escrow_open(State(s.clone()), acct(&s, None).await, Json(open_req(100))).await).await;
        assert_eq!(code, StatusCode::BAD_REQUEST);

        // I-17: at H 500 the escrow address of these keys can not be paid; the answer names the next H that works.
        let (code, v) = body(escrow_open(State(s.clone()), acct(&s, None).await, Json(open_req(500))).await).await;
        assert_eq!(code, StatusCode::BAD_REQUEST);
        assert!(v["error"].as_str().unwrap().contains("use 502"), "{v}");

        let (code, v) = body(escrow_open(State(s.clone()), acct(&s, None).await, Json(open_req(502))).await).await;
        assert_eq!(code, StatusCode::OK, "{v}");
        assert_eq!(v["state"], "empty");
        assert_eq!(v["backed_up"], false);
        let id = v["id"].as_str().unwrap().to_string();

        let o = EscrowOutpoint { height: 3, output_idx: 1, value_atoms: 10_000 };
        let (code, _) = body(escrow_outpoint_add(State(s.clone()), acct(&s, None).await, Path(id.clone()), Json(o)).await).await;
        assert_eq!(code, StatusCode::OK);
        let (_, list) = body(escrow_list(State(s.clone()), acct(&s, None).await).await).await;
        assert_eq!(list[0]["state"], "open");
        assert_eq!(list[0]["value_atoms"], 10_000);

        let pay = escrow_api::PayRequest {
            to_hex: "77".repeat(32),
            amount_atoms: 4_000,
            fee_atoms: 200,
            outpoints: None,
            min_blocks_left: None,
        };
        let (code, v) = body(escrow_pay(State(s.clone()), acct(&s, None).await, Path(id.clone()), Json(pay)).await).await;
        assert_eq!(code, StatusCode::OK, "{v}");
        assert_eq!(v["payer_sigs_hex"].as_array().unwrap().len(), 1);
        assert_eq!(v["change_atoms"], 5_800);
        let tx = network_common::transaction::Transaction::deserialize_with_witnesses(
            &hex::decode(v["tx_hex"].as_str().unwrap()).unwrap(),
        )
        .unwrap();
        assert_eq!(tx.inputs.len(), 1);

        // Recovery before H is refused by the wallet.
        let rec = escrow_api::RecoverRequest { to_hex: None, fee_atoms: 100, outpoints: None, broadcast: false };
        let (code, _) = body(escrow_recover(State(s.clone()), acct(&s, None).await, Path(id.clone()), Json(rec)).await).await;
        assert_eq!(code, StatusCode::BAD_REQUEST);

        // Backup export marks it backed up; import into a fresh wallet restores it.
        let (code, backup) = body(escrow_backup_export(State(s.clone()), acct(&s, None).await).await).await;
        assert_eq!(code, StatusCode::OK);
        let (_, list) = body(escrow_list(State(s.clone()), acct(&s, None).await).await).await;
        assert_eq!(list[0]["backed_up"], true);
        let other = tempfile::tempdir().unwrap();
        let s2 = state(other.path(), true).await;
        let (code, v) = body(escrow_backup_import(State(s2.clone()), acct(&s2, None).await, Json(backup)).await).await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(v["added"], 1);

        let (code, _) = body(
            escrow_outpoint_remove(State(s.clone()), acct(&s, None).await, Path((id.clone(), 3, 1))).await,
        )
        .await;
        assert_eq!(code, StatusCode::OK);
        let (code, _) = body(escrow_outpoint_remove(State(s.clone()), acct(&s, None).await, Path(("nope".into(), 3, 1))).await).await;
        assert_eq!(code, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn watch_only_wallet_cannot_open() {
        let dir = tempfile::tempdir().unwrap();
        let s = state(dir.path(), false).await;
        let (code, v) = body(escrow_open(State(s.clone()), acct(&s, None).await, Json(open_req(502))).await).await;
        assert_eq!(code, StatusCode::BAD_REQUEST);
        assert!(v["error"].as_str().unwrap().contains("signing key"));
    }

    /// FIL-ACCOUNTS-1: `?account=` selects the wallet and a separate payment-data folder.
    #[tokio::test]
    async fn payment_routes_follow_the_selected_account() {
        use axum::extract::FromRequestParts;
        let dir = tempfile::tempdir().unwrap();
        let s = state(dir.path(), true).await;
        let bob_addr = xonly(&SecretKey::from_slice(&[0x63; 32]).unwrap());
        let bob = s.accounts.write().await.add_watch("Bob", &bob_addr).await.unwrap();

        let parts = |uri: &str| axum::http::Request::builder().uri(uri).body(()).unwrap().into_parts().0;
        let sel = Acct::from_request_parts(&mut parts(&format!("/escrow?account={}", bob.id)), &s).await.ok().unwrap();
        assert_eq!(sel.dir, dir.path().join("account_data").join(&bob.id));
        assert_eq!(sel.wallet.read().await.address(), bob_addr);
        let main = Acct::from_request_parts(&mut parts("/escrow"), &s).await.ok().unwrap();
        assert_eq!(main.dir, dir.path());
        let unknown = Acct::from_request_parts(&mut parts("/escrow?account=acct-none"), &s).await.err().unwrap();
        assert_eq!(unknown.status(), StatusCode::NOT_FOUND);

        let upsert: crate::mmr_client::merchant_agreements::MerchantAgreementUpsert =
            serde_json::from_value(json!({ "provider_pk_hex": "ab".repeat(32), "accept": true })).unwrap();
        let (code, _) = body(ipp_merchant_agreements_put(State(s.clone()), sel, Json(upsert)).await).await;
        assert_eq!(code, StatusCode::OK);
        let (_, on_main) = body(ipp_merchant_agreements_list(State(s.clone()), main).await).await;
        assert_eq!(on_main, json!([]), "Bob's agreement is not main's");
        let (_, on_bob) = body(ipp_merchant_agreements_list(State(s.clone()), acct(&s, Some(&bob.id)).await).await).await;
        assert_eq!(on_bob.as_array().unwrap().len(), 1);

        // Removing the account keeps its payment data (escrow policies are needed to recover funds).
        s.accounts.write().await.remove(&bob.id).unwrap();
        assert!(dir.path().join("account_data").join(&bob.id).join("merchant_agreements.json").exists());
    }

    /// The key of an account is not deleted while an escrow of it holds funds this Filament never recorded,
    /// nor while that cannot be checked; once the indexer shows the escrow empty, removal goes through.
    #[tokio::test]
    async fn removing_an_account_asks_the_indexer_about_its_escrows_first() {
        let dir = tempfile::tempdir().unwrap();
        let s = state(dir.path(), true).await;
        let acct_id = s.accounts.write().await.create("Payer", "passphrase1").await.unwrap().id;
        let data = dir.path().join("account_data").join(&acct_id);
        let store = EscrowStore::open(&data).unwrap();
        let policy = network_common::common::crypto::escrow::EscrowPolicy {
            sender_pk: [1; 32],
            provider_pk: [2; 32],
            unlock_height: 500,
        };
        store.add(&policy, None, "Provider").unwrap();
        // Older than the one-hour wait, and its funding was never recorded.
        let file = data.join("escrows.json");
        let mut all: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
        all[0]["created_at_ms"] = json!(1u64);
        std::fs::write(&file, serde_json::to_vec(&all).unwrap()).unwrap();

        let funded = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let f = funded.clone();
        let app = Router::new().route("/explorer/utxos", get(move || async move {
            let utxos = if f.load(std::sync::atomic::Ordering::SeqCst) {
                json!([{ "chain": "beacon", "shard_id": null, "height": 20, "output_idx": 1, "value": 700 }])
            } else {
                json!([])
            };
            Json(json!({ "address": "", "utxos": utxos, "truncated": false, "next_cursor": null,
                "as_of": [{ "chain": "beacon", "shard_id": null, "indexed_height": 50, "durable_height": 50 }] }))
        }));
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });

        let key = dir.path().join("accounts").join(&acct_id);
        assert!(key.exists());
        let remove = || {
            let q: HashMap<String, String> = [("confirm".to_string(), "yes".to_string())].into();
            accounts_remove(State(s.clone()), axum::extract::Path(acct_id.clone()), Query(q))
        };
        // The verified beacon tip; 0 is what a Filament has before its first sync.
        let set_tip = |height: u32| {
            let s = s.clone();
            async move {
                let mut client = MultiChainClient::new(Box::new(crate::mmr_client::storage::InMemoryStorage::new()));
                client.init_beacon_chain(BlockData::Beacon(BeaconBlockData {
                    height,
                    block_hash: Default::default(),
                    prev_mmr_root: Default::default(),
                    current_mmr_root: Default::default(),
                    version: 1,
                    delta: 0,
                    difficulty: 1,
                    bits: 0x1d10_0000,
                    nonce: 0,
                    tx_merkle_root: [0u8; 32],
                    merged_mining_root: [0u8; 32],
                })).await.unwrap();
                *s.client.write().await = client;
            }
        };
        for (indexers, tip, why) in [
            (vec![], 50, "could not be checked"),
            (vec!["http://127.0.0.1:1".to_string()], 50, "could not be checked"),
            (vec![url.clone()], 0, "has not verified the chain"),
            (vec![url.clone()], 60, "indexer is behind"),
            (vec![url], 50, "funds still in escrow"),
        ] {
            set_tip(tip).await;
            s.config.write().await.indexer_endpoints = indexers;
            let (code, v) = body(remove().await).await;
            assert_eq!(code, StatusCode::BAD_REQUEST);
            assert!(v["error"].as_str().unwrap().contains(why), "{v}");
            assert!(key.exists(), "the key is kept after a refusal");
        }
        funded.store(false, std::sync::atomic::Ordering::SeqCst);
        let (code, v) = body(remove().await).await;
        assert_eq!(code, StatusCode::OK, "{v}");
        assert!(!key.exists());
    }

    /// Every account is checked; a payment is judged only once a node answers, and announced once.
    #[tokio::test]
    async fn held_payments_are_checked_for_every_account_once_a_node_answers() {
        use crate::wallet::escrow::{EscrowOutpoint, HeldPayment};
        use network_common::common::ipp::{Outpoint, SignedMessage};
        let dir = tempfile::tempdir().unwrap();
        let s = state(dir.path(), true).await;
        let acct_id = s.accounts.write().await.create("Payer", "passphrase1").await.unwrap().id;
        // The chain is at height 0, so a settle-by height of 0 has passed.
        for (base, id, height) in [
            (dir.path().to_path_buf(), "main-late", 5),
            (dir.path().to_path_buf(), "main-settled", 6),
            (dir.path().join("account_data").join(&acct_id), "extra-late", 7),
        ] {
            let store = EscrowStore::open(&base).unwrap();
            let policy = network_common::common::crypto::escrow::EscrowPolicy {
                sender_pk: [1; 32], provider_pk: [2; 32], unlock_height: 500 + height,
            };
            let rec = store.add(&policy, None, "Northwind").unwrap();
            store.add_outpoint(&rec.id, EscrowOutpoint { height, output_idx: 0, value_atoms: 700 }).unwrap();
            store.add_held_payment(&rec.id, HeldPayment {
                payment_request_id: id.into(), txid_hex: String::new(), merchant_hex: String::new(),
                amount_atoms: 1, fee_atoms: 1, outpoints: vec![Outpoint { height, output_idx: 0 }],
                window_end_height: 0, settle_by_height: 0, created_at_ms: 0,
                commitment: Some(SignedMessage { msg_type: String::new(), body: String::new(), signer_pk_hex: String::new(), sig_hex: String::new() }),
                dispute_case_ref: None,
            }).unwrap();
        }
        let bodies = || -> Vec<String> { s.notifs.lock().unwrap().since(0, 50, None).into_iter().filter(|n| n.title.starts_with("Held payment")).map(|n| n.body).collect() };

        s.wallet.write().await.set_keystone_endpoints(vec!["http://127.0.0.1:1".into()]);
        s.runtime().check_held_payments(dir.path(), &s.notifs).await;
        assert!(bodies().is_empty(), "no node answered: {:?}", bodies());

        let app = Router::new().route("/chain/utxo/{h}/{i}", get(|axum::extract::Path((h, _)): axum::extract::Path<(u32, u16)>| async move {
            Json(if h == 6 { json!({ "spent": true }) } else { json!({ "spent": false, "value": 700, "recipient": "" }) })
        }));
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        s.wallet.write().await.set_keystone_endpoints(vec![url]);
        // The task itself: its first round comes at once.
        let task = tokio::spawn(held_payment_task(s.clone()));
        for _ in 0..100 {
            if bodies().len() == 2 { break }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        task.abort();
        s.runtime().check_held_payments(dir.path(), &s.notifs).await;
        let got = bodies();
        assert_eq!(got.len(), 2, "each once: {got:?}");
        assert!(got.iter().any(|b| b.contains("main-late")) && got.iter().any(|b| b.contains("extra-late")), "{got:?}");
    }

    /// Merchant inbox v0 routes: empty inbox, agreements CRUD, and the Accept gate on check.
    #[tokio::test]
    async fn merchant_inbox_and_agreement_routes() {
        let dir = tempfile::tempdir().unwrap();
        let s = state(dir.path(), true).await;
        let provider_pk = xonly(&SecretKey::from_slice(&[0x62; 32]).unwrap());

        let (code, v) = body(ipp_merchant_inbox(State(s.clone()), acct(&s, None).await).await).await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(v, json!([]));
        let (_, v) = body(ipp_merchant_agreements_list(State(s.clone()), acct(&s, None).await).await).await;
        assert_eq!(v, json!([]));

        let check: ipp_api::MerchantCheckRequest = serde_json::from_value(json!({
            "offer": {
                "version": 1, "provider_url": "https://p.example", "shard_id": null,
                "sender_pk_hex": "cd".repeat(32), "provider_pk_hex": provider_pk.clone(), "unlock_height": 900,
                "commitment": { "type": <network_common::ipp::Commitment as network_common::ipp::IppMessage>::TYPE, "body": "{}", "signer_pk_hex": provider_pk.clone(), "sig_hex": "00".repeat(64) },
            },
            "provider_pk_hex": provider_pk.clone(),
        }))
        .unwrap();
        let (code, v) = body(ipp_merchant_check(State(s.clone()), acct(&s, None).await, Json(check.clone())).await).await;
        assert_eq!(code, StatusCode::BAD_REQUEST);
        assert!(v["error"].as_str().unwrap().contains("Accept"), "{v}");

        let put = |label: &str, accept: bool| -> crate::mmr_client::merchant_agreements::MerchantAgreementUpsert {
            serde_json::from_value(json!({ "provider_pk_hex": provider_pk.clone(), "label": label, "accept": accept })).unwrap()
        };
        let (code, row) = body(ipp_merchant_agreements_put(State(s.clone()), acct(&s, None).await, Json(put("P", false))).await).await;
        assert_eq!(code, StatusCode::OK, "{row}");
        let id = row["id"].as_str().unwrap().to_string();
        let (code, _) = body(ipp_merchant_check(State(s.clone()), acct(&s, None).await, Json(check.clone())).await).await;
        assert_eq!(code, StatusCode::BAD_REQUEST, "accept: false is not accepted");

        let (_, row) = body(ipp_merchant_agreements_put(State(s.clone()), acct(&s, None).await, Json(put("P2", true))).await).await;
        assert_eq!(row["id"], id.as_str(), "same key updates in place");
        // Accepted: the check runs and fails at the signature; a failed check stores nothing.
        let (code, v) = body(ipp_merchant_check(State(s.clone()), acct(&s, None).await, Json(check)).await).await;
        assert_eq!(code, StatusCode::OK, "{v}");
        assert_eq!(v["ok"], false);
        let (_, v) = body(ipp_merchant_inbox(State(s.clone()), acct(&s, None).await).await).await;
        assert_eq!(v, json!([]));

        let bad: crate::mmr_client::merchant_agreements::MerchantAgreementUpsert =
            serde_json::from_value(json!({ "provider_pk_hex": "zz" })).unwrap();
        let (code, _) = body(ipp_merchant_agreements_put(State(s.clone()), acct(&s, None).await, Json(bad)).await).await;
        assert_eq!(code, StatusCode::BAD_REQUEST);

        let (code, _) = body(ipp_merchant_agreements_delete(State(s.clone()), acct(&s, None).await, Path(id.clone())).await).await;
        assert_eq!(code, StatusCode::OK);
        let (code, _) = body(ipp_merchant_agreements_delete(State(s.clone()), acct(&s, None).await, Path(id)).await).await;
        assert_eq!(code, StatusCode::NOT_FOUND);
    }

    /// IPP-MSG-1 routes: refusals that happen before any provider round trip.
    #[tokio::test]
    async fn ipp_routes_refuse_before_calling_a_provider() {
        let dir = tempfile::tempdir().unwrap();
        let provider_pk = xonly(&SecretKey::from_slice(&[0x62; 32]).unwrap());

        // No hot key: the merchant delivery confirm cannot be signed.
        let s = state(dir.path(), false).await;
        let req = ipp_api::IppDeliveryRequest {
            provider_url: "http://127.0.0.1:1".into(),
            provider_pk_hex: provider_pk.clone(),
            payment_request_id: "r1".into(),
        };
        let (code, v) = body(ipp_delivery_confirm(State(s.clone()), acct(&s, None).await, Json(req)).await).await;
        assert_eq!(code, StatusCode::BAD_REQUEST);
        assert!(v["error"].as_str().unwrap().contains("signing key"), "{v}");

        // Plain http to a remote host is refused, with a hot key present.
        let s = state(dir.path(), true).await;
        let req = ipp_api::IppDeliveryRequest {
            provider_url: "http://provider.example".into(),
            provider_pk_hex: provider_pk.clone(),
            payment_request_id: "r1".into(),
        };
        let (code, v) = body(ipp_delivery_confirm(State(s.clone()), acct(&s, None).await, Json(req)).await).await;
        assert_eq!(code, StatusCode::BAD_REQUEST);
        assert!(v["error"].as_str().unwrap().contains("https"), "{v}");

        // A payment that never passed a merchant check here is not confirmed blind.
        let req = ipp_api::IppDeliveryRequest {
            provider_url: "http://127.0.0.1:1".into(),
            provider_pk_hex: provider_pk.clone(),
            payment_request_id: "r1".into(),
        };
        let (code, v) = body(ipp_delivery_confirm(State(s.clone()), acct(&s, None).await, Json(req)).await).await;
        assert_eq!(code, StatusCode::BAD_REQUEST);
        assert!(v["error"].as_str().unwrap().contains("merchant check"), "{v}");

        // An escrow with no provider session cannot be reported to a provider.
        let (code, v) = body(escrow_open(State(s.clone()), acct(&s, None).await, Json(open_req(502))).await).await;
        assert_eq!(code, StatusCode::OK, "{v}");
        let id = v["id"].as_str().unwrap().to_string();
        let notice = ipp_api::IppFundingRequest { funding_txid_hex: hex::encode([9u8; 32]) };
        let (code, v) = body(ipp_funding(State(s.clone()), acct(&s, None).await, Path(id), Json(notice)).await).await;
        assert_eq!(code, StatusCode::BAD_REQUEST);
        assert!(v["error"].as_str().unwrap().contains("not opened through a provider"), "{v}");
    }
}

/// F-IDX-1 / FI-5: pending send ↔ indexer history matching.
#[cfg(test)]
mod f_idx1_pending_match_tests {
    use super::*;
    use crate::mmr_client::filament_wallet::{SpentOutpoint, TxHistoryEntry};

    fn send_row(created: u32, idx: u16, shard: u16) -> TxHistoryEntry {
        TxHistoryEntry {
            id: 1,
            txid: String::new(),
            kind: "send".into(),
            value: -1.0,
            from: String::new(),
            to: String::new(),
            height: Some(created + 10),
            confirmations: 3,
            fee: 0.0,
            shard_id: shard,
            beacon: false,
            ts_ms: 0,
            output_created_height: Some(created),
            output_idx: Some(idx),
        }
    }

    fn meta(spent: Vec<(u32, u16)>, shard: u16) -> PendingTxMeta {
        PendingTxMeta {
            txid: "deadbeef".into(),
            shard_id: shard,
            amount_atoms: 1,
            submitted_ms: 0,
            seen_in_mempool: false,
            tx_hex: String::new(),
            spent_outpoints: spent
                .into_iter()
                .map(|(height, output_idx)| SpentOutpoint { height, output_idx })
                .collect(),
            beacon: false,
            owner: None,
        }
    }

    #[test]
    fn matches_spend_by_outpoint_not_txid() {
        let m = meta(vec![(90, 1)], 2);
        let hit = send_row(90, 1, 2);
        let miss_idx = send_row(90, 2, 2);
        let miss_shard = send_row(90, 1, 3);
        let mut receive = send_row(90, 1, 2);
        receive.kind = "receive".into();
        assert!(pending_matches_history(&m, &hit));
        assert!(!pending_matches_history(&m, &miss_idx));
        assert!(!pending_matches_history(&m, &miss_shard));
        assert!(!pending_matches_history(&m, &receive));
    }

    #[test]
    fn falls_back_to_txid_when_no_spent_outpoints() {
        let mut m = meta(vec![], 0);
        m.txid = "abc".into();
        let mut row = send_row(1, 0, 0);
        row.txid = "abc".into();
        row.output_created_height = None;
        row.output_idx = None;
        assert!(pending_matches_history(&m, &row));
        row.txid = "zzz".into();
        assert!(!pending_matches_history(&m, &row));
    }
}

/// FIL-ACCOUNTS-1: several accounts inside one process, over the real route table.
#[cfg(test)]
mod accounts_route_tests {
    use super::*;
    use axum::body::Bytes;
    use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey};
    use network_common::common::proofs::types::{BeaconBlockData, BlockData};
    use serde_json::Value;

    fn xonly(sk: &SecretKey) -> [u8; 32] {
        Keypair::from_secret_key(&Secp256k1::new(), sk).x_only_public_key().0.serialize()
    }

    async fn serve(app: Router) -> String {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        format!("http://{addr}")
    }

    /// Indexer: Bob's address has 0.4 shard coins and 3 beacon coins; everyone else has nothing.
    /// Also answers `POST /tx/status` with a canned `pending` (F-IDX-2 stage proxy tests).
    async fn fake_indexer(bob: String) -> String {
        let app = Router::new()
            .route(
                "/explorer/utxos",
                get(move |Query(q): Query<HashMap<String, String>>| {
                    let bob = bob.clone();
                    async move {
                        let rows = if q.get("address") == Some(&bob) {
                            json!([
                                { "chain": "shard", "shard_id": 0, "height": 10, "output_idx": 1, "value": 40_000_000u64 },
                                { "chain": "beacon", "shard_id": null, "height": 20, "output_idx": 0, "value": 300_000_000u64 }
                            ])
                        } else {
                            json!([])
                        };
                        Json(json!({ "utxos": rows, "truncated": false, "as_of": [
                            { "chain": "beacon", "shard_id": null, "indexed_height": 50 },
                            { "chain": "shard", "shard_id": 0, "indexed_height": 40 }
                        ]}))
                    }
                }),
            )
            .route(
                "/tx/status",
                post(|Query(q): Query<HashMap<String, String>>, body: Bytes| async move {
                    let chain = if q.get("chain").map(|s| s.as_str()) == Some("beacon") {
                        "beacon"
                    } else {
                        "shard_0"
                    };
                    // Echo a stable fake txid derived from the body length so GET-after-POST works.
                    let txid = format!("{:064x}", body.len() as u64);
                    Json(json!({
                        "txid": txid,
                        "chain": chain,
                        "as_of_height": 40,
                        "status": "pending",
                        "fee_per_1000b": 10,
                        "wire_size": body.len(),
                        "newly_admitted": false,
                        "age_secs": 1,
                        "at_risk": false,
                        "risk": []
                    }))
                }),
            );
        serve(app).await
    }

    type Seen = Arc<Mutex<Vec<(Option<u16>, Vec<u8>)>>>;
    async fn fake_keystone(seen: Seen) -> String {
        let s2 = seen.clone();
        let app = Router::new()
            .route("/mempool/submit", post(move |Query(q): Query<HashMap<String, String>>, b: Bytes| {
                let seen = seen.clone();
                async move {
                    seen.lock().unwrap().push((q.get("shard").and_then(|s| s.parse().ok()), b.to_vec()));
                    Json(json!({ "status": "accepted" }))
                }
            }))
            .route("/mempool/submit/beacon", post(move |b: Bytes| {
                let seen = s2.clone();
                async move {
                    seen.lock().unwrap().push((None, b.to_vec()));
                    Json(json!({ "status": "accepted", "chain": "beacon" }))
                }
            }));
        serve(app).await
    }

    async fn app_state(dir: &std::path::Path, ks: String, ix: String) -> FilamentAppState {
        let mut client = MultiChainClient::new(Box::new(crate::mmr_client::storage::InMemoryStorage::new()));
        client
            .init_beacon_chain(BlockData::Beacon(BeaconBlockData {
                height: 0, block_hash: Default::default(), prev_mmr_root: Default::default(),
                current_mmr_root: Default::default(), version: 1, delta: 0, difficulty: 1, bits: 0x1d10_0000,
                nonce: 0, tx_merkle_root: [0u8; 32], merged_mining_root: [0u8; 32],
            }))
            .await
            .unwrap();
        let main_key = SecretKey::from_slice(&[0x61; 32]).unwrap();
        let mut wallet = FilamentWallet::new(hex::encode(xonly(&main_key)), None);
        wallet.set_signing_key(main_key);
        wallet.set_keystone_endpoints(vec![ks]);
        wallet.set_indexer_endpoints(vec![ix]);
        let config = FilamentNodeConfig { data_dir: dir.to_string_lossy().into_owned(), dns_seeds: Vec::new(), ..FilamentNodeConfig::default() };
        FilamentAppState::new(client, wallet, config)
    }

    #[tokio::test]
    async fn a_contact_card_is_imported_and_its_address_can_be_edited() {
        let dir = tempfile::tempdir().unwrap();
        let state = app_state(dir.path(), "http://127.0.0.1:9".into(), "http://127.0.0.1:9".into()).await;
        state.config.write().await.data_dir = dir.path().to_string_lossy().into_owned();
        let base = serve(contact_routes().with_state(state)).await;
        let http = reqwest::Client::new();

        let bad = http.post(format!("{base}/contacts/import")).json(&json!({ "uri": "shisha:?addr=zz" })).send().await.unwrap();
        assert_eq!(bad.status(), 400);
        let uri = format!("shisha:?addr={}&name=Alice%20S&shard=2", "11".repeat(32));
        let c: Value = http.post(format!("{base}/contacts/import")).json(&json!({ "uri": uri })).send().await.unwrap().json().await.unwrap();
        assert_eq!((c["name"].as_str(), c["address_hex"].as_str()), (Some("Alice S"), Some("11".repeat(32).as_str())));

        let one = format!("{base}/contacts/{}", c["id"].as_str().unwrap());
        let bad = http.put(&one).json(&json!({ "address_hex": "22" })).send().await.unwrap();
        assert_eq!(bad.status(), 400);
        assert_eq!(http.put(&one).json(&json!({ "address_hex": "22".repeat(32) })).send().await.unwrap().status(), 200);
        let saved: Value = http.get(&one).send().await.unwrap().json().await.unwrap();
        assert_eq!((saved["name"].as_str(), saved["address_hex"].as_str()), (Some("Alice S"), Some("22".repeat(32).as_str())));
    }

    /// A mistyped issuer key must not switch the provider policy off: both opens refuse and name it.
    #[tokio::test]
    async fn opens_are_refused_while_the_policy_settings_are_invalid() {
        let dir = tempfile::tempdir().unwrap();
        let state = app_state(dir.path(), "http://127.0.0.1:1".into(), "http://127.0.0.1:1".into()).await;
        let base = serve(
            Router::new()
                .route("/escrow/open", post(escrow_open))
                .route("/ipp/open", post(ipp_open))
                .route("/sam/policy", get(sam_policy_status))
                .route("/wallet/sign", post(wallet_sign))
                .with_state(state.clone()),
        )
        .await;
        let http = reqwest::Client::new();
        let provider = hex::encode(xonly(&SecretKey::from_slice(&[0x33; 32]).unwrap()));
        let open = |path: &'static str, bypass: bool| {
            let body = json!({
                "provider_pk_hex": provider, "unlock_height": 100_000, "shard_id": null, "amount_atoms": 1_000,
                "lock_blocks": 5_000, "provider_url": "http://127.0.0.1:1", "bypass_sam_policy": bypass,
            });
            let req = http.post(format!("{base}{path}")).json(&body);
            async move { req.send().await.unwrap().text().await.unwrap() }
        };
        let refusal = "policy settings are invalid";
        for path in ["/escrow/open", "/ipp/open"] {
            state.config.write().await.sam_policy_issuer_pks = vec!["abcd".into()];
            let r = open(path, false).await;
            assert!(r.contains(refusal), "{path}: {r}");
            let r = open(path, true).await;
            assert!(!r.contains(refusal), "{path} with bypass: {r}");
            state.config.write().await.sam_policy_issuer_pks = vec![];
            let r = open(path, false).await;
            assert!(!r.contains(refusal), "{path} without a policy: {r}");
        }
        // A payment with a short address is refused too; without one the policy is not asked.
        for (path, slot, refused) in [("/wallet/sign", json!(7), true), ("/wallet/sign", json!(null), false)] {
            state.config.write().await.sam_policy_issuer_pks = vec!["abcd".into()];
            let body = json!({
                "to": "77".repeat(32), "amount_atoms": 1_000, "fee_atoms": 10, "short_slot_id": slot,
                "secret_key_hex": "33".repeat(32),
            });
            let r = http.post(format!("{base}{path}")).json(&body).send().await.unwrap().text().await.unwrap();
            assert_eq!(r.contains("cannot be checked"), refused, "{path} {slot}: {r}");
        }
        state.config.write().await.sam_policy_issuer_pks = vec!["abcd".into()];
        let st: Value = http.get(format!("{base}/sam/policy")).send().await.unwrap().json().await.unwrap();
        assert_eq!(st["state"], "misconfigured", "{st}");
    }

    #[tokio::test]
    async fn several_accounts_over_http() {
        let bob_key = SecretKey::from_slice(&[0x22; 32]).unwrap();
        let bob_addr = hex::encode(xonly(&bob_key));
        let seen: Seen = Arc::default();
        let (ks, ix) = (fake_keystone(seen.clone()).await, fake_indexer(bob_addr.clone()).await);
        let dir = tempfile::tempdir().unwrap();
        let state = app_state(dir.path(), ks, ix).await;
        let base = serve(wallet_account_routes().with_state(state.clone())).await;
        let http = reqwest::Client::new();
        let post_json = |path: String, body: Value| {
            let http = http.clone();
            let base = base.clone();
            async move {
                let r = http.post(format!("{base}{path}")).json(&body).send().await.unwrap();
                (r.status().as_u16(), r.json::<Value>().await.unwrap_or(Value::Null))
            }
        };
        let get_json = |path: String| {
            let http = http.clone();
            let base = base.clone();
            async move {
                let r = http.get(format!("{base}{path}")).send().await.unwrap();
                (r.status().as_u16(), r.json::<Value>().await.unwrap_or(Value::Null))
            }
        };

        // Create one account, import Bob's known key, watch a third address.
        let (c, alice) = post_json("/accounts".into(), json!({ "label": "Alice", "password": "alice-password" })).await;
        assert_eq!(c, 200, "{alice}");
        let alice_id = alice["id"].as_str().unwrap().to_string();
        let (c, bob) = post_json("/accounts/import".into(), json!({ "label": "Bob", "private_key_hex": "22".repeat(32), "password": "bob-password" })).await;
        assert_eq!(c, 200, "{bob}");
        assert_eq!(bob["address"], bob_addr);
        let bob_id = bob["id"].as_str().unwrap().to_string();
        let (c, _) = post_json("/accounts/watch".into(), json!({ "label": "Cold", "address": "ab".repeat(32) })).await;
        assert_eq!(c, 200);

        let (_, list) = get_json("/accounts".into()).await;
        let labels: Vec<&str> = list["accounts"].as_array().unwrap().iter().map(|a| a["label"].as_str().unwrap()).collect();
        assert_eq!(labels, vec!["Main", "Alice", "Bob", "Cold"]);
        assert!(!list.to_string().contains(&"22".repeat(32)), "no secret in a response");

        // One refresh fills every account from the indexer.
        state.runtime().refresh_wallet_from_keystone().await.ok();
        let (_, main_bal) = get_json("/wallet/balance".into()).await;
        let (_, bob_bal) = get_json(format!("/wallet/balance?account={bob_id}")).await;
        let (_, alice_bal) = get_json(format!("/wallet/balance?account={alice_id}")).await;
        assert_eq!(main_bal["confirmed"], 0.0);
        assert_eq!(alice_bal["confirmed"], 0.0);
        assert!((bob_bal["confirmed"].as_f64().unwrap() - 0.4).abs() < 1e-12, "{bob_bal}");
        assert!((bob_bal["beacon_confirmed"].as_f64().unwrap() - 3.0).abs() < 1e-12, "{bob_bal}");
        let (_, bob_addr_json) = get_json(format!("/wallet/address?account={bob_id}")).await;
        assert_eq!(bob_addr_json["address"], bob_addr);
        let (c, _) = get_json("/wallet/balance?account=acct-nope".into()).await;
        assert_eq!(c, 404);

        // Bob sends beacon coins: his output, his key, the beacon chain.
        let to = "77".repeat(32);
        let send = json!({ "to": to, "amount_atoms": 100_000_000u64, "fee_atoms": 10_000u64, "beacon": true });
        let (c, r) = post_json(format!("/wallet/send?account={bob_id}"), send.clone()).await;
        assert_eq!(c, 200, "{r}");
        let (route, bytes) = seen.lock().unwrap()[0].clone();
        assert_eq!(route, None);
        let tx = network_common::transaction::Transaction::deserialize_with_witnesses(&bytes).unwrap();
        assert_eq!(r["txid"], hex::encode(tx.txid(0).0));
        assert_eq!(r["tx_hex"], hex::encode(&bytes), "F-IDX-2: send returns the signed record");
        assert_eq!(r["beacon"], true);
        assert_eq!(tx.inputs.iter().map(|i| (i.prev_height, i.prev_output_idx)).collect::<Vec<_>>(), vec![(20, 0)]);
        // F-IDX-1: send response names the spent outpoints for FI-5 matching.
        assert_eq!(
            r["spent_outpoints"],
            json!([{ "height": 20, "output_idx": 0 }]),
            "{r}"
        );
        {
            use network_common::crypto::tx_sighash::{prevouts_hash, sighash_v2, verify_schnorr_witness};
            let ph = prevouts_hash(&[(300_000_000, xonly(&bob_key))]);
            verify_schnorr_witness(&tx.witnesses[0], &xonly(&bob_key), &sighash_v2(&tx.txid(0).0, &ph, 0), 0)
                .expect("signed by Bob's key for the beacon chain");
        }
        // The same request for Alice (no funds) and for main (a different key, no funds) fails on funds, not on keys.
        let (c, r) = post_json(format!("/wallet/send?account={alice_id}"), send.clone()).await;
        assert_eq!(c, 400, "{r}");
        assert!(r["error"].as_str().unwrap().contains("Insufficient"), "{r}");

        // Lock Bob: he can no longer spend, and a wrong password does not unlock.
        assert_eq!(post_json(format!("/accounts/{bob_id}/lock"), json!({})).await.0, 200);
        let (c, r) = post_json(format!("/wallet/send?account={bob_id}"), send.clone()).await;
        assert_eq!(c, 400);
        assert!(r["error"].as_str().unwrap().contains("no signing key"), "{r}");
        let (c, r) = post_json(format!("/accounts/{bob_id}/unlock"), json!({ "password": "not the password" })).await;
        assert_eq!((c, r["error"].as_str().unwrap()), (400, "wrong password"));
        assert_eq!(post_json(format!("/accounts/{bob_id}/unlock"), json!({ "password": "bob-password" })).await.0, 200);
        // Unlocked again, but his only beacon coin is in the payment above, which no block shows yet.
        let (c, r) = post_json(format!("/wallet/send?account={bob_id}"), send).await;
        assert_eq!(c, 400, "{r}");
        assert!(r["error"].as_str().unwrap().contains("not confirmed yet"), "{r}");
        assert_eq!(seen.lock().unwrap().len(), 1, "nothing more was sent");

        // Backup needs the password; removal needs ?confirm=yes and deletes the key file.
        let (c, r) = post_json(format!("/accounts/{alice_id}/backup"), json!({ "password": "alice-password" })).await;
        assert_eq!(c, 200);
        assert!(r["backup"].as_str().unwrap().contains(alice["address"].as_str().unwrap()));
        assert_eq!(http.delete(format!("{base}/accounts/{alice_id}")).send().await.unwrap().status().as_u16(), 400);
        assert_eq!(http.delete(format!("{base}/accounts/{alice_id}?confirm=yes")).send().await.unwrap().status().as_u16(), 200);
        assert!(!dir.path().join("accounts").join(&alice_id).exists());
        assert_eq!(http.delete(format!("{base}/accounts/main?confirm=yes")).send().await.unwrap().status().as_u16(), 400);
    }

    /// A watch-only account sends when the request brings its key; the key of another account is refused, and
    /// nothing is kept: the next send needs the key again.
    #[tokio::test]
    async fn a_watch_only_account_sends_with_the_key_from_the_request() {
        let bob_key = SecretKey::from_slice(&[0x22; 32]).unwrap();
        let bob = hex::encode(xonly(&bob_key));
        let seen: Seen = Arc::default();
        let (ks, ix) = (fake_keystone(seen.clone()).await, fake_indexer(bob.clone()).await);
        let dir = tempfile::tempdir().unwrap();
        let state = app_state(dir.path(), ks, ix).await;
        let base = serve(wallet_account_routes().with_state(state.clone())).await;
        let http = reqwest::Client::new();
        let post_json = |path: String, body: Value| {
            let req = http.post(format!("{base}{path}")).json(&body);
            async move {
                let r = req.send().await.unwrap();
                (r.status().as_u16(), r.json::<Value>().await.unwrap_or(Value::Null))
            }
        };
        let (c, watch) = post_json("/accounts/watch".into(), json!({ "label": "Bob", "address": bob })).await;
        assert_eq!(c, 200, "{watch}");
        let id = watch["id"].as_str().unwrap().to_string();
        state.runtime().refresh_wallet_from_keystone().await.ok();

        let mut send = json!({ "to": "77".repeat(32), "amount_atoms": 100_000_000u64, "fee_atoms": 10_000u64, "beacon": true });
        let url = format!("/wallet/send?account={id}");
        let (c, r) = post_json(url.clone(), send.clone()).await;
        assert_eq!(c, 400);
        assert!(r["error"].as_str().unwrap().contains("no signing key"), "{r}");
        for (key, why) in [("33".repeat(32), "another address"), ("zz".into(), "64 hex"), ("00".repeat(32), "not a valid")] {
            send["secret_key_hex"] = json!(key);
            let (c, r) = post_json(url.clone(), send.clone()).await;
            assert_eq!(c, 400, "{r}");
            let e = r["error"].as_str().unwrap();
            assert!(e.contains(why) && !e.contains(&key), "{r}");
        }
        assert!(seen.lock().unwrap().is_empty(), "nothing was sent so far");

        send["secret_key_hex"] = json!("22".repeat(32));
        let (c, r) = post_json(url, send).await;
        assert_eq!(c, 200, "{r}");
        assert!(!r.to_string().contains(&"22".repeat(32)), "no secret in a response");
        let (_, bytes) = seen.lock().unwrap()[0].clone();
        let tx = network_common::transaction::Transaction::deserialize_with_witnesses(&bytes).unwrap();
        use network_common::crypto::tx_sighash::{prevouts_hash, sighash_v2, verify_schnorr_witness};
        let ph = prevouts_hash(&[(300_000_000, xonly(&bob_key))]);
        verify_schnorr_witness(&tx.witnesses[0], &xonly(&bob_key), &sighash_v2(&tx.txid(0).0, &ph, 0), 0).expect("Bob's key");
        let w = state.accounts.read().await.wallet(Some(&id)).unwrap();
        assert!(!w.read().await.has_signing_key(), "the key is not kept");
    }

    /// A shard is followed while any account holds a coin there, so the coin can be sent; beacon coins follow no shard.
    #[tokio::test]
    async fn a_shard_where_an_account_holds_coins_is_followed() {
        let bob = hex::encode(xonly(&SecretKey::from_slice(&[0x22; 32]).unwrap()));
        let (ks, ix) = (fake_keystone(Arc::default()).await, fake_indexer(bob.clone()).await);
        let dir = tempfile::tempdir().unwrap();
        let state = app_state(dir.path(), ks, ix).await;
        state.config.write().await.thin_shards = vec![5];
        assert_eq!(state.runtime().thin_shard_targets().await, vec![5]);
        state.accounts.write().await.add_watch("Bob", &bob).await.unwrap();
        state.runtime().refresh_wallet_from_keystone().await.ok();
        assert_eq!(state.runtime().thin_shard_targets().await, vec![0, 5]);
    }

    /// A wallet service whose main account holds a signing key and spendable beacon coins.
    async fn funded_main_wallet() -> (FilamentAppState, Seen, String, tempfile::TempDir) {
        let main_key = SecretKey::from_slice(&[0x61; 32]).unwrap();
        let seen: Seen = Arc::default();
        let (ks, ix) = (fake_keystone(seen.clone()).await, fake_indexer(hex::encode(xonly(&main_key))).await);
        let dir = tempfile::tempdir().unwrap();
        let state = app_state(dir.path(), ks, ix).await;
        state.runtime().refresh_wallet_from_keystone().await.ok();
        let to = "77".repeat(32);
        (state, seen, to, dir)
    }

    /// The desktop app keeps its alerts in an [`AlertCenter`]: a send is announced in a block, then confirmed.
    #[tokio::test]
    async fn desktop_alerts_follow_a_send_to_its_confirmation() {
        let (state, _seen, _to, _dir) = funded_main_wallet().await;
        let rt = state.runtime();
        let center = AlertCenter::default();
        let txid = "9f3c11aa".repeat(8);
        center.watch_outbound(txid.clone(), 0, 5, String::new(), Vec::new(), false);
        let mut row = crate::mmr_client::filament_wallet::TxHistoryEntry {
            id: 1, txid, kind: "send".into(), value: -0.1, from: String::new(), to: String::new(), height: Some(10),
            confirmations: 0, fee: 0.0, shard_id: 0, beacon: false, ts_ms: 0, output_created_height: None, output_idx: None,
        };
        let mut watch = PendingWatch::default();
        for confirmations in [1, 1, 2, 6, 7] {
            row.confirmations = confirmations;
            state.wallet.write().await.set_history(vec![row.clone()]);
            rt.watch_pending_txs(&center.pending_txids, &center.notifs, &mut watch, |_| {}).await;
        }
        let page = center.notifs.lock().unwrap().page(0, 50, None);
        let titles: Vec<_> = page.items.iter().map(|n| n.title.as_str()).collect();
        assert_eq!(titles, ["Transaction confirmed", "Payment is in a block"]);
        assert_eq!(page.items[1].body, "txid 9f3c11aa… is in a block (1 of 6 confirmations)");
        assert!(center.pending_txids.lock().unwrap().is_empty(), "no longer watched");
    }

    /// F9, January 1, 2027, live: the 100 highest rows of a mining wallet were all rewards, so its payment in a slower
    /// shard was never announced. The indexer is asked about the payment itself, once per refresh.
    #[tokio::test]
    async fn a_payment_the_history_does_not_show_is_still_followed() {
        let (state, _seen, _to, _dir) = funded_main_wallet().await;
        let answer = Arc::new(Mutex::new(json!({ "status": "pending" })));
        let asked = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let (a, n) = (answer.clone(), asked.clone());
        let ix = serve(Router::new().route("/tx/status", post(move || {
            n.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let v = a.lock().unwrap().clone();
            async move { Json(v) }
        }))).await;
        {
            let mut w = state.wallet.write().await;
            w.set_indexer_endpoints(vec![ix]);
            w.set_history(vec![crate::mmr_client::filament_wallet::TxHistoryEntry {
                id: 1, txid: String::new(), kind: "receive".into(), value: 1.0, from: String::new(), to: String::new(), height: Some(1500),
                confirmations: 9, fee: 0.0, shard_id: 3, beacon: false, ts_ms: 0, output_created_height: Some(1500), output_idx: Some(0),
            }]);
        }
        let rt = state.runtime();
        let center = AlertCenter::default();
        center.watch_outbound("9f3c11aa".repeat(8), 57, 5, "0101".into(), Vec::new(), false);
        let mut watch = PendingWatch::default();
        let titles = || center.notifs.lock().unwrap().page(0, 50, None).items.into_iter().rev().map(|n| n.title).collect::<Vec<_>>();
        let steps = [
            (json!({ "status": "pending" }), 12, vec![]),
            (json!({ "status": "included", "height": 1203, "confirmations": 2 }), 6, vec!["Payment is in a block"]),
            // No answer says nothing, however long it lasts.
            (json!({ "error": "busy" }), 30, vec!["Payment is in a block"]),
            (json!({ "status": "included", "height": 1203, "confirmations": 6 }), 6, vec!["Payment is in a block", "Transaction confirmed"]),
        ];
        for (says, ticks, expected) in steps {
            *answer.lock().unwrap() = says;
            for _ in 0..ticks {
                rt.watch_pending_txs(&center.pending_txids, &center.notifs, &mut watch, |_| {}).await;
            }
            assert_eq!(titles(), expected);
        }
        assert!(center.pending_txids.lock().unwrap().is_empty());
        assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 9, "54 ticks, one question per six");
    }

    /// A refused payment is announced with its reason and the account it was sent from; the key is never in it.
    #[tokio::test]
    async fn a_failed_send_raises_an_alert_for_its_account() {
        let (state, seen, to, _dir) = funded_main_wallet().await;
        let main = state.wallet.read().await.address().to_string();
        let base = serve(wallet_account_routes().with_state(state.clone())).await;
        let http = reqwest::Client::new();
        let send = |body: Value| http.post(format!("{base}/wallet/send")).json(&body).send();
        let too_much = json!({ "to": to, "amount_atoms": 900_000_000_000u64, "fee_atoms": 10_000u64, "beacon": true });
        assert_eq!(send(too_much).await.unwrap().status().as_u16(), 400);
        let key = "33".repeat(32);
        let wrong_key = json!({ "to": to, "amount_atoms": 5, "fee_atoms": 1, "beacon": true, "secret_key_hex": key });
        assert_eq!(send(wrong_key).await.unwrap().status().as_u16(), 400);
        assert!(seen.lock().unwrap().is_empty());

        let mut items = state.notifs.lock().unwrap().page(0, 50, None).items;
        items.retain(|n| n.category == "wallet"); // the service also announces its own start
        assert_eq!(items.len(), 2, "{items:?}");
        for n in &items {
            assert_eq!((n.severity.as_str(), n.title.as_str(), n.account.as_deref()), ("WARN", "Payment not sent", Some(main.as_str())));
            assert!(!n.body.contains(&key));
        }
        assert!(items[0].body.starts_with("5 atoms to 77777777…: ") && items[0].body.contains("another address"), "{:?}", items[0]);

        let ok = json!({ "to": to, "amount_atoms": 100_000_000u64, "fee_atoms": 10_000u64, "beacon": true });
        assert_eq!(send(ok).await.unwrap().status().as_u16(), 200);
        let newest = state.notifs.lock().unwrap().page(0, 1, None).items.remove(0);
        assert_eq!((newest.title.as_str(), newest.account.as_deref()), ("Transaction submitted", Some(main.as_str())));
    }

    /// Paying an address that is neither a contact nor an own account is announced; paying a contact is not.
    #[tokio::test]
    async fn a_payment_to_an_unknown_address_raises_an_alert() {
        let strangers = |s: &FilamentAppState| {
            let items = s.notifs.lock().unwrap().page(0, 50, None).items;
            items.into_iter().filter(|n| n.title == "Payment to an address not in your contacts").collect::<Vec<_>>()
        };
        for saved in [false, true] {
            let (state, _seen, to, dir) = funded_main_wallet().await;
            state.config.write().await.data_dir = dir.path().to_string_lossy().into_owned();
            if saved {
                ContactStore::open(dir.path()).unwrap().add("Bob".into(), to.to_uppercase(), 0, String::new()).unwrap();
            }
            let base = serve(wallet_account_routes().with_state(state.clone())).await;
            let body = json!({ "to": to, "amount_atoms": 100_000_000u64, "fee_atoms": 10_000u64, "beacon": true });
            assert_eq!(reqwest::Client::new().post(format!("{base}/wallet/send")).json(&body).send().await.unwrap().status().as_u16(), 200);
            let raised = strangers(&state);
            assert_eq!(raised.len(), usize::from(!saved), "{raised:?}");
            if let Some(n) = raised.first() {
                let main = state.wallet.read().await.address().to_string();
                assert_eq!((n.body.as_str(), n.account.as_deref()), ("100000000 atoms to 77777777…", Some(main.as_str())));
            }
            assert!(known_payee(&state, &state.wallet.read().await.address().to_string()).await, "an own account");
        }
    }

    /// A payment that no block took before its expiry height is announced once and no longer watched.
    #[test]
    fn a_payment_expires_only_past_the_margin_and_never_while_it_is_in_a_block() {
        use crate::mmr_client::coin_holds::EXPIRY_MARGIN;
        assert!(!payment_expired(100, Some(100 + EXPIRY_MARGIN), false));
        assert!(payment_expired(100, Some(101 + EXPIRY_MARGIN), false));
        assert!(!payment_expired(100, Some(101 + EXPIRY_MARGIN), true), "in a block");
        assert!(!payment_expired(0, Some(5000), false), "no expiry");
        assert!(!payment_expired(100, None, false), "no verified tip");
    }

    /// What a browser does for a JSON request from a page at `origin`.
    async fn from_page(base: &str, origin: &str, method: reqwest::Method, path: &str, body: Option<&Value>) -> (u16, Option<String>) {
        let http = reqwest::Client::new();
        let mut req = http.request(method, format!("{base}{path}")).header("origin", origin);
        if let Some(b) = body {
            req = req.json(b);
        }
        let r = req.send().await.unwrap();
        let allow = r.headers().get("access-control-allow-origin").map(|v| v.to_str().unwrap().to_string());
        (r.status().as_u16(), allow)
    }

    async fn preflight(base: &str, origin: &str, method: &str, path: &str) -> (u16, Option<String>) {
        let r = reqwest::Client::new()
            .request(reqwest::Method::OPTIONS, format!("{base}{path}"))
            .header("origin", origin)
            .header("access-control-request-method", method)
            .header("access-control-request-headers", "content-type")
            .send().await.unwrap();
        let allow = r.headers().get("access-control-allow-origin").map(|v| v.to_str().unwrap().to_string());
        (r.status().as_u16(), allow)
    }

    #[tokio::test]
    async fn websites_cannot_use_the_wallet() {
        let (state, seen, to, _dir) = funded_main_wallet().await;
        let policy = local_access::LocalAccessPolicy::default();
        let base = serve(local_access::protect(wallet_account_routes().with_state(state), policy)).await;
        let send = json!({ "to": to, "amount_atoms": 100_000_000u64, "fee_atoms": 10_000u64, "beacon": true });
        let nonce = json!({ "nonce": "11".repeat(32) });
        let get = reqwest::Method::GET;
        let post = reqwest::Method::POST;

        for origin in ["https://evil.example", "null", "http://localhost.evil.example", "chrome-extension://abc"] {
            assert_eq!(preflight(&base, origin, "POST", "/wallet/send").await, (403, None), "{origin}");
            assert_eq!(from_page(&base, origin, post.clone(), "/wallet/send", Some(&send)).await, (403, None), "{origin}");
            assert_eq!(from_page(&base, origin, post.clone(), "/wallet/sign-message", Some(&nonce)).await, (403, None), "{origin}");
            assert_eq!(from_page(&base, origin, get.clone(), "/wallet/balance", None).await, (403, None), "{origin}");
            assert_eq!(from_page(&base, origin, get.clone(), "/accounts", None).await, (403, None), "{origin}");
            // A "simple" POST needs no preflight; it must be refused before the route runs.
            assert_eq!(from_page(&base, origin, post.clone(), "/accounts/main/lock", None).await, (403, None), "{origin}");
        }

        // DNS rebinding: the page's own domain points at loopback, so no Origin accompanies a GET.
        let rebound = reqwest::Client::new()
            .get(format!("{base}/wallet/balance"))
            .header("host", "evil.example:7380")
            .send().await.unwrap();
        assert_eq!(rebound.status().as_u16(), 403);

        // The portal may sign in, and nothing else.
        let portal = local_access::DEFAULT_PORTAL_ORIGIN;
        let allowed = Some(portal.to_string());
        assert_eq!(preflight(&base, portal, "GET", "/wallet/address").await, (200, allowed.clone()));
        assert_eq!(from_page(&base, portal, get.clone(), "/wallet/address", None).await, (200, allowed.clone()));
        assert_eq!(preflight(&base, portal, "POST", "/wallet/sign-message").await, (200, allowed.clone()));
        assert_eq!(from_page(&base, portal, post.clone(), "/wallet/sign-message", Some(&nonce)).await, (200, allowed));
        assert_eq!(preflight(&base, portal, "POST", "/wallet/send").await, (403, None));
        assert_eq!(from_page(&base, portal, post.clone(), "/wallet/send", Some(&send)).await, (403, None));
        assert_eq!(from_page(&base, portal, get.clone(), "/wallet/balance", None).await, (403, None));
        assert!(seen.lock().unwrap().is_empty(), "no refused request may reach a Keystone");

        // The wallet UI served from this machine, and programs without an Origin, still work.
        let ui = "http://localhost:5176";
        assert_eq!(preflight(&base, ui, "POST", "/wallet/send").await, (200, Some(ui.to_string())));
        assert_eq!(from_page(&base, ui, post.clone(), "/wallet/send", Some(&send)).await, (200, Some(ui.to_string())));
        assert_eq!(seen.lock().unwrap().len(), 1);
        let cli = reqwest::Client::new().get(format!("{base}/wallet/balance")).send().await.unwrap();
        assert_eq!(cli.status().as_u16(), 200);
    }

    /// R-9: a wallet started without a key signs the portal in with an added account.
    /// The portal still cannot read the account list, and the wallet page still sees Main.
    #[tokio::test]
    async fn the_portal_signs_in_with_an_added_account() {
        let dir = tempfile::tempdir().unwrap();
        let config = FilamentNodeConfig { data_dir: dir.path().to_string_lossy().into_owned(), dns_seeds: Vec::new(), ..FilamentNodeConfig::default() };
        let client = MultiChainClient::new(Box::new(crate::mmr_client::storage::InMemoryStorage::new()));
        let state = FilamentAppState::new(client, FilamentWallet::new("0".repeat(64), None), config);
        let base = serve(local_access::protect(wallet_account_routes().with_state(state), local_access::LocalAccessPolicy::default())).await;
        let http = reqwest::Client::new();
        let portal = local_access::DEFAULT_PORTAL_ORIGIN;
        let zeros = "0".repeat(64);

        let created: Value = http.post(format!("{base}/accounts")).json(&json!({ "label": "Mine", "password": "passphrase" })).send().await.unwrap().json().await.unwrap();
        let added = created["address"].as_str().unwrap().to_string();
        let id = created["id"].as_str().unwrap().to_string();
        assert_ne!(added, zeros);

        let page = |origin: &'static str, path: String| {
            let http = http.clone();
            let base = base.clone();
            async move { http.get(format!("{base}{path}")).header("origin", origin).send().await.unwrap() }
        };
        let signed = |origin: &'static str| {
            let http = http.clone();
            let base = base.clone();
            async move {
                http.post(format!("{base}/wallet/sign-message")).header("origin", origin)
                    .json(&json!({ "nonce": "11".repeat(32) })).send().await.unwrap()
            }
        };

        let addr: Value = page(portal, "/wallet/address".into()).await.json().await.unwrap();
        assert_eq!(addr["address"].as_str(), Some(added.as_str()));
        let sig = signed(portal).await;
        assert_eq!(sig.status().as_u16(), 200);
        let sig: Value = sig.json().await.unwrap();
        assert_eq!(sig["address"].as_str(), Some(added.as_str()));
        assert_eq!(page(portal, "/accounts".into()).await.status().as_u16(), 403);

        let ui: Value = page("http://127.0.0.1:7380", "/wallet/address".into()).await.json().await.unwrap();
        assert_eq!(ui["address"].as_str(), Some(zeros.as_str()));
        let cli: Value = http.get(format!("{base}/wallet/address")).send().await.unwrap().json().await.unwrap();
        assert_eq!(cli["address"].as_str(), Some(zeros.as_str()));

        assert_eq!(http.post(format!("{base}/accounts/{id}/lock")).send().await.unwrap().status().as_u16(), 200);
        let locked = page(portal, "/wallet/address".into()).await;
        assert_eq!(locked.status().as_u16(), 400);
        let locked: Value = locked.json().await.unwrap();
        assert_eq!(locked["error"].as_str(), Some("WALLET_LOCKED"));
        let locked_sign = signed(portal).await;
        assert_eq!(locked_sign.status().as_u16(), 400);
        let locked_sign: Value = locked_sign.json().await.unwrap();
        assert_eq!(locked_sign["error"].as_str(), Some("WALLET_LOCKED"));

        assert_eq!(http.post(format!("{base}/accounts/{id}/unlock")).json(&json!({ "password": "passphrase" })).send().await.unwrap().status().as_u16(), 200);
        let again: Value = page(portal, "/wallet/address".into()).await.json().await.unwrap();
        assert_eq!(again["address"].as_str(), Some(added.as_str()));
        let named: Value = page(portal, "/wallet/address?account=main".into()).await.json().await.unwrap();
        assert_eq!(named["address"].as_str(), Some(zeros.as_str()));
    }

    /// F-IDX-2: after send, Filament keeps the signed record and proxies stage from the indexer.
    #[tokio::test]
    async fn send_keeps_signed_record_and_stage_is_advisory_from_indexer() {
        let bob_key = SecretKey::from_slice(&[0x22; 32]).unwrap();
        let bob_addr = hex::encode(xonly(&bob_key));
        let seen: Seen = Arc::default();
        let (ks, ix) = (fake_keystone(seen.clone()).await, fake_indexer(bob_addr.clone()).await);
        let dir = tempfile::tempdir().unwrap();
        let state = app_state(dir.path(), ks, ix).await;
        let base = serve(wallet_account_routes().with_state(state.clone())).await;
        let http = reqwest::Client::new();

        let bob_resp = http
            .post(format!("{base}/accounts/import"))
            .json(&json!({ "label": "Bob", "private_key_hex": "22".repeat(32), "password": "bob-password" }))
            .send().await.unwrap();
        assert_eq!(bob_resp.status().as_u16(), 200);
        let bob: Value = bob_resp.json().await.unwrap();
        let bob_id = bob["id"].as_str().unwrap();
        state.runtime().refresh_wallet_from_keystone().await.ok();

        let send = json!({ "to": "77".repeat(32), "amount_atoms": 100_000_000u64, "fee_atoms": 10_000u64, "beacon": true });
        let r = http
            .post(format!("{base}/wallet/send?account={bob_id}"))
            .json(&send)
            .send().await.unwrap();
        assert_eq!(r.status().as_u16(), 200);
        let body: Value = r.json().await.unwrap();
        let txid = body["txid"].as_str().unwrap().to_string();
        let tx_hex = body["tx_hex"].as_str().unwrap().to_string();
        assert!(!tx_hex.is_empty());

        let stage = http
            .get(format!("{base}/wallet/tx/{txid}/stage"))
            .send().await.unwrap();
        assert_eq!(stage.status().as_u16(), 200, "stage GET after send");
        let stage_body: Value = stage.json().await.unwrap();
        assert_eq!(stage_body["status"], "pending");
        assert_eq!(stage_body["advisory"], true);
        assert_eq!(stage_body["source"], "indexer");
        assert_eq!(stage_body["chain"], "beacon");

        let post = http
            .post(format!("{base}/wallet/tx/stage"))
            .json(&json!({ "tx_hex": tx_hex, "beacon": true }))
            .send().await.unwrap();
        assert_eq!(post.status().as_u16(), 200);
        let post_body: Value = post.json().await.unwrap();
        assert_eq!(post_body["status"], "pending");
        assert_eq!(post_body["advisory"], true);
    }
}

#[cfg(test)]
mod w8_pending_event_tests {
    use super::*;

    #[test]
    fn zero_depth_means_the_library_default() {
        assert_eq!(effective_confirmation_depth(0), crate::mmr_client::watch_notify::MIN_CONFIRMATION_DEPTH);
        assert_eq!(effective_confirmation_depth(1), 1);
        assert_eq!(effective_confirmation_depth(12), 12);
    }

    #[test]
    fn one_confirmation_is_not_confirmed_at_depth_six() {
        assert_eq!(pending_tx_event(1, Some(100), 6), PendingTxEvent::InBlock);
        assert_eq!(pending_tx_event(5, Some(100), 6), PendingTxEvent::InBlock);
        assert_eq!(pending_tx_event(6, Some(100), 6), PendingTxEvent::Confirmed);
        assert_eq!(pending_tx_event(9, Some(100), 6), PendingTxEvent::Confirmed);
    }

    #[test]
    fn a_smoke_soak_depth_of_one_confirms_at_one() {
        assert_eq!(pending_tx_event(0, Some(100), 1), PendingTxEvent::InBlock);
        assert_eq!(pending_tx_event(1, Some(100), 1), PendingTxEvent::Confirmed);
    }

    #[test]
    fn no_block_yet_is_the_mempool_stage_and_a_height_alone_is_in_block() {
        assert_eq!(pending_tx_event(0, None, 6), PendingTxEvent::Mempool);
        assert_eq!(pending_tx_event(0, Some(100), 6), PendingTxEvent::InBlock);
    }
}

#[cfg(test)]
mod w8_pending_watch_tests {
    use super::*;

    const T: &str = "aa11";

    fn see(w: &mut PendingWatch, row: Option<(u32, Option<u32>)>) -> WatchAction {
        w.observe(T, row, false, 6, false)
    }

    #[test]
    fn a_block_is_announced_once_then_progress_then_confirmed() {
        let mut w = PendingWatch::default();
        assert_eq!(see(&mut w, Some((1, Some(10)))), WatchAction::EnteredBlock);
        assert_eq!(see(&mut w, Some((1, Some(10)))), WatchAction::Quiet);
        assert_eq!(see(&mut w, Some((3, Some(10)))), WatchAction::Progress);
        assert_eq!(see(&mut w, Some((6, Some(10)))), WatchAction::Confirmed);
        assert!(w.in_block.is_empty() && w.missing.is_empty());
    }

    #[test]
    fn at_depth_one_there_is_only_the_confirmed_note() {
        let mut w = PendingWatch::default();
        assert_eq!(w.observe(T, Some((1, Some(10))), false, 1, false), WatchAction::Confirmed);
    }

    #[test]
    fn back_to_no_block_is_left_the_block_then_mempool() {
        let mut w = PendingWatch::default();
        see(&mut w, Some((2, Some(10))));
        assert_eq!(see(&mut w, Some((0, None))), WatchAction::LeftBlock);
        assert_eq!(see(&mut w, Some((0, None))), WatchAction::Mempool);
        assert_eq!(w.observe(T, Some((0, None)), false, 6, true), WatchAction::Quiet);
        assert_eq!(see(&mut w, Some((1, Some(12)))), WatchAction::EnteredBlock, "a later block is announced again");
    }

    #[test]
    fn missing_from_the_history_needs_two_refreshes_and_resets_when_seen() {
        let mut w = PendingWatch::default();
        see(&mut w, Some((2, Some(10))));
        for _ in 1..MISSING_TICKS_BEFORE_LEFT_BLOCK {
            assert_eq!(see(&mut w, None), WatchAction::Quiet);
        }
        assert_eq!(see(&mut w, Some((2, Some(10)))), WatchAction::Quiet, "seen again: counter resets");
        for _ in 1..MISSING_TICKS_BEFORE_LEFT_BLOCK {
            assert_eq!(see(&mut w, None), WatchAction::Quiet);
        }
        assert_eq!(see(&mut w, None), WatchAction::LeftBlock);
        assert_eq!(see(&mut w, None), WatchAction::Quiet, "announced once");
    }

    #[test]
    fn an_empty_history_is_no_evidence() {
        let mut w = PendingWatch::default();
        see(&mut w, Some((2, Some(10))));
        for _ in 0..(3 * MISSING_TICKS_BEFORE_LEFT_BLOCK) {
            assert_eq!(w.observe(T, None, true, 6, false), WatchAction::Quiet);
        }
        assert!(w.in_block.contains_key(T));
    }

    #[test]
    fn a_send_never_seen_in_a_block_cannot_leave_one() {
        let mut w = PendingWatch::default();
        for _ in 0..(3 * MISSING_TICKS_BEFORE_LEFT_BLOCK) {
            assert_eq!(see(&mut w, None), WatchAction::Quiet);
        }
    }
}

#[cfg(test)]
mod sam_owner_http_tests {
    use super::*;
    use crate::mmr_client::filament_wallet::UtxoEntry;
    use axum::routing::get;
    use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey};
    use network_common::common::proofs::types::{BeaconBlockData, BlockData};
    use network_common::common::proofs::SamWorkingSlotResponse;

    async fn serve(app: Router) -> String {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        format!("http://{addr}")
    }

    /// Fake Keystone: working-slot deposit + accept mempool submits.
    async fn keystone(deposit: u64) -> String {
        serve(
            Router::new()
                .route(
                    "/sam/working-slots/{id}",
                    get(move |Path(id): Path<u16>| async move {
                        Json(SamWorkingSlotResponse {
                            slot_id: id,
                            address_hex: "aa".repeat(32),
                            owner_hex: "bb".repeat(32),
                            self_assessed_value_atoms: 1_000,
                            deposit_atoms: deposit,
                            changed_in_epoch: 0,
                        })
                    }),
                )
                .route(
                    "/mempool/submit/beacon",
                    axum::routing::post(|| async {
                        (StatusCode::OK, Json(json!({ "status": "accepted" })))
                    }),
                ),
        )
        .await
    }

    async fn rig(deposit: u64) -> (String, FilamentAppState, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let (base, state) = rig_in(deposit, dir.path()).await;
        (base, state, dir)
    }

    async fn rig_in(deposit: u64, dir: &std::path::Path) -> (String, FilamentAppState) {
        let ks = keystone(deposit).await;
        let mut client = MultiChainClient::new(Box::new(crate::mmr_client::storage::InMemoryStorage::new()));
        client
            .init_beacon_chain(BlockData::Beacon(BeaconBlockData {
                height: 0,
                block_hash: Default::default(),
                prev_mmr_root: Default::default(),
                current_mmr_root: Default::default(),
                version: 1,
                delta: 0,
                difficulty: 1,
                bits: 0x1d10_0000,
                nonce: 0,
                tx_merkle_root: [0u8; 32],
                merged_mining_root: [0u8; 32],
            }))
            .await
            .unwrap();
        let key = SecretKey::from_slice(&[0x71; 32]).unwrap();
        let owner = hex::encode(
            Keypair::from_secret_key(&Secp256k1::new(), &key)
                .x_only_public_key()
                .0
                .serialize(),
        );
        let mut wallet = FilamentWallet::new(owner, None);
        wallet.set_signing_key(key);
        wallet.set_keystone_endpoints(vec![ks]);
        wallet.set_utxos(vec![UtxoEntry {
            height: 10,
            output_idx: 0,
            value: 2.0,
            confirmations: 3,
            coinbase: false,
            matures_in: 0,
            shard_id: 0,
            beacon: true,
        }]);
        let config = FilamentNodeConfig {
            data_dir: dir.to_string_lossy().into_owned(),
            dns_seeds: Vec::new(),
            ..FilamentNodeConfig::default()
        };
        let state = FilamentAppState::new(client, wallet, config);
        let base = serve(
            wallet_account_routes()
                .merge(sam_publish_routes())
                .with_state(state.clone()),
        )
        .await;
        (base, state)
    }

    async fn post(base: &str, path: &str, body: Value) -> (u16, Value) {
        let r = reqwest::Client::new()
            .post(format!("{base}{path}"))
            .json(&body)
            .send()
            .await
            .unwrap();
        let status = r.status().as_u16();
        let text = r.text().await.unwrap_or_default();
        let val = serde_json::from_str(&text).unwrap_or_else(|_| json!({ "raw": text }));
        (status, val)
    }

    async fn http_get(base: &str, path: &str) -> (u16, Value) {
        let r = reqwest::get(format!("{base}{path}")).await.unwrap();
        (r.status().as_u16(), r.json().await.unwrap_or(Value::Null))
    }

    #[tokio::test]
    async fn working_slot_proxies_live_deposit() {
        let (base, _, _dir) = rig(50_000_000).await;
        let (code, body) = http_get(&base, "/sam/working-slots/4").await;
        assert_eq!(code, 200, "{body}");
        assert_eq!(body["slot_id"], 4);
        assert_eq!(body["deposit_atoms"], 50_000_000);
    }

    #[tokio::test]
    async fn reassess_dry_run_signs_over_http() {
        let (base, _, _dir) = rig(50_000_000).await;
        let (code, body) = post(
            &base,
            "/sam/reassess?dry_run=1",
            json!({
                "slot_id": 4,
                "self_assessed_value_atoms": 7_000,
                "address_hex": "",
                "fee_atoms": 1_000,
            }),
        )
        .await;
        assert_eq!(code, 200, "{body}");
        assert_eq!(body["op"], "reassess");
        assert_eq!(body["dry_run"], true);
        assert_eq!(body["status"], "signed");
        assert!(body["tx_hex"].as_str().unwrap().len() > 20);
    }

    #[tokio::test]
    async fn release_resolves_refund_from_live_deposit() {
        let (base, _, _dir) = rig(50_000_000).await;
        let (code, body) = post(
            &base,
            "/sam/release?dry_run=1",
            json!({ "slot_id": 4, "fee_atoms": 1_000 }),
        )
        .await;
        assert_eq!(code, 200, "{body}");
        assert_eq!(body["op"], "release");
        assert_eq!(body["refund_atoms"], 50_000_000);
        assert_eq!(body["dry_run"], true);

        let (code, bad) = post(
            &base,
            "/sam/release?dry_run=1",
            json!({ "slot_id": 4, "refund_atoms": 1, "fee_atoms": 1_000 }),
        )
        .await;
        assert_eq!(code, 400, "{bad}");
        assert!(
            bad["error"].as_str().unwrap().contains("does not match the live deposit"),
            "{bad}"
        );
    }

    #[tokio::test]
    async fn set_meta_dry_run_signs_over_http() {
        let (base, _, _dir) = rig(50_000_000).await;
        let (code, body) = post(
            &base,
            "/sam/set-meta?dry_run=1",
            json!({
                "slot_id": 4,
                "endpoint": "https://provider.example/sam",
                "terms_hash_hex": hex::encode([9u8; 32]),
                "schemes": [0],
                "label": "demo",
                "fee_atoms": 1_000,
            }),
        )
        .await;
        assert_eq!(code, 200, "{body}");
        assert_eq!(body["slot_id"], 4);
        assert_eq!(body["dry_run"], true);
        assert_eq!(body["status"], "signed");
        assert_eq!(body["cleared"], false);
        assert!(body["tx_hex"].as_str().unwrap().len() > 20);
        assert_ne!(body["meta_hash_hex"].as_str().unwrap(), hex::encode([0u8; 32]));
    }

    #[tokio::test]
    async fn rent_dry_run_locks_deposit_over_http() {
        let (base, _, _dir) = rig(50_000_000).await;
        let (code, body) = post(
            &base,
            "/sam/rent?dry_run=1",
            json!({
                "slot_id": 4,
                "deposit_atoms": 25_000_000,
                "self_assessed_value_atoms": 1_000_000,
                "fee_atoms": 1_008,
            }),
        )
        .await;
        assert_eq!(code, 200, "{body}");
        assert_eq!(body["slot_id"], 4);
        assert_eq!(body["deposit_atoms"], 25_000_000);
        assert_eq!(body["dry_run"], true);
        assert_eq!(body["status"], "signed");
        assert!(body["tx_hex"].as_str().unwrap().len() > 20);
    }

    /// The coin of a submitted slot operation stays taken when the node is started again, until the network
    /// genesis changes. A dry run holds nothing.
    #[tokio::test]
    async fn a_submitted_slot_operation_holds_its_coin_over_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let start = |network: &'static str| async {
            let (base, state) = rig_in(50_000_000, dir.path()).await;
            state.on_network(network, 0).await;
            base
        };
        let release = json!({ "slot_id": 4, "fee_atoms": 1_000 });
        let base = start("aa").await;
        for dry_run in [1, 0] {
            let (code, body) = post(&base, &format!("/sam/release?dry_run={dry_run}"), release.clone()).await;
            assert_eq!(code, 200, "{body}");
        }
        for base in [base, start("aa").await] {
            let (code, body) = post(&base, "/sam/release?dry_run=1", release.clone()).await;
            assert_eq!(code, 400, "{body}");
            assert!(body["error"].as_str().unwrap().contains("not confirmed yet"), "{body}");
        }
        let (code, body) = post(&start("bb").await, "/sam/release?dry_run=1", release).await;
        assert_eq!(code, 200, "another network, other coins: {body}");
    }
}

#[cfg(test)]
mod sam12_hint_plan_tests {
    use super::*;
    use network_common::transaction::HintChainGeometry;

    const L: u32 = 8;
    const BEACON: Option<HintChainGeometry> = Some(HintChainGeometry::Beacon);

    /// SAM-12c: plenty of room and no pending change: keep the hint with the normal window, no message.
    #[test]
    fn a_quiet_slot_keeps_the_hint_with_the_normal_window() {
        // Epochs of 4096 (beacon): tip 100 is early in epoch 0, the horizon is epoch 2's start.
        let p = plan_send_hint(100, 4096, BEACON, true, false);
        assert_eq!((p.keep, p.expiry_cap, p.notice), (true, Some(244), None));
    }

    /// Pending change visible: the horizon is the next epoch start; enough room keeps the hint and warns,
    /// too little room signs without it.
    #[test]
    fn a_pending_change_warns_or_falls_back() {
        let roomy = plan_send_hint(100, 4096, BEACON, true, true);
        assert!(roomy.keep && roomy.expiry_cap == Some(244));
        assert!(roomy.notice.as_deref().unwrap().contains("changing"), "{roomy:?}");
        // 100 blocks before the next epoch start (4096): fewer than the 144-block minimum.
        let late = plan_send_hint(4000, 4096, BEACON, true, true);
        assert!(!late.keep && late.expiry_cap.is_none());
        assert!(late.notice.as_deref().unwrap().contains("full address"), "{late:?}");
    }

    /// Without a pending change the horizon is two epochs away, so the fallback never fires near an epoch end.
    #[test]
    fn a_quiet_slot_never_falls_back_near_an_epoch_end() {
        let p = plan_send_hint(4090, 4096, BEACON, true, false);
        assert!(p.keep && p.expiry_cap == Some(4090 + 144));
    }

    #[test]
    fn unknown_geometry_or_an_unregistered_slot_pays_without_the_hint() {
        let a = plan_send_hint(100, L, None, true, false);
        assert!(!a.keep && a.notice.is_some());
        let b = plan_send_hint(100, L, BEACON, false, false);
        assert!(!b.keep && b.notice.as_deref().unwrap().contains("not registered"));
    }

    /// A shard counts in its own heights: epoch of 8 beacon blocks at calibration 16 is 128 shard blocks.
    #[test]
    fn a_shard_uses_its_own_heights() {
        let geo = Some(HintChainGeometry::Shard { beacon_anchor_height: 0, shard_calibration: 16 });
        // Tip 130 is in epoch 1 (starts at 128); no pending change: horizon = epoch 3 start = 384; 130 + 144 = 274.
        let p = plan_send_hint(130, L, geo, true, false);
        assert_eq!((p.keep, p.expiry_cap), (true, Some(274)));
        // Pending: horizon = epoch 2 start = 256, only 126 blocks away: fall back.
        let q = plan_send_hint(130, L, geo, true, true);
        assert!(!q.keep);
    }
}

/// Review fixes for `POST /wallet/send-multi`: the stored-invoice check and the preflight failure shape.
#[cfg(test)]
mod multi_send_review_tests {
    use super::*;
    use crate::mmr_client::invoice::InvoiceStore;

    const MERCHANT: [u8; 32] = [0x77; 32];

    fn invoice(allowed: &[u16], amount: u64) -> crate::mmr_client::invoice::Invoice {
        let dir = tempfile::tempdir().unwrap();
        let store = InvoiceStore::open(dir.path()).unwrap();
        let id = store.create_with_shards(MERCHANT, amount, 0, allowed, "m", 1_000_000, 1).unwrap();
        store.load(&id).unwrap()
    }

    #[test]
    fn a_matching_multi_shard_invoice_gives_its_own_shard_set() {
        let inv = invoice(&[1, 0], 1_000);
        // body names nothing: the invoice's set is used, so the commitment matches the invoice
        assert_eq!(check_stored_invoice_for_multi_send(&inv, &MERCHANT, 1_000, &[]).unwrap(), vec![0, 1]);
        // body names the same set, unsorted with a duplicate: still the same set
        assert_eq!(check_stored_invoice_for_multi_send(&inv, &MERCHANT, 1_000, &[1, 0, 1]).unwrap(), vec![0, 1]);
    }

    #[test]
    fn a_different_shard_set_recipient_or_total_is_refused() {
        let inv = invoice(&[0, 1], 1_000);
        let (code, msg) = check_stored_invoice_for_multi_send(&inv, &MERCHANT, 1_000, &[0, 2]).unwrap_err();
        assert_eq!(code, StatusCode::BAD_REQUEST);
        assert!(msg.contains("differ from the invoice's"), "{msg}");
        assert!(check_stored_invoice_for_multi_send(&inv, &[0x78; 32], 1_000, &[]).is_err());
        assert!(check_stored_invoice_for_multi_send(&inv, &MERCHANT, 999, &[]).is_err());
        // a donation invoice (amount 0) takes any total
        let open = invoice(&[0, 1], 0);
        assert!(check_stored_invoice_for_multi_send(&open, &MERCHANT, 5, &[]).is_ok());
    }

    #[test]
    fn a_single_shard_invoice_is_not_payable_across_shards() {
        let inv = invoice(&[0], 1_000);
        let (code, msg) = check_stored_invoice_for_multi_send(&inv, &MERCHANT, 1_000, &[0, 1]).unwrap_err();
        assert_eq!(code, StatusCode::BAD_REQUEST);
        assert!(msg.contains("one shard only"), "{msg}");
    }

    #[test]
    fn an_invoice_with_a_submitted_leg_is_never_paid_a_second_time() {
        let dir = tempfile::tempdir().unwrap();
        let store = InvoiceStore::open(dir.path()).unwrap();
        let id = store.create_with_shards(MERCHANT, 1_000, 0, &[0, 1], "m", 1_000_000, 1).unwrap();
        assert!(check_stored_invoice_for_multi_send(&store.load(&id).unwrap(), &MERCHANT, 1_000, &[]).is_ok());
        store.record_leg_submission(&id, 1, 400, [9u8; 32]).unwrap();
        let (code, msg) = check_stored_invoice_for_multi_send(&store.load(&id).unwrap(), &MERCHANT, 1_000, &[]).unwrap_err();
        assert_eq!(code, StatusCode::CONFLICT);
        assert!(msg.contains("[1]") && msg.contains("twice"), "{msg}");
    }

    #[tokio::test]
    async fn a_preflight_failure_says_nothing_was_broadcast() {
        let legs = vec![
            MultiShardLegPlan { shard_id: 0, amount_atoms: 600 },
            MultiShardLegPlan { shard_id: 1, amount_atoms: 400 },
        ];
        let resp = multi_send_preflight_failure(&legs, 1, "Shard 2 not synced yet".into(), "ab", 1_000, &[0, 1]);
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let body = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
        let v: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["broadcast"], false);
        assert_eq!(v["partial"], false);
        assert_eq!(v["legs"][0]["status"], "not_sent");
        assert_eq!(v["legs"][1]["status"], "error");
        assert_eq!(v["legs"][1]["error"], "Shard 2 not synced yet");
    }
}

/// `POST /wallet/send-multi` over HTTP: a wallet with spendable funds on two shards but no synced shard tips.
#[cfg(test)]
mod multi_send_http_tests {
    use super::*;
    use crate::mmr_client::filament_wallet::UtxoEntry;
    use crate::mmr_client::invoice::{InvoiceState, InvoiceStore};
    use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey};

    const MERCHANT: [u8; 32] = [0x77; 32];

    async fn rig() -> (String, FilamentAppState, InvoiceStore, [u8; 16], tempfile::TempDir) {
        let client = MultiChainClient::new(Box::new(crate::mmr_client::storage::InMemoryStorage::new()));
        let key = SecretKey::from_slice(&[0x71; 32]).unwrap();
        let owner = hex::encode(Keypair::from_secret_key(&Secp256k1::new(), &key).x_only_public_key().0.serialize());
        let mut wallet = FilamentWallet::new(owner, None);
        wallet.set_signing_key(key);
        let utxo = |shard_id: u16, height: u32| UtxoEntry {
            height,
            output_idx: 0,
            value: 2.0,
            confirmations: 3,
            coinbase: false,
            matures_in: 0,
            shard_id,
            beacon: false,
        };
        wallet.set_utxos(vec![utxo(0, 10), utxo(1, 11)]);
        let dir = tempfile::tempdir().unwrap();
        let config = FilamentNodeConfig {
            data_dir: dir.path().to_string_lossy().into_owned(),
            dns_seeds: Vec::new(),
            ..FilamentNodeConfig::default()
        };
        let store = InvoiceStore::open(&invoice_store_path(&config)).unwrap();
        let id = store.create_with_shards(MERCHANT, 100_000_000, 0, &[0, 1], "m", 1_000_000, 1).unwrap();
        let state = FilamentAppState::new(client, wallet, config);
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let app = wallet_account_routes().with_state(state.clone());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        (format!("http://{addr}"), state, store, id, dir)
    }

    async fn send(base: &str, id: [u8; 16], allowed: Vec<u16>) -> (u16, Value) {
        let r = reqwest::Client::new()
            .post(format!("{base}/wallet/send-multi"))
            .json(&json!({
                "to": hex::encode(MERCHANT),
                "total_atoms": 100_000_000u64,
                "fee_atoms": 10_000u64,
                "allowed_shards": allowed,
                "invoice_id": hex::encode(id),
            }))
            .send()
            .await
            .unwrap();
        let code = r.status().as_u16();
        (code, r.json().await.unwrap_or(Value::Null))
    }

    /// Before: the first leg's failure came after nothing was sent but the second leg's would come after the first
    /// was broadcast. Now every leg is prepared first, and a failure there leaves the invoice untouched.
    #[tokio::test]
    async fn a_shard_that_is_not_synced_stops_the_whole_send_and_leaves_the_invoice_untouched() {
        let (base, _state, store, id, _dir) = rig().await;
        let before = store.load(&id).unwrap();
        let (code, body) = send(&base, id, vec![]).await;
        assert_eq!(code, 400, "{body}");
        assert_eq!(body["broadcast"], false, "{body}");
        assert_eq!(body["partial"], false, "{body}");
        assert!(body["error"].as_str().unwrap().contains("not synced"), "{body}");
        let legs = body["legs"].as_array().unwrap();
        assert!(legs.iter().all(|l| l["status"] != "ok" && l.get("txid").is_none()), "{body}");
        let after = store.load(&id).unwrap();
        assert!(after.payment_refs.is_empty(), "a send that never left must record no leg");
        assert_eq!(after.state, before.state);
        assert_ne!(after.state, InvoiceState::PaymentSent);
    }

    #[tokio::test]
    async fn an_invoice_with_a_submitted_leg_refuses_a_second_send_with_409() {
        let (base, _state, store, id, _dir) = rig().await;
        store.record_leg_submission(&id, 0, 40_000_000, [9u8; 32]).unwrap();
        let (code, body) = send(&base, id, vec![]).await;
        assert_eq!(code, 409, "{body}");
        assert!(body["error"].as_str().unwrap().contains("twice"), "{body}");
        // nothing new was recorded
        assert_eq!(store.load(&id).unwrap().payment_refs.len(), 1);
    }

    #[tokio::test]
    async fn a_shard_set_that_differs_from_the_invoice_is_a_400() {
        let (base, _state, _store, id, _dir) = rig().await;
        let (code, body) = send(&base, id, vec![0, 2]).await;
        assert_eq!(code, 400, "{body}");
        assert!(body["error"].as_str().unwrap().contains("differ from the invoice"), "{body}");
    }
}

#[cfg(test)]
mod invoice_id_parse_tests {
    use super::{parse_invoice_id_bytes, send_invoice_id};
    use crate::mmr_client::invoice::base64url_encode16;

    /// A6.6 live run, Dec 26, 2026: `/wallet/send` still tried base64url first, so the referee's hex id reached the
    /// invoice commitment and the relayed payment proof as `735eb973…`, and the referee ignored the proof.
    #[test]
    fn a_send_keeps_the_hex_invoice_id_it_was_given() {
        let hex_id = "c165c6a0788ad65f576a364945783cce";
        assert_eq!(hex::encode(send_invoice_id(Some(hex_id)).unwrap().unwrap()), hex_id);
        let id: [u8; 16] = hex::decode(hex_id).unwrap().try_into().unwrap();
        assert_eq!(send_invoice_id(Some(&base64url_encode16(&id))).unwrap(), Some(id));
        assert_eq!(send_invoice_id(Some("")).unwrap(), None);
        assert_eq!(send_invoice_id(None).unwrap(), None);
        assert!(send_invoice_id(Some("not an id")).is_err());
    }

    /// A hex id used to be decoded as base64url from its first 22 characters: a different, wrong id.
    #[test]
    fn a_hex_invoice_id_round_trips() {
        for id in [[0xABu8; 16], [0x00u8; 16], [0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 1, 2, 3, 4, 5, 6, 7, 8]] {
            assert_eq!(parse_invoice_id_bytes(&hex::encode(id)).unwrap(), id);
            assert_eq!(parse_invoice_id_bytes(&hex::encode(id).to_uppercase()).unwrap(), id);
        }
    }

    #[test]
    fn a_base64url_invoice_id_round_trips_and_other_lengths_are_refused() {
        let id = [0x5Au8; 16];
        let b64 = base64url_encode16(&id);
        assert_eq!(b64.len(), 22);
        assert_eq!(parse_invoice_id_bytes(&b64).unwrap(), id);
        assert_eq!(parse_invoice_id_bytes(&format!("{b64}==")).unwrap(), id);
        // trailing junk after a valid 22 characters used to be ignored
        assert!(parse_invoice_id_bytes(&format!("{b64}XYZ")).is_err());
        assert!(parse_invoice_id_bytes(&b64[..21]).is_err());
        assert!(parse_invoice_id_bytes("").is_err());
        assert!(parse_invoice_id_bytes(&"g".repeat(32)).is_err());
    }
}

#[cfg(test)]
mod followed_shards_tests {
    use super::*;
    use crate::mmr_client::filament_wallet::UtxoEntry;

    fn state(dir: &std::path::Path, thin_sync: bool) -> FilamentAppState {
        let config = FilamentNodeConfig {
            data_dir: dir.to_string_lossy().into_owned(),
            dns_seeds: Vec::new(),
            thin_sync,
            thin_shards: vec![5],
            ..FilamentNodeConfig::default()
        };
        let client = MultiChainClient::new(Box::new(crate::mmr_client::storage::InMemoryStorage::new()));
        FilamentAppState::new(client, FilamentWallet::new("ab".repeat(32), None), config)
    }

    fn coin(shard_id: u16, beacon: bool) -> UtxoEntry {
        UtxoEntry { height: 10, output_idx: 0, value: 1.0, confirmations: 9, coinbase: false, matures_in: 0, shard_id, beacon }
    }

    /// January 1, 2027, live: coins in 54 shards, none followed, so every send ended with "not synced yet".
    #[tokio::test]
    async fn a_shard_is_followed_while_an_account_holds_a_coin_there() {
        let dir = tempfile::tempdir().unwrap();
        let s = state(dir.path(), true);
        assert_eq!(s.runtime().thin_shard_targets().await, vec![5]);
        s.wallet.write().await.set_utxos(vec![coin(40, false), coin(5, false), coin(40, false), coin(0, true)]);
        assert_eq!(s.runtime().thin_shard_targets().await, vec![5, 40], "a beacon coin is not a coin of shard 0");
        let Json(v) = followed_shards(State(s.clone())).await;
        assert_eq!(v["shards"][0]["because"], json!(["added", "coin"]));
        assert_eq!(v["shards"][1], json!({ "shard_id": 40, "because": ["coin"], "status": "bootstrapping", "height": 0 }));
        s.wallet.write().await.set_utxos(vec![]);
        assert_eq!(s.runtime().thin_shard_targets().await, vec![5]);
    }

    #[tokio::test]
    async fn following_a_shard_is_kept_and_refused_where_it_cannot_work() {
        let dir = tempfile::tempdir().unwrap();
        let s = state(dir.path(), true);
        for _ in 0..2 {
            assert_eq!(follow_shard(State(s.clone()), Json(FollowShardBody { shard_id: 57, remove: false })).await.status(), StatusCode::OK);
        }
        assert_eq!(s.config.read().await.thin_shards, vec![5, 57], "asking twice adds it once");
        let saved = std::fs::read_to_string(config_path(&dir.path().to_string_lossy())).unwrap();
        assert_eq!(toml::from_str::<FilamentNodeConfig>(&saved).unwrap().thin_shards, vec![5, 57]);
        // Removing takes back what the user added; a shard with a coin stays followed.
        s.wallet.write().await.set_utxos(vec![coin(57, false)]);
        for id in [5, 57, 9] {
            assert_eq!(follow_shard(State(s.clone()), Json(FollowShardBody { shard_id: id, remove: true })).await.status(), StatusCode::OK);
        }
        assert_eq!(s.runtime().thin_shard_reasons().await, std::collections::BTreeMap::from([(57, vec!["coin"])]));
        let saved = std::fs::read_to_string(config_path(&dir.path().to_string_lossy())).unwrap();
        assert!(toml::from_str::<FilamentNodeConfig>(&saved).unwrap().thin_shards.is_empty());
        // F8: a shard that cannot sync says why.
        let problem = crate::mmr_client::thin_sync::ShardProblem { kind: "refused", node: "http://k1".into(), detail: "bad proof".into() };
        s.client.write().await.set_thin_shard(57, crate::mmr_client::thin_sync::ShardThin { problem: Some(problem), ..Default::default() });
        let Json(v) = followed_shards(State(s.clone())).await;
        assert_eq!(v["shards"][0]["problem"], json!({ "kind": "refused", "node": "http://k1", "detail": "bad proof" }));
        assert_eq!(follow_shard(State(s), Json(FollowShardBody { shard_id: 1024, remove: false })).await.status(), StatusCode::BAD_REQUEST);
        let s = state(dir.path(), false);
        assert_eq!(follow_shard(State(s), Json(FollowShardBody { shard_id: 1, remove: false })).await.status(), StatusCode::CONFLICT);
    }
}
