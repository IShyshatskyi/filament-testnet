// src/mmr_client/filament_server.rs — Filament HTTP API server (port 7380)
//
// All 14+ endpoints described in the app plan.
// Only compiled when the `full-node` feature is active (axum, tower-http).

#![cfg(feature = "full-node")]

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
    routing::{delete, get, post},
    Router,
};
use futures_util::stream;
use log::{info, warn};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::{broadcast, RwLock};

use crate::mmr_client::chain_handler::{ChainState, ChainType};
use crate::mmr_client::filament_wallet::{FilamentWallet, SendRequest};
use crate::mmr_client::local_access;
use crate::mmr_client::multi_chain_client::{ChainSyncStatus, ClientEvent, MultiChainClient};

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
    /// Live sync loop (MNT-2/3/4 wired to real peers): port each configured
    /// Keystone's light-client `GET /chain/summary` API listens on —
    /// same host as each `keystone_rest_endpoints`/`keystone_endpoint` entry,
    /// different port (Keystone's `mmr_light_client.port`, default 8080 on
    /// the Keystone side; matches `default_light_client_summary_port` here).
    /// See `light_client_summary_url` and
    /// the multi-node trust design.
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
}

/// No DNS seeds exist yet (see `crate::seeds`).
fn default_dns_seeds() -> Vec<String> {
    Vec::new()
}

fn default_light_client_summary_port() -> u16 { 8080 }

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
        assert_eq!(light_client_summary_url("http://host", 0), None);
    }
}

fn default_keystone_rest_port() -> u16 { 7379 }

fn default_keystone_p2p_port() -> u16 { 18334 }

fn default_enable_p2p() -> bool { true }

fn default_p2p_listen() -> String { "127.0.0.1:0".into() }

fn default_confirmation_depth() -> u32 { 6 }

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
            p2p_listen: default_p2p_listen(),
            confirmation_depth: default_confirmation_depth(),
            bitcoin_anchor_hex: None,
            genesis_file: None,
            allow_single_keystone: false,
            thin_sync: false,
            thin_shards: Vec::new(),
            signing_key_file: None,
            indexer_endpoints: Vec::new(),
        }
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
fn beacon_genesis_config(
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
    client.set_epoch_length(
        beacon_genesis_config(&config.network, config.genesis_file.as_deref())?
            .shard_expansion
            .epoch_length,
    );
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

    /// Live sync loop: every configured Keystone's light-client
    /// chain-summary API URL, derived from `all_keystone_endpoints()` by
    /// swapping the port to `light_client_summary_port` (same host — see the
    /// field doc). Assumes each endpoint is a plain `scheme://host:port`
    /// URL, matching how these entries are used everywhere else in this
    /// file; an endpoint with no parseable `:port` suffix is skipped rather
    /// than guessed at.
    pub fn light_client_summary_urls(&self) -> Vec<String> {
        self.all_keystone_endpoints()
            .into_iter()
            .filter_map(|ep| light_client_summary_url(&ep, self.light_client_summary_port))
            .collect()
    }

    /// PD-INT-1: light-client summary URLs derived from discovery-aware endpoints.
    pub fn effective_light_client_summary_urls(
        &self,
        cache: Option<&crate::peer_cache::PeerCache>,
    ) -> Vec<String> {
        self.effective_keystone_endpoints(cache)
            .into_iter()
            .filter_map(|ep| light_client_summary_url(&ep, self.light_client_summary_port))
            .collect()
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

/// See `FilamentNodeConfig::light_client_summary_urls`.
fn light_client_summary_url(endpoint: &str, light_client_summary_port: u16) -> Option<String> {
    let (scheme_and_host, old_port) = endpoint.rsplit_once(':')?;
    // Confirm the split actually landed on a `:port` suffix and not, say,
    // the `http:` scheme separator in a port-less URL (`rsplit_once` finds
    // the *last* `:` regardless of which one that is) — a non-numeric tail
    // means there was no real port to swap out.
    old_port.parse::<u16>().ok()?;
    // Port 0 = "same port as the REST endpoint": fleets where each Keystone
    // serves /chain/summary on its own REST port (SC-4 local: 18081/18082).
    if light_client_summary_port == 0 {
        return Some(endpoint.to_string());
    }
    Some(format!("{}:{}", scheme_and_host, light_client_summary_port))
}

/// PD-INT-1: run peer discovery at startup — merge resolved peers into the
/// wallet's Keystone REST endpoint list and seed `MultiChainClient` for trust
/// reconciliation before the first sync tick.
pub async fn apply_startup_peer_discovery(
    config: &FilamentNodeConfig,
    wallet: &mut FilamentWallet,
    client: &mut MultiChainClient,
) {
    use crate::mmr_client::multi_chain_client::{PeerCapabilities, PeerConnection};
    use crate::peer_discovery::resolve_discovery_peers;

    let data_dir = std::path::Path::new(&config.data_dir);
    let cache = match crate::peer_cache::PeerCache::open(data_dir) {
        Ok(c) => c,
        Err(e) => {
            log::warn!("PeerCache::open failed ({}); skipping startup discovery", e);
            return;
        }
    };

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

    let peers = resolve_discovery_peers(
        &cache,
        &config.manual_peers,
        &config.dns_seeds,
        &config.network,
    );
    let endpoints = config.effective_keystone_endpoints(Some(&cache));
    wallet.set_keystone_endpoints(endpoints);

    if peers.is_empty() {
        return;
    }

    let now_s = now_ms() / 1000;
    let known: std::collections::HashSet<String> = client
        .get_peers()
        .await
        .into_iter()
        .map(|p| p.address)
        .collect();

    let mut added = 0usize;
    for (host, port) in peers {
        let addr = format!("{host}:{port}");
        if known.contains(&addr) {
            continue;
        }
        let peer = PeerConnection {
            peer_id: format!("discovery-{addr}"),
            address: addr,
            capabilities: PeerCapabilities {
                beacon_proofs: true,
                shard_proofs: true,
                tracked_shards: Vec::new(),
                fast_sync: true,
                archive_node: false,
            },
            connected_at: now_s,
            last_seen: now_s,
        };
        if client.add_peer(peer).await.is_ok() {
            added += 1;
        }
    }
    if added > 0 {
        info!("PD-INT-1: registered {added} discovery peer(s) from startup resolve");
    }
}

// ── Notification ring ─────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Notification {
    pub id: u64,
    pub ts_ms: u64,
    pub severity: String,
    pub category: String,
    pub title: String,
    pub body: String,
    pub view_hint: Option<String>,
}

pub struct NotifRing {
    items: VecDeque<Notification>,
    next_id: u64,
}

impl NotifRing {
    pub fn new() -> Self {
        Self { items: VecDeque::new(), next_id: 1 }
    }

    pub fn push(&mut self, severity: &str, category: &str, title: &str, body: &str, view_hint: Option<&str>) {
        let id = self.next_id;
        self.next_id += 1;
        self.items.push_front(Notification {
            id,
            ts_ms: now_ms(),
            severity: severity.into(),
            category: category.into(),
            title: title.into(),
            body: body.into(),
            view_hint: view_hint.map(String::from),
        });
        if self.items.len() > 200 {
            self.items.pop_back();
        }
    }

    pub fn since(&self, since_id: u64, n: usize, severity_filter: Option<&str>) -> Vec<Notification> {
        self.items.iter()
            .filter(|item| item.id > since_id)
            .filter(|item| severity_filter.map_or(true, |s| item.severity == s))
            .take(n)
            .cloned()
            .collect()
    }

    pub fn critical_count(&self) -> usize {
        self.items.iter().filter(|n| n.severity == "CRITICAL").count()
    }
}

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
/// and also send ShishaNet `WatchAddress` over P2P when a PeerManager is live.
pub fn wire_watch_sender(
    client: &mut MultiChainClient,
    wallet: &FilamentWallet,
    config: &FilamentNodeConfig,
    p2p: Option<Arc<crate::mmr_client::filament_p2p::FilamentP2p>>,
) {
    let token = watch_client_token(&config.data_dir, wallet.address());
    let token_str = String::from_utf8_lossy(&token).into_owned();
    let endpoints = config.all_keystone_endpoints();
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
pub fn register_escrow_watches(client: &mut MultiChainClient, data_dir: &std::path::Path) {
    if let Ok(store) = crate::wallet::escrow::EscrowStore::open(data_dir) {
        for (p, shard_id) in escrow_api::watch_targets(&store) {
            client.watch_address(p, shard_id);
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

/// Blocks below an invoice's creation tip that the late-payment backfill still accepts (the tip
/// recorded at creation can lag the chain by a block or two).
pub const BACKFILL_SLACK_BLOCKS: u32 = 2;

/// Seconds between two indexer backfill rounds.
const BACKFILL_MIN_INTERVAL_SECS: u64 = 30;

/// The shard's tip now, for [`crate::mmr_client::invoice::Invoice::created_tip`]: Filament's own
/// verified tip when thin sync follows the shard and is synced, otherwise the highest tip at least
/// `required` Keystones reach. `None` when neither is available.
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
    quorum_tip(&reports, required.min(reports.len()).max(1))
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
/// The indexer is a hint, never evidence. A lying one can at most make the checks fail, so an
/// invoice is never moved to `Pending` on its word alone (a wrong `Pending` would also block the real
/// payment, which is never rematched). Returns the number of invoices claimed.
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
    let open: Vec<_> = store
        .list(None)
        .unwrap_or_default()
        .into_iter()
        .filter(|i| {
            matches!(i.state, InvoiceState::Created | InvoiceState::Shared | InvoiceState::PaymentSent)
                && i.created_tip.is_some()
                && !i.has_outpoint_hints()
        })
        .collect();
    if open.is_empty() {
        return 0;
    }
    let http = reqwest::Client::new();
    let mut claimed = 0usize;
    for inv in open {
        let floor = inv.created_tip.unwrap_or(0).saturating_sub(BACKFILL_SLACK_BLOCKS);
        let (mut outs, _indexed) = match escrow_api::indexer_outputs(
            &http,
            indexer_endpoints,
            &hex::encode(inv.recipient),
            Some(inv.shard_id),
        )
        .await
        {
            Ok(v) => v,
            Err(e) => {
                log::debug!("invoice backfill: shard {}: indexer: {e}", inv.shard_id);
                continue;
            }
        };
        outs.retain(|o| o.height >= floor && o.value_atoms >= inv.amount_atoms);
        outs.sort_by_key(|o| (o.height, o.output_idx));
        for o in outs {
            let followed = if thin_sync {
                client.read().await.thin_shard(inv.shard_id).filter(|t| t.followable())
            } else {
                None
            };
            let binding = match followed {
                Some(entry) => {
                    if entry.slot.status(Instant::now()) != "synced" {
                        Binding::Unbound("thin state not synced".into())
                    } else if let Some(st) = entry.slot.state() {
                        bind_payment(&http, keystone_endpoints, st, inv.shard_id, o.height, o.output_idx, &inv.recipient, inv.amount_atoms, &[]).await
                    } else {
                        Binding::Unbound("no thin state yet".into())
                    }
                }
                None => {
                    quorum_payment(&http, keystone_endpoints, inv.shard_id, o.height, o.output_idx, &inv.recipient, inv.amount_atoms, required_keystones).await
                }
            };
            match binding {
                Binding::Bound => {
                    match store.on_watch_inclusion(inv.shard_id, o.height, o.output_idx, inv.recipient, Vec::new()) {
                        Ok(Some(_)) => {
                            claimed += 1;
                            log::info!(
                                "invoice backfill: shard {}: output at ({}, {}) pays an open invoice, proved; Pending",
                                inv.shard_id, o.height, o.output_idx
                            );
                        }
                        Ok(None) => {}
                        Err(e) => log::warn!("invoice backfill: {e}"),
                    }
                    break;
                }
                Binding::Unbound(why) => {
                    log::debug!("invoice backfill: shard {}: output at height {} not proved: {why}", inv.shard_id, o.height);
                }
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
        .filter(|inv| matches!(inv.state, crate::mmr_client::invoice::InvoiceState::Pending(_)))
        .map(|inv| inv.shard_id)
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
        // What is left are the shards thin sync cannot follow (dynamically activated).
        for shard_id in std::mem::take(&mut shard_ids) {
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
                            if let Ok(es) = crate::wallet::escrow::EscrowStore::open(&data_dir) {
                                match escrow_api::apply_verified_inclusion(&es, shard_id, height, output_idx, value_atoms, &address) {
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
                    if let Ok(es) = crate::wallet::escrow::EscrowStore::open(&data_dir) {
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
                    if let Ok(es) = crate::wallet::escrow::EscrowStore::open(&data_dir) {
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
    /// Optional ShishaNet PeerManager for Path-2 P2P inbound notifs.
    pub p2p: Arc<RwLock<Option<Arc<crate::mmr_client::filament_p2p::FilamentP2p>>>>,
    /// FIL-ACCOUNTS-1: the extra accounts of this process (`main` is `wallet`).
    pub accounts: Arc<RwLock<crate::wallet::accounts::AccountBook>>,
}

impl FilamentAppState {
    pub fn new(client: MultiChainClient, wallet: FilamentWallet, config: FilamentNodeConfig) -> Self {
        let (sse_tx, _) = broadcast::channel(256);
        let mut notifs = NotifRing::new();
        let mut logs = LogRing::new();

        notifs.push("INFO", "system", "Filament started",
            &format!("Light client online — network: {}", config.network), Some("settings"));
        logs.push("INFO", &format!("Filament light client started; network={}", config.network), "filament");
        if let Some(ep) = &config.keystone_endpoint {
            logs.push("INFO", &format!("Keystone delegate: {}", ep), "filament");
        }

        let template = crate::wallet::accounts::AccountTemplate {
            keystone_endpoints: wallet.keystone_endpoints().to_vec(),
            indexer_endpoints: wallet.indexer_endpoints().to_vec(),
        };
        let wallet = Arc::new(RwLock::new(wallet));
        let accounts_dir = std::path::Path::new(&config.data_dir).join("accounts");
        let accounts = crate::wallet::accounts::AccountBook::open(&accounts_dir, Arc::clone(&wallet), template.clone())
            .unwrap_or_else(|e| {
                logs.push("WARN", &format!("accounts: {e}; starting with the main account only"), "filament");
                crate::wallet::accounts::AccountBook::open(std::path::Path::new("/nonexistent-accounts"), Arc::clone(&wallet), template)
                    .expect("an empty account book always opens")
            });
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
            pending_txids: Arc::new(Mutex::new(HashMap::new())),
            p2p: Arc::new(RwLock::new(None)),
            accounts: Arc::new(RwLock::new(accounts)),
        }
    }

    pub fn log(&self, level: &str, msg: &str, src: &str) {
        if let Ok(mut r) = self.logs.lock() { r.push(level, msg, src); }
    }

    pub fn notify(&self, severity: &str, category: &str, title: &str, body: &str, hint: Option<&str>) {
        if let Ok(mut r) = self.notifs.lock() { r.push(severity, category, title, body, hint); }
    }

    /// FI-5: register a txid for mempool/confirmation tracking and emit `tx_pending` SSE.
    pub fn watch_tx(&self, txid: String, shard_id: u16, amount_atoms: u64) {
        if let Ok(mut map) = self.pending_txids.lock() {
            map.insert(txid.clone(), PendingTxMeta {
                txid: txid.clone(),
                shard_id,
                amount_atoms,
                submitted_ms: SystemTime::now()
                    .duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64,
                seen_in_mempool: false,
            });
        }
        let _ = self.sse_tx.send(json!({
            "type":         "tx_pending",
            "txid":         txid,
            "shard_id":     shard_id,
            "amount_atoms": amount_atoms,
        }).to_string());
    }

    #[doc(hidden)] // used by the monorepo-only tests (crates/filament-tests)
    pub fn runtime(&self) -> FilamentRuntime {
        FilamentRuntime {
            client: Arc::clone(&self.client),
            wallet: Arc::clone(&self.wallet),
            config: Arc::clone(&self.config),
            accounts: Some(Arc::clone(&self.accounts)),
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
}

impl FilamentRuntime {
    /// 5 s maintenance loop: wallet refresh + chain-summary sync (30 s),
    /// invoice prune (5 min), DNS/cache upkeep (10 min).
    pub async fn run_background_loop(
        self,
        peer_cache: Arc<RwLock<Option<crate::peer_cache::PeerCache>>>,
    ) {
        let mut interval = tokio::time::interval(Duration::from_secs(5));
        let mut wallet_tick: u32 = 0;
        let mut sync_peer_tick: u32 = 0;
        loop {
            interval.tick().await;

            wallet_tick += 1;
            if wallet_tick >= 6 {
                wallet_tick = 0;
                self.refresh_wallet_from_keystone().await.ok();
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
            }

            sync_peer_tick += 1;
            if sync_peer_tick >= 6 {
                sync_peer_tick = 0;
                let cache = peer_cache.read().await;
                let results = self
                    .sync_peer_chain_summaries(cache.as_ref())
                    .await;
                drop(cache);
                for (label, result) in results {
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
        let mut client = self.client.write().await;
        client.set_thin_beacon_slot(slot);
        if let Some(verified) = report.disagreement {
            client.report_beacon_disagreement(verified).await;
        }
    }

    /// Shards thin sync follows this tick: the configured ones plus the shard of every
    /// invoice that is not finished yet.
    #[doc(hidden)] // used by the monorepo-only tests (crates/filament-tests)
    pub async fn thin_shard_targets(&self) -> Vec<u16> {
        use crate::mmr_client::invoice::InvoiceState;
        let (mut ids, data_dir) = {
            let cfg = self.config.read().await;
            (cfg.thin_shards.clone(), cfg.data_dir.clone())
        };
        if let Ok(store) = crate::mmr_client::invoice::InvoiceStore::open(&data_dir) {
            if let Ok(all) = store.list(None) {
                ids.extend(
                    all.iter()
                        .filter(|i| !matches!(i.state, InvoiceState::Confirmed | InvoiceState::Expired | InvoiceState::Archived))
                        .map(|i| i.shard_id),
                );
            }
        }
        ids.sort_unstable();
        ids.dedup();
        ids
    }

    /// One thin sync round for each followed shard: derive the anchor from the verified
    /// beacon state when it is missing, then tip poll / blocks / session against every Keystone.
    async fn thin_shard_rounds(
        &self,
        http: &reqwest::Client,
        urls: &[String],
        (network, genesis_file, required): (String, Option<String>, usize),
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
        for shard_id in targets {
            let mut params = ThinShardParams::from_genesis(&genesis, shard_id);
            let mut entry: ShardThin = self.client.read().await.thin_shard(shard_id).unwrap_or_default();
            params.dynamic_activation = entry.dynamic_activation;
            params.epoch_counts = entry.epoch_counts.clone();
            let beacon = self.client.read().await.thin_beacon_slot().and_then(|s| s.state().cloned());
            // DYN-1: a shard an expand vote opened is found from verified epoch records, never guessed.
            if params.is_dynamic() && params.activation_height().is_none() {
                let Some(beacon) = beacon.as_ref() else {
                    entry.note = Some("awaiting_activation");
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
            }
            let Some(activation) = params.activation_height() else {
                entry.note = Some("awaiting_activation");
                self.client.write().await.set_thin_shard(shard_id, entry);
                continue;
            };
            if entry.anchor.is_none() {
                let Some(beacon) = beacon.as_ref() else {
                    entry.note = Some("awaiting_anchor");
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
                self.client.write().await.set_thin_shard(shard_id, entry);
                continue;
            };
            // V7 / DAA-C1: the epoch counts the admissible range of this shard's blocks needs.
            if let Some(beacon) = beacon.as_ref() {
                if let Err(e) = ensure_epoch_counts(http, urls, beacon, genesis.bitcoin_anchor_hash, &params, &mut entry.epoch_counts).await {
                    log::warn!("thin shard sync: shard {shard_id} epoch records: {e}");
                }
                params.epoch_counts = entry.epoch_counts.clone();
            }
            entry.note = None;
            let report =
                crate::mmr_client::thin_sync::thin_shard_round(http, urls, &params, anchor, required, &mut entry.slot).await;
            let mut client = self.client.write().await;
            client.set_thin_shard(shard_id, entry);
            if let Some(verified) = report.disagreement {
                client.report_shard_disagreement(verified).await;
            }
        }
    }

    /// MNT-2/3/4: fetch light-client chain summaries and reconcile trust state.
    /// Returns `(label, result)` pairs for optional HTTP notification wiring.
    pub async fn sync_peer_chain_summaries(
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
            self.thin_shard_rounds(&http, &urls, thin_args).await;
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
                    })
                    .await;
            }
            let reconcile_result = client.reconcile_beacon_summaries(beacon_responses).await;
            drop(client);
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
            drop(client);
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
        "label": format!("Shard {shard_id}"),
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
        "label": if is_beacon { "Beacon".to_string() } else { format!("Shard {}", shard_idx) },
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
    Json(json!({ "status": "healthy", "uptime_secs": s.start_time.elapsed().as_secs() }))
}

async fn wallet_address(WalletSel(wallet): WalletSel) -> impl IntoResponse {
    let w = wallet.read().await;
    Json(json!({ "address": w.address() }))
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

async fn wallet_send(
    State(s): State<FilamentAppState>,
    WalletSel(sel_wallet): WalletSel,
    Json(req): Json<SendRequest>,
) -> axum::response::Response {
    let (shard_id, amount_atoms) = (req.shard_id, req.amount_atoms);
    // FIL-BEACON-1: `beacon: true` sends beacon coins; tip must be the thin verified height
    // under `--thin-sync` (ChainState.tip stays at genesis and would stamp expiry=144).
    let tip = if req.beacon {
        let client = s.client.read().await;
        let tip = client.beacon_tip_height().await;
        let ready = tip > 0
            || client.thin_beacon_slot().is_some()
            || client.get_beacon_state().await.is_ok();
        if !ready {
            return (StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({ "error": "the beacon chain not synced yet — a send needs its verified tip" }))).into_response();
        }
        tip
    } else {
        match crate::mmr_client::escrow_api::local_tip(&*s.client.read().await, Some(shard_id)).await {
            Some(t) => t,
            None => {
                return (StatusCode::SERVICE_UNAVAILABLE,
                    Json(json!({ "error": format!("shard {} not synced yet — a send needs its verified tip", shard_id + 1) }))).into_response();
            }
        }
    };
    let wallet = sel_wallet.read().await;
    match wallet.submit_transaction(&req, tip).await {
        Ok(resp) => {
            let preview = &req.to[..8.min(req.to.len())];
            s.notify("INFO", "wallet", "Transaction submitted",
                &format!("Sent {} atoms to {}…", amount_atoms, preview), Some("wallet"));
            // FI-5: start watching this txid (the watcher follows shard transactions only).
            if !req.beacon {
                s.watch_tx(resp.txid.clone(), shard_id, amount_atoms);
            }
            (StatusCode::OK, Json(resp)).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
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
    };

    // Select UTXOs from the wallet's cached UTXO set
    let wallet = sel_wallet.read().await;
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
            let preview = &req.to[..8.min(req.to.len())];
            s.notify("INFO", "wallet",
                "Transaction signed",
                &format!("Schnorr-signed tx {} → {}…", &txid[..8], preview),
                Some("wallet"));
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
    let wallet = sel_wallet.read().await;
    match wallet.sign_portal_auth(&nonce) {
        Ok(out) => {
            s.notify(
                "INFO",
                "wallet",
                "Portal auth challenge signed",
                &format!("addr {}…", &out.address[..8.min(out.address.len())]),
                Some("wallet"),
            );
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

/// MNT-5 / PD-INT verification: beacon trust floor snapshot shared by HTTP
/// `GET /sync/trust`, Tauri `get_peer_trust`, and integration tests.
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
    let followed = if cfg.thin_sync {
        client.read().await.thin_shard(shard_id).filter(|t| t.followable())
    } else {
        None
    };
    let http = reqwest::Client::new();
    let state = followed
        .as_ref()
        .filter(|e| e.slot.status(Instant::now()) == "synced")
        .and_then(|e| e.slot.state());
    crate::mmr_client::thin_shard::verify_output(
        &http, &endpoints, state, shard_id, height, output_idx, recipient, amount_atoms, required,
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
    s.notify(
        if verdict.valid { "INFO" } else { "WARN" },
        "proof",
        if verdict.valid { "Proof verified" } else { "Proof failed" },
        &format!("shard {} height {} output {} ({})", req.shard_id, height, output_idx, verdict.assurance),
        Some("proofs"),
    );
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
    let ring = s.notifs.lock().unwrap();
    let items = ring.since(q.since.unwrap_or(0), q.n.unwrap_or(50), q.severity.as_deref());
    let critical_unread = ring.critical_count();
    let last_id = ring.next_id.saturating_sub(1);
    drop(ring);
    Json(json!({ "items": items, "critical_unread": critical_unread, "last_id": last_id }))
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
    Json(s.config.read().await.clone())
}

async fn config_set(
    State(s): State<FilamentAppState>,
    Json(new_cfg): Json<FilamentNodeConfig>,
) -> impl IntoResponse {
    let eps = new_cfg.effective_keystone_endpoints(None);
    let eps_for_accounts = eps.clone();
    let indexers = new_cfg.indexer_endpoints.clone();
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
    s.log("INFO", "Config updated and persisted to disk", "config");
    Json(json!({ "ok": true }))
}

// ── /wallet/broadcast ───────────��─────────────────────────────────────────────

#[derive(Deserialize)]
struct BroadcastRequest {
    tx_hex:   String,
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
    Json(req): Json<BroadcastRequest>,
) -> axum::response::Response {
    // FIL-BCAST-1: raw bytes to Keystone POST /mempool/submit (there is no Keystone
    // /wallet/broadcast route; this used to forward JSON there and always failed).
    let endpoints = s.config.read().await.effective_keystone_endpoints(None);
    let target = (!req.beacon).then_some(req.shard_id);
    match crate::mmr_client::keystone_submit::broadcast_hex_chain(&reqwest::Client::new(), &endpoints, target, &req.tx_hex).await {
        Ok(json) => {
            if let Some(txid) = json.get("txid").and_then(|v| v.as_str()) {
                s.notify("INFO", "wallet", "Transaction broadcast", &format!("tx {}… accepted by Keystone", &txid[..8.min(txid.len())]), Some("wallet"));
                if !req.beacon {
                    s.watch_tx(txid.to_string(), req.shard_id, 0);
                }
            }
            (StatusCode::OK, Json(json)).into_response()
        }
        Err(e) => (StatusCode::BAD_GATEWAY, Json(json!({ "error": e }))).into_response(),
    }
}

// ── Accounts (FIL-ACCOUNTS-1) ────────────────────────────────────────────────
//
// `main` is the account the process started with. Every wallet route above (`/wallet/address`, `balance`, `utxos`,
// `history`, `send`, `sign`, `sign-message`) takes `?account=<id>` (or the header `x-filament-account`) and acts on
// that account's wallet; without it they act on `main`. Escrow, IPP, invoices and the address book stay on `main`.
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
        let from_query = parts.uri.query().and_then(|q| {
            q.split('&').find_map(|kv| kv.strip_prefix("account=").map(|v| v.to_string()))
        });
        let from_header = parts.headers.get("x-filament-account").and_then(|v| v.to_str().ok()).map(|v| v.to_string());
        let id = from_query.or(from_header);
        match state.accounts.read().await.wallet(id.as_deref()) {
            Ok(w) => Ok(WalletSel(w)),
            Err(e) => Err((StatusCode::NOT_FOUND, Json(json!({ "error": e }))).into_response()),
        }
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
        .route("/wallet/fee",       get(wallet_fee_estimate))
        .route("/wallet/sign",      post(wallet_sign))
        .route("/wallet/sign-message", post(wallet_sign_message))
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
    InvoiceStore, InvoiceState, InvoiceError, decode_hex32, encode_hex32,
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
    #[serde(default)]
    memo:           String,
    #[serde(default)]
    expiry_height:  u32,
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
    match store.create(recipient, body.amount_atoms, body.shard_id, body.memo, body.expiry_height, now_ms()) {
        Ok(id) => {
            // FUD-5: register WatchAddress so Keystone can push inclusion notifs.
            s.client.write().await.watch_address(recipient, body.shard_id);
            // The shard tip now: the late-payment indexer backfill ignores outputs mined before it.
            {
                let cfg = s.config.read().await.clone();
                if let Some(tip) = current_shard_tip(&s.client, &cfg.all_keystone_endpoints(), body.shard_id, cfg.required_keystones()).await {
                    let _ = store.set_created_tip(&id, tip);
                }
            }
            (StatusCode::OK, Json(json!({ "invoice_id": base64url_encode16(&id) }))).into_response()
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
    name:     Option<String>,
    shard_id: Option<u16>,
    notes:    Option<String>,
}

async fn contacts_update(
    State(s): State<FilamentAppState>,
    Path(id): Path<String>,
    Json(b): Json<UpdateContactBody>,
) -> axum::response::Response {
    match contact_store_open(&*s.config.read().await) {
        Ok(store) => match store.update(&id, b.name, b.shard_id, b.notes) {
            Ok(c)  => (StatusCode::OK, Json(json!(c))).into_response(),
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

async fn escrow_store(s: &FilamentAppState) -> Result<EscrowStore, axum::response::Response> {
    escrow_api::open_store(&s.config.read().await.data_dir).map_err(escrow_error)
}

fn escrow_reply<T: Serialize>(r: Result<T, EscrowApiError>) -> axum::response::Response {
    match r {
        Ok(v) => (StatusCode::OK, Json(json!(v))).into_response(),
        Err(e) => escrow_error(e),
    }
}

async fn escrow_list(State(s): State<FilamentAppState>) -> axum::response::Response {
    let store = match escrow_store(&s).await { Ok(st) => st, Err(r) => return r };
    let indexers = s.config.read().await.indexer_endpoints.clone();
    for w in escrow_api::sync_outpoints(&store, &reqwest::Client::new(), &indexers).await {
        log::warn!("escrow funding watch: {w}");
    }
    let client = s.client.read().await;
    escrow_reply(escrow_api::list(&store, &client).await)
}

async fn escrow_open(
    State(s): State<FilamentAppState>,
    Json(req): Json<escrow_api::OpenEscrowRequest>,
) -> axum::response::Response {
    let store = match escrow_store(&s).await { Ok(st) => st, Err(r) => return r };
    let wallet = s.wallet.read().await;
    let client = s.client.read().await;
    let r = escrow_api::open(&store, &wallet, &client, &req).await;
    drop(client);
    drop(wallet);
    if let Ok(v) = &r {
        s.notify("INFO", "wallet", "Escrow policy stored",
            &format!("escrow {} — back up the policy before funding", v.record.id), Some("providers"));
        // IPP-WATCH-1: have Keystone push the funding outputs of this escrow.
        let data_dir = std::path::PathBuf::from(&s.config.read().await.data_dir);
        register_escrow_watches(&mut *s.client.write().await, &data_dir);
    }
    escrow_reply(r)
}

// ── Instant payment provider (IPP-MSG-1 wiring; `ipp_api`) ───────────────────

/// `POST /ipp/open` — open a balance with a provider; stores the escrow with its endpoint and session.
async fn ipp_open(
    State(s): State<FilamentAppState>,
    Json(req): Json<ipp_api::IppOpenRequest>,
) -> axum::response::Response {
    let store = match escrow_store(&s).await { Ok(st) => st, Err(r) => return r };
    let r = {
        let wallet = s.wallet.read().await;
        let client = s.client.read().await;
        ipp_api::open(&store, &wallet, &client, &req).await
    };
    if let Ok(v) = &r {
        s.notify("INFO", "wallet", "Balance opened with provider",
            &format!("escrow {} — fund {} (policy hash), then tell the provider", v.record.id, v.record.policy_hash_hex), Some("providers"));
        let data_dir = std::path::PathBuf::from(&s.config.read().await.data_dir);
        register_escrow_watches(&mut *s.client.write().await, &data_dir);
    }
    escrow_reply(r)
}

/// `POST /ipp/escrow/{id}/funding` — tell the provider the funding is in a block.
async fn ipp_funding(
    State(s): State<FilamentAppState>,
    Path(id): Path<String>,
    Json(req): Json<ipp_api::IppFundingRequest>,
) -> axum::response::Response {
    let store = match escrow_store(&s).await { Ok(st) => st, Err(r) => return r };
    let wallet = s.wallet.read().await;
    escrow_reply(ipp_api::funding(&wallet, &store, &id, &req).await)
}

/// `POST /ipp/escrow/{id}/pay` — sign the payer's half, hand it to the provider, return the commitment.
async fn ipp_pay(
    State(s): State<FilamentAppState>,
    Path(id): Path<String>,
    Json(req): Json<ipp_api::IppPayRequest>,
) -> axum::response::Response {
    let store = match escrow_store(&s).await { Ok(st) => st, Err(r) => return r };
    let wallet = s.wallet.read().await;
    let client = s.client.read().await;
    let r = ipp_api::pay(&store, &wallet, &client, &id, &req).await;
    if let Ok(v) = &r {
        s.notify("INFO", "wallet", "Payment committed by provider",
            &format!("tx {}… — the provider completes it when the merchant confirms delivery", &v.txid[..8]), Some("providers"));
    }
    escrow_reply(r)
}

/// `POST /ipp/delivery-confirm` — merchant: confirm delivery; the provider completes and broadcasts.
async fn ipp_delivery_confirm(
    State(s): State<FilamentAppState>,
    Json(req): Json<ipp_api::IppDeliveryRequest>,
) -> axum::response::Response {
    let wallet = s.wallet.read().await;
    escrow_reply(ipp_api::delivery_confirm(&wallet, &req).await)
}

async fn escrow_outpoint_add(
    State(s): State<FilamentAppState>,
    Path(id): Path<String>,
    Json(o): Json<EscrowOutpoint>,
) -> axum::response::Response {
    let store = match escrow_store(&s).await { Ok(st) => st, Err(r) => return r };
    escrow_reply(escrow_api::add_outpoint(&store, &id, o))
}

async fn escrow_outpoint_remove(
    State(s): State<FilamentAppState>,
    Path((id, height, idx)): Path<(String, u32, u16)>,
) -> axum::response::Response {
    let store = match escrow_store(&s).await { Ok(st) => st, Err(r) => return r };
    escrow_reply(escrow_api::remove_outpoint(&store, &id, height, idx))
}

async fn escrow_backup_export(State(s): State<FilamentAppState>) -> axum::response::Response {
    let store = match escrow_store(&s).await { Ok(st) => st, Err(r) => return r };
    escrow_reply(escrow_api::export_backup(&store))
}

async fn escrow_backup_import(
    State(s): State<FilamentAppState>,
    Json(backup): Json<Value>,
) -> axum::response::Response {
    let store = match escrow_store(&s).await { Ok(st) => st, Err(r) => return r };
    let r = escrow_api::import_backup(&store, &backup).map(|added| json!({ "added": added }));
    if r.is_ok() {
        let data_dir = std::path::PathBuf::from(&s.config.read().await.data_dir);
        register_escrow_watches(&mut *s.client.write().await, &data_dir);
    }
    escrow_reply(r)
}

async fn escrow_pay(
    State(s): State<FilamentAppState>,
    Path(id): Path<String>,
    Json(req): Json<escrow_api::PayRequest>,
) -> axum::response::Response {
    let store = match escrow_store(&s).await { Ok(st) => st, Err(r) => return r };
    let wallet = s.wallet.read().await;
    let client = s.client.read().await;
    let r = escrow_api::pay(&store, &wallet, &client, &id, &req).await;
    if let Ok(v) = &r {
        s.notify("INFO", "wallet", "Escrow payment signed (payer half)",
            &format!("tx {}… — waiting for the provider's signature", &v.txid[..8]), Some("providers"));
    }
    escrow_reply(r)
}

async fn escrow_recover(
    State(s): State<FilamentAppState>,
    Path(id): Path<String>,
    Json(req): Json<escrow_api::RecoverRequest>,
) -> axum::response::Response {
    let store = match escrow_store(&s).await { Ok(st) => st, Err(r) => return r };
    let built = {
        let wallet = s.wallet.read().await;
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
                s.notify("INFO", "wallet", "Escrow recovery broadcast",
                    &format!("tx {}… returns {} atoms", &resp.txid[..8], resp.value_atoms), Some("providers"));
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

    let encrypted = match crate::mmr_client::f2f_crypto::f2f_encrypt(&recip_pk, &plaintext) {
        Ok(b) => b,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    };

    s.client.read().await.send_relay_message(to_bytes, encrypted);
    Json(json!({ "ok": true })).into_response()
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
/// (`FilamentNodeConfig::light_client_summary_urls`, same host as the
/// wallet-ops endpoints, different port — see that method's doc) and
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
    match &result {
        Ok(outcome) if outcome.disagreement => {
            s.notify(
                "WARN",
                category,
                "Keystone peers disagree on chain state",
                &format!(
                    "Configured Keystone light-client endpoints reported different {label} chain weight or tip height — one may be stale, lagging, or withholding a heavier chain."
                ),
                Some(category),
            );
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

async fn background_task(s: FilamentAppState) {
    let mut interval = tokio::time::interval(Duration::from_secs(5));
    let mut wallet_tick: u32 = 0;
    let mut sync_peer_tick: u32 = 0;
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
                    label: format!("Shard {}", shard_id),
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
                        label: format!("Shard {id}"),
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
            match s.runtime().refresh_wallet_from_keystone().await {
                Ok(outcome) if outcome.disagreement => {
                    s.notify("WARN", "wallet", "Keystone endpoints disagree",
                        "Configured Keystone endpoints returned different wallet data for this address — one may be stale, lagging, or censoring. Cross-check before trusting a large balance change.",
                        Some("wallet"));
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
        {
            let now_ms = SystemTime::now().duration_since(UNIX_EPOCH)
                .unwrap_or_default().as_millis() as u64;
            let stale_ms = 86_400_000u64; // 24 h

            let pending_snap: Vec<PendingTxMeta> = {
                let map = s.pending_txids.lock();
                map.map(|g| g.values().cloned().collect()).unwrap_or_default()
            };

            if !pending_snap.is_empty() {
                let mut history = s.wallet.read().await.history().to_vec();
                for w in s.accounts.read().await.extra_wallets() {
                    history.extend(w.read().await.history().iter().cloned());
                }
                let mut confirmed_ids: Vec<String> = Vec::new();
                let mut mempool_ids:   Vec<String> = Vec::new();
                let mut stale_ids:     Vec<String> = Vec::new();

                for meta in &pending_snap {
                    if now_ms.saturating_sub(meta.submitted_ms) > stale_ms {
                        stale_ids.push(meta.txid.clone());
                        continue;
                    }
                    if let Some(entry) = history.iter().find(|h| h.txid == meta.txid) {
                        if entry.confirmations >= 1 {
                            confirmed_ids.push(meta.txid.clone());
                            s.notify("INFO", "wallet", "Transaction confirmed",
                                &format!("txid {}… confirmed ({} confs)",
                                    &meta.txid[..8.min(meta.txid.len())], entry.confirmations),
                                Some("wallet"));
                            let _ = s.sse_tx.send(json!({
                                "type":          "tx_confirmed",
                                "txid":          meta.txid,
                                "shard_id":      meta.shard_id,
                                "confirmations": entry.confirmations,
                                "height":        entry.height,
                            }).to_string());
                        } else if !meta.seen_in_mempool {
                            mempool_ids.push(meta.txid.clone());
                            let _ = s.sse_tx.send(json!({
                                "type":     "tx_mempool",
                                "txid":     meta.txid,
                                "shard_id": meta.shard_id,
                            }).to_string());
                        }
                    }
                }

                if let Ok(mut map) = s.pending_txids.lock() {
                    for id in &confirmed_ids { map.remove(id); }
                    for id in &stale_ids    { map.remove(id); }
                    for id in &mempool_ids  {
                        if let Some(m) = map.get_mut(id) { m.seen_in_mempool = true; }
                    }
                }
            }
        }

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

    // MNT-4: surface peer disagreement to the UI via SSE.
    {
        let sse_tx = state.sse_tx.clone();
        state.client.write().await.subscribe(Arc::new(move |event| {
            let ClientEvent::PeerDisagreement { chain_type, verified_peers } = event else {
                return;
            };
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
        })).await;
    }

    tokio::spawn(background_task(state.clone()));

    let app = Router::new()
        .route("/health",           get(health))
        .merge(wallet_account_routes())
        .route("/chain/all",        get(chain_all))
        .route("/chain/beacon",     get(chain_beacon))
        .route("/chain/shard/{id}", get(chain_shard))
        .route("/sync/status",      get(sync_status))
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
        .route("/contacts",                get(contacts_list).post(contacts_add))
        .route("/contacts/{id}",           get(contacts_get).put(contacts_update).delete(contacts_delete))
        .route("/escrow",                  get(escrow_list))
        .route("/escrow/open",             post(escrow_open))
        .route("/ipp/open",                post(ipp_open))
        .route("/ipp/escrow/{id}/funding", post(ipp_funding))
        .route("/ipp/escrow/{id}/pay",     post(ipp_pay))
        .route("/ipp/delivery-confirm",    post(ipp_delivery_confirm))
        .route("/escrow/backup",           get(escrow_backup_export).post(escrow_backup_import))
        .route("/escrow/{id}/outpoints",   post(escrow_outpoint_add))
        .route("/escrow/{id}/outpoints/{height}/{idx}", delete(escrow_outpoint_remove))
        .route("/escrow/{id}/pay",         post(escrow_pay))
        .route("/escrow/{id}/recover",     post(escrow_recover))
        .route("/f2f/pubkey",              get(f2f_pubkey))
        .route("/f2f/messages",            get(f2f_messages))
        .route("/f2f/send",                post(f2f_send))
        .with_state(state);
    // Every route: refuse web pages that are not allowed to use this wallet.
    let app = local_access::protect(app, local_access::LocalAccessPolicy::from_env());

    let addr = format!("127.0.0.1:{}", port);
    info!("Filament HTTP server listening on http://{}", addr);
    let listener = tokio::net::TcpListener::bind(&addr).await?;
    axum::serve(listener, app).await?;
    Ok(())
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
}

#[cfg(test)]
mod escrow_route_tests {
    use super::*;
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
            unlock_height: h,
            shard_id: None,
            provider_label: "Northwind Pay".into(),
            min_lead_blocks: None,
        }
    }

    #[tokio::test]
    async fn open_fund_pay_backup_and_early_recover() {
        let dir = tempfile::tempdir().unwrap();
        let s = state(dir.path(), true).await;

        // H too close to the verified tip (0 + 144 lead) is refused.
        let (code, _) = body(escrow_open(State(s.clone()), Json(open_req(100))).await).await;
        assert_eq!(code, StatusCode::BAD_REQUEST);

        let (code, v) = body(escrow_open(State(s.clone()), Json(open_req(500))).await).await;
        assert_eq!(code, StatusCode::OK, "{v}");
        assert_eq!(v["state"], "empty");
        assert_eq!(v["backed_up"], false);
        let id = v["id"].as_str().unwrap().to_string();

        let o = EscrowOutpoint { height: 3, output_idx: 1, value_atoms: 10_000 };
        let (code, _) = body(escrow_outpoint_add(State(s.clone()), Path(id.clone()), Json(o)).await).await;
        assert_eq!(code, StatusCode::OK);
        let (_, list) = body(escrow_list(State(s.clone())).await).await;
        assert_eq!(list[0]["state"], "open");
        assert_eq!(list[0]["value_atoms"], 10_000);

        let pay = escrow_api::PayRequest {
            to_hex: "77".repeat(32),
            amount_atoms: 4_000,
            fee_atoms: 200,
            outpoints: None,
            min_blocks_left: None,
        };
        let (code, v) = body(escrow_pay(State(s.clone()), Path(id.clone()), Json(pay)).await).await;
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
        let (code, _) = body(escrow_recover(State(s.clone()), Path(id.clone()), Json(rec)).await).await;
        assert_eq!(code, StatusCode::BAD_REQUEST);

        // Backup export marks it backed up; import into a fresh wallet restores it.
        let (code, backup) = body(escrow_backup_export(State(s.clone())).await).await;
        assert_eq!(code, StatusCode::OK);
        let (_, list) = body(escrow_list(State(s.clone())).await).await;
        assert_eq!(list[0]["backed_up"], true);
        let other = tempfile::tempdir().unwrap();
        let s2 = state(other.path(), true).await;
        let (code, v) = body(escrow_backup_import(State(s2.clone()), Json(backup)).await).await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(v["added"], 1);

        let (code, _) = body(
            escrow_outpoint_remove(State(s.clone()), Path((id.clone(), 3, 1))).await,
        )
        .await;
        assert_eq!(code, StatusCode::OK);
        let (code, _) = body(escrow_outpoint_remove(State(s), Path(("nope".into(), 3, 1))).await).await;
        assert_eq!(code, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn watch_only_wallet_cannot_open() {
        let dir = tempfile::tempdir().unwrap();
        let s = state(dir.path(), false).await;
        let (code, v) = body(escrow_open(State(s), Json(open_req(500))).await).await;
        assert_eq!(code, StatusCode::BAD_REQUEST);
        assert!(v["error"].as_str().unwrap().contains("signing key"));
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
        let (code, v) = body(ipp_delivery_confirm(State(s), Json(req)).await).await;
        assert_eq!(code, StatusCode::BAD_REQUEST);
        assert!(v["error"].as_str().unwrap().contains("signing key"), "{v}");

        // Plain http to a remote host is refused, with a hot key present.
        let s = state(dir.path(), true).await;
        let req = ipp_api::IppDeliveryRequest {
            provider_url: "http://provider.example".into(),
            provider_pk_hex: provider_pk,
            payment_request_id: "r1".into(),
        };
        let (code, v) = body(ipp_delivery_confirm(State(s.clone()), Json(req)).await).await;
        assert_eq!(code, StatusCode::BAD_REQUEST);
        assert!(v["error"].as_str().unwrap().contains("https"), "{v}");

        // An escrow with no provider session cannot be reported to a provider.
        let (code, v) = body(escrow_open(State(s.clone()), Json(open_req(500))).await).await;
        assert_eq!(code, StatusCode::OK, "{v}");
        let id = v["id"].as_str().unwrap().to_string();
        let notice = ipp_api::IppFundingRequest { funding_txid_hex: hex::encode([9u8; 32]) };
        let (code, v) = body(ipp_funding(State(s), Path(id), Json(notice)).await).await;
        assert_eq!(code, StatusCode::BAD_REQUEST);
        assert!(v["error"].as_str().unwrap().contains("not opened through a provider"), "{v}");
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
    async fn fake_indexer(bob: String) -> String {
        let app = Router::new().route(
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
        assert_eq!(tx.inputs.iter().map(|i| (i.prev_height, i.prev_output_idx)).collect::<Vec<_>>(), vec![(20, 0)]);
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
        assert_eq!(post_json(format!("/wallet/send?account={bob_id}"), send).await.0, 200);

        // Backup needs the password; removal needs ?confirm=yes and deletes the key file.
        let (c, r) = post_json(format!("/accounts/{alice_id}/backup"), json!({ "password": "alice-password" })).await;
        assert_eq!(c, 200);
        assert!(r["backup"].as_str().unwrap().contains(alice["address"].as_str().unwrap()));
        assert_eq!(http.delete(format!("{base}/accounts/{alice_id}")).send().await.unwrap().status().as_u16(), 400);
        assert_eq!(http.delete(format!("{base}/accounts/{alice_id}?confirm=yes")).send().await.unwrap().status().as_u16(), 200);
        assert!(!dir.path().join("accounts").join(&alice_id).exists());
        assert_eq!(http.delete(format!("{base}/accounts/main?confirm=yes")).send().await.unwrap().status().as_u16(), 400);
    }
}
