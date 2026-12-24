//! Filament outbound ShishaNet client — dials Keystones, receives Path-2 notifs.
//!
//! Full nodes push `TxInclusionNotif` / `TxSpentNotif` / `TxRevertNotif` over
//! P2P to light-client peers, and a `newblock` tip header after apply. The
//! payment notices go into [`MultiChainClient`]. A tip header is handed to the
//! wake installed by the server: it can start the HTTP sync round, and it does
//! not itself become the verified tip. This dials configured P2P peers and
//! sends `WatchAddress` over the same connections.
//!
//! Dial sources (deduped):
//! 1. Explicit `manual_peers` / `shishanet://` / `--manual-peer` (ShishaNet ports)
//! 2. Hosts from Keystone REST URLs + `keystone_p2p_port`
//! 3. Live peer-cache entries

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{SocketAddr, ToSocketAddrs};
use std::sync::{Arc, Mutex, RwLock as StdRwLock};
use std::time::{Duration, Instant};

use filament_p2p::{
    shard_mask, Capabilities, LightClientInboundNotif, PeerManager, ShardMask, ShishaMessage, ShishaProtocol,
    MAX_RELAY_PAYLOAD, NODE_LIGHT, RELAY_TTL_BLOCKS,
};
use tokio::sync::{watch, RwLock};

use super::multi_chain_client::MultiChainClient;

/// First wait before a dial target that is not connected is dialed again, and the longest wait between dials.
const REDIAL_FIRST_DELAY: Duration = Duration::from_secs(6);
const REDIAL_MAX_DELAY: Duration = Duration::from_secs(60);

/// How often the nodes are asked for relayed messages, in ticks of the 5 s watch task.
const RELAY_POLL_TICKS: u32 = 6;
/// Relayed messages remembered as delivered. A node repeats a message on every request until it expires.
const RELAY_SEEN_MAX: usize = 4096;

/// Which relayed messages were already delivered, by hash of their bytes (a node's own ids are not trusted).
#[derive(Default)]
struct RelaySeen {
    ids: HashSet<[u8; 32]>,
    order: VecDeque<[u8; 32]>,
}

impl RelaySeen {
    /// True the first time `(recipient, payload)` is offered.
    fn first_time(&mut self, recipient: &[u8; 32], payload: &[u8]) -> bool {
        let id = *blake3::Hasher::new().update(recipient).update(payload).finalize().as_bytes();
        if !self.ids.insert(id) {
            return false;
        }
        self.order.push_back(id);
        if self.order.len() > RELAY_SEEN_MAX {
            if let Some(old) = self.order.pop_front() {
                self.ids.remove(&old);
            }
        }
        true
    }
}

/// Running Filament-side PeerManager + shutdown handle.
pub struct FilamentP2p {
    pub mgr: Arc<PeerManager>,
    shutdown_tx: watch::Sender<()>,
    /// Dial targets kept connected: a target that drops is dialed again with backoff.
    targets: Arc<Mutex<Vec<SocketAddr>>>,
    /// Set by the server after startup. A pushed tip header is passed here.
    tip_wake: Arc<StdRwLock<Option<TipWakeFn>>>,
}

type TipWakeFn = Arc<dyn Fn(u8, u16, Vec<u8>) + Send + Sync>;

/// Whether a pushed tip header should start an HTTP sync round.
///
/// `tip_height` is the verified tip, or `None` before the first verified state.
/// `tip_parent` is that tip header's `prev_mmr_root` when Filament still holds it.
/// A header at the verified height whose parent matches is the tip already held.
pub fn tip_push_needs_round(
    tip_height: Option<u32>,
    tip_parent: Option<[u8; 32]>,
    announced_height: u32,
    announced_parent: [u8; 32],
) -> bool {
    let Some(tip_height) = tip_height else { return true };
    if announced_height != tip_height {
        return true;
    }
    tip_parent != Some(announced_parent)
}

/// Height and `prev_mmr_root` of a packed tip header. `None` when the length is wrong.
pub fn announced_tip(chain_type: u8, header: &[u8]) -> Option<(u32, [u8; 32])> {
    let (height_at, prev_at, want) = match chain_type {
        0x00 => (48usize, 4usize, 150usize),
        0x01 => (0usize, 8usize, 136usize),
        _ => return None,
    };
    if header.len() != want {
        return None;
    }
    let height = u32::from_le_bytes(header[height_at..height_at + 4].try_into().ok()?);
    let prev = header[prev_at..prev_at + 32].try_into().ok()?;
    Some((height, prev))
}

impl FilamentP2p {
    /// Signal the PeerManager event loop to exit (best-effort).
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(());
    }

    /// Install the handler that receives a well-formed pushed tip header.
    pub fn set_tip_wake(&self, wake: TipWakeFn) {
        *self.tip_wake.write().expect("tip wake lock") = Some(wake);
    }

    /// Send `WatchAddress` to every connected Keystone.
    pub fn send_watch_address(&self, address: [u8; 32], shard_id: u16) {
        let msg = self.mgr.protocol().build_watch_address(address, shard_id);
        log::info!(
            "Filament P2P: sending WatchAddress shard_id={shard_id} address={}",
            hex::encode(address)
        );
        self.mgr.send_to_all_peers(msg);
    }

    /// Hand an encrypted message for `recipient` to every connected node, which holds it until the recipient asks.
    /// `Err` when it was handed to none. A node does not confirm that it stored the message.
    pub async fn send_relay_message(&self, recipient: [u8; 32], payload: Vec<u8>) -> Result<(), String> {
        if payload.len() > MAX_RELAY_PAYLOAD {
            return Err(format!("the message is {} bytes; a node relays at most {MAX_RELAY_PAYLOAD}", payload.len()));
        }
        let msg = ShishaMessage::RelayMessage { recipient, ttl_blocks: RELAY_TTL_BLOCKS, payload };
        match self.mgr.send_to_all_peers_counted(msg).await {
            0 => Err("no node is connected over P2P; the message was not sent".into()),
            _ => Ok(()),
        }
    }

    /// Resolve `host:port` and dial (used for live peer-add after startup).
    pub async fn dial_peer(&self, host: &str, port: u16) {
        match resolve_dial_addr(host, port) {
            Some(addr) => {
                log::info!("Filament P2P: dialing {addr}");
                {
                    let mut t = self.targets.lock().expect("targets poisoned");
                    if !t.contains(&addr) {
                        t.push(addr); // re-dialed after a drop, like the startup targets
                    }
                }
                self.mgr.connect(addr).await;
            }
            None => {
                log::warn!("Filament P2P: could not resolve {host}:{port}");
            }
        }
    }
}

/// The beacon genesis hash of a known network, derived from its preset (never from a stored
/// copy of the hash: the copy this replaced had drifted from the real testnet-stress hash and
/// would have refused every real peer). `None` for a network without a preset, and for `devnet`:
/// many unrelated local chains run as `devnet`, so its name does not identify one genesis.
pub fn genesis_hash_for_network(network: &str) -> Option<[u8; 32]> {
    use network_common::common::genesis::genesis::GenesisGenerator;
    use network_common::common::genesis::genesis_config::BeaconGenesisConfig;
    let cfg = match network {
        "mainnet" => BeaconGenesisConfig::mainnet(),
        "testnet1" => BeaconGenesisConfig::testnet1(),
        "testnet2" => BeaconGenesisConfig::testnet2(),
        "testnet3" => BeaconGenesisConfig::testnet3(),
        "testnet-stress" => BeaconGenesisConfig::testnet_stress(),
        _ => return None,
    };
    GenesisGenerator::beacon_genesis_hash(&cfg).ok()
}

/// Resolve a single host:port to a [`SocketAddr`] (first result wins).
pub fn resolve_dial_addr(host: &str, port: u16) -> Option<SocketAddr> {
    if let Ok(addr) = format!("{host}:{port}").parse::<SocketAddr>() {
        return Some(addr);
    }
    (host, port).to_socket_addrs().ok()?.next()
}

/// Extract hostname from a Keystone REST URL (`http://host:port/...`).
///
/// Port and path are stripped; IPv6 bracketed hosts are left as-is when present.
pub fn host_from_rest_endpoint(endpoint: &str) -> Option<String> {
    let without_scheme = endpoint
        .strip_prefix("https://")
        .or_else(|| endpoint.strip_prefix("http://"))
        .unwrap_or(endpoint);
    let authority = without_scheme.split('/').next()?.trim();
    if authority.is_empty() {
        return None;
    }
    // Bracketed IPv6: `[::1]:7379` or `[::1]`
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, _) = rest.split_once(']')?;
        if host.is_empty() {
            return None;
        }
        return Some(format!("[{host}]"));
    }
    // host:port — only strip if the tail parses as u16 (avoids `http:` false split).
    if let Some((h, port)) = authority.rsplit_once(':') {
        if port.parse::<u16>().is_ok() && !h.is_empty() {
            return Some(h.to_string());
        }
    }
    Some(authority.to_string())
}

/// Collect dial targets from manual peers, peer cache, and REST endpoint hosts.
pub fn collect_p2p_dial_addrs(
    manual_peers: &[(String, u16)],
    cache: Option<&crate::peer_cache::PeerCache>,
    rest_endpoints: &[String],
    keystone_p2p_port: u16,
) -> Vec<SocketAddr> {
    let mut out: Vec<SocketAddr> = Vec::new();
    let mut push = |host: &str, port: u16| {
        if let Some(addr) = resolve_dial_addr(host, port) {
            if !out.contains(&addr) {
                out.push(addr);
            }
        }
    };
    for (host, port) in manual_peers {
        push(host, *port);
    }
    if let Some(cache) = cache {
        for (host, port) in cache.live_peers() {
            push(&host, port);
        }
    }
    // Port 0: do not invent a dial from the REST host. SC-4's Keystone HTTP
    // is 127.0.0.1:18081 while ShishaNet listens on 127.0.0.21:18344; the
    // default port (18334) on the HTTP host is a refused connection and
    // hides real peer errors. Callers pass the real listen addresses as
    // manual_peers and set keystone_p2p_port to 0.
    if keystone_p2p_port != 0 {
        for ep in rest_endpoints {
            if let Some(host) = host_from_rest_endpoint(ep) {
                push(&host, keystone_p2p_port);
            }
        }
    }
    out
}

/// Mask of the shards this client tracks, including thin-sync shards, and of the beacon when `listen_beacon` is set.
fn tracked_mask(client: &MultiChainClient, listen_beacon: bool) -> ShardMask {
    let ids = client.shard_ids().into_iter().map(|id| id as u16).chain(client.thin_shard_ids());
    shard_mask(ids, listen_beacon)
}

/// Start a light-client PeerManager, wire inbound notifs → `MultiChainClient`,
/// dial `peers`, and spawn the event loop.
///
/// `genesis_hash` pins the chain: a node that announces another one is refused. `None` accepts any chain
/// of `network`.
pub async fn start_filament_p2p(
    network: &str,
    listen_addr: SocketAddr,
    dial_peers: Vec<SocketAddr>,
    client: Arc<RwLock<MultiChainClient>>,
    listen_beacon: bool,
    genesis_hash: Option<[u8; 32]>,
) -> Result<FilamentP2p, String> {
    let (shutdown_tx, shutdown_rx) = watch::channel(());

    let caps = Capabilities {
        services: NODE_LIGHT, // no NODE_NETWORK → classified as light client
        user_agent: "/Filament:0.1.0/".into(),
        beacon_height: 0,
        shard_heights: vec![],
        nonce: rand::random(),
        listen_addr,
        subscription_mask: tracked_mask(&*client.read().await, listen_beacon),
    };

    let mut protocol = ShishaProtocol::new(network.to_string());
    if let Some(hash) = genesis_hash {
        protocol = protocol.with_genesis_hash(hash);
    }
    let mgr = PeerManager::new(protocol, caps, listen_addr, 32, shutdown_rx);

    let client_for_handler = Arc::clone(&client);
    let tip_wake: Arc<StdRwLock<Option<TipWakeFn>>> = Arc::new(StdRwLock::new(None));
    let tip_wake_for_handler = Arc::clone(&tip_wake);
    let relay_seen = Arc::new(Mutex::new(RelaySeen::default()));
    mgr.set_light_client_notif_handler(Arc::new(move |notif| {
        if let LightClientInboundNotif::TipHeader { chain_type, shard_id, header_bytes } = notif {
            if let Some(wake) = tip_wake_for_handler.read().expect("tip wake lock").clone() {
                wake(chain_type, shard_id, header_bytes);
            }
            return;
        }
        let client = Arc::clone(&client_for_handler);
        let relay_seen = Arc::clone(&relay_seen);
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let c = client.read().await;
                match notif {
                    LightClientInboundNotif::TipHeader { .. } => {}
                    LightClientInboundNotif::Inclusion {
                        shard_id,
                        height,
                        output_idx,
                        value_atoms,
                        address,
                        mmr_proof_bytes,
                    } => {
                        c.handle_tx_inclusion_notif(
                            shard_id,
                            height,
                            output_idx,
                            value_atoms,
                            address,
                            mmr_proof_bytes,
                        )
                        .await;
                    }
                    LightClientInboundNotif::Spent {
                        shard_id,
                        spend_height,
                        output_height,
                        output_idx,
                    } => {
                        c.handle_tx_spent_notif(shard_id, spend_height, output_height, output_idx)
                            .await;
                    }
                    LightClientInboundNotif::Revert {
                        shard_id,
                        height,
                        output_idx,
                    } => {
                        c.handle_tx_revert_notif(shard_id, height, output_idx).await;
                    }
                    LightClientInboundNotif::Relayed { recipient, payloads } => {
                        if !c.relay_recipients().contains(&recipient) {
                            return; // never asked for
                        }
                        for payload in payloads {
                            let new = payload.len() <= MAX_RELAY_PAYLOAD
                                && relay_seen.lock().expect("relay_seen poisoned").first_time(&recipient, &payload);
                            if new {
                                c.handle_relay_message(recipient, payload).await;
                            }
                        }
                    }
                }
            });
        }
    }));

    let mgr_run = Arc::clone(&mgr);
    tokio::spawn(async move {
        mgr_run.run().await;
    });

    // Wait briefly for the listener to bind (port 0 → ephemeral).
    let _ = tokio::time::timeout(Duration::from_secs(2), mgr.listen_addr()).await;

    for addr in &dial_peers {
        mgr.connect(*addr).await;
    }
    let targets = Arc::new(Mutex::new(dial_peers));

    // A dial target is dialed once above and never again unless this task does it: a Keystone that
    // restarted was otherwise never reached again and the Path-2 notification path stayed dead (soak
    // finding, Nov 12, 2026). A target that is not connected is dialed with a doubling delay (first
    // 6 s, so a handshake still in flight is not duplicated, up to 60 s); the delay resets once it is
    // connected.
    let mgr_redial = Arc::clone(&mgr);
    let targets_redial = Arc::clone(&targets);
    let mut shutdown_redial = shutdown_tx.subscribe();
    tokio::spawn(async move {
        let mut state: HashMap<SocketAddr, (Instant, Duration)> = HashMap::new();
        let mut ticker = tokio::time::interval(Duration::from_secs(1));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = shutdown_redial.changed() => break,
                _ = ticker.tick() => {
                    let connected = mgr_redial.connected_addrs().await;
                    let wanted: Vec<SocketAddr> = targets_redial.lock().expect("targets poisoned").clone();
                    let now = Instant::now();
                    for addr in wanted {
                        if connected.contains(&addr) {
                            state.remove(&addr);
                            continue;
                        }
                        let (next, delay) = *state
                            .entry(addr)
                            .or_insert((now + REDIAL_FIRST_DELAY, REDIAL_FIRST_DELAY));
                        if now < next {
                            continue;
                        }
                        log::info!("Filament P2P: {addr} is not connected; dialing again");
                        mgr_redial.connect(addr).await;
                        let delay = (delay * 2).min(REDIAL_MAX_DELAY);
                        state.insert(addr, (Instant::now() + delay, delay));
                    }
                }
            }
        }
    });

    // Keystone drops WatchAddress on disconnect. Re-send whenever a connection we have not seen
    // appears (`connections_total` changes with every new one, so a restart faster than one tick
    // still counts) and stop when Filament shuts down.
    let mgr_watch = Arc::clone(&mgr);
    let client_watch = Arc::clone(&client);
    let mut shutdown_watch = shutdown_tx.subscribe();
    tokio::spawn(async move {
        let mut last_total = mgr_watch.connections_total();
        let mut ticks_to_relay_poll = 0;
        let mut ticker = tokio::time::interval(Duration::from_secs(5));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = shutdown_watch.changed() => break,
                _ = ticker.tick() => {
                    let next = tracked_mask(&*client_watch.read().await, listen_beacon);
                    mgr_watch.set_subscription_mask(next);
                    let n = mgr_watch.peers().len();
                    let total = mgr_watch.connections_total();
                    // Nodes hold relayed messages until they are asked for them.
                    if n > 0 && (ticks_to_relay_poll == 0 || total != last_total) {
                        for recipient in client_watch.read().await.relay_recipients() {
                            mgr_watch.send_to_all_peers(ShishaMessage::GetRelayMessages { recipient, since_relay_id: [0; 8] });
                        }
                        ticks_to_relay_poll = RELAY_POLL_TICKS;
                    }
                    ticks_to_relay_poll = u32::saturating_sub(ticks_to_relay_poll, 1);
                    if n > 0 && total != last_total {
                        log::info!(
                            "Filament P2P: {n} peer(s), new connection(s) since the last look; replaying WatchAddress registrations"
                        );
                        client_watch.read().await.resend_watch_addresses();
                        last_total = total;
                    }
                }
            }
        }
    });

    Ok(FilamentP2p { mgr, shutdown_tx, targets, tip_wake })
}

#[cfg(test)]
mod tests {
    /// The protocol as `maybe_start_filament_p2p` sets it up for a built-in network.
    fn protocol_for_network(network: &str) -> ShishaProtocol {
        let p = ShishaProtocol::new(network.to_string());
        match genesis_hash_for_network(network) {
            Some(hash) => p.with_genesis_hash(hash),
            None => p,
        }
    }

    use super::*;
    use super::super::storage::InMemoryStorage;
    use filament_p2p::ShishaMessage;
    use tokio::sync::mpsc;

    #[test]
    fn a_pushed_tip_asks_for_a_round_unless_it_is_the_tip_already_held() {
        let parent = [3u8; 32];
        assert!(tip_push_needs_round(None, None, 4, parent));
        assert!(tip_push_needs_round(Some(4), Some(parent), 5, [9u8; 32]));
        assert!(tip_push_needs_round(Some(4), Some(parent), 3, parent));
        assert!(tip_push_needs_round(Some(4), Some(parent), 4, [8u8; 32]));
        assert!(tip_push_needs_round(Some(4), None, 4, parent));
        assert!(!tip_push_needs_round(Some(4), Some(parent), 4, parent));
    }

    #[test]
    fn announced_tip_reads_the_packed_height_and_parent() {
        let mut beacon = vec![0u8; 150];
        beacon[4..36].copy_from_slice(&[1u8; 32]);
        beacon[48..52].copy_from_slice(&9u32.to_le_bytes());
        assert_eq!(announced_tip(0x00, &beacon), Some((9, [1u8; 32])));
        let mut shard = vec![0u8; 136];
        shard[0..4].copy_from_slice(&6u32.to_le_bytes());
        shard[8..40].copy_from_slice(&[2u8; 32]);
        assert_eq!(announced_tip(0x01, &shard), Some((6, [2u8; 32])));
        assert_eq!(announced_tip(0x00, &beacon[..20]), None);
    }

    #[test]
    fn host_from_rest_strips_scheme_port_and_path() {
        assert_eq!(
            host_from_rest_endpoint("http://127.0.0.1:18092/wallet"),
            Some("127.0.0.1".into())
        );
        assert_eq!(
            host_from_rest_endpoint("https://keystone.example:7379"),
            Some("keystone.example".into())
        );
        assert_eq!(
            host_from_rest_endpoint("http://localhost"),
            Some("localhost".into())
        );
    }

    #[test]
    fn collect_rest_derived_dials_keystone_p2p_port() {
        let addrs = collect_p2p_dial_addrs(
            &[],
            None,
            &["http://127.0.0.1:18092".into()],
            28336,
        );
        assert_eq!(addrs, vec!["127.0.0.1:28336".parse().unwrap()]);
    }

    #[test]
    fn collect_dedupes_manual_and_rest_same_socket() {
        let addrs = collect_p2p_dial_addrs(
            &[("127.0.0.1".into(), 18334)],
            None,
            &["http://127.0.0.1:7379".into()],
            18334,
        );
        assert_eq!(addrs.len(), 1);
        assert_eq!(addrs[0], "127.0.0.1:18334".parse().unwrap());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn filament_p2p_inbound_inclusion_reaches_client() {
        let (event_tx, mut event_rx) = mpsc::unbounded_channel();
        let mut client = MultiChainClient::new(Box::new(InMemoryStorage::new()));
        client
            .subscribe(Arc::new(move |ev| {
                let _ = event_tx.send(ev);
            }))
            .await;

        let client = Arc::new(RwLock::new(client));
        let listen: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let p2p = start_filament_p2p("testnet1", listen, vec![], Arc::clone(&client), true, None)
            .await
            .expect("start p2p");

        let msg = ShishaMessage::TxInclusionNotif {
            shard_id: 0,
            height: 42,
            output_idx: 1,
            value_atoms: 1000,
            address: [0xABu8; 32],
            mmr_proof_bytes: vec![1, 2, 3],
        };
        p2p.mgr.inject_message_for_test(msg).await;

        let got = tokio::time::timeout(Duration::from_secs(2), event_rx.recv())
            .await
            .expect("timeout waiting for ClientEvent")
            .expect("channel closed");

        match got {
            crate::mmr_client::multi_chain_client::ClientEvent::TxInclusionReceived {
                height,
                output_idx,
                value_atoms,
                address,
                ..
            } => {
                assert_eq!(height, 42);
                assert_eq!(output_idx, 1);
                assert_eq!(value_atoms, 1000);
                assert_eq!(address, [0xABu8; 32]);
            }
            other => panic!("unexpected event: {other:?}"),
        }

        p2p.shutdown();
    }
    /// The hash the full node documents for testnet-stress. If this drifts, every
    /// real client is refused at the handshake, so it is pinned here on purpose.
    const TESTNET_STRESS_GENESIS: &str = "000003209cb9d6d5f025b849177c322c66bf0e814cdf3558132fbd0203000080";

    fn hex32(s: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, b) in out.iter_mut().enumerate() {
            *b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap();
        }
        out
    }

    #[test]
    fn testnet_stress_is_pinned_to_the_documented_genesis_hash() {
        let p = protocol_for_network("testnet-stress");
        assert_eq!(p.genesis_hash(), hex32(TESTNET_STRESS_GENESIS));
        assert_eq!(p.magic(), u32::from_le_bytes(*b"SHTS"));
    }

    #[test]
    fn named_networks_are_pinned_to_their_preset_genesis_except_devnet() {
        use network_common::common::genesis::genesis::GenesisGenerator;
        use network_common::common::genesis::genesis_config::BeaconGenesisConfig;
        // devnet's name does not identify a chain (every local soak genesis runs as devnet).
        assert_eq!(protocol_for_network("devnet").genesis_hash(), [0u8; 32], "devnet should be unpinned");
        for (net, cfg) in [
            ("mainnet", BeaconGenesisConfig::mainnet()),
            ("testnet1", BeaconGenesisConfig::testnet1()),
            ("testnet2", BeaconGenesisConfig::testnet2()),
            ("testnet3", BeaconGenesisConfig::testnet3()),
        ] {
            let want = GenesisGenerator::beacon_genesis_hash(&cfg).unwrap();
            assert_ne!(want, [0u8; 32]);
            assert_eq!(protocol_for_network(net).genesis_hash(), want, "{net}");
        }
    }

    #[test]
    fn an_unconfigured_network_is_unpinned_but_still_has_its_own_magic() {
        let p = protocol_for_network("my-private-net");
        assert_eq!(p.genesis_hash(), [0u8; 32]);
        assert_eq!(p.magic(), filament_p2p::magic_for_network("my-private-net"));
    }

    #[test]
    fn a_node_on_another_testnet_stress_chain_is_refused_by_the_overlay_protocol() {
        use filament_p2p::{NetAddr, VersionMessage, WIRE_VERSION};
        let p = protocol_for_network("testnet-stress");
        let mut theirs = VersionMessage::new(
            WIRE_VERSION,
            1,
            7,
            NetAddr::from_socket_addr("127.0.0.1:1".parse().unwrap(), 0),
            NetAddr::from_socket_addr("127.0.0.1:2".parse().unwrap(), 1),
        );
        theirs.genesis_hash = [0xAB; 32];
        assert!(p.check_peer_version(&theirs).unwrap_err().contains("genesis mismatch"));
        theirs.genesis_hash = hex32(TESTNET_STRESS_GENESIS);
        assert!(p.check_peer_version(&theirs).is_ok());
    }

    /// Soak finding (Nov 12, 2026): a dial target was connected once and never again after the connection
    /// closed. When the Keystone behind the target restarts on the same address, Filament must be connected again.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn filament_redials_a_keystone_that_restarted() {
        use filament_p2p::NODE_NETWORK;

        // A free loopback port the stand-in Keystone can bind, close, and bind again.
        let port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let keystone_addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();

        let start_keystone = || {
            let (stop_tx, stop_rx) = watch::channel(());
            let caps = Capabilities {
                services: NODE_NETWORK,
                user_agent: "/stub-keystone:0.1.0/".into(),
                beacon_height: 0,
                shard_heights: vec![],
                nonce: rand::random(),
                listen_addr: keystone_addr,
                subscription_mask: [0u8; 512],
            };
            let mgr = PeerManager::new(ShishaProtocol::new("testnet1".into()), caps, keystone_addr, 8, stop_rx);
            let run = Arc::clone(&mgr);
            tokio::spawn(async move { run.run().await });
            (mgr, stop_tx)
        };
        let (keystone, stop_keystone) = start_keystone();
        tokio::time::timeout(Duration::from_secs(2), keystone.listen_addr()).await.expect("keystone bound");

        let client = Arc::new(RwLock::new(MultiChainClient::new(Box::new(InMemoryStorage::new()))));
        let p2p = start_filament_p2p("testnet1", "127.0.0.1:0".parse().unwrap(), vec![keystone_addr], Arc::clone(&client), true, None)
            .await
            .expect("start p2p");

        async fn wait_connected(what: &str, secs: u64, mgr: &Arc<PeerManager>, want: usize) {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(secs);
            while mgr.connected_addrs().await.len() != want {
                assert!(tokio::time::Instant::now() < deadline, "timed out waiting for: {what}");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
        wait_connected("first connection", 10, &p2p.mgr, 1).await;
        let first_total = p2p.mgr.connections_total();

        // The Keystone goes away (its process is killed) ...
        let _ = stop_keystone.send(());
        wait_connected("the connection to drop", 10, &p2p.mgr, 0).await;
        // ... and comes back on the same address.
        let (_keystone2, _stop2) = start_keystone();
        wait_connected("a new connection after the restart", 40, &p2p.mgr, 1).await;
        assert!(p2p.mgr.connections_total() > first_total, "a new connection means a new peer id");

        p2p.shutdown();
    }

    #[test]
    fn collect_port_zero_skips_rest_keeps_manual() {
        let addrs = collect_p2p_dial_addrs(
            &[("127.0.0.21".into(), 18344), ("127.0.0.22".into(), 18346)],
            None,
            &["http://127.0.0.1:18081".into(), "http://127.0.0.1:18082".into()],
            0,
        );
        assert_eq!(addrs, ["127.0.0.21:18344".parse().unwrap(), "127.0.0.22:18346".parse().unwrap()]);
    }

    #[tokio::test]
    async fn listen_beacon_decides_the_beacon_bit() {
        let client = Arc::new(RwLock::new(MultiChainClient::new(Box::new(InMemoryStorage::new()))));
        for listen_beacon in [true, false] {
            let p2p = start_filament_p2p("testnet1", "127.0.0.1:0".parse().unwrap(), vec![], Arc::clone(&client), listen_beacon, None)
                .await
                .unwrap();
            assert_eq!(p2p.mgr.subscription_mask()[0] & 1, listen_beacon as u8);
            // The 5-second refresh rebuilds the mask from the same flag.
            assert_eq!(tracked_mask(&*client.read().await, listen_beacon)[0] & 1, listen_beacon as u8);
            p2p.shutdown();
        }
    }
}
