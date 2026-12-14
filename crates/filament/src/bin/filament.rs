// crates/filament/src/bin/filament.rs — Filament light-client standalone HTTP binary
//
// Starts the Filament HTTP server (port 7380) backed by MultiChainClient
// MMR proof verifier and a watch-only wallet delegate.
//
// Moved here from `shisha-core` `src/bin/filament.rs` once Gap 9 made a
// the `filament` crate alone feasible (no monolith).
// The desktop app uses this crate.
//
// Web access to the HTTP API is restricted (see `mmr_client::local_access`):
// FILAMENT_PORTAL_ORIGINS (default: the hosted testnet portal; sign-in routes only)
// and FILAMENT_ALLOWED_ORIGINS (default: none; every route).
//
// Usage:
//   filament [--network <testnet|testnet1|testnet2|mainnet|devnet|testnet-stress>]
//             [--port <port>] [--keystone <http://host:port>]
//             [--keystone-extra <http://host:port>]...
//             [--manual-peer <host:port>]... [--keystone-p2p-port <port>]
//             [--keystone-summary-port <port>] [--genesis-file <path>]
//             [--data-dir <path>] [--p2p-listen <host:port>] [--disable-p2p]
//             [--indexer <http://host:port>]... [--genesis <genesis_<network>.toml>]
//             [--portal-url <https://host>]
//
// --genesis: the network genesis file the nodes load; block 0 of the beacon chain is
// generated from it (same GenesisGenerator as Keystone). Without it Filament has no
// verified chain. A file that does not load stops startup.
//
// --indexer (repeatable): Eratosthenes endpoints; the escrow funding watch reads
// /explorer/utxos?address=<P> there (IPP D14).
//
// --portal-url: the testnet portal API whose run card (GET /portal/scenario) the Network view shows
// through GET /network/run. Default https://portal-api.hcrn.net (DEFAULT_PORTAL_URL in filament_server.rs);
// --portal-url "" turns the run card off, so Filament contacts no portal.
//
// --keystone-summary-port sets light_client_summary_port. Default 0: each
// Keystone URL is polled on its own port, because Keystone serves the
// light-client routes on its main HTTP API. A non-zero value replaces every
// URL's port, for a Keystone that runs the separate opt-in summary server.
//
// Flags given on the command line win over a config.toml saved in --data-dir.
//
// MNT-1: --keystone-extra may be passed multiple times to configure
// additional Keystone endpoints alongside --keystone; wallet ops fan out to
// all of them rather than trusting a single node. See
// the multi-node trust design.
//
// Path-2 P2P dial sources:
//   • --keystone / REST endpoints → host + --keystone-p2p-port (default 18334;
//     0 skips this dial when the HTTP host is not the ShishaNet host)
//   • --manual-peer / manual_peers → explicit ShishaNet host:port
//   • peer cache; live POST /peers also dials after startup

use std::env;
use log::info;

use filament::mmr_client::filament_server::{FilamentNodeConfig, load_config_from_disk, start_server};
use filament::mmr_client::filament_wallet::FilamentWallet;
use filament::mmr_client::multi_chain_client::MultiChainClient;
use filament::mmr_client::storage::InMemoryStorage;

fn parse_manual_peer(spec: &str) -> Option<(String, u16)> {
    let (host, port_s) = spec.rsplit_once(':')?;
    let port: u16 = port_s.parse().ok()?;
    if host.is_empty() {
        return None;
    }
    Some((host.to_string(), port))
}

/// Flags whose value can equal the default, so "was it given" cannot be read from the value.
#[derive(Default)]
struct ExplicitFlags {
    summary_port: bool,
}

fn parse_args() -> (FilamentNodeConfig, String, ExplicitFlags) {
    let args: Vec<String> = env::args().collect();
    let mut cfg = FilamentNodeConfig::default();
    let mut explicit = ExplicitFlags::default();
    let mut address = env::var("FILAMENT_ADDRESS").unwrap_or_else(|_| "0".repeat(64));
    let mut disable_p2p = false;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--network" => {
                i += 1;
                if i < args.len() { cfg.network = args[i].clone(); }
            }
            "--port" => {
                i += 1;
                if i < args.len() {
                    if let Ok(p) = args[i].parse::<u16>() { cfg.port = p; }
                }
            }
            "--keystone" => {
                i += 1;
                if i < args.len() { cfg.keystone_endpoint = Some(args[i].clone()); }
            }
            "--genesis" => {
                i += 1;
                if i < args.len() { cfg.genesis_file = Some(args[i].clone()); }
            }
            "--indexer" => {
                i += 1;
                if i < args.len() { cfg.indexer_endpoints.push(args[i].clone()); }
            }
            "--portal-url" => {
                i += 1;
                if i < args.len() { cfg.portal_url = Some(args[i].clone()); }
            }
            "--keystone-extra" => {
                i += 1;
                if i < args.len() { cfg.keystone_rest_endpoints.push(args[i].clone()); }
            }
            "--manual-peer" => {
                i += 1;
                if i < args.len() {
                    if let Some((host, port)) = parse_manual_peer(&args[i]) {
                        cfg.upsert_manual_peer(host, port);
                    } else {
                        eprintln!("filament: bad --manual-peer {:?} (want host:port)", args[i]);
                    }
                }
            }
            "--keystone-p2p-port" => {
                i += 1;
                if i < args.len() {
                    if let Ok(p) = args[i].parse::<u16>() {
                        cfg.keystone_p2p_port = p;
                    }
                }
            }
            "--keystone-summary-port" => {
                i += 1;
                if i < args.len() {
                    if let Ok(p) = args[i].parse::<u16>() {
                        cfg.light_client_summary_port = p;
                        explicit.summary_port = true;
                    }
                }
            }
            "--p2p-listen" => {
                i += 1;
                if i < args.len() { cfg.p2p_listen = args[i].clone(); }
            }
            "--disable-p2p" => {
                disable_p2p = true;
            }
            "--address" => {
                i += 1;
                if i < args.len() { address = args[i].clone(); }
            }
            "--signing-key-file" => {
                i += 1;
                if i < args.len() { cfg.signing_key_file = Some(args[i].clone()); }
            }
            "--data-dir" => {
                i += 1;
                if i < args.len() { cfg.data_dir = args[i].clone(); }
            }
            "--confirmation-depth" => {
                i += 1;
                if i < args.len() {
                    if let Ok(d) = args[i].parse::<u32>() {
                        cfg.confirmation_depth = d;
                    }
                }
            }
            "--allow-single-keystone" => {
                cfg.allow_single_keystone = true;
            }
            "--thin-sync" => {
                cfg.thin_sync = true;
            }
            "--thin-shard" => {
                i += 1;
                if i < args.len() {
                    if let Ok(id) = args[i].parse::<u16>() {
                        cfg.thin_shards.push(id);
                    }
                }
            }
            "--genesis-file" => {
                i += 1;
                if i < args.len() {
                    cfg.genesis_file = Some(args[i].clone());
                }
            }
            "--bitcoin-anchor-hex" => {
                i += 1;
                if i < args.len() {
                    cfg.bitcoin_anchor_hex = Some(args[i].clone());
                }
            }
            _ => {}
        }
        i += 1;
    }
    if disable_p2p {
        cfg.enable_p2p = false;
    }
    (cfg, address, explicit)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    env_logger::Builder::from_default_env()
        .filter_module("filament", log::LevelFilter::Info)
        .init();

    let (cli_config, mut address, explicit) = parse_args();

    // Merge: CLI flags take precedence over persisted config
    let mut config = if let Some(mut persisted) = load_config_from_disk(&cli_config.data_dir).await {
        // CLI overrides only for fields the user explicitly set (non-default values)
        if cli_config.network != FilamentNodeConfig::default().network {
            persisted.network = cli_config.network;
        }
        if cli_config.port != FilamentNodeConfig::default().port {
            persisted.port = cli_config.port;
        }
        if cli_config.keystone_endpoint.is_some() {
            persisted.keystone_endpoint = cli_config.keystone_endpoint;
        }
        if !cli_config.keystone_rest_endpoints.is_empty() {
            persisted.keystone_rest_endpoints = cli_config.keystone_rest_endpoints;
        }
        for (host, port) in cli_config.manual_peers {
            persisted.upsert_manual_peer(host, port);
        }
        if explicit.summary_port {
            persisted.light_client_summary_port = cli_config.light_client_summary_port;
        }
        if cli_config.signing_key_file.is_some() {
            persisted.signing_key_file = cli_config.signing_key_file;
        }
        if !cli_config.indexer_endpoints.is_empty() {
            persisted.indexer_endpoints = cli_config.indexer_endpoints;
        }
        if cli_config.keystone_p2p_port != FilamentNodeConfig::default().keystone_p2p_port {
            persisted.keystone_p2p_port = cli_config.keystone_p2p_port;
        }
        if cli_config.p2p_listen != FilamentNodeConfig::default().p2p_listen {
            persisted.p2p_listen = cli_config.p2p_listen;
        }
        if !cli_config.enable_p2p {
            persisted.enable_p2p = false;
        }
        if cli_config.confirmation_depth != FilamentNodeConfig::default().confirmation_depth {
            persisted.confirmation_depth = cli_config.confirmation_depth;
        }
        if cli_config.bitcoin_anchor_hex.is_some() {
            persisted.bitcoin_anchor_hex = cli_config.bitcoin_anchor_hex;
        }
        if cli_config.genesis_file.is_some() {
            persisted.genesis_file = cli_config.genesis_file;
        }
        if cli_config.portal_url.is_some() {
            persisted.portal_url = cli_config.portal_url;
        }
        if cli_config.thin_sync {
            persisted.thin_sync = true;
        }
        for id in &cli_config.thin_shards {
            if !persisted.thin_shards.contains(id) {
                persisted.thin_shards.push(*id);
            }
        }
        if cli_config.allow_single_keystone {
            persisted.allow_single_keystone = true;
        }
        persisted.data_dir = cli_config.data_dir;
        persisted
    } else {
        cli_config
    };

    info!("Filament starting — network: {}, port: {}", config.network, config.port);

    // TS-PORTAL-2f: optional spending-key custody for `/wallet/sign-message`.
    // Precedence: FILAMENT_SIGNING_KEY (raw hex) > config.signing_key_file.
    let signing_key: Option<bitcoin::secp256k1::SecretKey> = {
        let raw = env::var("FILAMENT_SIGNING_KEY").ok().or_else(|| {
            config
                .signing_key_file
                .as_ref()
                .and_then(|p| std::fs::read_to_string(p).ok())
        });
        raw.and_then(|h| {
            match hex::decode(h.trim()) {
                Ok(b) if b.len() == 32 => bitcoin::secp256k1::SecretKey::from_slice(&b).ok(),
                _ => {
                    eprintln!(
                        "filament: signing key is not 32-byte hex — ignoring, staying watch-only"
                    );
                    None
                }
            }
        })
    };
    if let Some(sk) = signing_key {
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let kp = bitcoin::secp256k1::Keypair::from_secret_key(&secp, &sk);
        let (xonly, _) = kp.x_only_public_key();
        address = hex::encode(xonly.serialize());
        info!(
            "Filament: signing key loaded — wallet address {address}; /wallet/sign-message enabled"
        );
    }

    // MNT-1/7 + PD-INT-1: wallet endpoints include discovery merge at startup;
    // `start_server` runs `apply_startup_peer_discovery` before serving.
    let mut wallet = FilamentWallet::new(address, config.keystone_endpoint.clone());
    wallet.set_keystone_endpoints(config.all_keystone_endpoints());
    wallet.set_indexer_endpoints(config.indexer_endpoints.clone());
    if let Some(sk) = signing_key {
        wallet.set_signing_key(sk);
    }
    let storage = Box::new(InMemoryStorage::new());
    let mut client = MultiChainClient::new(storage);
    // FIL-GENESIS-1: block 0 from the network genesis file, or no verified chain at all.
    match &config.genesis_file {
        Some(path) => match client.init_from_genesis_file(std::path::Path::new(path)).await {
            Ok(hash) => {
                info!("Filament: beacon genesis from {path} — chain identity {}", hex::encode(hash));
                // The P2P handshake magic follows `config.network`. Without --network it stayed at the default
                // "testnet1" next to a devnet genesis, so every Keystone closed the session with "Wrong network
                // magic" (devnet run, Nov 13, 2026). A devnet genesis file now selects the devnet protocol.
                if config.network == FilamentNodeConfig::default().network
                    && client.network_id() == filament::mmr_client::multi_chain_client::NetworkId::Devnet
                {
                    config.network = "devnet".into();
                    info!("Filament: the genesis file is a devnet genesis, using network 'devnet' for P2P");
                }
            }
            Err(e) => {
                eprintln!("filament: {e}");
                std::process::exit(2);
            }
        },
        None => log::warn!(
            "Filament: no --genesis file — the beacon chain is not initialised, so chain summaries \
             cannot be verified and heights stay unknown"
        ),
    }

    start_server(client, wallet, config).await
}
