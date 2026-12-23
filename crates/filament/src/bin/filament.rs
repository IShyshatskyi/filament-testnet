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
//   filament --help | --version   (exit 0; an unknown flag, a flag without its value or an unparsable value exits 2)
//   filament [--network <testnet|testnet1|testnet2|mainnet|devnet|testnet-stress>]
//             [--port <port>] [--keystone <http://host:port>]
//             [--keystone-extra <http://host:port>]...
//             [--manual-peer <host:port>]... [--keystone-p2p-port <port>]
//             [--keystone-summary-port <port>] [--genesis-file <path>]
//             [--data-dir <path>] [--p2p-listen <host:port>] [--disable-p2p]
//             [--no-listen-beacon | --listen-beacon]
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
#[derive(Default, Debug, PartialEq, Eq)]
struct ExplicitFlags {
    summary_port: bool,
    listen_beacon: bool,
}

const USAGE: &str = "\
filament [OPTIONS]

  --network <name>              testnet | testnet1 | testnet2 | testnet-stress | devnet | mainnet
  --port <port>                 HTTP port of the local API (default 7380)
  --data-dir <path>             where config.toml and the peer cache live
  --address <64 hex>            watch-only wallet address (or FILAMENT_ADDRESS)
  --signing-key-file <path>     spending key file for /wallet/sign-message
  --keystone <http://host:port> Keystone REST endpoint
  --keystone-extra <url>        another Keystone endpoint (repeatable)
  --keystone-p2p-port <port>    ShishaNet port on the Keystone hosts (default 18334; 0 skips the dial)
  --keystone-summary-port <port>  separate light-client summary port (default 0: each URL's own port)
  --manual-peer <host:port>     ShishaNet peer to dial (repeatable)
  --p2p-listen <host:port>      local P2P listen address
  --disable-p2p                 no P2P at all
  --no-listen-beacon            clear beacon bit 0; do not receive beacon headers
  --listen-beacon               receive beacon headers (the default; undoes a saved --no-listen-beacon)
  --indexer <url>               Eratosthenes endpoint (repeatable)
  --portal-url <url>            testnet portal API for the run card (\"\" turns it off)
  --genesis-file <path>         network genesis file (block 0 of the beacon chain); --genesis is the same
  --bitcoin-anchor-hex <hex>    Bitcoin anchor override
  --confirmation-depth <n>      blocks before an invoice counts as confirmed
  --allow-single-keystone       run against one Keystone only (a soak or local setup)
  --thin-sync                   follow the chain by headers and proofs
  --thin-shard <id>             shard to follow in thin-sync mode (repeatable)
  -h, --help                    print this help and exit
  -V, --version                 print the version and exit

Flags given here win over a config.toml saved in --data-dir. An unknown flag, a flag without its
value, or a value that does not parse stops the program with exit 2.";

#[derive(Debug)]
enum Parsed {
    Run { cfg: Box<FilamentNodeConfig>, address: String, explicit: ExplicitFlags },
    Help,
    Version,
}

/// Parse the arguments (without the program name). Anything unknown, a missing value or a value that does not
/// parse is an error naming it: before CLI-2 (Dec 2026) all three were silently ignored and the node started on a
/// default, e.g. `--keystone-sumary-port 18180` or `--port abc`.
fn parse_args_from(args: &[String], default_address: String) -> Result<Parsed, String> {
    let mut cfg = FilamentNodeConfig::default();
    let mut explicit = ExplicitFlags::default();
    let mut address = default_address;
    let mut disable_p2p = false;
    let mut i = 0;
    while i < args.len() {
        // `--flag=value` is accepted as well as `--flag value`.
        let (name, mut inline): (String, Option<String>) = match args[i].split_once('=') {
            Some((n, v)) if n.starts_with("--") => (n.to_string(), Some(v.to_string())),
            _ => (args[i].clone(), None),
        };
        let mut value = || -> Result<String, String> {
            if let Some(v) = inline.take() {
                return Ok(v);
            }
            i += 1;
            args.get(i).cloned().ok_or_else(|| format!("{name} needs a value"))
        };
        let num = |name: &str, v: &str| -> Result<u64, String> {
            v.parse::<u64>().map_err(|_| format!("{name}: '{v}' is not a number"))
        };
        match name.as_str() {
            "--help" | "-h" => return Ok(Parsed::Help),
            "--version" | "-V" => return Ok(Parsed::Version),
            "--network" => cfg.network = value()?,
            "--port" => {
                let v = value()?;
                cfg.port = u16::try_from(num(&name, &v)?).map_err(|_| format!("{name}: '{v}' is not a port (0-65535)"))?;
            }
            "--keystone" => cfg.keystone_endpoint = Some(value()?),
            "--genesis" | "--genesis-file" => cfg.genesis_file = Some(value()?),
            "--indexer" => cfg.indexer_endpoints.push(value()?),
            "--portal-url" => cfg.portal_url = Some(value()?),
            "--keystone-extra" => cfg.keystone_rest_endpoints.push(value()?),
            "--manual-peer" => {
                let v = value()?;
                let (host, port) = parse_manual_peer(&v).ok_or_else(|| format!("--manual-peer: '{v}' is not host:port"))?;
                cfg.upsert_manual_peer(host, port);
            }
            "--keystone-p2p-port" => {
                let v = value()?;
                cfg.keystone_p2p_port = u16::try_from(num(&name, &v)?).map_err(|_| format!("{name}: '{v}' is not a port (0-65535)"))?;
            }
            "--keystone-summary-port" => {
                let v = value()?;
                cfg.light_client_summary_port =
                    u16::try_from(num(&name, &v)?).map_err(|_| format!("{name}: '{v}' is not a port (0-65535)"))?;
                explicit.summary_port = true;
            }
            "--p2p-listen" => cfg.p2p_listen = value()?,
            "--disable-p2p" => disable_p2p = true,
            "--no-listen-beacon" | "--listen-beacon" => {
                cfg.listen_beacon = name == "--listen-beacon";
                explicit.listen_beacon = true;
            }
            "--address" => address = value()?,
            "--signing-key-file" => cfg.signing_key_file = Some(value()?),
            "--data-dir" => cfg.data_dir = value()?,
            "--confirmation-depth" => {
                let v = value()?;
                cfg.confirmation_depth = u32::try_from(num(&name, &v)?).map_err(|_| format!("{name}: '{v}' is too large"))?;
            }
            "--allow-single-keystone" => cfg.allow_single_keystone = true,
            "--thin-sync" => cfg.thin_sync = true,
            "--thin-shard" => {
                let v = value()?;
                cfg.thin_shards.push(u16::try_from(num(&name, &v)?).map_err(|_| format!("{name}: '{v}' is not a shard id"))?);
            }
            "--bitcoin-anchor-hex" => cfg.bitcoin_anchor_hex = Some(value()?),
            other => return Err(format!("unknown argument '{other}'")),
        }
        if inline.is_some() {
            // A value was attached with `=` to a flag that takes none (`--thin-sync=1`).
            return Err(format!("{name} takes no value"));
        }
        i += 1;
    }
    if disable_p2p {
        cfg.enable_p2p = false;
    }
    Ok(Parsed::Run { cfg: Box::new(cfg), address, explicit })
}

fn parse_args() -> (FilamentNodeConfig, String, ExplicitFlags) {
    let args: Vec<String> = env::args().skip(1).collect();
    let default_address = env::var("FILAMENT_ADDRESS").unwrap_or_else(|_| "0".repeat(64));
    match parse_args_from(&args, default_address) {
        Ok(Parsed::Run { cfg, address, explicit }) => (*cfg, address, explicit),
        Ok(Parsed::Help) => {
            println!("{USAGE}");
            std::process::exit(0);
        }
        Ok(Parsed::Version) => {
            println!("filament {}", env!("CARGO_PKG_VERSION"));
            std::process::exit(0);
        }
        Err(msg) => {
            eprintln!("filament: {msg} (see --help)");
            std::process::exit(2);
        }
    }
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
        if explicit.listen_beacon {
            persisted.listen_beacon = cli_config.listen_beacon;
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

#[cfg(test)]
mod cli_tests {
    use super::*;

    fn p(a: &[&str]) -> Result<Parsed, String> {
        let v: Vec<String> = a.iter().map(|s| s.to_string()).collect();
        parse_args_from(&v, "0".repeat(64))
    }
    fn run(a: &[&str]) -> (FilamentNodeConfig, String, ExplicitFlags) {
        match p(a).unwrap() {
            Parsed::Run { cfg, address, explicit } => (*cfg, address, explicit),
            other => panic!("expected a run, got {other:?}"),
        }
    }

    #[test]
    fn no_arguments_is_the_default_config() {
        let (cfg, addr, ex) = run(&[]);
        let d = FilamentNodeConfig::default();
        assert_eq!((cfg.network, cfg.port, cfg.enable_p2p), (d.network, d.port, true));
        assert_eq!(addr, "0".repeat(64));
        assert_eq!(ex, ExplicitFlags::default());
    }

    #[test]
    fn every_known_flag_still_parses_as_before() {
        let (cfg, addr, ex) = run(&[
            "--network", "testnet2", "--port", "7381", "--keystone", "http://k1:18180", "--keystone-extra", "http://k2:18180",
            "--manual-peer", "10.0.0.5:19334", "--keystone-p2p-port", "19334", "--keystone-summary-port", "0",
            "--p2p-listen", "0.0.0.0:7393", "--indexer", "http://e1:8380", "--portal-url", "", "--genesis-file", "g.toml",
            "--bitcoin-anchor-hex", "ab", "--confirmation-depth", "3", "--allow-single-keystone", "--thin-sync",
            "--thin-shard", "2", "--thin-shard", "5", "--data-dir", "/tmp/f", "--address", "ff", "--signing-key-file", "k.hex",
        ]);
        assert_eq!((cfg.network.as_str(), cfg.port), ("testnet2", 7381));
        assert_eq!(cfg.keystone_endpoint.as_deref(), Some("http://k1:18180"));
        assert_eq!(cfg.keystone_rest_endpoints, vec!["http://k2:18180"]);
        assert_eq!((cfg.keystone_p2p_port, cfg.light_client_summary_port), (19334, 0));
        assert!(ex.summary_port, "an explicit 0 is still explicit: it must beat a saved config (PR #548)");
        assert_eq!(cfg.p2p_listen, "0.0.0.0:7393");
        assert_eq!(cfg.indexer_endpoints, vec!["http://e1:8380"]);
        assert_eq!(cfg.portal_url.as_deref(), Some(""), "an empty --portal-url turns the run card off");
        assert_eq!(cfg.genesis_file.as_deref(), Some("g.toml"));
        assert_eq!(cfg.bitcoin_anchor_hex.as_deref(), Some("ab"));
        assert_eq!(cfg.confirmation_depth, 3);
        assert!(cfg.allow_single_keystone && cfg.thin_sync);
        assert_eq!(cfg.thin_shards, vec![2, 5]);
        assert_eq!((cfg.data_dir.as_str(), addr.as_str(), cfg.signing_key_file.as_deref()), ("/tmp/f", "ff", Some("k.hex")));
        assert!(cfg.manual_peers.iter().any(|(h, port)| h == "10.0.0.5" && *port == 19334));
    }

    #[test]
    fn genesis_is_an_alias_of_genesis_file_and_equals_syntax_works() {
        assert_eq!(run(&["--genesis", "g.toml"]).0.genesis_file.as_deref(), Some("g.toml"));
        let (cfg, _, ex) = run(&["--port=7390", "--keystone-summary-port=18180", "--disable-p2p"]);
        assert_eq!((cfg.port, cfg.light_client_summary_port, cfg.enable_p2p), (7390, 18180, false));
        assert!(ex.summary_port);
        assert!(run(&[]).0.listen_beacon, "Filament listens to the beacon unless asked not to");
        assert!(!run(&[]).2.listen_beacon, "not given: a saved setting stays");
        for (flag, on) in [("--no-listen-beacon", false), ("--listen-beacon", true)] {
            let (cfg, _, ex) = run(&[flag]);
            assert_eq!((cfg.listen_beacon, ex.listen_beacon), (on, true), "{flag} beats a saved setting");
        }
    }

    #[test]
    fn help_and_version_are_not_a_start() {
        for a in ["--help", "-h"] {
            assert!(matches!(p(&[a]), Ok(Parsed::Help)), "{a}");
        }
        for a in ["--version", "-V"] {
            assert!(matches!(p(&[a]), Ok(Parsed::Version)), "{a}");
        }
        // Help wins over anything after it, so a bad value later cannot hide it.
        assert!(matches!(p(&["--help", "--port", "abc"]), Ok(Parsed::Help)));
    }

    #[test]
    fn a_misspelled_flag_is_refused_not_dropped() {
        let e = p(&["--keystone-sumary-port", "18180"]).unwrap_err();
        assert_eq!(e, "unknown argument '--keystone-sumary-port'");
        assert!(p(&["stray"]).unwrap_err().contains("'stray'"));
        assert!(p(&["--thin-sync=1"]).unwrap_err().contains("takes no value"));
    }

    #[test]
    fn a_missing_or_unparsable_value_is_refused_not_dropped() {
        assert_eq!(p(&["--port"]).unwrap_err(), "--port needs a value");
        assert!(p(&["--keystone"]).unwrap_err().contains("needs a value"));
        assert!(p(&["--port", "abc"]).unwrap_err().contains("not a number"));
        assert!(p(&["--port", "70000"]).unwrap_err().contains("not a port"));
        assert!(p(&["--keystone-p2p-port", "-1"]).unwrap_err().contains("not a number"));
        assert!(p(&["--thin-shard", "70000"]).unwrap_err().contains("not a shard id"));
        assert!(p(&["--manual-peer", "nohostport"]).unwrap_err().contains("host:port"));
        assert!(p(&["--confirmation-depth", "x"]).is_err());
    }
}
