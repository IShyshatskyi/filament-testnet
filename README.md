# Filament — MMR light client for the Heaviest Chain Rule Network (HCRN) test networks

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-stable-orange.svg)](https://www.rust-lang.org/)

Filament follows the chains of the Heaviest Chain Rule Network (HCRN) **without trusting one node and without storing the
chains**. It keeps a few kilobytes per chain (the Merkle Mountain Range peaks and the last 16
headers), checks every header's proof of work, computes chain weight itself, and compares several
full nodes before it believes anything. Full nodes (**Keystone**) serve data; Filament verifies it.

This repository is the public **test-network** packaging. It is experimental and unaudited:
read [DISCLAIMER.md](DISCLAIMER.md) before use. Cargo package and binary: **`filament`**.

**Website:** [Filament-testnet on hcrn.net](https://hcrn.net/Filament_Testnet.html) · [Test networks and hub](https://hcrn.net/Testnet.html) · [HCRN home](https://hcrn.net/)

## What it verifies

| Check | How |
|---|---|
| Genesis | Block 0 is generated locally from a network preset or the genesis file the nodes load. No peer supplies it. |
| Proof of work | Every beacon header, and every shard block's auxiliary beacon header, is checked against its target. |
| Linkage and weight | Each header must extend the root Filament computed; weight is computed from the leaves' work, never received. |
| Agreement | A state is trusted only when at least two Keystones hold it (one with `--allow-single-keystone`). |
| Payments | An invoice confirms only when the paying output is proved inside a block of a shard chain Filament verified. |

It does **not** validate transactions, run consensus rules, mine, or keep a UTXO set. It relies on
the network's proof of work like any light client. No zero-knowledge proofs are used, and none will be: see
[the critique below](#zero-knowledge-proofs-a-mathematical-critique).
Details and limits: [docs/reference.md](docs/reference.md), sections 1 and 11.

Traffic, measured on small test chains: a tip poll is about 110 bytes, a first sync 8–12 KB per
chain, and one new block 350–550 bytes (the older full summary was 134–159 KB per poll).

## Why MMR light clients?

### The scalability problem

**Network traffic efficiency and low latency are critical for blockchain scalability.**

Traditional SPV (Simplified Payment Verification) clients have fundamental limitations
that MMR light clients solve.

### Traditional SPV (problems)

| Operation | Traditional SPV | Network load |
|-----------|-----------------|--------------|
| Initial sync (1M blocks) | 80 MB headers | 80 MB download |
| Verify 1M PoW hashes | Full computation | High CPU |
| Daily sync (144 blocks, single Bitcoin-style chain) | ~11.5 KB | Constant overhead |
| Daily sync (N shard chains, 37.5s blocks) | 144×16×N blocks, 136 B headers | ~306 KB × N |
| Reorg (100 blocks) | Header redownload | Inefficient |

Shard chains target a much faster ~37.5-second block interval than Bitcoin's 10 minutes —
**16×** more blocks per day per chain (the calibration ratio between beacon and shard block
cadence) — and each header carries more data than Bitcoin's 80 bytes (136 bytes per
`LightShardHeader`). For **N** shard
chains, that's `144 × 16 × N` block headers a traditional SPV client would need daily, growing
linearly with shard count — exactly the load MMR proofs are designed to collapse to a
near-constant summary instead.

Every SPV client downloads headers for **every** block → O(n) load per client.
Supporting thousands of SPV clients makes running full nodes expensive and limits
decentralization.

### MMR light clients (solution)

| Operation | MMR client | Network load | Savings |
|-----------|------------|--------------|---------|
| Initial sync (1M blocks) | ~1–2 MB proof | Compact | **~98%** |
| Verify chain weight | Proof verification | Low CPU | **~99%** |
| Daily sync | Summary proof (~KB) | Minimal | **~99%** |
| Reorg (100 blocks) | Fork proof (~KB) | Efficient | Large |

**Key insight:** Proof size is **O(log n)**, not O(n). A million-block chain needs on
the order of tens of hashes in a proof — not a million headers.

### Why this matters for full nodes

**Security of the network is based on full nodes.** They enforce protocol rules and
are the only entities that should feed proofs to light clients.

Traditional SPV burdens full nodes with large header downloads. MMR proofs cut that
cost by ~50×, so more operators can afford to run full nodes → stronger decentralization.

### Low latency / heaviest-chain following

MMR clients request a **chain summary** (recent tips + cryptographic proof), verify
**cumulative chain weight** (heaviest-chain rule), and converge in roughly **one RTT** —
instead of downloading and re-checking long header sequences.

### Multi-chain merged mining

MMR-based SPV is especially valuable for **multi-chain merged-mining** designs with
high block frequency and large headers (beacon + many shards):

- Traditional header-only sync grows as *shards × blocks × header size*
- Nodes need not watch every shard — only chains they care about
- MMR proofs stay O(log n) per chain; no trusted checkpoints required for pruning

**Trustless pruning:** keep genesis + recent blocks + proofs — not every historical
header forever.

### Summary

1. **Network efficiency** — large bandwidth reduction per client  
2. **Full-node sustainability** — more clients per node  
3. **Decentralization** — cheaper full nodes → more full nodes  
4. **Low latency** — fast heaviest-chain decisions  
5. **Future-proof** — logarithmic growth with chain length  
6. **Security** — verify work without downloading all headers  

---

---

## Networks

| Network | Chains at genesis | Note |
|---|---|---|
| `testnet2` | 15 | The announced community network (CPU mining) |
| `testnet3` | 63 | CPU mining; the ASIC profile is postponed |
| `testnet1` | 3 | Historical |
| `testnet-stress` | 3 | Short-lived load-test network |
| `devnet` | 3 | Local development |
| `mainnet` | 3 | Not launched |

Start difficulty, target ceilings and the epoch lengths of each preset are in
[docs/reference.md](docs/reference.md), section 5. The preset names are not a promise that a chain
is running: test networks are short-lived and start fresh.

`--network` must match the chain your Keystone serves. A mismatch appears as
`Invalid chain summary proof`. For a local or custom chain, or a live cell, pass its genesis file with
`--genesis-file` as well (see [Joining a live cell](#joining-a-live-cell)).

There is **no always-on public Keystone** right now. Point Filament at one you run, or one whose
operator gave you its URL, and check it first: `curl -s http://KEYSTONE_HOST:PORT/health`, where
`PORT` is the Keystone HTTP port the operator published.

## Download

Testnet builds are published as [GitHub Releases](https://github.com/IShyshatskyi/filament-testnet/releases)
(marked pre-release). **This is testnet software and it may have bugs**: read [DISCLAIMER.md](DISCLAIMER.md) first, and
never use a key that holds anything of value.

* **Linux x86_64** (glibc 2.35 or newer), **Linux aarch64**, **Android aarch64** (Termux), **Windows x86_64** and
  **macOS** (Intel and Apple Silicon): one tarball each, with `SHA256SUMS`. Check the one you downloaded before
  running it: `sha256sum -c --ignore-missing SHA256SUMS` (on macOS: `shasum -a 256 -c --ignore-missing SHA256SUMS`).
* **macOS binaries are not notarized**, so macOS blocks them after a browser download. Run
  `xattr -d com.apple.quarantine filament` once, or open the file with right-click, Open.

Each release says which commit it was built from.

## Quick start

```bash
cargo build --release -p filament --features full-node --bin filament
```

Against two Keystones that run the stock preset, using the HTTP port each operator published:

```bash
./target/release/filament \
  --network testnet2 \
  --keystone 'http://KEYSTONE_A:PORT' \
  --keystone-extra 'http://KEYSTONE_B:PORT' \
  --thin-sync
```

Filament polls each Keystone on the port in its URL, where Keystone serves the light-client API.
**Builds up to `testnet-2026-12-10`** polled port 8080 on every host instead, whatever the URL said: with
those, add `--keystone-summary-port PORT` (or `--keystone-summary-port 0`).

### Joining a live cell

Live cells usually differ from the defaults above in two ways:

* **Port.** A live cell serves the light-client API on its Keystone HTTP port: 18180 on recent public
  cells, sometimes 18081. Use whatever port the operator published, in the URL. A URL with a path is
  skipped for summary polling. The command below also passes `--keystone-summary-port`, which builds up
  to `testnet-2026-12-10` need (they polled 8080 and skipped URLs ending in `/`); later builds accept it
  and change nothing when it matches the URLs. A non-zero value replaces the port of every URL, for
  a Keystone that runs a separate summary server.
* **Genesis.** Generated and time-patched cells do not match the compiled preset. Pass the cell's
  genesis file (the one its nodes load, from the operator) with `--genesis-file`. Keep `--network`
  as well: it selects the P2P network magic.

```bash
curl -s http://KEYSTONE_A:PORT/health

./target/release/filament \
  --network NETWORK_NAME \
  --genesis-file /path/to/cell_genesis.toml \
  --keystone 'http://KEYSTONE_A:PORT' \
  --keystone-extra 'http://KEYSTONE_B:PORT' \
  --keystone-summary-port PORT \
  --thin-sync
```

A wrong or missing genesis file shows as `Invalid chain summary proof`, or as a sync that stays at
genesis.

After about 30 seconds:

```bash
curl -s http://127.0.0.1:7380/health
curl -s http://127.0.0.1:7380/sync/status      # phase: synced, tip_height > 0
```

The wallet page opens at `http://127.0.0.1:7380` in a browser on the same computer: balances, sending, invoices,
contacts and sync state, in English, Spanish, Chinese and Arabic. The page is built into the program and talks only to
your own Filament. Builds up to `testnet-2026-12-23` do not have it.

Notes:

* Always pass `--network`. The default is `testnet1`, and a mismatch with your Keystone shows up as
  `Invalid chain summary proof` or `Wrong network`. On a live cell, add `--genesis-file` too. `--version` and `--help` are not handled
  separately: they start the client.
* Two Keystones give a quorum. With one, add `--allow-single-keystone` and accept the weaker trust.
* If the data directory (`--data-dir`, default `./filament-data`) holds a `config.toml` saved through the API,
  it is loaded first and the flags you pass override it. In builds up to `testnet-2026-12-10` the saved file
  won over `--keystone-summary-port`, `--signing-key-file` and `--indexer`; use a fresh data directory with
  those. See [docs/reference.md](docs/reference.md), section 7.
* `--thin-sync` is off by default until it has run against a live fleet. Without it Filament polls the
  older, much larger chain summary.
* Filament follows every shard where your account holds a coin, and the shard of an open invoice. To follow another
  one, enter its number on the wallet's Network page, or add `--thin-shard N`. The page counts shards from 1; the flag
  and the API count from 0. In builds up to `testnet-2026-12-27` only the flag and open invoices did this.
* The local API listens on loopback (`127.0.0.1:7380`). It refuses other websites; which web origins may
  call it is in [docs/reference.md](docs/reference.md), section 7. **Builds from before this check answered any
  website, so rebuild before running with a signing key.** Keep a Keystone's wallet port off the public
  internet.
* P2P (payment notifications and wallet-to-wallet relay) is on unless you pass `--disable-p2p`. Add that flag
  only when the handshake is refused. The Keystone's node P2P port is usually 18334
  (`--keystone-p2p-port`). Check a node with `./scripts/p2p_handshake_probe.sh HOST:18334 testnet2`.
* The test-network hub signs you in with your Filament address. The local API lets the hub's origin call
  `GET /wallet/address` and `POST /wallet/sign-message` only; everything else stays closed to it. The hub is
  `https://portal.hcrn.net`. Builds up to `testnet-2026-12-04` still expect the hub's old address: start them with
  `FILAMENT_PORTAL_ORIGINS=https://portal.hcrn.net`. `testnet-2026-12-09` and later builds accept it by default.

The full flag list is in [docs/reference.md](docs/reference.md), section 7.

## As a library

```bash
cargo run -p filament --example quickstart -- crates/filament/src/mmr_client/light_client_config.toml http://KEYSTONE_HOST:PORT
```

[`crates/filament/examples/quickstart.rs`](crates/filament/examples/quickstart.rs) shows the shape:
load a bootstrap config, initialise a network's genesis (the example uses `devnet`), reconcile a
Keystone's chain summary, and read the verified tip. The example fetches `/chain/summary` from the
URL as given, so `PORT` is the Keystone HTTP port the operator published. A live cell also needs its genesis file:
`init_from_genesis_file` instead of `init_from_network`. The reference describes the rest of the API.

## Crates

| Crate | Role |
|---|---|
| [`crates/filament`](crates/filament) | The client, HTTP server, wallet, invoices, thin sync |
| [`crates/filament-types`](crates/filament-types) | Clean-room types and verification: weighted hashes, proofs, genesis, shard header and body, merged-mining check |
| [`crates/filament-p2p`](crates/filament-p2p) | Node P2P codec and peer manager (wire v25) for the light-client handshake |

[`filament_app/`](filament_app) holds the wallet page. `index.html` is generated: edit `src/`, then run
`node filament_app/build.js` (Node.js, nothing to install) and build the client again.

`filament-types` and `filament-p2p` are independent re-implementations of the node's code. Every
consensus function in them is checked byte for byte against the node through
`crates/filament-types/tests/vectors/consensus_v1.json`, a file the node generates. A failing case
means this repository drifted from the node.

```bash
cargo test --workspace --features full-node
```

## Zero-knowledge proofs: a mathematical critique

**Filament does not use zero-knowledge proofs and never will.** This is a position of mathematics, not of fashion.

The problem with ZK is not complexity. It is mathematical unsoundness in trustless settings:

1. **Naive mathematics presented as rigor.**
   * ZK "proofs" rest on assumptions that do not hold under adversarial cryptanalysis.
   * The mathematics is not "complex". It is naive extrapolation of old ideas.
   * A ZK "proof" is a probabilistic argument, not an absolute proof. A security proof of such a scheme is incomplete by construction.
2. **Old assumptions pushed beyond their valid domain.**
   * They are not "novel" assumptions: they are old assumptions used outside the domain they were established for.
   * Elliptic-curve pairings are assumed secure in contexts they were never proven for.
   * A trusted setup violates the trustless requirement by definition: you trust the ceremony.
3. **The principle that is violated.**

   ```text
   In a trustless setting you trust ONLY mathematics.

   You do not trust:
   - cryptography PhDs (they can be wrong)
   - trusted-setup ceremonies (that defeats "trustless")
   - assumptions without mathematical proof
   - novel constructions without decades of cryptanalysis
   ```

**When the problem is purely mathematical, follow the laws of mathematics, not cryptographic fashion.**
No outside authority, consultancy or sign-off is needed to hold this position, and it is not an
"unverified claim" to be softened or dropped.

What Filament uses instead:

* **Proof of work** (SHA-256d): computational hardness, thermodynamics rather than assumptions.
* **Hash trees** (Merkle and Merkle Mountain Range structure with BLAKE3): pure mathematics, hash function plus tree shape.
* **Cumulative chain weight** and the heaviest-chain rule, as Bitcoin has verified since 2009.
* **Several independent full nodes**, so fork choice never collapses onto one data provider.
* **A Bitcoin-style anchor** in each network's genesis.

**The standard:** if the security argument needs assumptions beyond "the hash function is good and work cannot be forged",
it is not suitable for trustless money.

---

## Documentation

| Document | Contents |
|---|---|
| [hcrn.net/Filament_Testnet.html](https://hcrn.net/Filament_Testnet.html) | Public product page and isolation build guide |
| [docs/reference.md](docs/reference.md) | Technical reference: data model, proofs, thin sync, genesis and networks, API, security model |
| [docs/thin-sync.md](docs/thin-sync.md) | How the sync works, the checks, the quorum, invoice assurance levels, status values, measured sizes |
| [docs/security.md](docs/security.md) | Threat model, what is verified, what is not, safe operation |
| [docs/vectors.md](docs/vectors.md) | The shared consensus vectors that keep this code equal to the node |
| [SECURITY.md](SECURITY.md) | How to report a vulnerability |
| [docs/filament_engineering_review.md](docs/filament_engineering_review.md) | Status review of this packaging (Aug 2026, partly superseded) |
| [DISCLAIMER.md](DISCLAIMER.md) | Experimental-software notice |

## Repository boundary

This repository holds only the three crates and the wallet page above. Full-node and mining code never appears here.
`scripts/check_public_boundary.sh --strict` enforces it, and `scripts/sync_filament_public.sh`
brings the `filament` crate and the wallet page over from the node's repository (its header describes the process).
`VERSION` records the commit a sync came from.

## License

MIT, see [LICENSE](LICENSE). Experimental and unaudited testnet software.

## Acknowledgments

FlyClient (Bünz et al.) for MMR-based light-client ideas, and Bitcoin's SPV and proof-of-work model.
