// src/mmr_client/filament_wallet.rs — Filament watch-only wallet
//
// Delegates UTXO discovery to a configured Keystone full-node.
// All returned data is independently verifiable against local MMR peaks.

use crate::mmr_client::coin_holds::{CoinHolds, HeldCoins};
use serde::{Deserialize, Serialize};

use bitcoin::secp256k1::SecretKey;
use network_common::transaction::invoice_commitment::{
    build_invoice_commitment_extension, InvoiceCommitmentInput,
};
use network_common::common::coinbase_maturity::is_coinbase_output_index;
use network_common::transaction::types::{Transaction, TxInput, TxOutput};
use crate::wallet::transaction_builder::{with_short_recipient, SchnorrSigner};

pub const ATOMS_PER_COIN: f64 = 100_000_000.0;

/// TS-PORTAL-2f — the Testnet Portal auth domain tag. These bytes MUST stay
/// **byte-identical** to `tools/testnet-portal-api` `auth::AUTH_DOMAIN` /
/// `auth::auth_digest`: the portal API verifies the returned signature against
/// exactly `BLAKE3(this || x_only_pubkey(32) || nonce(32))`. The trailing
/// newline is part of the domain.
pub(crate) const PORTAL_AUTH_DOMAIN: &[u8] = b"shisha:testnet-portal:auth:v1\n";

/// Result of [`FilamentWallet::sign_portal_auth`].
pub struct PortalAuthSignature {
    /// 64-byte BIP-340 Schnorr signature, hex (128 chars).
    pub signature: String,
    /// The signing wallet's x-only public key, hex (64 chars) — the address
    /// the portal will bind the session to.
    pub address: String,
}

/// TX-12 production floor mirrored for wallet estimates (atoms per 4 bytes).
pub const MIN_FEE_PER_4_BYTES: u64 = 16;

/// Minimum fee for `tx_size_bytes` under TX-12 (`ceil(size/4) × 16`).
#[inline]
pub fn min_fee_atoms_for_size(tx_size_bytes: u64) -> u64 {
    let units = (tx_size_bytes + 3) / 4;
    units.saturating_mul(MIN_FEE_PER_4_BYTES)
}

/// Legacy name kept for call sites — now the TX-12 floor for a 250-byte estimate
/// (was a flat 10_000-atom placeholder).
pub const DEFAULT_FEE_ATOMS: u64 = (250u64 + 3) / 4 * MIN_FEE_PER_4_BYTES;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeeEstimate {
    /// Recommended fee in atoms
    pub atoms: u64,
    /// Human-readable fee in coins
    pub coins: f64,
    /// Source: "keystone_fee_filter" | "fallback"
    pub source: String,
    /// Estimated sat/vbyte equivalent (atoms per byte)
    pub atoms_per_byte: u64,
}

// ── Wire types (match UI expectations exactly) ─────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UtxoEntry {
    pub height: u32,
    pub output_idx: u16,
    pub value: f64,       // coins
    pub confirmations: u32,
    pub coinbase: bool,
    /// Blocks until nodes accept a spend of this block reward; 0 = spendable now.
    #[serde(default)]
    pub matures_in: u32,
    pub shard_id: u16,
    /// The output is on the beacon chain (`shard_id` is then 0 and meaningless).
    #[serde(default)]
    pub beacon: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TxHistoryEntry {
    pub id: u64,
    /// Empty for indexer-sourced rows (no txid index — F-IDX-1). Prefer
    /// [`Self::outpoint_label`] / `output_created_height`+`output_idx`.
    pub txid: String,
    #[serde(rename = "type")]
    pub kind: String,     // "receive" | "send" | "coinbase"
    pub value: f64,       // coins (negative = outgoing)
    pub from: String,
    pub to: String,
    /// Event height: create height for receive, spend-block height for send.
    pub height: Option<u32>,
    pub confirmations: u32,
    pub fee: f64,
    pub shard_id: u16,
    /// The entry is on the beacon chain (`shard_id` is then 0 and meaningless).
    #[serde(default)]
    pub beacon: bool,
    pub ts_ms: u64,
    /// Outpoint identity from Eratosthenes history (Anti-Patterns #13 / F-IDX-1).
    /// For receives this equals `height`; for spends it is the created height of
    /// the spent output (not the spend-block height).
    #[serde(default)]
    pub output_created_height: Option<u32>,
    #[serde(default)]
    pub output_idx: Option<u16>,
}

impl TxHistoryEntry {
    /// Stable outpoint label `shard|h:idx` (or `beacon|h:idx`). Empty when
    /// positional fields are missing (legacy / pending rows).
    pub fn outpoint_label(&self) -> Option<String> {
        let h = self.output_created_height?;
        let i = self.output_idx?;
        Some(if self.beacon {
            format!("beacon|{h}:{i}")
        } else {
            format!("s{}|{h}:{i}", self.shard_id)
        })
    }

    /// True when this history row names the same outpoint as `(created_height, idx)`.
    pub fn is_outpoint(&self, created_height: u32, output_idx: u16) -> bool {
        self.output_created_height == Some(created_height) && self.output_idx == Some(output_idx)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BalanceResponse {
    pub confirmed: f64,
    pub unconfirmed: f64,
    /// FIL-BALANCE-1: where `confirmed` comes from — `"indexer"` (Eratosthenes
    /// `/explorer/balance`, all shard outputs) or `"utxos"` (sum of the wallet's UTXO list).
    #[serde(default = "balance_source_utxos")]
    pub source: String,
    /// The indexer answered 413: the address has more unspent outputs than its
    /// `balance_max_utxos`, so `confirmed` is the sum of the UTXO pages read and may be short.
    #[serde(default)]
    pub too_many_outputs: bool,
    /// Beacon-chain coins (`confirmed` / `unconfirmed` above are shard coins only), from the wallet's
    /// beacon outputs.
    #[serde(default)]
    pub beacon_confirmed: f64,
    #[serde(default)]
    pub beacon_unconfirmed: f64,
}

fn balance_source_utxos() -> String { "utxos".into() }

/// FIL-BALANCE-1: the indexer's own answer to `/explorer/balance` for this wallet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IndexerBalance {
    /// Sum of the address's shard outputs, in atoms (beacon rows are not wallet funds here,
    /// same as the UTXO list).
    Atoms(u64),
    /// 413 — more outputs than the indexer will sum in one request.
    TooManyOutputs,
}

/// One leg of a Wave C multi-shard invoice pay (`plan_multi_shard_pay`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MultiShardLegPlan {
    pub shard_id: u16,
    pub amount_atoms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SendRequest {
    pub to: String,
    pub amount_atoms: u64,
    pub fee_atoms: u64,
    #[serde(default)]
    pub shard_id: u16,
    /// Send beacon-chain coins instead of shard coins (`shard_id` is then ignored).
    #[serde(default)]
    pub beacon: bool,
    /// When set, attach a short-address hint (`0x0020`) for payment output 0 → this
    /// slot before signing (SAM-11). `to` must already be the slot's registered
    /// full address; the wallet does not look the slot up on-chain here.
    #[serde(default)]
    pub short_slot_id: Option<u16>,
}

impl SendRequest {
    /// Chain id the transaction id and the signatures are bound to (0 = beacon, shard N = N + 1).
    pub fn chain_id(&self) -> u16 {
        if self.beacon { network_common::transaction::BEACON_CHAIN_ID } else { network_common::transaction::shard_chain_id(self.shard_id) }
    }
}

/// One spent input of a locally-built send (F-IDX-1): matches indexer history
/// spend rows by `(output_created_height, output_idx)`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SpentOutpoint {
    pub height: u32,
    pub output_idx: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SendResponse {
    pub txid: String,
    pub status: String,
    /// Full wire encoding (`serialize_with_witnesses` hex). Needed for Eratosthenes
    /// `POST /tx/status` (F-IDX-2); `/wallet/send` used to return only the txid.
    pub tx_hex: String,
    /// Chain the transaction was submitted on (echoed for stage / soak callers).
    #[serde(default)]
    pub shard_id: u16,
    #[serde(default)]
    pub beacon: bool,
    /// Inputs this send spent — used to match indexer history without a txid (F-IDX-1).
    #[serde(default)]
    pub spent_outpoints: Vec<SpentOutpoint>,
    /// SAM-12c: one plain line when a requested short-address hint was dropped or limited (its slot is changing).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hint_notice: Option<String>,
}

/// A send that is signed and not yet submitted.
pub struct SignedSend {
    pub txid: String,
    pub tx: Transaction,
    pub bytes: Vec<u8>,
    pub spent_outpoints: Vec<SpentOutpoint>,
    /// What each input is worth, in input order.
    pub input_atoms: Vec<u64>,
}

impl SignedSend {
    /// The reply to `/wallet/send` once a node accepted it with `answer`.
    pub fn response(&self, req: &SendRequest, answer: &serde_json::Value) -> SendResponse {
        SendResponse {
            txid: self.txid.clone(),
            status: answer.get("status").and_then(|v| v.as_str()).unwrap_or("accepted").to_string(),
            tx_hex: hex::encode(&self.bytes),
            shard_id: req.shard_id,
            beacon: req.beacon,
            spent_outpoints: self.spent_outpoints.clone(),
            hint_notice: None,
        }
    }
}

// ── FilamentWallet ────────────────────────────────────────────────────────────

/// MNT-7: outcome of fanning a wallet-data refresh out to every configured
/// Keystone endpoint, rather than trusting whichever single endpoint used to
/// be the only option. See the multi-node trust design.
#[derive(Debug, Clone, Default)]
pub struct RefreshOutcome {
    /// Endpoints that returned a usable response.
    pub responded: Vec<String>,
    /// Endpoints that were unreachable or returned a non-2xx/unparseable body.
    pub failed: Vec<String>,
    /// True when two or more responding endpoints disagree on this wallet's
    /// own UTXO set by more than a small height tolerance — a possible
    /// stale, lagging, or censoring endpoint among the configured list.
    /// Surfaced by the caller (see `filament_server.rs`'s background sync
    /// loop), not resolved silently.
    pub disagreement: bool,
}

pub struct FilamentWallet {
    address: String,
    utxos: Vec<UtxoEntry>,
    history: Vec<TxHistoryEntry>,
    /// MNT-7: every Keystone REST endpoint this wallet fans wallet-data
    /// queries out to, rather than trusting a single configured node.
    /// Populated from `FilamentNodeConfig::all_keystone_endpoints()`.
    keystone_endpoints: Vec<String>,
    /// Keystone REST endpoints that peer discovery (peer cache, manual peers, DNS seeds, built-in seeds)
    /// produced and that have not answered a sync round yet. The REST URL of such a peer is a guess
    /// (its P2P host plus the default REST port). The wallet sends nothing to them (no fee query, no
    /// signed transaction) until [`Self::promote_reached_keystone_endpoints`] moves them into
    /// `keystone_endpoints`. Operator-configured endpoints never wait here.
    unreached_endpoints: Vec<String>,
    /// Eratosthenes endpoints the wallet's UTXOs and history are read from
    /// (`/explorer/*`; Keystone has no address index). FIL-REFRESH-1.
    indexer_endpoints: Vec<String>,
    /// Balance as the adopted indexer reported it on the last refresh (FIL-BALANCE-1).
    indexer_balance: Option<IndexerBalance>,
    /// Coins used by payments that are not in a block yet: never picked for another payment.
    holds: std::sync::Arc<CoinHolds>,
    http: reqwest::Client,
    /// Session F2F identity keypair (F2F-3).  Generated fresh on wallet
    /// creation; the public half is shared with correspondents so they can
    /// encrypt messages addressed to this wallet.
    f2f_seckey: [u8; 32],
    f2f_pubkey: [u8; 33],
    /// TS-PORTAL-2f: optional spending secret key. When set (via
    /// `--signing-key-file` / `FILAMENT_SIGNING_KEY`), the local HTTP API can
    /// sign a domain-separated Testnet Portal auth challenge without the key
    /// ever leaving this process. Watch-only when `None`.
    signing_key: Option<SecretKey>,
}

/// One indexer's view of `addr`: all unspent shard outputs (cursor-paged) and recent history,
/// mapped to the wallet's types. `None` when the indexer does not answer the UTXO route.
async fn fetch_indexer_wallet(
    http: &reqwest::Client,
    ep: &str,
    addr: &str,
) -> Option<(Vec<UtxoEntry>, Vec<TxHistoryEntry>, Option<IndexerBalance>)> {
    use serde_json::Value;
    let base = ep.trim_end_matches('/');
    // FIL-BALANCE-1: the indexer sums the address in one scan; 413 = too many outputs.
    let balance = match http.get(format!("{base}/explorer/balance?address={addr}")).send().await {
        Ok(r) if r.status() == reqwest::StatusCode::PAYLOAD_TOO_LARGE => Some(IndexerBalance::TooManyOutputs),
        Ok(r) if r.status().is_success() => r.json::<Value>().await.ok().and_then(|v| {
            let rows = v.get("per_chain")?.as_array()?;
            let mut total: u64 = 0;
            for row in rows {
                // The indexer labels rows "shard_<id>" (and "beacon"); "shard" is accepted too.
                let is_shard = row.get("chain").and_then(|c| c.as_str()).is_some_and(super::escrow_api::is_shard_name);
                if is_shard {
                    total = total.checked_add(row.get("balance_atoms")?.as_u64()?)?;
                }
            }
            Some(IndexerBalance::Atoms(total))
        }),
        _ => None, // older indexer without the route: fall back to the UTXO sum
    };
    // (beacon, shard_id): rows on the beacon chain have no shard id (FIL-BEACON-1).
    let chain_of = |v: &Value| -> Option<(bool, u16)> {
        match v.get("chain")?.as_str()? {
            "beacon" => Some((true, 0)),
            c if super::escrow_api::is_shard_name(c) => Some((false, v.get("shard_id")?.as_u64()? as u16)),
            _ => None,
        }
    };
    let mut tips: std::collections::HashMap<(bool, u16), u32> = std::collections::HashMap::new();
    let mut utxos = Vec::new();
    let mut cursor: Option<String> = None;
    for _ in 0..64 {
        let mut url = format!("{base}/explorer/utxos?address={addr}");
        if let Some(c) = &cursor {
            url.push_str(&format!("&cursor={c}"));
        }
        let page: Value = http.get(&url).send().await.ok().filter(|r| r.status().is_success())?.json().await.ok()?;
        for a in page.get("as_of").and_then(|v| v.as_array()).into_iter().flatten() {
            if let (Some(c), Some(h)) = (chain_of(a), a.get("indexed_height").and_then(|v| v.as_u64())) {
                tips.insert(c, h as u32);
            }
        }
        for u in page.get("utxos")?.as_array()? {
            let Some((beacon, shard_id)) = chain_of(u) else { continue };
            let height = u.get("height")?.as_u64()? as u32;
            let output_idx = u.get("output_idx")?.as_u64()? as u16;
            let tip = tips.get(&(beacon, shard_id)).copied().unwrap_or(height);
            utxos.push(UtxoEntry {
                height,
                output_idx,
                value: u.get("value")?.as_u64()? as f64 / ATOMS_PER_COIN,
                confirmations: tip.saturating_sub(height) + 1,
                // The position alone tells a block reward (consensus rule CB-2).
                coinbase: is_coinbase_output_index(output_idx),
                matures_in: 0,
                shard_id,
                beacon,
            });
        }
        match (page.get("truncated").and_then(|v| v.as_bool()), page.get("next_cursor").and_then(|v| v.as_str())) {
            (Some(true), Some(c)) => cursor = Some(c.to_string()),
            _ => break,
        }
    }
    let mut history = Vec::new();
    let url = format!("{base}/explorer/history?address={addr}&n=100");
    if let Ok(r) = http.get(&url).send().await {
        if let Ok(v) = r.json::<Value>().await {
            for (i, h) in v.get("history").and_then(|x| x.as_array()).into_iter().flatten().enumerate() {
                let Some((beacon, shard_id)) = chain_of(h) else { continue };
                let height = h.get("height").and_then(|x| x.as_u64()).map(|x| x as u32);
                let atoms = h.get("value").and_then(|x| x.as_u64()).unwrap_or(0) as f64 / ATOMS_PER_COIN;
                let spend = h.get("kind").and_then(|x| x.as_str()) == Some("spend");
                let tip = tips.get(&(beacon, shard_id)).copied();
                // F-IDX-1: keep the positional outpoint; the indexer has no txid.
                let output_created_height = h
                    .get("output_created_height")
                    .and_then(|x| x.as_u64())
                    .map(|x| x as u32)
                    .or(if spend { None } else { height });
                let output_idx = h
                    .get("output_idx")
                    .and_then(|x| x.as_u64())
                    .map(|x| x as u16);
                history.push(TxHistoryEntry {
                    id: i as u64,
                    txid: String::new(),
                    kind: if spend { "send".into() } else { "receive".into() },
                    value: if spend { -atoms } else { atoms },
                    from: if spend { addr.to_string() } else { String::new() },
                    to: if spend { String::new() } else { addr.to_string() },
                    height,
                    confirmations: match (tip, height) { (Some(t), Some(h)) => t.saturating_sub(h) + 1, _ => 0 },
                    fee: 0.0,
                    shard_id,
                    beacon,
                    ts_ms: 0,
                    output_created_height,
                    output_idx,
                });
            }
        }
    }
    Some((utxos, history, balance))
}

impl FilamentWallet {
    pub fn new(address: String, keystone_endpoint: Option<String>) -> Self {
        // Generate session F2F identity keypair.
        let (f2f_seckey, f2f_pubkey) = {
            use secp256k1::{Secp256k1, rand::thread_rng};
            let secp = Secp256k1::new();
            let (sec, pub_) = secp.generate_keypair(&mut thread_rng());
            let sec_bytes: [u8; 32] = sec.secret_bytes().try_into().unwrap_or([0u8; 32]);
            let pub_bytes: [u8; 33] = pub_.serialize();
            (sec_bytes, pub_bytes)
        };

        Self {
            address,
            utxos: Vec::new(),
            history: Vec::new(),
            keystone_endpoints: keystone_endpoint.into_iter().collect(),
            unreached_endpoints: Vec::new(),
            indexer_endpoints: Vec::new(),
            indexer_balance: None,
            holds: Default::default(),
            http: reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(10))
                .build()
                .unwrap_or_else(|_| reqwest::Client::new()),
            f2f_seckey,
            f2f_pubkey,
            signing_key: None,
        }
    }

    /// What a request to a provider or a node needs of this wallet (address, key, endpoints), without
    /// coins and history. Take it under the wallet's lock and release the lock before asking the
    /// network: a slow answer must not stop the rest of the wallet (CR-143).
    pub fn request_copy(&self) -> Self {
        Self {
            address: self.address.clone(),
            utxos: Vec::new(),
            history: Vec::new(),
            keystone_endpoints: self.keystone_endpoints.clone(),
            unreached_endpoints: Vec::new(),
            indexer_endpoints: self.indexer_endpoints.clone(),
            indexer_balance: None,
            holds: self.holds.clone(),
            http: self.http.clone(),
            f2f_seckey: self.f2f_seckey,
            f2f_pubkey: self.f2f_pubkey,
            signing_key: self.signing_key,
        }
    }

    /// Returns the compressed secp256k1 public key (33 bytes) for this wallet's
    /// F2F identity.  Share this with correspondents so they can encrypt
    /// messages addressed to this wallet.
    pub fn f2f_pubkey(&self) -> &[u8; 33] { &self.f2f_pubkey }

    /// Returns the raw secret key scalar for F2F ECDH decryption.
    /// Never exposed outside the crate.
    pub(crate) fn f2f_seckey(&self) -> &[u8; 32] { &self.f2f_seckey }

    pub fn address(&self) -> &str { &self.address }

    pub fn balance(&self) -> BalanceResponse {
        let sum = |beacon: bool, confirmed: bool| -> f64 {
            self.utxos.iter()
                .filter(|u| u.beacon == beacon && (u.confirmations >= 1) == confirmed)
                .map(|u| u.value)
                .sum()
        };
        let (confirmed, unconfirmed) = (sum(false, true), sum(false, false));
        let (beacon_confirmed, beacon_unconfirmed) = (sum(true, true), sum(true, false));
        match self.indexer_balance {
            // The indexer indexes only included outputs, so its total is the confirmed balance.
            Some(IndexerBalance::Atoms(a)) => BalanceResponse {
                confirmed: a as f64 / ATOMS_PER_COIN,
                unconfirmed,
                source: "indexer".into(),
                too_many_outputs: false,
                beacon_confirmed,
                beacon_unconfirmed,
            },
            Some(IndexerBalance::TooManyOutputs) => BalanceResponse {
                confirmed, unconfirmed, source: "utxos".into(), too_many_outputs: true,
                beacon_confirmed, beacon_unconfirmed,
            },
            None => BalanceResponse {
                confirmed, unconfirmed, source: "utxos".into(), too_many_outputs: false,
                beacon_confirmed, beacon_unconfirmed,
            },
        }
    }

    /// Indexer balance adopted on the last refresh, if any (FIL-BALANCE-1).
    pub fn indexer_balance(&self) -> Option<IndexerBalance> { self.indexer_balance }

    pub fn utxos(&self) -> &[UtxoEntry] { &self.utxos }
    pub fn history(&self) -> &[TxHistoryEntry] { &self.history }

    pub fn set_utxos(&mut self, utxos: Vec<UtxoEntry>) { self.utxos = utxos; }
    pub fn set_history(&mut self, history: Vec<TxHistoryEntry>) { self.history = history; }

    /// Set a single Keystone endpoint, replacing the whole list. Kept for
    /// backward compatibility with callers that only know about one
    /// endpoint; prefer `set_keystone_endpoints` when multiple are
    /// configured (MNT-7).
    pub fn set_keystone_endpoint(&mut self, ep: Option<String>) {
        self.keystone_endpoints = ep.into_iter().collect();
    }

    /// MNT-7: set the full list of Keystone REST endpoints this wallet fans
    /// queries out to. See `FilamentNodeConfig::all_keystone_endpoints()`.
    pub fn set_keystone_endpoints(&mut self, eps: Vec<String>) {
        self.unreached_endpoints.retain(|u| !eps.contains(u));
        self.keystone_endpoints = eps;
    }

    /// Endpoints that discovery produced and that have never answered. They are held back from every
    /// wallet request until a sync round has been answered by them (see `unreached_endpoints`).
    /// Endpoints already in the usable list are ignored.
    pub fn set_discovered_keystone_endpoints(&mut self, eps: Vec<String>) {
        self.unreached_endpoints =
            eps.into_iter().filter(|e| !self.keystone_endpoints.contains(e)).collect();
    }

    /// Discovered endpoints still waiting for a first answer.
    pub fn unreached_keystone_endpoints(&self) -> &[String] { &self.unreached_endpoints }

    /// Move every held-back endpoint for which `has_answered(endpoint)` is true into the usable list
    /// (appended, so configured endpoints keep their priority). Returns how many were promoted.
    pub fn promote_reached_keystone_endpoints(&mut self, has_answered: impl Fn(&str) -> bool) -> usize {
        let (reached, waiting): (Vec<String>, Vec<String>) =
            std::mem::take(&mut self.unreached_endpoints).into_iter().partition(|e| has_answered(e));
        self.unreached_endpoints = waiting;
        let n = reached.len();
        for e in reached {
            if !self.keystone_endpoints.contains(&e) {
                self.keystone_endpoints.push(e);
            }
        }
        n
    }

    /// The configured Keystone REST endpoints, in priority order.
    pub fn keystone_endpoints(&self) -> &[String] { &self.keystone_endpoints }

    /// Shared HTTP client (Keystone / SAM slot fetches).
    pub fn http_client(&self) -> &reqwest::Client {
        &self.http
    }

    /// The indexer endpoints set by [`Self::set_indexer_endpoints`].
    pub fn indexer_endpoints(&self) -> &[String] { &self.indexer_endpoints }

    /// Eratosthenes endpoints for UTXO / history refresh (`FilamentNodeConfig::indexer_endpoints`).
    pub fn set_indexer_endpoints(&mut self, eps: Vec<String>) {
        self.indexer_endpoints = eps;
    }

    /// TS-PORTAL-2f: attach the wallet's spending secret key so the local HTTP
    /// API's `/wallet/sign-message` can sign a Testnet Portal auth challenge.
    /// The key is never returned by any route or accepted in any request body.
    pub fn set_signing_key(&mut self, key: SecretKey) {
        self.signing_key = Some(key);
    }

    /// True when a signing key is attached (see [`set_signing_key`]).
    pub fn has_signing_key(&self) -> bool {
        self.signing_key.is_some()
    }

    /// Attach an unlocked hot key (desktop app, `wallet::hot_key`). The wallet address becomes
    /// the key's x-only public key when no address is set; a wallet already watching a
    /// different address refuses the key instead of silently switching addresses.
    pub fn attach_hot_key(&mut self, key: SecretKey) -> Result<(), String> {
        use bitcoin::secp256k1::{Keypair, Secp256k1};
        let pubkey = hex::encode(Keypair::from_secret_key(&Secp256k1::new(), &key).x_only_public_key().0.serialize());
        if !self.address.is_empty() && !self.address.eq_ignore_ascii_case(&pubkey) {
            return Err(format!("this wallet watches {}; the hot key is {}", self.address, pubkey));
        }
        self.address = pubkey;
        self.signing_key = Some(key);
        Ok(())
    }

    /// The key in `hex` (64 characters) if it is the key of this wallet's address. Errors never repeat the input.
    pub fn key_for_this_address(&self, hex: &str) -> Result<SecretKey, String> {
        use bitcoin::secp256k1::{Keypair, Secp256k1};
        let raw = hex::decode(hex).ok().filter(|b| b.len() == 32).ok_or("the secret key must be 64 hex characters")?;
        let key = SecretKey::from_slice(&raw).map_err(|_| "this is not a valid secret key")?;
        let address = hex::encode(Keypair::from_secret_key(&Secp256k1::new(), &key).x_only_public_key().0.serialize());
        if !self.address.eq_ignore_ascii_case(&address) {
            return Err("this secret key belongs to another address, not to the active account".into());
        }
        Ok(key)
    }

    /// Drop the spending key from memory (lock). The address stays.
    pub fn detach_signing_key(&mut self) {
        self.signing_key = None;
    }

    /// Run `f` with the wallet's spending key (escrow signing, IPP D10 hot key).
    /// The key stays inside the wallet; only `f`'s result leaves.
    pub fn with_signing_key<R>(&self, f: impl FnOnce(&SecretKey) -> R) -> Result<R, String> {
        let sk = self
            .signing_key
            .as_ref()
            .ok_or("no signing key configured — start Filament with --signing-key-file")?;
        Ok(f(sk))
    }

    /// TS-PORTAL-2f: sign the Testnet Portal auth challenge for `nonce`.
    ///
    /// ```text
    /// digest    = BLAKE3( PORTAL_AUTH_DOMAIN || x_only_pubkey(32) || nonce(32) )
    /// signature = BIP-340 Schnorr(digest) with the wallet's spending key
    /// ```
    ///
    /// The digest preimage is re-derived here by hand and MUST match
    /// `tools/testnet-portal-api` `auth::auth_digest` byte-for-byte — the
    /// portal verifies against exactly this. `PORTAL_AUTH_DOMAIN`'s trailing
    /// newline is deliberate and part of the preimage.
    pub fn sign_portal_auth(&self, nonce: &[u8; 32]) -> Result<PortalAuthSignature, String> {
        use bitcoin::secp256k1::{Keypair, Message, Secp256k1};

        let sk = self
            .signing_key
            .ok_or("no signing key configured — start Filament with --signing-key-file")?;
        let secp = Secp256k1::new();
        let keypair = Keypair::from_secret_key(&secp, &sk);
        let (xonly, _parity) = keypair.x_only_public_key();
        let address = xonly.serialize();

        let mut h = blake3::Hasher::new();
        h.update(PORTAL_AUTH_DOMAIN);
        h.update(&address);
        h.update(nonce);
        let digest: [u8; 32] = *h.finalize().as_bytes();

        let sig = secp.sign_schnorr_no_aux_rand(&Message::from_digest(digest), &keypair);
        Ok(PortalAuthSignature {
            signature: hex::encode(sig.as_ref()),
            address: hex::encode(address),
        })
    }

    /// Refresh UTXOs + history via address-indexed **explorer** endpoints
    /// (Eratosthenes Path 4: `GET /explorer/utxos?address=` /
    /// `GET /explorer/history?address=` — Jul 21 rename; not Keystone
    /// `/wallet/*`, which is local watch-wallet state without `?address=`).
    ///
    /// FIL-REFRESH-1 (Oct 30, 2026): reads the configured **indexer** endpoints with the
    /// indexer's real shapes (`{utxos, truncated, next_cursor, as_of}` paged by cursor,
    /// `{history}`, values in atoms). It used to ask the Keystone endpoints, which do not
    /// serve these routes, and parse bare arrays — so it never updated anything. Beacon rows are
    /// kept (`beacon: true`, FIL-BEACON-1) and spent with `SendRequest::beacon`. Confirmations come
    /// from the indexer's indexed height for that chain.
    ///
    /// Queries every configured endpoint (MNT-7 fan-out) rather than trusting
    /// a single one, and cross-check their responses. Adopts the response
    /// reporting the greatest max UTXO height (the freshest view); flags
    /// `RefreshOutcome::disagreement` when responding endpoints materially
    /// disagree, so the caller can surface it instead of it being silently
    /// resolved.
    ///
    /// If every configured endpoint fails, existing local state is left
    /// untouched rather than being cleared on a transient outage.
    pub async fn refresh_from_keystone(&mut self) -> Result<RefreshOutcome, String> {
        let endpoints = self.indexer_endpoints.clone();
        if endpoints.is_empty() || self.address.is_empty() {
            return Ok(RefreshOutcome::default());
        }
        let addr = self.address.clone();
        let http = self.http.clone();

        let fetches = endpoints.into_iter().map(|ep| {
            let http = http.clone();
            let addr = addr.clone();
            async move {
                match fetch_indexer_wallet(&http, &ep, &addr).await {
                    Some((utxos, history, bal)) => (ep, Some(utxos), Some(history), bal),
                    None => (ep, None, None, None),
                }
            }
        });

        let results = futures_util::future::join_all(fetches).await;

        let mut responded: Vec<String> = Vec::new();
        let mut failed: Vec<String> = Vec::new();
        // (endpoint, utxos, history, max_utxo_height) for every endpoint
        // that returned at least a UTXO list.
        let mut candidates: Vec<(String, Vec<UtxoEntry>, Vec<TxHistoryEntry>, u32, Option<IndexerBalance>)> = Vec::new();

        for (ep, utxos, history, bal) in results {
            match utxos {
                Some(utxos) => {
                    let max_height = utxos.iter().map(|u| u.height).max().unwrap_or(0);
                    responded.push(ep.clone());
                    candidates.push((ep, utxos, history.unwrap_or_default(), max_height, bal));
                }
                None => failed.push(ep),
            }
        }

        if candidates.is_empty() {
            return Ok(RefreshOutcome { responded, failed, disagreement: false });
        }

        // Disagreement: responding endpoints report materially different
        // tip heights for this wallet's own UTXO set (a stale/censoring
        // endpoint would under-report). Tolerance of 1 block absorbs
        // ordinary propagation lag between otherwise-honest endpoints —
        // same tolerance rule as the P2P reconciliation path in
        // `MultiChainClient::reconcile_beacon_summaries`.
        let disagreement = match (
            candidates.iter().map(|c| c.3).min(),
            candidates.iter().map(|c| c.3).max(),
        ) {
            (Some(min_h), Some(max_h)) => max_h.saturating_sub(min_h) > 1,
            _ => false,
        };

        // Adopt the freshest (highest max-height) response.
        if let Some((_, mut utxos, history, _, bal)) = candidates.into_iter().max_by_key(|c| c.3) {
            for u in &mut utxos {
                u.matures_in = self.holds.matures_in(u);
            }
            self.utxos = utxos;
            self.history = history;
            self.indexer_balance = bal;
        }

        Ok(RefreshOutcome { responded, failed, disagreement })
    }

    /// Estimate fee from Keystone's `/chain/fee_filter`, falling back to TX-12
    /// (`ceil(size/4) × 16` atoms). FA-5.
    pub async fn estimate_fee(&self, tx_size_bytes: u64) -> FeeEstimate {
        let floor = min_fee_atoms_for_size(tx_size_bytes);
        let fallback = FeeEstimate {
            atoms: floor,
            coins: floor as f64 / ATOMS_PER_COIN,
            source: "fallback_tx12".into(),
            atoms_per_byte: MIN_FEE_PER_4_BYTES.div_ceil(4),
        };

        let ep = match self.keystone_endpoints.first() {
            Some(ep) => ep.clone(),
            None => return fallback,
        };

        // Keystone exposes `/chain/fee_filter` which returns the P2P FeeFilter message:
        // { min_fee_atoms_per_byte: u64 }
        #[derive(Deserialize)]
        struct FeeFilterResp { min_fee_atoms_per_byte: u64 }

        let url = format!("{}/chain/fee_filter", ep);
        if let Ok(resp) = self.http.get(&url).send().await {
            if resp.status().is_success() {
                if let Ok(ff) = resp.json::<FeeFilterResp>().await {
                    let atoms_per_byte = ff.min_fee_atoms_per_byte.max(1);
                    // Never recommend below the TX-12 floor for this size.
                    let atoms = (atoms_per_byte * tx_size_bytes).max(floor);
                    return FeeEstimate {
                        atoms,
                        coins: atoms as f64 / ATOMS_PER_COIN,
                        source: "keystone_fee_filter".into(),
                        atoms_per_byte,
                    };
                }
            }
        }
        fallback
    }

    /// Select UTXOs for a given spend amount (FA-6). Block rewards that are not mature yet are left out. With `Some(shard)` only that shard's
    /// outputs are used: shards are independent ledgers, so one
    /// transaction can never spend outputs of two chains. (It used to fall back to other
    /// shards, building transactions no node accepts — fixed Oct 30, 2026.)
    pub fn select_utxos_for_amount(
        &self,
        amount_atoms: u64,
        fee_atoms: u64,
        preferred_shard: Option<u16>,
    ) -> Result<Vec<&UtxoEntry>, String> {
        self.select_utxos(amount_atoms, fee_atoms, |u| !u.beacon && preferred_shard.map_or(true, |s| u.shard_id == s))
    }

    /// FIL-BEACON-1: the same selection over the wallet's beacon-chain outputs only.
    pub fn select_beacon_utxos(&self, amount_atoms: u64, fee_atoms: u64) -> Result<Vec<&UtxoEntry>, String> {
        self.select_utxos(amount_atoms, fee_atoms, |u| u.beacon)
    }

    fn select_utxos(
        &self,
        amount_atoms: u64,
        fee_atoms: u64,
        keep: impl Fn(&UtxoEntry) -> bool,
    ) -> Result<Vec<&UtxoEntry>, String> {
        let need = amount_atoms.checked_add(fee_atoms)
            .ok_or("Amount overflow")?;

        // That shard only, largest first.
        let mut sorted: Vec<&UtxoEntry> = self.utxos.iter()
            .filter(|u| u.confirmations >= 1 && u.matures_in == 0)
            .filter(|u| keep(u))
            .collect();
        // Coins of an earlier payment that is not in a block yet are not free, though the indexer lists them.
        let before = sorted.clone();
        sorted.retain(|u| !self.holds.holds(u));
        let atoms = |v: &[&UtxoEntry]| v.iter().map(|u| (u.value * ATOMS_PER_COIN).round() as u64).sum::<u64>();
        let held = atoms(&before) - atoms(&sorted);

        sorted.sort_by(|a, b| b.value.partial_cmp(&a.value).unwrap_or(std::cmp::Ordering::Equal));

        let mut selected: Vec<&UtxoEntry> = Vec::new();
        let mut total: u64 = 0;
        for utxo in sorted {
            selected.push(utxo);
            // Round like the signer does (sighash v2 commits exact atoms).
            total += (utxo.value * ATOMS_PER_COIN).round() as u64;
            if total >= need { break; }
        }

        if total < need && held > 0 {
            return Err(format!(
                "Insufficient balance: need {} atoms, have {} atoms; another {} atoms are used by payments that are not confirmed yet",
                need, total, held
            ));
        }
        if total < need {
            return Err(format!(
                "Insufficient balance: need {} atoms, have {} atoms",
                need, total
            ));
        }
        Ok(selected)
    }

    /// Confirmed non-beacon atoms free to spend on `shard_id` (same rounding as the signer).
    pub fn spendable_atoms_on_shard(&self, shard_id: u16) -> u64 {
        self.utxos
            .iter()
            .filter(|u| !u.beacon && u.shard_id == shard_id && u.confirmations >= 1 && u.matures_in == 0 && !self.holds.holds(u))
            .map(|u| (u.value * ATOMS_PER_COIN).round() as u64)
            .sum()
    }

    /// Wave C / mission 6: split `total_atoms` across ≥2 shards (fewest legs that cover).
    ///
    /// Each leg pays its own `fee_atoms` from that shard's UTXOs. `allowed_shards` empty means
    /// every shard that currently has confirmed UTXOs. Refuses when fewer than two shards can
    /// fund a positive payment after fees.
    pub fn plan_multi_shard_pay(
        &self,
        total_atoms: u64,
        fee_atoms: u64,
        allowed_shards: &[u16],
    ) -> Result<Vec<MultiShardLegPlan>, String> {
        if total_atoms == 0 {
            return Err("total_atoms must be > 0".into());
        }
        let mut shard_ids: Vec<u16> = if allowed_shards.is_empty() {
            let mut v: Vec<u16> = self
                .utxos
                .iter()
                .filter(|u| !u.beacon && u.confirmations >= 1)
                .map(|u| u.shard_id)
                .collect();
            v.sort_unstable();
            v.dedup();
            v
        } else {
            let mut v = allowed_shards.to_vec();
            v.sort_unstable();
            v.dedup();
            v
        };

        // (shard_id, max payment atoms after reserving fee)
        let mut caps: Vec<(u16, u64)> = Vec::new();
        for sid in shard_ids.drain(..) {
            let avail = self.spendable_atoms_on_shard(sid);
            let pay_cap = avail.saturating_sub(fee_atoms);
            if pay_cap > 0 {
                caps.push((sid, pay_cap));
            }
        }
        if caps.len() < 2 {
            return Err(format!(
                "multi-shard pay needs at least 2 shards with spendable balance after fees; found {}",
                caps.len()
            ));
        }
        caps.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

        let total_cap: u64 = caps.iter().map(|(_, c)| *c).sum();
        if total_cap < total_atoms {
            return Err(format!(
                "Insufficient multi-shard balance: need {} atoms across shards, have {} after fees",
                total_atoms, total_cap
            ));
        }

        // Fewest legs ≥ 2: smallest prefix of richest shards that covers total_atoms.
        let mut prefix = 2usize;
        while prefix <= caps.len() {
            let sum: u64 = caps[..prefix].iter().map(|(_, c)| *c).sum();
            if sum >= total_atoms {
                break;
            }
            prefix += 1;
        }
        let chosen = &caps[..prefix];

        // Allocate across the chosen prefix. When an early shard could cover the whole
        // total alone, leave at least 1 atom for a later leg (mission path needs ≥2).
        let mut remaining = total_atoms;
        let mut legs: Vec<MultiShardLegPlan> = Vec::new();
        for (i, &(sid, cap)) in chosen.iter().enumerate() {
            if remaining == 0 {
                break;
            }
            let take = if i + 1 == chosen.len() {
                remaining
            } else {
                let later_cap: u64 = chosen[i + 1..].iter().map(|(_, c)| *c).sum();
                let must_leave = remaining.saturating_sub(1).min(later_cap);
                remaining.saturating_sub(must_leave).min(cap)
            };
            if take == 0 {
                continue;
            }
            legs.push(MultiShardLegPlan {
                shard_id: sid,
                amount_atoms: take,
            });
            remaining = remaining.saturating_sub(take);
        }
        if remaining > 0 {
            return Err(format!(
                "failed to allocate multi-shard pay: {} atoms left unassigned",
                remaining
            ));
        }
        if legs.len() < 2 {
            return Err("multi-shard pay produced fewer than 2 legs".into());
        }
        Ok(legs)
    }

    /// Submit a signed transaction to every configured Keystone endpoint
    /// (MNT-7). This is a propagation-reliability improvement, not a trust
    /// check — one successful accept is sufficient to consider the tx
    /// submitted, so the first endpoint to accept wins and the rest aren't
    /// waited on.
    ///
    /// FIL-SEND-1 (Oct 30, 2026): the transaction is built and signed here with the wallet's
    /// held key and submitted as raw bytes to `POST /mempool/submit` (`keystone_submit`).
    /// Keystone's `/wallet/send`, which this used to call, is a stub that answers a zero txid
    /// and sends nothing. `current_height` is the shard's verified tip (TE-1 locktime, TE-2
    /// expiry); the txid returned is the one the node reports.
    pub async fn submit_transaction(&self, req: &SendRequest, current_height: u32) -> Result<SendResponse, String> {
        self.submit_transaction_capped(req, current_height, None, None).await
    }

    /// [`Self::submit_transaction`] with an upper bound on the expiry (SAM-12c, see `prepare_hinted_send`).
    pub async fn submit_transaction_capped(
        &self,
        req: &SendRequest,
        current_height: u32,
        expiry_cap: Option<u32>,
        one_time_key: Option<SecretKey>,
    ) -> Result<SendResponse, String> {
        let (signed, held) = self.sign_send_held_with(req, current_height, None, expiry_cap, one_time_key)?;
        let answer = crate::mmr_client::keystone_submit::submit_raw_tx(
            &self.http,
            &self.keystone_endpoints,
            (!req.beacon).then_some(req.shard_id),
            signed.bytes.clone(),
        )
        .await?;
        held.accepted();
        Ok(signed.response(req, &answer))
    }

    /// [`Self::sign_send_capped`] for a payment about to be submitted: its coins are held, so that no other payment
    /// picks them. Call [`HeldCoins::accepted`] once a node took it; dropping the value frees the coins.
    pub fn sign_send_held(
        &self,
        req: &SendRequest,
        current_height: u32,
        invoice_commitment: Option<&InvoiceCommitmentInput>,
        expiry_cap: Option<u32>,
    ) -> Result<(SignedSend, HeldCoins), String> {
        self.sign_send_held_with(req, current_height, invoice_commitment, expiry_cap, None)
    }

    /// [`Self::sign_send_held`] with a key for this payment only (a watch-only account), from
    /// [`Self::key_for_this_address`]. `None` signs with the wallet's held key.
    pub fn sign_send_held_with(
        &self,
        req: &SendRequest,
        current_height: u32,
        invoice_commitment: Option<&InvoiceCommitmentInput>,
        expiry_cap: Option<u32>,
        one_time_key: Option<SecretKey>,
    ) -> Result<(SignedSend, HeldCoins), String> {
        let _one = self.holds.select_one_at_a_time();
        let key = one_time_key.or(self.signing_key);
        let signed = self.sign_send_keyed(req, current_height, invoice_commitment, expiry_cap, key)?;
        let held = self.holds.hold_attempt(&signed.tx, (!req.beacon).then_some(req.shard_id));
        Ok((signed, held))
    }

    /// Hold the coins of a transaction a node accepted that was signed elsewhere (slot operations, Ledger).
    /// `shard` is `None` on the beacon chain.
    pub fn hold_accepted(&self, tx_hex: &str, shard: Option<u16>) {
        if let Some(tx) = crate::mmr_client::sent_txs::decode(tx_hex) {
            self.holds.hold_accepted(&tx, shard);
        }
    }

    pub fn coin_holds(&self) -> &std::sync::Arc<CoinHolds> {
        &self.holds
    }

    /// Use one list of held coins for several wallets (a coin is the same coin in each of them).
    pub fn share_holds(&mut self, holds: std::sync::Arc<CoinHolds>) {
        self.holds = holds;
    }

    /// Hold the coins of the payments in the sent-transaction record that may still be included.
    pub fn follow_sent_record(&self, sent: &[crate::mmr_client::sent_txs::SentTx]) {
        self.holds.follow_record(sent);
    }

    /// Select coins, build and sign a send with the wallet's held key. Nothing is submitted.
    ///
    /// When `invoice_commitment` is set, `APPLICATION_EXT_INVOICE_COMMITMENT` (`0x1002`) is
    /// attached before signing so the digest is in the txid / sighash.
    pub fn sign_send(
        &self,
        req: &SendRequest,
        current_height: u32,
        invoice_commitment: Option<&InvoiceCommitmentInput>,
    ) -> Result<SignedSend, String> {
        self.sign_send_capped(req, current_height, invoice_commitment, None)
    }

    /// [`Self::sign_send`] with an upper bound on `expiration_height` (SAM-12c: a hinted payment must expire
    /// before its slot can change hands; the caller computes the bound, see `plan_hint_expiry`).
    pub fn sign_send_capped(
        &self,
        req: &SendRequest,
        current_height: u32,
        invoice_commitment: Option<&InvoiceCommitmentInput>,
        expiry_cap: Option<u32>,
    ) -> Result<SignedSend, String> {
        self.sign_send_keyed(req, current_height, invoice_commitment, expiry_cap, self.signing_key)
    }

    fn sign_send_keyed(
        &self,
        req: &SendRequest,
        current_height: u32,
        invoice_commitment: Option<&InvoiceCommitmentInput>,
        expiry_cap: Option<u32>,
        key: Option<SecretKey>,
    ) -> Result<SignedSend, String> {
        let key = key
            .ok_or("no signing key attached — unlock the hot key (desktop) or start Filament with --signing-key-file")?;
        let selected = if req.beacon {
            self.select_beacon_utxos(req.amount_atoms, req.fee_atoms)?
        } else {
            self.select_utxos_for_amount(req.amount_atoms, req.fee_atoms, Some(req.shard_id))?
        };
        let input_atoms: Vec<u64> = selected.iter().map(|u| (u.value * ATOMS_PER_COIN).round() as u64).collect();
        let (mut tx, witnesses) =
            self.build_signed_transaction_with_key_capped(req, &selected, &key, current_height, invoice_commitment, expiry_cap)?;
        tx.witnesses = witnesses;
        let txid = hex::encode(tx.txid(req.chain_id()).0);
        let spent_outpoints: Vec<SpentOutpoint> = tx
            .inputs
            .iter()
            .map(|i| SpentOutpoint {
                height: i.prev_height,
                output_idx: i.prev_output_idx,
            })
            .collect();
        let bytes = tx.serialize_with_witnesses();
        Ok(SignedSend { txid, tx, bytes, spent_outpoints, input_atoms })
    }

    /// FA-13: Build and Schnorr-sign a send transaction from the caller-supplied UTXOs and key.
    ///
    /// Returns `(tx, witnesses)` ready for broadcast.  The caller is responsible for
    /// persisting/broadcasting the transaction; this method does NOT submit it.
    ///
    /// Signing uses `SchnorrSigner` (BIP-340 Schnorr, BLAKE3 sighash, chain-ID replay protection).
    pub fn build_signed_transaction(
        &self,
        req: &SendRequest,
        utxos: &[&UtxoEntry],
        secret_key_hex: &str,
        current_height: u32,
    ) -> Result<(Transaction, Vec<network_common::transaction::types::WitnessEntry>), String> {
        // Decode the 32-byte secret key from hex
        let key_bytes = hex::decode(secret_key_hex)
            .map_err(|e| format!("invalid key hex: {}", e))?;
        if key_bytes.len() != 32 {
            return Err(format!("secret key must be 32 bytes, got {}", key_bytes.len()));
        }
        let secret_key = SecretKey::from_slice(&key_bytes)
            .map_err(|e| format!("invalid secret key: {}", e))?;
        self.build_signed_transaction_with_key(req, utxos, &secret_key, current_height, None)
    }

    /// [`Self::build_signed_transaction`] with the key itself (the wallet's held key).
    ///
    /// When `invoice_commitment` is set, attach `0x1002` before Schnorr signing.
    pub fn build_signed_transaction_with_key(
        &self,
        req: &SendRequest,
        utxos: &[&UtxoEntry],
        secret_key: &SecretKey,
        current_height: u32,
        invoice_commitment: Option<&InvoiceCommitmentInput>,
    ) -> Result<(Transaction, Vec<network_common::transaction::types::WitnessEntry>), String> {
        self.build_signed_transaction_with_key_capped(req, utxos, secret_key, current_height, invoice_commitment, None)
    }

    /// [`Self::build_signed_transaction_with_key`] with an upper bound on `expiration_height` (SAM-12c).
    pub fn build_signed_transaction_with_key_capped(
        &self,
        req: &SendRequest,
        utxos: &[&UtxoEntry],
        secret_key: &SecretKey,
        current_height: u32,
        invoice_commitment: Option<&InvoiceCommitmentInput>,
        expiry_cap: Option<u32>,
    ) -> Result<(Transaction, Vec<network_common::transaction::types::WitnessEntry>), String> {
        let secret_key = *secret_key;
        // Decode recipient (32-byte positional address)
        let to_bytes = hex::decode(&req.to)
            .map_err(|e| format!("invalid recipient hex: {}", e))?;
        if to_bytes.len() != 32 {
            return Err(format!("recipient must be 32 bytes, got {}", to_bytes.len()));
        }
        let mut recipient = [0u8; 32];
        recipient.copy_from_slice(&to_bytes);

        // Build inputs from UTXOs
        let inputs: Vec<TxInput> = utxos.iter().map(|u| TxInput {
            prev_height: u.height,
            prev_output_idx: u.output_idx,
        }).collect();

        // Atoms per input. `UtxoEntry.value` is f64 coins: round, never
        // truncate (0.29 * 1e8 = 28_999_999.99...). Sighash v2 commits each
        // spent value exactly, so an off-by-one atom invalidates the signature.
        let in_atoms: Vec<u64> = utxos.iter().map(|u| (u.value * ATOMS_PER_COIN).round() as u64).collect();

        // Compute total input value and change
        let total_in: u64 = in_atoms.iter().sum();
        let total_out = req.amount_atoms.checked_add(req.fee_atoms)
            .ok_or("amount + fee overflow")?;
        if total_in < total_out {
            return Err(format!("insufficient funds: have {} need {}", total_in, total_out));
        }
        let change = total_in - total_out;

        // Build outputs: payment + optional change back to self
        let mut outputs = vec![TxOutput {
            value: req.amount_atoms,
            recipient,
        }];
        if change > 0 {
            // Change back to the wallet's own address
            let self_bytes = hex::decode(&self.address)
                .unwrap_or_else(|_| vec![0u8; 32]);
            let mut self_addr = [0u8; 32];
            let copy_len = self_bytes.len().min(32);
            self_addr[..copy_len].copy_from_slice(&self_bytes[..copy_len]);
            outputs.push(TxOutput { value: change, recipient: self_addr });
        }

        let extensions = match invoice_commitment {
            Some(input) => {
                let ext = build_invoice_commitment_extension(input)
                    .ok_or_else(|| "invalid invoice commitment (empty or too many shards)".to_string())?;
                vec![ext]
            }
            None => Vec::new(),
        };

        let mut tx = Transaction {
            version: 1, // TX-11: every spend is version 2 (sighash v2)
            inputs,
            outputs,
            locktime: current_height,
            expiration_height: {
                let window = current_height.saturating_add(144);
                expiry_cap.map_or(window, |cap| window.min(cap))
            },
            witnesses: Vec::new(),
            extensions,
        };

        // SAM-11: optional short-address hint on the payment output (before Schnorr).
        if let Some(slot_id) = req.short_slot_id {
            with_short_recipient(&mut tx, 0, slot_id)?;
        }

        // Sign with Schnorr: one key per input (all inputs belong to same wallet)
        let keys: Vec<SecretKey> = (0..tx.inputs.len()).map(|_| secret_key).collect();
        // chain_id = shard_id + 1 on a shard, 0 on the beacon. This used to pass
        // `req.shard_id as u8`, so every signature was for the wrong chain and
        // failed TX-5 on a real node.
        let chain_id = req.chain_id();
        // Sighash v2 commits the spent outputs: our own key received every one.
        let own = bitcoin::secp256k1::Keypair::from_secret_key(&bitcoin::secp256k1::Secp256k1::new(), &secret_key)
            .x_only_public_key().0.serialize();
        let prevouts: Vec<(u64, [u8; 32])> = in_atoms.iter().map(|&v| (v, own)).collect();
        let witnesses = SchnorrSigner::sign_transaction(&tx, &keys, chain_id, &prevouts)?;

        Ok((tx, witnesses))
    }

}

#[cfg(test)]
mod invoice_commitment_sign_tests {
    use super::*;
    use network_common::transaction::invoice_commitment::{
        invoice_commitment_hash, parse_invoice_commitment, verify_invoice_commitment,
        InvoiceCommitmentInput,
    };
    use network_common::transaction::shard_chain_id;

    fn utxo(shard_id: u16, height: u32, output_idx: u16, coins: f64) -> UtxoEntry {
        UtxoEntry {
            height,
            output_idx,
            value: coins,
            confirmations: 10,
            coinbase: false,
            matures_in: 0,
            shard_id,
            beacon: false,
        }
    }

    /// Invoice pay path attaches 0x1002 matching the preimage and changes txid vs empty-ext.
    #[test]
    fn invoice_pay_carries_matching_commitment_and_changes_txid() {
        let key = bitcoin::secp256k1::SecretKey::from_slice(&[0x55; 32]).unwrap();
        let me = bitcoin::secp256k1::Keypair::from_secret_key(&bitcoin::secp256k1::Secp256k1::new(), &key)
            .x_only_public_key()
            .0
            .serialize();
        let mut wallet = FilamentWallet::new(hex::encode(me), None);
        wallet.attach_hot_key(key).unwrap();
        wallet.set_utxos(vec![utxo(0, 10, 0, 2.0)]);

        let merchant = [0x77u8; 32];
        let req = SendRequest {
            to: hex::encode(merchant),
            amount_atoms: 100_000_000,
            fee_atoms: 10_000,
            shard_id: 0,
            beacon: false,
            short_slot_id: None,
        };
        let commitment = InvoiceCommitmentInput {
            invoice_id: [0xABu8; 16],
            merchant,
            total_atoms: req.amount_atoms,
            allowed_shards: vec![req.shard_id],
        };

        let plain = wallet.sign_send(&req, 50, None).unwrap();
        let with = wallet.sign_send(&req, 50, Some(&commitment)).unwrap();

        assert!(parse_invoice_commitment(&plain.tx).is_none());
        let dig = parse_invoice_commitment(&with.tx).expect("0x1002 on invoice pay");
        assert!(verify_invoice_commitment(&commitment, &dig));
        assert_eq!(dig, invoice_commitment_hash(&commitment).unwrap());
        assert_ne!(plain.txid, with.txid);
        assert_ne!(
            plain.tx.txid(shard_chain_id(0)),
            with.tx.txid(shard_chain_id(0))
        );
    }

    /// Wave C: plan refuses when only one shard has spendable balance.
    #[test]
    fn plan_multi_shard_pay_refuses_single_shard() {
        let mut wallet = FilamentWallet::new(hex::encode([0x11u8; 32]), None);
        wallet.set_utxos(vec![utxo(0, 10, 0, 5.0)]);
        let err = wallet
            .plan_multi_shard_pay(100_000_000, 10_000, &[])
            .expect_err("single shard must refuse");
        assert!(
            err.contains("at least 2 shards"),
            "unexpected error: {err}"
        );
    }

    /// Wave C: fewest legs ≥2; each signed leg carries the same 0x1002 over invoice total.
    #[test]
    fn multi_leg_legs_share_commitment_and_differ_in_txid() {
        let key = bitcoin::secp256k1::SecretKey::from_slice(&[0x55; 32]).unwrap();
        let me = bitcoin::secp256k1::Keypair::from_secret_key(&bitcoin::secp256k1::Secp256k1::new(), &key)
            .x_only_public_key()
            .0
            .serialize();
        let mut wallet = FilamentWallet::new(hex::encode(me), None);
        wallet.attach_hot_key(key).unwrap();
        // Two shards, each can fund part of a 1.5 coin total after fees.
        wallet.set_utxos(vec![
            utxo(0, 10, 0, 1.0),
            utxo(1, 11, 0, 1.0),
        ]);

        let total_atoms = 150_000_000u64;
        let fee_atoms = 10_000u64;
        let legs = wallet
            .plan_multi_shard_pay(total_atoms, fee_atoms, &[0, 1])
            .expect("two-shard plan");
        assert!(legs.len() >= 2, "expected ≥2 legs, got {legs:?}");
        let sum: u64 = legs.iter().map(|l| l.amount_atoms).sum();
        assert_eq!(sum, total_atoms);

        let merchant = [0x77u8; 32];
        let commitment = InvoiceCommitmentInput {
            invoice_id: [0xCDu8; 16],
            merchant,
            total_atoms,
            allowed_shards: vec![0, 1],
        };
        let expect = invoice_commitment_hash(&commitment).unwrap();

        let mut digests = Vec::new();
        let mut txids = Vec::new();
        for leg in &legs {
            let req = SendRequest {
                to: hex::encode(merchant),
                amount_atoms: leg.amount_atoms,
                fee_atoms,
                shard_id: leg.shard_id,
                beacon: false,
                short_slot_id: None,
            };
            let signed = wallet
                .sign_send(&req, 50, Some(&commitment))
                .unwrap_or_else(|e| panic!("sign leg {}: {e}", leg.shard_id));
            // `payee_output_idx: 0` in the send-multi handler (PaymentProof hint) relies on this.
            assert_eq!(signed.tx.outputs[0].recipient, merchant, "the payee must stay output 0");
            assert_eq!(signed.tx.outputs[0].value, leg.amount_atoms);
            let dig = parse_invoice_commitment(&signed.tx).expect("0x1002 on multi leg");
            assert!(verify_invoice_commitment(&commitment, &dig));
            assert_eq!(dig, expect);
            digests.push(dig);
            txids.push(signed.txid);
        }
        assert!(digests.windows(2).all(|w| w[0] == w[1]));
        assert_ne!(txids[0], txids[1], "legs must not share a txid");
        // Distinct chains ⇒ distinct chain_ids in sighash/txid domain.
        assert_ne!(
            legs[0].shard_id, legs[1].shard_id,
            "legs should land on different shards"
        );
        let _ = shard_chain_id(legs[0].shard_id);
    }

    /// One rich shard plus a second with any capacity still yields ≥2 legs.
    #[test]
    fn plan_multi_shard_pay_splits_when_one_shard_covers_total() {
        let mut wallet = FilamentWallet::new(hex::encode([0x11u8; 32]), None);
        wallet.set_utxos(vec![
            utxo(0, 10, 0, 5.0),
            utxo(2, 12, 0, 1.0),
        ]);
        let total = 100_000_000u64;
        let legs = wallet
            .plan_multi_shard_pay(total, 10_000, &[])
            .expect("must still split across ≥2 shards");
        assert_eq!(legs.len(), 2);
        assert_eq!(legs.iter().map(|l| l.amount_atoms).sum::<u64>(), total);
        assert!(legs.iter().all(|l| l.amount_atoms > 0));
    }

    /// SAM-11: `short_slot_id` attaches `0x0020` before Schnorr and changes the txid.
    #[test]
    fn send_with_short_slot_id_attaches_hint_and_changes_txid() {
        use network_common::transaction::{
            find_short_addr_hints, CONSENSUS_EXT_SHORT_ADDR_HINTS,
        };

        let key = bitcoin::secp256k1::SecretKey::from_slice(&[0x55; 32]).unwrap();
        let me = bitcoin::secp256k1::Keypair::from_secret_key(&bitcoin::secp256k1::Secp256k1::new(), &key)
            .x_only_public_key()
            .0
            .serialize();
        // Recipient must be a valid x-only key (SamSlotTable / TX-10).
        let payee_sk = bitcoin::secp256k1::SecretKey::from_slice(&[0x66; 32]).unwrap();
        let payee = bitcoin::secp256k1::Keypair::from_secret_key(
            &bitcoin::secp256k1::Secp256k1::new(),
            &payee_sk,
        )
        .x_only_public_key()
        .0
        .serialize();

        let mut wallet = FilamentWallet::new(hex::encode(me), None);
        wallet.attach_hot_key(key).unwrap();
        wallet.set_utxos(vec![utxo(0, 10, 0, 2.0)]);

        let plain_req = SendRequest {
            to: hex::encode(payee),
            amount_atoms: 100_000_000,
            fee_atoms: 10_000,
            shard_id: 0,
            beacon: false,
            short_slot_id: None,
        };
        let hinted_req = SendRequest {
            short_slot_id: Some(7),
            ..plain_req.clone()
        };

        let plain = wallet.sign_send(&plain_req, 50, None).unwrap();
        let hinted = wallet.sign_send(&hinted_req, 50, None).unwrap();

        assert!(find_short_addr_hints(&plain.tx.extensions, plain.tx.outputs.len())
            .unwrap()
            .is_none());
        assert!(hinted
            .tx
            .extensions
            .iter()
            .any(|e| e.header.extension_type == CONSENSUS_EXT_SHORT_ADDR_HINTS));
        let hints = find_short_addr_hints(&hinted.tx.extensions, hinted.tx.outputs.len())
            .unwrap()
            .expect("hint record");
        assert_eq!(hints.entries()[0].slot_id, 7);
        assert_eq!(hinted.tx.outputs[0].recipient, payee);
        assert_ne!(plain.txid, hinted.txid);
    }
}

#[cfg(test)]
mod portal_auth_tests {
    use super::*;
    use bitcoin::secp256k1::{Keypair, Message, Secp256k1, XOnlyPublicKey};
    use bitcoin::secp256k1::schnorr::Signature;

    /// Independent re-derivation of `tools/testnet-portal-api` `auth::auth_digest`
    /// — kept here so a drift in either side fails this test.
    fn portal_digest(address: &[u8; 32], nonce: &[u8; 32]) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(b"shisha:testnet-portal:auth:v1\n");
        h.update(address);
        h.update(nonce);
        *h.finalize().as_bytes()
    }

    #[test]
    fn sign_portal_auth_round_trips_and_matches_portal_api_digest() {
        let secp = Secp256k1::new();
        let mut seed = [7u8; 32];
        seed[0] = 1; // valid non-zero scalar
        let sk = bitcoin::secp256k1::SecretKey::from_slice(&seed).unwrap();
        let (xonly, _) = Keypair::from_secret_key(&secp, &sk).x_only_public_key();
        let expected_addr = xonly.serialize();

        let mut w = FilamentWallet::new("watch-only".into(), None);
        assert!(!w.has_signing_key());
        assert!(w.sign_portal_auth(&[0u8; 32]).is_err());

        w.set_signing_key(sk);
        assert!(w.has_signing_key());

        let nonce = [0xABu8; 32];
        let out = w.sign_portal_auth(&nonce).unwrap();

        // Address is the wallet's x-only pubkey.
        assert_eq!(out.address, hex::encode(expected_addr));

        // Signature verifies against the exact digest the portal API computes.
        let digest = portal_digest(&expected_addr, &nonce);
        let sig = Signature::from_slice(&hex::decode(&out.signature).unwrap()).unwrap();
        let vk = XOnlyPublicKey::from_slice(&expected_addr).unwrap();
        secp.verify_schnorr(&sig, &Message::from_digest(digest), &vk)
            .expect("portal-api would verify this signature");
    }

    #[test]
    fn domain_constant_is_the_portal_api_bytes() {
        assert_eq!(PORTAL_AUTH_DOMAIN, b"shisha:testnet-portal:auth:v1\n");
    }
}

#[cfg(test)]
mod indexer_refresh_tests {
    use super::*;
    use axum::{extract::Query, routing::get, Json, Router};
    use std::collections::HashMap;

    /// FIL-REFRESH-1: refresh reads Eratosthenes' real shapes, pages by cursor, keeps beacon rows
    /// as beacon outputs (FIL-BEACON-1), derives confirmations from the indexed height, maps history.
    #[tokio::test]
    async fn refresh_reads_the_indexer() {
        let addr = "ab".repeat(32);
        let app = Router::new()
            .route("/explorer/utxos", get(|q: Query<HashMap<String, String>>| async move {
                let as_of = serde_json::json!([
                    { "chain": "beacon", "shard_id": null, "indexed_height": 900 },
                    { "chain": "shard_2", "shard_id": 2, "indexed_height": 120 }
                ]);
                Json(if q.get("cursor").is_none() {
                    serde_json::json!({ "utxos": [
                        { "chain": "shard", "shard_id": 2, "height": 100, "output_idx": 0, "value": 150_000_000u64 },
                        { "chain": "beacon", "shard_id": null, "height": 800, "output_idx": 1, "value": 7 }
                    ], "truncated": true, "next_cursor": "k1", "as_of": as_of })
                } else {
                    serde_json::json!({ "utxos": [
                        { "chain": "shard", "shard_id": 2, "height": 120, "output_idx": 3, "value": 25_000_000u64 }
                    ], "truncated": false, "next_cursor": null, "as_of": as_of })
                })
            }))
            .route("/explorer/balance", get(|| async {
                Json(serde_json::json!({ "balance_atoms": 175_000_007u64, "utxo_count": 3, "per_chain": [
                    { "chain": "shard_2", "shard_id": 2, "balance_atoms": 175_000_000u64, "utxo_count": 2 },
                    { "chain": "beacon", "shard_id": null, "balance_atoms": 7, "utxo_count": 1 }
                ]}))
            }))
            .route("/explorer/history", get(|| async {
                Json(serde_json::json!({ "history": [
                    { "kind": "receive", "chain": "shard", "shard_id": 2, "height": 100, "output_created_height": 100, "output_idx": 0, "value": 150_000_000u64 },
                    { "kind": "spend", "chain": "shard", "shard_id": 2, "height": 110, "output_created_height": 90, "output_idx": 1, "value": 50_000_000u64 }
                ]}))
            }));
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ep = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });

        let mut w = FilamentWallet::new(addr.clone(), None);
        assert!(w.refresh_from_keystone().await.unwrap().responded.is_empty(), "no indexer configured → no-op");
        w.set_indexer_endpoints(vec![ep.clone()]);
        w.coin_holds().set_maturity(64, 16);
        let out = w.refresh_from_keystone().await.unwrap();
        assert_eq!(out.responded, vec![ep]);
        // CR-80: output 0 of a block is its reward; 20 of 64 blocks have passed.
        assert_eq!(
            w.utxos().iter().map(|u| (u.coinbase, u.matures_in)).collect::<Vec<_>>(),
            [(true, 44), (false, 0), (false, 0)]
        );
        let u: Vec<(u32, u16, u32, u16, bool)> =
            w.utxos().iter().map(|u| (u.height, u.output_idx, u.confirmations, u.shard_id, u.beacon)).collect();
        assert_eq!(
            u,
            vec![(100, 0, 21, 2, false), (800, 1, 101, 0, true), (120, 3, 1, 2, false)],
            "both pages read; the beacon row is a beacon output with its own tip"
        );
        assert!((w.utxos()[0].value - 1.5).abs() < 1e-12);
        let h = w.history();
        assert_eq!((h[0].kind.as_str(), h[1].kind.as_str()), ("receive", "send"));
        assert!((h[1].value + 0.5).abs() < 1e-12);
        assert_eq!(h[1].confirmations, 11);
        // F-IDX-1: positional outpoint kept from the indexer (txid stays empty).
        assert!(h[0].txid.is_empty() && h[1].txid.is_empty());
        assert_eq!(
            (h[0].output_created_height, h[0].output_idx),
            (Some(100), Some(0)),
            "receive outpoint"
        );
        assert_eq!(
            (h[1].output_created_height, h[1].output_idx),
            (Some(90), Some(1)),
            "spend names the created height of the spent output, not the spend block"
        );
        assert_eq!(h[0].outpoint_label().as_deref(), Some("s2|100:0"));
        assert_eq!(h[1].outpoint_label().as_deref(), Some("s2|90:1"));
        assert!(h[1].is_outpoint(90, 1));
        assert!(!h[1].is_outpoint(110, 1));
        let b = w.balance();
        assert_eq!((b.source.as_str(), b.too_many_outputs), ("indexer", false));
        assert!((b.confirmed - 1.75).abs() < 1e-12, "shard rows of /explorer/balance");
        assert!((b.beacon_confirmed - 7e-8).abs() < 1e-15, "beacon coins reported separately");
        assert!(w.select_utxos_for_amount(1, 0, Some(0)).is_err(), "a shard send never spends beacon outputs");
        assert_eq!(w.select_beacon_utxos(5, 1).unwrap().len(), 1);
    }

    /// FIL-BALANCE-1: a 413 from `/explorer/balance` is reported, the UTXO sum is used.
    #[tokio::test]
    async fn balance_too_many_outputs_falls_back_to_utxo_sum() {
        use axum::http::StatusCode;
        let app = Router::new()
            .route("/explorer/balance", get(|| async {
                (StatusCode::PAYLOAD_TOO_LARGE, Json(serde_json::json!({ "error": "too many" })))
            }))
            .route("/explorer/utxos", get(|| async {
                Json(serde_json::json!({ "utxos": [
                    { "chain": "shard", "shard_id": 0, "height": 5, "output_idx": 0, "value": 100_000_000u64 }
                ], "truncated": false, "as_of": [] }))
            }));
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ep = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        let mut w = FilamentWallet::new("cd".repeat(32), None);
        w.set_indexer_endpoints(vec![ep]);
        w.refresh_from_keystone().await.unwrap();
        assert_eq!(w.indexer_balance(), Some(IndexerBalance::TooManyOutputs));
        let b = w.balance();
        assert!(b.too_many_outputs);
        assert_eq!(b.source, "utxos");
        assert!((b.confirmed - 1.0).abs() < 1e-12);
    }
}

#[cfg(test)]
mod endpoint_gate_tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    /// A listener that counts every connection it accepts and closes it at once.
    async fn counting_listener() -> (String, Arc<AtomicUsize>) {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        let hits = Arc::new(AtomicUsize::new(0));
        let h = Arc::clone(&hits);
        tokio::spawn(async move {
            while let Ok((sock, _)) = l.accept().await {
                h.fetch_add(1, Ordering::SeqCst);
                drop(sock);
            }
        });
        (url, hits)
    }

    /// Review finding (Nov 26, 2026): an endpoint that peer discovery guessed (a P2P host with the default
    /// REST port) received wallet requests before it had ever answered. It must receive none until a sync
    /// round has been answered by it.
    #[tokio::test]
    async fn a_discovered_endpoint_gets_no_wallet_request_until_it_has_answered() {
        let (url, hits) = counting_listener().await;
        let mut w = FilamentWallet::new("addr".into(), None);
        w.set_keystone_endpoints(Vec::new());
        w.set_discovered_keystone_endpoints(vec![url.clone()]);
        assert_eq!(w.unreached_keystone_endpoints(), [url.clone()]);

        // Fee query: no usable endpoint, so the TX-12 floor answers and nothing is sent.
        let fee = w.estimate_fee(250).await;
        assert_eq!(fee.source, "fallback_tx12");
        // A signed-transaction submit has no endpoint to try either.
        let r = crate::mmr_client::keystone_submit::submit_raw_tx(&w.http, w.keystone_endpoints(), Some(0), vec![0u8; 8]).await;
        assert!(r.is_err());
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        assert_eq!(hits.load(Ordering::SeqCst), 0, "an endpoint that never answered must not be contacted");

        // Once a sync round was answered by it, it is used.
        let n = w.promote_reached_keystone_endpoints(|e| e == url);
        assert_eq!(n, 1);
        assert!(w.unreached_keystone_endpoints().is_empty());
        let _ = w.estimate_fee(250).await;
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        assert!(hits.load(Ordering::SeqCst) >= 1, "after it answered a round the wallet uses it");
    }

    /// Operator-configured endpoints are never held back, and a discovered duplicate of one is dropped.
    #[test]
    fn configured_endpoints_are_used_at_once_and_duplicates_are_not_held() {
        let mut w = FilamentWallet::new("addr".into(), None);
        w.set_keystone_endpoints(vec!["http://k1:1".into()]);
        w.set_discovered_keystone_endpoints(vec!["http://k1:1".into(), "http://guess:7379".into()]);
        assert_eq!(w.keystone_endpoints(), ["http://k1:1".to_string()]);
        assert_eq!(w.unreached_keystone_endpoints(), ["http://guess:7379".to_string()]);
        // Nothing answered: nothing moves. Configured order is kept when one is promoted.
        assert_eq!(w.promote_reached_keystone_endpoints(|_| false), 0);
        assert_eq!(w.promote_reached_keystone_endpoints(|e| e == "http://guess:7379"), 1);
        assert_eq!(w.keystone_endpoints(), ["http://k1:1".to_string(), "http://guess:7379".to_string()]);
    }

    /// SAM-12c: the cap lowers the expiry of a hinted payment and never raises it.
    #[test]
    fn a_hint_expiry_cap_lowers_the_expiration_height_only() {
        let key = bitcoin::secp256k1::SecretKey::from_slice(&[0x55; 32]).unwrap();
        let me = bitcoin::secp256k1::Keypair::from_secret_key(&bitcoin::secp256k1::Secp256k1::new(), &key)
            .x_only_public_key().0.serialize();
        let payee = bitcoin::secp256k1::Keypair::from_secret_key(
            &bitcoin::secp256k1::Secp256k1::new(),
            &bitcoin::secp256k1::SecretKey::from_slice(&[0x66; 32]).unwrap(),
        ).x_only_public_key().0.serialize();
        let mut wallet = FilamentWallet::new(hex::encode(me), None);
        wallet.attach_hot_key(key).unwrap();
        wallet.set_utxos(vec![UtxoEntry { height: 10, output_idx: 0, value: 2.0, confirmations: 10, coinbase: false, matures_in: 0, shard_id: 0, beacon: false }]);
        let req = SendRequest { to: hex::encode(payee), amount_atoms: 100_000_000, fee_atoms: 10_000, shard_id: 0, beacon: false, short_slot_id: Some(7) };
        let uncapped = wallet.sign_send(&req, 50, None).unwrap();
        assert_eq!(uncapped.tx.expiration_height, 194);
        assert_eq!(wallet.sign_send_capped(&req, 50, None, Some(120)).unwrap().tx.expiration_height, 120);
        assert_eq!(wallet.sign_send_capped(&req, 50, None, Some(5_000)).unwrap().tx.expiration_height, 194);
        assert_eq!(wallet.sign_send_capped(&req, 50, None, None).unwrap().txid, uncapped.txid);
    }
}
