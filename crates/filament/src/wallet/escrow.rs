// src/wallet/escrow.rs
//
// Wallet side of the escrow policy-hash output (D14, consensus ESC-1..ESC-9).
// Spec: the escrow policy spec (wallet obligations);
// protocol: the IPP protocol spec
//
// * `EscrowStore` keeps every escrow policy (68 bytes, not secret) in
//   `<base_dir>/escrows.json` (atomic write, same pattern as `ContactStore`),
//   with its funding outpoints, and exports / imports a versioned backup.
//   Without the policy the wallet cannot build either witness.
// * `new_policy` runs the checks consensus cannot do: both keys valid x-only points,
//   the provider key is not ours, H far enough ahead.
// * `sign_payer_half` signs the cooperative (`0x02`) message for one escrow input;
//   the provider adds its signature and assembles the witness (`coop_witness`).
// * `build_recovery` builds and signs a recovery spend (`0x03`) once H is reached.
//
// Signing uses plain BIP-340 Schnorr over the shared `escrow_sighash` (no MuSig2).

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use bitcoin::secp256k1::rand::rngs::OsRng;
use bitcoin::secp256k1::{Keypair, Message, Secp256k1, SecretKey, XOnlyPublicKey};
use network_common::common::crypto::escrow::{
    escrow_sighash, recovery_witness, EscrowPolicy, WITNESS_TYPE_ESCROW_COOP, WITNESS_TYPE_ESCROW_RECOVERY,
};
use network_common::common::crypto::{prevouts_hash, sighash_v2};
use network_common::common::ipp::{NearHMargins, Outpoint, SignedMessage};
use network_common::transaction::types::{Transaction, TxInput, TxOutput};
use serde::{Deserialize, Serialize};

/// Backup file format version.
pub const ESCROW_BACKUP_VERSION: u32 = 1;

// ─── Errors ───────────────────────────────────────────────────────────────────

#[derive(Debug)]
pub enum EscrowError {
    Io(std::io::Error),
    Json(serde_json::Error),
    NotFound,
    /// A key is not a valid x-only public key.
    InvalidKey(&'static str),
    /// The provider key equals the wallet's own key.
    SameKeys,
    /// H does not leave the required room above the tip.
    UnlockTooSoon { unlock_height: u32, min_unlock_height: u32 },
    /// The provider named an H far beyond the lock the wallet asked for.
    UnlockTooLate { unlock_height: u32, max_unlock_height: u32 },
    /// The escrow address at this H is not a valid public key, so no node accepts its funding (TX-10).
    NotFundable { unlock_height: u32, next: u32 },
    /// Recovery attempted before H.
    NotYetUnlocked { unlock_height: u32, tip_height: u32 },
    /// The signing key is not the policy's sender key.
    WrongKey,
    /// The transaction input does not spend this escrow (prevout recipient != P).
    NotThisEscrow(usize),
    /// Amount / fee / input problems.
    Build(String),
    /// Backup file has an unknown version or a policy that does not hash to its P.
    BadBackup(String),
}

impl std::fmt::Display for EscrowError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::Json(e) => write!(f, "JSON error: {e}"),
            Self::NotFound => write!(f, "escrow not found"),
            Self::InvalidKey(which) => write!(f, "{which} is not a valid x-only public key"),
            Self::SameKeys => write!(f, "provider key must differ from the wallet's own key"),
            Self::UnlockTooSoon { unlock_height, min_unlock_height } => write!(
                f,
                "unlock height {unlock_height} is too soon (needs at least {min_unlock_height})"
            ),
            Self::UnlockTooLate { unlock_height, max_unlock_height } => write!(
                f,
                "unlock height {unlock_height} is too late (at most {max_unlock_height} for the lock asked for)"
            ),
            Self::NotFundable { unlock_height, next } => write!(
                f,
                "an escrow with unlock height {unlock_height} has an address that can not be paid; use {next}"
            ),
            Self::NotYetUnlocked { unlock_height, tip_height } => write!(
                f,
                "recovery opens at height {unlock_height}; tip is {tip_height}"
            ),
            Self::WrongKey => write!(f, "signing key is not the escrow's sender key"),
            Self::NotThisEscrow(i) => write!(f, "input {i} does not spend this escrow"),
            Self::Build(s) => write!(f, "{s}"),
            Self::BadBackup(s) => write!(f, "bad escrow backup: {s}"),
        }
    }
}

impl std::error::Error for EscrowError {}

// ─── Records ──────────────────────────────────────────────────────────────────

/// One funding output of an escrow (a payment slot), positional.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EscrowOutpoint {
    pub height: u32,
    pub output_idx: u16,
    pub value_atoms: u64,
}

/// A stored escrow: the policy plus wallet bookkeeping.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EscrowRecord {
    pub id: String,
    /// Display label (provider name).
    pub provider_label: String,
    /// `None` = beacon chain; `Some(n)` = shard n (0-indexed).
    pub shard_id: Option<u16>,
    pub sender_pk_hex: String,
    pub provider_pk_hex: String,
    pub unlock_height: u32,
    /// Hex of the policy hash `P` (the funding outputs' recipient).
    pub policy_hash_hex: String,
    /// Unspent funding outputs known to the wallet.
    pub outpoints: Vec<EscrowOutpoint>,
    pub created_at_ms: u64,
    /// Set when the policy was included in an exported backup.
    pub backed_up_at_ms: Option<u64>,
    /// IPP-MSG-1: the provider endpoint this escrow was opened through, and the provider's
    /// session id for it. `None` for an escrow opened by hand (policy stored locally only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    /// SAM slot id used to resolve `provider_pk` (S4). `None` when the key was pasted (D6 manual).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_slot_id: Option<u16>,
    /// S4 leaf `meta_hash` at open (hex). `None` when paste-only or the slot had the empty sentinel.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub meta_hash_hex: Option<String>,
    /// P-2 `terms_hash` from verified slot meta (hex). `None` when meta was absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terms_hash_hex: Option<String>,
    /// Scheme catalog ids from verified slot meta (0 = S0 native escrow). Empty when unknown.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub provider_schemes: Vec<u8>,
    /// Where `provider_url` came from: `verified_meta` | `paste` | `none`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint_source: Option<String>,
    /// Near-H margins and longest delivery window the provider advertised at open. The wallet
    /// applies them only above its own floor (`NearHMargins::at_least`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_margins: Option<NearHMargins>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_max_window_blocks: Option<u32>,
    /// Payments the provider committed to and still holds or has released (NH-D).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub held_payments: Vec<HeldPayment>,
}

/// One payment handed to the provider, kept so the wallet can follow it to a block and
/// hand the signed commitment to the merchant. It is stored before the payer's half leaves the
/// wallet: when the answer is lost, the provider may hold the payment all the same (CR-138).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeldPayment {
    pub payment_request_id: String,
    pub txid_hex: String,
    /// The merchant's address (the payment's first output).
    pub merchant_hex: String,
    pub amount_atoms: u64,
    pub fee_atoms: u64,
    /// The escrow outputs the payment spends.
    pub outpoints: Vec<Outpoint>,
    /// From the commitment; without one, the latest height the provider's own terms allow.
    pub window_end_height: u32,
    pub settle_by_height: u32,
    pub created_at_ms: u64,
    /// The provider-signed `Commitment`, verbatim, for the merchant's own check. `None` while the
    /// provider has not answered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commitment: Option<SignedMessage>,
    /// Set when the payer opened a dispute (`DisputeOpen`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dispute_case_ref: Option<String>,
}

impl EscrowRecord {
    /// The consensus policy this record describes.
    pub fn policy(&self) -> Result<EscrowPolicy, EscrowError> {
        Ok(EscrowPolicy {
            sender_pk: hex32(&self.sender_pk_hex, "sender key")?,
            provider_pk: hex32(&self.provider_pk_hex, "provider key")?,
            unlock_height: self.unlock_height,
        })
    }

    /// TX-6 chain domain for this escrow's chain (beacon = 0, shard n = n + 1).
    pub fn chain_id(&self) -> u16 {
        match self.shard_id {
            None => 0,
            Some(s) => network_common::transaction::shard_chain_id(s),
        }
    }

    /// Whether a payment already handed to the provider spends this funding output.
    pub fn is_reserved(&self, height: u32, output_idx: u16) -> bool {
        self.held_payments.iter().any(|p| p.outpoints.iter().any(|o| o.height == height && o.output_idx == output_idx))
    }
}

/// Versioned backup of every escrow policy (not secret).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EscrowBackup {
    pub version: u32,
    pub escrows: Vec<EscrowRecord>,
}

fn hex32(s: &str, what: &'static str) -> Result<[u8; 32], EscrowError> {
    let v = hex::decode(s).map_err(|_| EscrowError::InvalidKey(what))?;
    v.try_into().map_err(|_| EscrowError::InvalidKey(what))
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64
}

#[doc(hidden)] // used by the monorepo-only tests (crates/filament-tests)
pub fn own_xonly(key: &SecretKey) -> [u8; 32] {
    Keypair::from_secret_key(&Secp256k1::new(), key).x_only_public_key().0.serialize()
}

// ─── Policy checks (spec §5.1) ────────────────────────────────────────────────

/// Build a policy for a new escrow, running the checks consensus cannot do.
///
/// `min_lead_blocks` = return window W + provider safety margin: H must be at least
/// `tip_height + min_lead_blocks + 1`.
pub fn new_policy(
    own_key: &SecretKey,
    provider_pk: [u8; 32],
    unlock_height: u32,
    tip_height: u32,
    min_lead_blocks: u32,
) -> Result<EscrowPolicy, EscrowError> {
    XOnlyPublicKey::from_slice(&provider_pk).map_err(|_| EscrowError::InvalidKey("provider key"))?;
    let sender_pk = own_xonly(own_key);
    if sender_pk == provider_pk {
        return Err(EscrowError::SameKeys);
    }
    let min_unlock_height = tip_height.saturating_add(min_lead_blocks).saturating_add(1);
    if unlock_height < min_unlock_height {
        return Err(EscrowError::UnlockTooSoon { unlock_height, min_unlock_height });
    }
    let policy = EscrowPolicy { sender_pk, provider_pk, unlock_height };
    match policy.next_fundable() {
        Some(p) if p == policy => Ok(policy),
        Some(p) => Err(EscrowError::NotFundable { unlock_height, next: p.unlock_height }),
        None => Err(EscrowError::InvalidKey("escrow address")),
    }
}

/// The funding output paying `value_atoms` into the escrow.
pub fn funding_output(policy: &EscrowPolicy, value_atoms: u64) -> TxOutput {
    TxOutput { value: value_atoms, recipient: policy.hash() }
}

// ─── Signing ──────────────────────────────────────────────────────────────────

fn sign(key: &SecretKey, msg: &[u8; 32]) -> [u8; 64] {
    let secp = Secp256k1::new();
    let kp = Keypair::from_secret_key(&secp, key);
    *secp
        .sign_schnorr_with_rng(&Message::from_digest(*msg), &kp, &mut OsRng)
        .as_ref()
}

fn escrow_message(
    tx: &Transaction,
    input_index: usize,
    chain_id: u16,
    prevouts: &[(u64, [u8; 32])],
    path: u8,
) -> Result<[u8; 32], EscrowError> {
    if prevouts.len() != tx.inputs.len() {
        return Err(EscrowError::Build(format!(
            "prevout count {} != input count {}",
            prevouts.len(),
            tx.inputs.len()
        )));
    }
    if input_index >= tx.inputs.len() {
        return Err(EscrowError::Build(format!("input {input_index} out of range")));
    }
    let base = sighash_v2(&tx.txid(chain_id).0, &prevouts_hash(prevouts), input_index as u32);
    Ok(escrow_sighash(&base, path))
}

/// The payer's half of a cooperative escrow spend (witness `0x02`) for input
/// `input_index`. The provider verifies it, adds its own signature and assembles the
/// witness with `coop_witness(policy, payer_sig, provider_sig)`.
pub fn sign_payer_half(
    tx: &Transaction,
    input_index: usize,
    chain_id: u16,
    prevouts: &[(u64, [u8; 32])],
    policy: &EscrowPolicy,
    payer_key: &SecretKey,
) -> Result<[u8; 64], EscrowError> {
    if own_xonly(payer_key) != policy.sender_pk {
        return Err(EscrowError::WrongKey);
    }
    if prevouts.get(input_index).map(|p| p.1) != Some(policy.hash()) {
        return Err(EscrowError::NotThisEscrow(input_index));
    }
    let msg = escrow_message(tx, input_index, chain_id, prevouts, WITNESS_TYPE_ESCROW_COOP)?;
    Ok(sign(payer_key, &msg))
}

/// The provider's half (reference implementation for the provider stub and tests).
pub fn sign_provider_half(
    tx: &Transaction,
    input_index: usize,
    chain_id: u16,
    prevouts: &[(u64, [u8; 32])],
    policy: &EscrowPolicy,
    provider_key: &SecretKey,
) -> Result<[u8; 64], EscrowError> {
    if own_xonly(provider_key) != policy.provider_pk {
        return Err(EscrowError::WrongKey);
    }
    if prevouts.get(input_index).map(|p| p.1) != Some(policy.hash()) {
        return Err(EscrowError::NotThisEscrow(input_index));
    }
    let msg = escrow_message(tx, input_index, chain_id, prevouts, WITNESS_TYPE_ESCROW_COOP)?;
    Ok(sign(provider_key, &msg))
}

/// An instant payment built by the payer: the transaction (no witnesses yet), its
/// prevouts and the payer's half-signature for every input (`PayHalfSign`).
#[derive(Clone, Debug)]
pub struct EscrowPayment {
    pub tx: Transaction,
    pub prevouts: Vec<(u64, [u8; 32])>,
    pub payer_sigs: Vec<[u8; 64]>,
}

/// The unsigned payment of `amount_atoms` to `to` out of escrow outputs holding `total` atoms, change
/// back into the escrow `p`. The one place that fixes its shape: the merchant rebuilds the same
/// transaction from the commitment to find it on chain.
pub fn payment_tx(
    outpoints: &[Outpoint],
    total: u64,
    p: [u8; 32],
    to: [u8; 32],
    amount_atoms: u64,
    fee_atoms: u64,
) -> Result<Transaction, EscrowError> {
    let change = amount_atoms
        .checked_add(fee_atoms)
        .and_then(|spend| total.checked_sub(spend))
        .ok_or_else(|| EscrowError::Build(format!("amount + fee exceed escrow value {total}")))?;
    let mut outputs = vec![TxOutput { value: amount_atoms, recipient: to }];
    if change > 0 {
        outputs.push(TxOutput { value: change, recipient: p });
    }
    Ok(Transaction {
        version: 1,
        inputs: outpoints.iter().map(|o| TxInput { prev_height: o.height, prev_output_idx: o.output_idx }).collect(),
        outputs,
        locktime: 0,
        expiration_height: 0,
        witnesses: Vec::new(),
        extensions: Vec::new(),
    })
}

/// Build a cooperative payment of `amount_atoms` to `to` from the listed escrow
/// outpoints, change back into the same escrow (`P`), and sign the payer's half of
/// every input. Refused unless at least `min_blocks_left` blocks remain before H
/// (spec §5.1: do not start a payment that cannot settle before H).
pub fn build_payment(
    record: &EscrowRecord,
    outpoints: &[EscrowOutpoint],
    payer_key: &SecretKey,
    to: [u8; 32],
    amount_atoms: u64,
    fee_atoms: u64,
    tip_height: u32,
    min_blocks_left: u32,
) -> Result<EscrowPayment, EscrowError> {
    let policy = record.policy()?;
    if own_xonly(payer_key) != policy.sender_pk {
        return Err(EscrowError::WrongKey);
    }
    if tip_height.saturating_add(min_blocks_left) >= policy.unlock_height {
        return Err(EscrowError::Build(format!(
            "escrow unlocks at {}; a payment needs {min_blocks_left} blocks before it (tip {tip_height})",
            policy.unlock_height
        )));
    }
    if outpoints.is_empty() || amount_atoms == 0 {
        return Err(EscrowError::Build("need escrow outpoints and a non-zero amount".into()));
    }
    let total: u64 = outpoints.iter().try_fold(0u64, |a, o| a.checked_add(o.value_atoms))
        .ok_or_else(|| EscrowError::Build("input sum overflows".into()))?;
    let p = policy.hash();
    let refs: Vec<Outpoint> = outpoints.iter().map(|o| Outpoint { height: o.height, output_idx: o.output_idx }).collect();
    let tx = payment_tx(&refs, total, p, to, amount_atoms, fee_atoms)?;
    let prevouts: Vec<(u64, [u8; 32])> = outpoints.iter().map(|o| (o.value_atoms, p)).collect();
    let chain_id = record.chain_id();
    let payer_sigs = (0..outpoints.len())
        .map(|i| sign_payer_half(&tx, i, chain_id, &prevouts, &policy, payer_key))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(EscrowPayment { tx, prevouts, payer_sigs })
}

/// Build and sign a recovery spend of every listed escrow outpoint to `to`, paying
/// `fee_atoms`. Refused before H (wallet mirror of ESC-3: admission uses the tip
/// height, so the tip must be at least H).
pub fn build_recovery(
    record: &EscrowRecord,
    outpoints: &[EscrowOutpoint],
    payer_key: &SecretKey,
    to: [u8; 32],
    fee_atoms: u64,
    tip_height: u32,
) -> Result<Transaction, EscrowError> {
    let policy = record.policy()?;
    if own_xonly(payer_key) != policy.sender_pk {
        return Err(EscrowError::WrongKey);
    }
    if tip_height < policy.unlock_height {
        return Err(EscrowError::NotYetUnlocked { unlock_height: policy.unlock_height, tip_height });
    }
    if outpoints.is_empty() {
        return Err(EscrowError::Build("no escrow outpoints to recover".into()));
    }
    let total: u64 = outpoints.iter().try_fold(0u64, |a, o| a.checked_add(o.value_atoms))
        .ok_or_else(|| EscrowError::Build("input sum overflows".into()))?;
    let value = total
        .checked_sub(fee_atoms)
        .filter(|v| *v > 0)
        .ok_or_else(|| EscrowError::Build(format!("fee {fee_atoms} >= escrow value {total}")))?;

    let mut tx = Transaction {
        version: 1,
        inputs: outpoints
            .iter()
            .map(|o| TxInput { prev_height: o.height, prev_output_idx: o.output_idx })
            .collect(),
        outputs: vec![TxOutput { value, recipient: to }],
        locktime: 0,
        expiration_height: 0,
        witnesses: Vec::new(),
        extensions: Vec::new(),
    };
    let p = policy.hash();
    let prevouts: Vec<(u64, [u8; 32])> = outpoints.iter().map(|o| (o.value_atoms, p)).collect();
    let chain_id = record.chain_id();
    let mut witnesses = Vec::with_capacity(outpoints.len());
    for i in 0..outpoints.len() {
        let msg = escrow_message(&tx, i, chain_id, &prevouts, WITNESS_TYPE_ESCROW_RECOVERY)?;
        witnesses.push(recovery_witness(&policy, &sign(payer_key, &msg)));
    }
    tx.witnesses = witnesses;
    Ok(tx)
}

// ─── Store ────────────────────────────────────────────────────────────────────

/// Held while an escrow file is read, changed and written back. Every request and the funding watch open their own
/// [`EscrowStore`], so the lock can not live in the store: without it two writers overwrite each other's changes
/// and share one temporary file (I-19). One lock for all files; a write takes far less than a millisecond.
static WRITE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Atomic JSON-file store of escrow policies (`<base_dir>/escrows.json`). Reads need no lock: the file is replaced
/// by a rename.
pub struct EscrowStore {
    path: PathBuf,
}

impl EscrowStore {
    pub fn open(base_dir: &Path) -> Result<Self, EscrowError> {
        fs::create_dir_all(base_dir).map_err(EscrowError::Io)?;
        Ok(Self { path: base_dir.join("escrows.json") })
    }

    fn load_all(&self) -> Result<Vec<EscrowRecord>, EscrowError> {
        if !self.path.exists() {
            return Ok(Vec::new());
        }
        let data = fs::read(&self.path).map_err(EscrowError::Io)?;
        serde_json::from_slice(&data).map_err(EscrowError::Json)
    }

    fn save_all(&self, all: &[EscrowRecord]) -> Result<(), EscrowError> {
        let tmp = self.path.with_file_name(".escrows.json.tmp");
        let data = serde_json::to_vec_pretty(all).map_err(EscrowError::Json)?;
        fs::write(&tmp, &data).map_err(EscrowError::Io)?;
        fs::rename(&tmp, &self.path).map_err(EscrowError::Io)?;
        Ok(())
    }

    /// The only way to change the file: read it, change it, write it back, with no other writer in between. Nothing
    /// is written when `f` fails.
    fn change<R>(&self, f: impl FnOnce(&mut Vec<EscrowRecord>) -> Result<R, EscrowError>) -> Result<R, EscrowError> {
        let _guard = WRITE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut all = self.load_all()?;
        let out = f(&mut all)?;
        self.save_all(&all)?;
        Ok(out)
    }

    /// Store a new escrow policy (call before funding: spec §5.2).
    pub fn add(
        &self,
        policy: &EscrowPolicy,
        shard_id: Option<u16>,
        provider_label: &str,
    ) -> Result<EscrowRecord, EscrowError> {
        let p = hex::encode(policy.hash());
        let rec = EscrowRecord {
            id: p[..16].to_string(),
            provider_label: provider_label.to_string(),
            shard_id,
            sender_pk_hex: hex::encode(policy.sender_pk),
            provider_pk_hex: hex::encode(policy.provider_pk),
            unlock_height: policy.unlock_height,
            policy_hash_hex: p,
            outpoints: Vec::new(),
            created_at_ms: now_ms(),
            backed_up_at_ms: None,
            provider_url: None,
            session_id: None,
            provider_slot_id: None,
            meta_hash_hex: None,
            terms_hash_hex: None,
            provider_schemes: Vec::new(),
            endpoint_source: None,
            provider_margins: None,
            provider_max_window_blocks: None,
            held_payments: Vec::new(),
        };
        self.change(|all| {
            if let Some(existing) = all.iter().find(|r| r.policy_hash_hex == rec.policy_hash_hex && r.shard_id == shard_id) {
                return Ok(existing.clone());
            }
            all.push(rec.clone());
            Ok(rec)
        })
    }

    /// Remember the SAM slot that resolved this escrow's provider key.
    pub fn set_provider_slot(&self, id: &str, slot_id: u16) -> Result<EscrowRecord, EscrowError> {
        self.update(id, |r| {
            r.provider_slot_id = Some(slot_id);
        })
    }

    /// Persist P-2 / open provenance (meta hash, terms, schemes, endpoint source).
    ///
    /// When `endpoint` is `Some` and the record has no URL yet, stores it (policy-only open
    /// with verified meta, or before `set_provider_session`).
    pub fn set_provider_provenance(
        &self,
        id: &str,
        slot_id: Option<u16>,
        meta_hash_hex: Option<String>,
        terms_hash_hex: Option<String>,
        schemes: Vec<u8>,
        endpoint_source: &str,
        endpoint: Option<&str>,
    ) -> Result<EscrowRecord, EscrowError> {
        self.update(id, |r| {
            if let Some(slot) = slot_id {
                r.provider_slot_id = Some(slot);
            }
            r.meta_hash_hex = meta_hash_hex;
            r.terms_hash_hex = terms_hash_hex;
            r.provider_schemes = schemes;
            r.endpoint_source = Some(endpoint_source.to_string());
            if r.provider_url.is_none() {
                if let Some(ep) = endpoint.filter(|s| !s.is_empty()) {
                    r.provider_url = Some(ep.to_string());
                }
            }
        })
    }

    pub fn list(&self) -> Result<Vec<EscrowRecord>, EscrowError> {
        self.load_all()
    }

    pub fn get(&self, id: &str) -> Result<EscrowRecord, EscrowError> {
        self.load_all()?.into_iter().find(|r| r.id == id).ok_or(EscrowError::NotFound)
    }

    fn update(&self, id: &str, f: impl FnOnce(&mut EscrowRecord)) -> Result<EscrowRecord, EscrowError> {
        self.change(|all| {
            let rec = all.iter_mut().find(|r| r.id == id).ok_or(EscrowError::NotFound)?;
            f(rec);
            Ok(rec.clone())
        })
    }

    /// Remember the provider endpoint and session this escrow was opened through (IPP-MSG-1).
    pub fn set_provider_session(&self, id: &str, provider_url: &str, session_id: &str) -> Result<EscrowRecord, EscrowError> {
        self.update(id, |r| {
            r.provider_url = Some(provider_url.to_string());
            r.session_id = Some(session_id.to_string());
        })
    }

    /// Store the near-H terms the provider advertised at open.
    pub fn set_provider_terms(&self, id: &str, margins: NearHMargins, max_window_blocks: u32) -> Result<EscrowRecord, EscrowError> {
        self.update(id, |r| {
            r.provider_margins = Some(margins);
            r.provider_max_window_blocks = Some(max_window_blocks);
        })
    }

    /// Keep a payment the provider committed to (replaces one with the same request id, except for
    /// a dispute opened in the meantime).
    pub fn add_held_payment(&self, id: &str, mut p: HeldPayment) -> Result<EscrowRecord, EscrowError> {
        self.update(id, |r| {
            if let Some(i) = r.held_payments.iter().position(|x| x.payment_request_id == p.payment_request_id) {
                let old = r.held_payments.remove(i);
                p.dispute_case_ref = p.dispute_case_ref.take().or(old.dispute_case_ref);
            }
            r.held_payments.push(p);
        })
    }

    /// Reserve the outputs of a payment that is about to be sent to the provider. Checked and stored
    /// in one step, so two payments never take the same output.
    pub fn reserve_payment(&self, id: &str, p: HeldPayment) -> Result<EscrowRecord, EscrowError> {
        self.change(|all| {
            let rec = all.iter_mut().find(|r| r.id == id).ok_or(EscrowError::NotFound)?;
            if rec.held_payments.iter().any(|x| x.payment_request_id == p.payment_request_id) {
                return Err(EscrowError::Build(format!("payment {} is already being sent", p.payment_request_id)));
            }
            if let Some(o) = p.outpoints.iter().find(|o| rec.is_reserved(o.height, o.output_idx)) {
                return Err(EscrowError::Build(format!(
                    "escrow output {}:{} is reserved for another payment",
                    o.height, o.output_idx
                )));
            }
            rec.held_payments.push(p);
            Ok(rec.clone())
        })
    }

    /// Forget a payment the provider certainly does not hold. One with a commitment is never dropped.
    pub fn drop_unanswered_payment(&self, id: &str, payment_request_id: &str) -> Result<EscrowRecord, EscrowError> {
        self.update(id, |r| {
            r.held_payments.retain(|x| x.commitment.is_some() || x.payment_request_id != payment_request_id)
        })
    }

    /// Mark a held payment disputed.
    pub fn set_held_dispute(&self, id: &str, payment_request_id: &str, case_ref: &str) -> Result<EscrowRecord, EscrowError> {
        self.change(|all| {
            let rec = all.iter_mut().find(|r| r.id == id).ok_or(EscrowError::NotFound)?;
            let p = rec
                .held_payments
                .iter_mut()
                .find(|p| p.payment_request_id == payment_request_id)
                .ok_or(EscrowError::NotFound)?;
            p.dispute_case_ref = Some(case_ref.to_string());
            Ok(rec.clone())
        })
    }

    /// Record a funding output once it is in a block (a new payment slot).
    pub fn add_outpoint(&self, id: &str, o: EscrowOutpoint) -> Result<EscrowRecord, EscrowError> {
        self.update(id, |r| {
            if !r.outpoints.iter().any(|x| x.height == o.height && x.output_idx == o.output_idx) {
                r.outpoints.push(o);
            }
        })
    }

    /// Forget an outpoint once it was spent (payment or recovery in a block).
    pub fn remove_outpoint(&self, id: &str, height: u32, output_idx: u16) -> Result<EscrowRecord, EscrowError> {
        self.update(id, |r| r.outpoints.retain(|x| !(x.height == height && x.output_idx == output_idx)))
    }

    /// Escrows whose policy is not in any exported backup yet.
    pub fn not_backed_up(&self) -> Result<Vec<EscrowRecord>, EscrowError> {
        Ok(self.load_all()?.into_iter().filter(|r| r.backed_up_at_ms.is_none()).collect())
    }

    /// Export every policy as a versioned JSON backup and mark all as backed up.
    pub fn export_backup(&self) -> Result<String, EscrowError> {
        self.change(|all| {
            let now = now_ms();
            for r in all.iter_mut() {
                r.backed_up_at_ms = Some(now);
            }
            serde_json::to_string_pretty(&EscrowBackup { version: ESCROW_BACKUP_VERSION, escrows: all.clone() })
                .map_err(EscrowError::Json)
        })
    }

    /// Import a backup (e.g. after a restore). Each policy must hash to its stored P;
    /// already-known escrows keep their local outpoints. Returns how many were added.
    pub fn import_backup(&self, json: &str) -> Result<usize, EscrowError> {
        let backup: EscrowBackup = serde_json::from_str(json).map_err(EscrowError::Json)?;
        if backup.version != ESCROW_BACKUP_VERSION {
            return Err(EscrowError::BadBackup(format!("unknown version {}", backup.version)));
        }
        for r in &backup.escrows {
            let p = hex::encode(r.policy()?.hash());
            if p != r.policy_hash_hex {
                return Err(EscrowError::BadBackup(format!("escrow {} policy does not hash to its P", r.id)));
            }
        }
        self.change(|all| {
            let mut added = 0;
            for r in backup.escrows {
                if !all.iter().any(|x| x.policy_hash_hex == r.policy_hash_hex && x.shard_id == r.shard_id) {
                    all.push(r);
                    added += 1;
                }
            }
            Ok(added)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const H: u32 = 500;

    fn keys() -> (SecretKey, SecretKey) {
        (SecretKey::from_slice(&[0x51; 32]).unwrap(), SecretKey::from_slice(&[0x52; 32]).unwrap())
    }

    fn setup(dir: &Path) -> (EscrowStore, EscrowRecord, EscrowPolicy, SecretKey, SecretKey) {
        let (payer, provider) = keys();
        let policy = new_policy(&payer, own_xonly(&provider), H, 100, 50).unwrap();
        let store = EscrowStore::open(dir).unwrap();
        let rec = store.add(&policy, Some(0), "Northwind Pay").unwrap();
        let rec = store.add_outpoint(&rec.id, EscrowOutpoint { height: 7, output_idx: 0, value_atoms: 10_000 }).unwrap();
        (store, rec, policy, payer, provider)
    }

    #[test]
    fn policy_checks() {
        let (payer, provider) = keys();
        assert!(matches!(new_policy(&payer, own_xonly(&payer), H, 100, 50), Err(EscrowError::SameKeys)));
        assert!(matches!(new_policy(&payer, [0u8; 32], H, 100, 50), Err(EscrowError::InvalidKey(_))));
        assert!(matches!(
            new_policy(&payer, own_xonly(&provider), 150, 100, 50),
            Err(EscrowError::UnlockTooSoon { min_unlock_height: 151, .. })
        ));
        assert!(new_policy(&payer, own_xonly(&provider), 151, 100, 50).is_ok());
    }

    /// I-17: TX-10 refuses an output to an address that is not a valid x-only key, and the policy hash is one
    /// for about half of all unlock heights. Such an escrow is refused before it is stored, with the next height
    /// that works.
    #[test]
    fn i17_an_escrow_that_can_not_be_funded_is_refused_with_the_next_usable_height() {
        let (payer, provider) = keys();
        let mut refused = 0;
        for h in 200..264 {
            let raw = EscrowPolicy { sender_pk: own_xonly(&payer), provider_pk: own_xonly(&provider), unlock_height: h };
            let usable = |p: &EscrowPolicy| XOnlyPublicKey::from_slice(&p.hash()).is_ok();
            let got = new_policy(&payer, own_xonly(&provider), h, 100, 50);
            assert_eq!(got.is_ok(), usable(&raw), "unlock height {h}");
            if let Err(e) = got {
                refused += 1;
                let next = (h..).find(|n| usable(&EscrowPolicy { unlock_height: *n, ..raw })).unwrap();
                assert!(e.to_string().contains(&format!("use {next}")), "{e}");
            }
        }
        assert!(refused > 10, "the range must hold both kinds, refused {refused}");
    }

    /// I-19: every request and the funding watch open their own store on the same file. No write may be lost and
    /// no reader may see a half-written file.
    #[test]
    fn i19_parallel_writers_lose_nothing() {
        const THREADS: u32 = 8;
        const EACH: u32 = 25;
        let dir = tempfile::tempdir().unwrap();
        let (_store, rec, policy, _payer, _p) = setup(dir.path());
        let start = std::sync::Barrier::new(THREADS as usize);
        std::thread::scope(|s| {
            for t in 0..THREADS {
                let (dir, id, start) = (dir.path(), rec.id.clone(), &start);
                s.spawn(move || {
                    let store = EscrowStore::open(dir).unwrap();
                    start.wait();
                    for i in 0..EACH {
                        let n = t * EACH + i;
                        store.add(&EscrowPolicy { unlock_height: 10_000 + n, ..policy }, Some(0), "p").unwrap();
                        store.add_outpoint(&id, EscrowOutpoint { height: 1_000 + n, output_idx: 0, value_atoms: 1 }).unwrap();
                        store.list().unwrap();
                    }
                });
            }
        });
        let all = EscrowStore::open(dir.path()).unwrap().list().unwrap();
        assert_eq!(all.len() as u32, THREADS * EACH + 1, "every opened escrow is kept");
        let own = all.iter().find(|r| r.id == rec.id).unwrap();
        assert_eq!(own.outpoints.len() as u32, THREADS * EACH + 1, "every funding output is kept");
    }



    #[test]
    fn payer_half_refuses_wrong_key_and_foreign_input() {
        let dir = tempfile::tempdir().unwrap();
        let (_s, rec, policy, _payer, provider) = setup(dir.path());
        let tx = Transaction {
            version: 1,
            inputs: vec![TxInput { prev_height: 7, prev_output_idx: 0 }],
            outputs: vec![TxOutput { value: 9_000, recipient: policy.sender_pk }],
            locktime: 0,
            expiration_height: 0,
            witnesses: Vec::new(),
            extensions: Vec::new(),
        };
        let c = rec.chain_id();
        assert!(matches!(
            sign_payer_half(&tx, 0, c, &[(10_000, policy.hash())], &policy, &provider),
            Err(EscrowError::WrongKey)
        ));
        let (payer, _) = keys();
        assert!(matches!(
            sign_payer_half(&tx, 0, c, &[(10_000, [9u8; 32])], &policy, &payer),
            Err(EscrowError::NotThisEscrow(0))
        ));
    }


    #[test]
    fn store_backup_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let (store, rec, policy, _payer, _p) = setup(dir.path());
        assert_eq!(store.not_backed_up().unwrap().len(), 1);
        let json = store.export_backup().unwrap();
        assert!(store.not_backed_up().unwrap().is_empty());
        // Adding the same policy again returns the existing record.
        assert_eq!(store.add(&policy, Some(0), "x").unwrap().id, rec.id);

        let other = tempfile::tempdir().unwrap();
        let restored = EscrowStore::open(other.path()).unwrap();
        assert_eq!(restored.import_backup(&json).unwrap(), 1);
        assert_eq!(restored.import_backup(&json).unwrap(), 0, "import is idempotent");
        let r = restored.get(&rec.id).unwrap();
        assert_eq!(r.policy().unwrap(), policy);
        assert_eq!(r.outpoints, rec.outpoints);

        let after = store.remove_outpoint(&rec.id, 7, 0).unwrap();
        assert!(after.outpoints.is_empty());

        // A tampered backup (H changed, P kept) is refused.
        let bad = json.replace(&format!("\"unlock_height\": {H}"), "\"unlock_height\": 501");
        assert!(matches!(restored.import_backup(&bad), Err(EscrowError::BadBackup(_))));
    }
}
