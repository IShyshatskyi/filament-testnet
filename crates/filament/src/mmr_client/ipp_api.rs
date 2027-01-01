// src/mmr_client/ipp_api.rs
//
// Instant payment provider commands (IPP-MSG-1 wiring), shared by the local HTTP API
// (`filament_server.rs`, `/ipp/*`) and the desktop app's commands.
// They sit on `ipp_client::IppClient` and `escrow_api` / `wallet::escrow`; protocol and what the
// client checks are in `ipp_client.rs`.
//
// * Heights come from the light client's own verified chain state (`require_tip`), never from the
//   request or the provider: the provider's H is checked against it (`new_policy`, spec §5.1).
// * Signing uses the wallet's hot key (`FilamentWallet::with_signing_key`); the key never leaves
//   the wallet. A watch-only wallet gets a clear refusal, not a provider round trip.
// * The provider is identified by its endpoint and its public key. Prefer a SAM slot id
//   (`provider_slot_id`): Filament verifies `slot → address` (S4) and uses that address as
//   `provider_pk`. A pasted key remains for manual / advanced open; when both are set they must
//   match. An answer signed by any other key is refused.
// * The provider's word is not a chain fact. `funding` tells the provider about outputs this wallet
//   already recorded (indexer or Path-2 watch, both proof-checked or the user's own entry);
//   `pay` returns a commitment the caller still confirms on chain once the spend is in a block.

pub use network_common::common::ipp::{BroadcastNotif, Commitment, SignedMessage};
use network_common::common::crypto::escrow::EscrowPolicy;
use network_common::common::ipp::{Outpoint, IPP_VERSION};
use secp256k1::SecretKey;
use serde::{Deserialize, Serialize};

use crate::mmr_client::escrow_api::{self, ClientLock, EscrowApiError, EscrowView, OutputReport, PayRequest};
use network_common::common::ipp::NearHMargins;
use crate::mmr_client::filament_wallet::FilamentWallet;
use crate::mmr_client::merchant_agreements::{MerchantAgreement, MerchantAgreementStore};
use crate::mmr_client::merchant_inbox::{MerchantInboxError, MerchantInboxRow, MerchantInboxStore};
use crate::mmr_client::ipp_client::{IppClient, IppClientError};
use crate::wallet::escrow::{EscrowRecord, EscrowStore, HeldPayment};

type Result<T> = std::result::Result<T, EscrowApiError>;

fn default_slots() -> u32 {
    1
}

/// A provider unreachable or answering with an error is "unavailable"; a message that does not
/// check out, or terms the wallet refuses, is the caller's problem to look at.
fn client_err(e: IppClientError) -> EscrowApiError {
    match e {
        IppClientError::Connect(_) | IppClientError::Http(_) | IppClientError::Status { .. } => EscrowApiError::Unavailable(e.to_string()),
        _ => EscrowApiError::BadRequest(e.to_string()),
    }
}

fn hex32(s: &str, what: &str) -> Result<[u8; 32]> {
    hex::decode(s.trim())
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| EscrowApiError::BadRequest(format!("{what} must be 32 bytes of hex")))
}

/// https, or http to this machine (a local provider or the reference stub). Plain http to
/// anything else would send every session id and commitment in the clear.
pub fn check_provider_url(url: &str) -> Result<()> {
    let u = url.trim();
    let local = ["http://127.0.0.1", "http://localhost", "http://[::1]"];
    let ok = u.starts_with("https://")
        || local.iter().any(|p| u.strip_prefix(p).is_some_and(|rest| rest.is_empty() || rest.starts_with(':') || rest.starts_with('/')));
    if ok {
        Ok(())
    } else {
        Err(EscrowApiError::BadRequest("provider_url must be https:// (http:// only for 127.0.0.1, localhost or [::1])".into()))
    }
}

fn signing_key(wallet: &FilamentWallet) -> Result<SecretKey> {
    wallet.with_signing_key(|k| *k).map_err(EscrowApiError::BadRequest)
}

fn now_unix() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs()
}

// ─── Open ─────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Deserialize)]
pub struct IppOpenRequest {
    /// Provider HTTP(S) endpoint. Optional when [`Self::provider_slot_id`] resolves verified P-2
    /// metadata that already carries an endpoint (paste URL is then an advanced override).
    #[serde(default)]
    pub provider_url: String,
    /// Manual provider key (64 hex). Prefer [`Self::provider_slot_id`] when thin sync is up.
    #[serde(default)]
    pub provider_pk_hex: String,
    /// SAM slot id → proven address used as `provider_pk` (S4 / D6).
    #[serde(default)]
    pub provider_slot_id: Option<u16>,
    #[serde(default)]
    pub provider_label: String,
    /// `None` = beacon chain; `Some(n)` = shard n (0-indexed).
    #[serde(default)]
    pub shard_id: Option<u16>,
    pub amount_atoms: u64,
    #[serde(default = "default_slots")]
    pub slots: u32,
    /// Requested lock length N; the provider answers with the absolute H.
    pub lock_blocks: u32,
    /// Extra lead above `max_W + R + SAFE_WINDOW`; can only raise it.
    #[serde(default)]
    pub min_lead_blocks: Option<u32>,
    /// POL-3 advanced escape: skip the issuer's client policy.
    #[serde(default)]
    pub bypass_sam_policy: bool,
}

/// Open a balance with the provider and store the escrow (policy, provider endpoint, session).
/// The funding transaction is an ordinary send to `policy_hash_hex`; then call [`funding`].
pub async fn open(
    store: &EscrowStore,
    wallet: &FilamentWallet,
    client: &ClientLock,
    req: &IppOpenRequest,
    policy: Option<&crate::mmr_client::sam_policy_cache::PolicyAdmitCtx<'_>>,
) -> Result<EscrowView> {
    let (tip, floor) = escrow_api::require_tip_and_floor(client, req.shard_id).await?;
    open_at_tip(store, wallet, client, req, tip, floor, policy).await
}

/// [`open`] with the verified tip and the wallet's near-H floor given.
pub async fn open_at_tip(
    store: &EscrowStore,
    wallet: &FilamentWallet,
    client: &ClientLock,
    req: &IppOpenRequest,
    tip: u32,
    floor: NearHMargins,
    policy: Option<&crate::mmr_client::sam_policy_cache::PolicyAdmitCtx<'_>>,
) -> Result<EscrowView> {
    if req.amount_atoms == 0 || req.slots == 0 || req.lock_blocks == 0 {
        return Err(EscrowApiError::BadRequest("amount, slots and lock_blocks must be non-zero".into()));
    }
    let sam = escrow_api::sam_view(client, req.provider_slot_id).await?;
    let resolved =
        escrow_api::resolve_provider_pk(wallet, sam.as_ref(), req.provider_slot_id, &req.provider_pk_hex).await?;
    escrow_api::admit_resolved_provider(policy, &resolved, req.bypass_sam_policy)?;
    let pasted_url = req.provider_url.trim();
    let provider_url = if !pasted_url.is_empty() {
        check_provider_url(pasted_url)?;
        pasted_url.to_string()
    } else if let Some(ep) = resolved.endpoint.as_deref() {
        check_provider_url(ep)?;
        ep.to_string()
    } else {
        return Err(EscrowApiError::BadRequest(
            "provider_url is required unless the SAM slot publishes a verified endpoint in meta"
                .into(),
        ));
    };
    let label = if !req.provider_label.trim().is_empty() {
        req.provider_label.clone()
    } else {
        resolved.meta_label.clone().unwrap_or_default()
    };
    let key = signing_key(wallet)?;
    let chain_id = req.shard_id.map_or(0, network_common::transaction::shard_chain_id);
    let opened = IppClient::new(&provider_url, resolved.provider_pk)
        .open_balance(
            &key,
            chain_id,
            req.amount_atoms,
            req.slots,
            req.lock_blocks,
            tip,
            floor,
            req.min_lead_blocks.unwrap_or(0),
        )
        .await
        .map_err(client_err)?;
    let mut rec = store.add(&opened.policy, req.shard_id, &label)?;
    let pasted = !pasted_url.is_empty();
    let source = escrow_api::endpoint_source_label(pasted, resolved.endpoint.is_some());
    // D16: Filament IPP always opens S0 — record [0] when meta did not advertise schemes.
    let mut resolved_for_store = resolved.clone();
    if resolved_for_store.schemes.is_empty() {
        resolved_for_store.schemes = vec![0];
    }
    rec = escrow_api::persist_resolved_provenance(store, &rec.id, &resolved_for_store, source)?;
    store.set_provider_session(&rec.id, &provider_url, &opened.session_id)?;
    let rec = store.set_provider_terms(&rec.id, opened.ack.margins, opened.ack.max_window_blocks)?;
    Ok(escrow_api::view(rec, Some(tip), floor))
}

// ─── Funding notice ───────────────────────────────────────────────────────────

#[derive(Debug, Clone, Deserialize)]
pub struct IppFundingRequest {
    /// The funding transaction's id (64 hex).
    pub funding_txid_hex: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct IppFundingResponse {
    pub escrow_id: String,
    pub outpoints_reported: usize,
}

/// Tell the provider the funding is in a block: reports every funding output this wallet has
/// recorded for the escrow. The provider checks them through its own nodes.
pub async fn funding(wallet: &FilamentWallet, store: &EscrowStore, id: &str, req: &IppFundingRequest) -> Result<IppFundingResponse> {
    let rec = store.get(id)?;
    let (url, session) = provider_session(&rec)?;
    if rec.outpoints.is_empty() {
        return Err(EscrowApiError::BadRequest("no funding output is recorded for this escrow yet (wait for the watch or add it)".into()));
    }
    let txid = hex32(&req.funding_txid_hex, "funding_txid_hex")?;
    let outpoints: Vec<Outpoint> = rec.outpoints.iter().map(|o| Outpoint { height: o.height, output_idx: o.output_idx }).collect();
    let n = outpoints.len();
    let key = signing_key(wallet)?;
    IppClient::new(&url, hex32(&rec.provider_pk_hex, "stored provider key")?)
        .funding_notif(&key, &session, txid, outpoints)
        .await
        .map_err(client_err)?;
    Ok(IppFundingResponse { escrow_id: rec.id, outpoints_reported: n })
}

fn provider_session(rec: &crate::wallet::escrow::EscrowRecord) -> Result<(String, String)> {
    match (&rec.provider_url, &rec.session_id) {
        (Some(u), Some(s)) => Ok((u.clone(), s.clone())),
        _ => Err(EscrowApiError::BadRequest("this escrow was not opened through a provider (no endpoint or session stored)".into())),
    }
}

// ─── Pay ──────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Deserialize)]
pub struct IppPayRequest {
    #[serde(flatten)]
    pub pay: PayRequest,
    /// The merchant's payment request id (opaque string).
    pub payment_request_id: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct IppPayResponse {
    pub escrow_id: String,
    pub payment_request_id: String,
    /// Txid of the payment the provider will complete once the merchant confirms delivery.
    pub txid: String,
    pub commitment: Commitment,
    /// What the payer hands the merchant ([`merchant_check`]).
    pub offer: PaymentOffer,
}

/// Payer → merchant: the provider-signed commitment and the escrow policy it reserves outputs
/// of. With the policy the merchant computes `P` and checks the outputs pay it, and checks H.
/// Nothing in it is trusted as given: [`merchant_check`] verifies every field it relies on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaymentOffer {
    pub version: u32,
    pub provider_url: String,
    /// `None` = beacon chain; `Some(n)` = shard n (0-indexed).
    pub shard_id: Option<u16>,
    pub sender_pk_hex: String,
    pub provider_pk_hex: String,
    pub unlock_height: u32,
    pub commitment: SignedMessage,
}

fn offer_for(rec: &EscrowRecord, url: &str, commitment: SignedMessage) -> PaymentOffer {
    PaymentOffer {
        version: IPP_VERSION,
        provider_url: url.to_string(),
        shard_id: rec.shard_id,
        sender_pk_hex: rec.sender_pk_hex.clone(),
        provider_pk_hex: rec.provider_pk_hex.clone(),
        unlock_height: rec.unlock_height,
        commitment,
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_millis() as u64
}

/// Build the payment and sign the payer's half (as `escrow_api::pay`), hand it to the provider and
/// return the commitment, checked against what was sent.
pub async fn pay(
    store: &EscrowStore,
    wallet: &FilamentWallet,
    client: &ClientLock,
    id: &str,
    req: &IppPayRequest,
) -> Result<IppPayResponse> {
    let rec = store.get(id)?;
    let (tip, floor) = escrow_api::require_tip_and_floor(client, rec.shard_id).await?;
    pay_at_tip(store, wallet, id, req, tip, floor).await
}

/// [`pay`] with the verified tip and the wallet's near-H floor given. Before handing out the
/// payer's half, `H − n ≥ max_W + R + SAFE_WINDOW` must hold for the provider's longest window;
/// the commitment it answers with must leave `SAFE_WINDOW` after its `settle_by`.
///
/// The payment is stored, with its outputs reserved, before it is sent (CR-138). It is dropped
/// again only when the provider certainly does not hold it; when the answer is lost it stays as
/// `unanswered`, can be disputed, and the same request id sends the same transaction again.
pub async fn pay_at_tip(
    store: &EscrowStore,
    wallet: &FilamentWallet,
    id: &str,
    req: &IppPayRequest,
    tip: u32,
    floor: NearHMargins,
) -> Result<IppPayResponse> {
    let rec = store.get(id)?;
    let (url, session) = provider_session(&rec)?;
    if req.payment_request_id.trim().is_empty() {
        return Err(EscrowApiError::BadRequest("payment_request_id is required".into()));
    }
    let margins = escrow_api::record_margins(&rec, floor);
    let min_left = margins.acceptance_blocks(rec.provider_max_window_blocks.unwrap_or(0));
    let rid = &req.payment_request_id;
    let earlier = rec.held_payments.iter().find(|p| &p.payment_request_id == rid);
    let built = match earlier {
        Some(p) if p.commitment.is_some() => {
            return Err(EscrowApiError::BadRequest(format!("the provider already holds payment {rid}; copy its offer instead")))
        }
        Some(p) => escrow_api::pay_again(&rec, wallet, p, &req.pay, tip)?,
        None => escrow_api::pay_at_tip(store, wallet, id, &req.pay, tip, min_left)?,
    };
    let msg = built.to_message(&session, &req.payment_request_id, rec.chain_id());
    let policy = rec.policy()?;
    let key = signing_key(wallet)?;
    let provider = IppClient::new(&url, hex32(&rec.provider_pk_hex, "stored provider key")?);
    if earlier.is_none() {
        // The provider's own tip decides the window; this is the wallet's estimate of the latest end.
        let window_end = tip.saturating_add(1).saturating_add(rec.provider_max_window_blocks.unwrap_or(0));
        store.reserve_payment(
            &rec.id,
            HeldPayment {
                payment_request_id: rid.clone(),
                txid_hex: built.txid.clone(),
                merchant_hex: hex::encode(hex32(req.pay.to_hex.trim().trim_start_matches("0x"), "to_hex")?),
                amount_atoms: req.pay.amount_atoms,
                fee_atoms: req.pay.fee_atoms,
                outpoints: built.outpoints.clone(),
                window_end_height: window_end,
                settle_by_height: window_end.saturating_add(margins.release_blocks),
                created_at_ms: now_ms(),
                commitment: None,
                dispute_case_ref: None,
            },
        )?;
    }
    let (commitment, signed) = match provider.pay_half_sign_signed(&key, &msg, &policy, &margins, now_unix()).await {
        Ok(v) => v,
        Err(e) => {
            // A refusal of a second try says nothing about the first one.
            if earlier.is_none() && e.not_taken() {
                store.drop_unanswered_payment(&rec.id, rid)?;
            }
            return Err(client_err(e));
        }
    };
    store.add_held_payment(
        &rec.id,
        HeldPayment {
            payment_request_id: commitment.payment_request_id.clone(),
            txid_hex: built.txid.clone(),
            merchant_hex: commitment.merchant_id.clone(),
            amount_atoms: commitment.amount_atoms,
            fee_atoms: commitment.fee_atoms,
            outpoints: commitment.escrow_outpoints.clone(),
            window_end_height: commitment.window_end_height,
            settle_by_height: commitment.settle_by_height,
            created_at_ms: now_ms(),
            commitment: Some(signed.clone()),
            dispute_case_ref: None,
        },
    )?;
    Ok(IppPayResponse {
        escrow_id: rec.id.clone(),
        payment_request_id: req.payment_request_id.clone(),
        txid: built.txid,
        commitment,
        offer: offer_for(&rec, &url, signed),
    })
}

/// The offer for a payment already held (to copy it again for the merchant).
pub fn offer(store: &EscrowStore, id: &str, payment_request_id: &str) -> Result<PaymentOffer> {
    let rec = store.get(id)?;
    let (url, _) = provider_session(&rec)?;
    let p = rec
        .held_payments
        .iter()
        .find(|p| p.payment_request_id == payment_request_id)
        .ok_or_else(|| EscrowApiError::NotFound(format!("no held payment {payment_request_id} on escrow {id}")))?;
    let commitment = p.commitment.clone().ok_or_else(|| {
        EscrowApiError::BadRequest(format!("the provider has not answered payment {payment_request_id} yet; send it again to get its commitment"))
    })?;
    Ok(offer_for(&rec, &url, commitment))
}

// ─── Dispute (payer) ──────────────────────────────────────────────────────────

#[derive(Debug, Clone, Deserialize)]
pub struct IppDisputeRequest {
    pub payment_request_id: String,
    /// The payer's own reference for the case; generated when empty.
    #[serde(default)]
    pub case_ref: String,
    #[serde(default)]
    pub reason: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct IppDisputeResponse {
    pub escrow_id: String,
    pub payment_request_id: String,
    pub case_ref: String,
}

/// Payer side: open a dispute before the window ends; the provider then holds the payment
/// instead of releasing it. Refused once the tip reached the window end (the provider releases
/// there) or when the payment is not held by this escrow. For a payment without a commitment the
/// window is not known here, so the provider decides.
pub async fn dispute(
    wallet: &FilamentWallet,
    store: &EscrowStore,
    client: &ClientLock,
    id: &str,
    req: &IppDisputeRequest,
) -> Result<IppDisputeResponse> {
    let rec = store.get(id)?;
    let (tip, _) = escrow_api::require_tip_and_floor(client, rec.shard_id).await?;
    dispute_at_tip(wallet, store, id, req, tip).await
}

/// [`dispute`] with the verified tip given.
pub async fn dispute_at_tip(
    wallet: &FilamentWallet,
    store: &EscrowStore,
    id: &str,
    req: &IppDisputeRequest,
    tip: u32,
) -> Result<IppDisputeResponse> {
    let rec = store.get(id)?;
    let (url, _) = provider_session(&rec)?;
    let p = rec
        .held_payments
        .iter()
        .find(|p| p.payment_request_id == req.payment_request_id)
        .ok_or_else(|| EscrowApiError::NotFound(format!("no held payment {} on escrow {id}", req.payment_request_id)))?;
    if p.commitment.is_some() && tip >= p.window_end_height {
        return Err(EscrowApiError::BadRequest(format!(
            "the delivery window ended at {} (tip {tip}); the provider releases the payment there",
            p.window_end_height
        )));
    }
    let case_ref = match req.case_ref.trim() {
        "" => format!("case-{}", &hex::encode(blake3::hash(format!("{}{}", p.payment_request_id, now_ms()).as_bytes()).as_bytes())[..12]),
        c => c.to_string(),
    };
    let key = signing_key(wallet)?;
    IppClient::new(&url, hex32(&rec.provider_pk_hex, "stored provider key")?)
        .dispute_open(&key, &req.payment_request_id, &case_ref, req.reason.trim())
        .await
        .map_err(client_err)?;
    store.set_held_dispute(id, &req.payment_request_id, &case_ref)?;
    Ok(IppDisputeResponse { escrow_id: rec.id, payment_request_id: req.payment_request_id.clone(), case_ref })
}

// ─── Merchant check (NH-G9) ───────────────────────────────────────────────────

#[derive(Debug, Clone, Deserialize)]
pub struct MerchantCheckRequest {
    pub offer: PaymentOffer,
    /// The provider key the merchant accepts (its agreement or the registry), never the
    /// offer's own: a payer could otherwise sign a commitment for itself.
    pub provider_pk_hex: String,
    /// Check against a key that is not in Accept & settlement (a one-off). Off by default:
    /// [`merchant_check_recorded`] refuses a key the merchant has not accepted.
    #[serde(default)]
    pub allow_unlisted_provider: bool,
}

/// One line of the merchant check.
#[derive(Debug, Clone, Serialize)]
pub struct CheckLine {
    pub name: &'static str,
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct MerchantCheckReport {
    /// Every line passed: the commitment can be shown as paid (held by the provider).
    pub ok: bool,
    pub lines: Vec<CheckLine>,
    /// The commitment, once its signature checked out.
    pub commitment: Option<Commitment>,
    pub provider_url: String,
    pub tip_height: Option<u32>,
    pub margins: NearHMargins,
    pub nodes_configured: usize,
    /// Outputs as each answering node reported them.
    pub outputs: Vec<OutputReport>,
    /// Set when this payment already passed a check here: it is not a new payment (CR-140).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seen_before: Option<SeenBefore>,
}

/// An earlier passed check of the same payment, from the merchant inbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SeenBefore {
    pub checked_at_unix: u64,
    /// When delivery was confirmed for it, if it was.
    pub delivered_at_unix: Option<u64>,
}

/// Merchant side, before showing "paid": the commitment is signed by the provider the merchant
/// accepts and names this wallet; its policy hashes to `P` with that provider key; `settle_by`
/// leaves `SAFE_WINDOW` before H at the merchant's own floor and is still ahead of its verified
/// tip; every reserved output exists, is unspent and pays `P` on every Keystone that answered,
/// and together they cover amount + fee. The outputs are the nodes' word, not a proof (D12:
/// all answering nodes must agree). This cannot see a provider that reserved the same output
/// twice; that is the provider's liability (D2).
pub async fn merchant_check(
    wallet: &FilamentWallet,
    client: &ClientLock,
    req: &MerchantCheckRequest,
) -> Result<MerchantCheckReport> {
    let (tip, floor) = escrow_api::tip_and_floor(client, req.offer.shard_id).await;
    merchant_check_at_tip(wallet, req, tip, floor, now_unix()).await
}

/// [`merchant_check`] with the verified tip, the merchant's floor and its clock given.
pub async fn merchant_check_at_tip(
    wallet: &FilamentWallet,
    req: &MerchantCheckRequest,
    tip: Option<u32>,
    floor: NearHMargins,
    now_unix: u64,
) -> Result<MerchantCheckReport> {
    let offer = &req.offer;
    let expected = hex32(&req.provider_pk_hex, "provider_pk_hex")?;
    let endpoints = wallet.keystone_endpoints();
    let mut report = MerchantCheckReport {
        ok: false,
        lines: Vec::new(),
        commitment: None,
        provider_url: offer.provider_url.clone(),
        tip_height: tip,
        margins: floor,
        nodes_configured: endpoints.len(),
        outputs: Vec::new(),
        seen_before: None,
    };
    let shard_id = offer.shard_id;

    let c: Commitment = match offer.commitment.open(Some(&expected)) {
        Ok(c) => {
            line(&mut report, "signature", true, "signed by the provider key you accept".into());
            c
        }
        Err(e) => {
            line(&mut report, "signature", false, format!("{e}"));
            return Ok(report);
        }
    };
    let own = wallet.address().to_string();
    line(&mut report, "merchant", c.merchant_id == own, if c.merchant_id == own {
        "names this wallet".into()
    } else {
        format!("names {}…, not this wallet", c.merchant_id.chars().take(16).collect::<String>())
    });
    let want_chain = shard_id.map_or(0, network_common::transaction::shard_chain_id);
    line(&mut report, "chain", c.chain_id == want_chain, format!("chain id {} (offer says {})", c.chain_id, want_chain));

    let policy = match (hex32(&offer.sender_pk_hex, "sender key"), hex32(&offer.provider_pk_hex, "provider key")) {
        (Ok(s), Ok(p)) => Some(EscrowPolicy { sender_pk: s, provider_pk: p, unlock_height: offer.unlock_height }),
        _ => None,
    };
    let p_hex = policy.as_ref().map(|p| hex::encode(p.hash()));
    let key_ok = policy.as_ref().is_some_and(|p| p.provider_pk == expected);
    line(&mut report, "policy", key_ok, match &p_hex {
        None => "the offer's policy keys are not 32-byte hex".into(),
        Some(_) if !key_ok => "the escrow policy names another provider key".into(),
        Some(p) => format!("escrow policy hash {}…, unlock height {}", &p[..16], offer.unlock_height),
    });

    let timing = c.check(offer.unlock_height, &floor, now_unix);
    line(&mut report, "timing", timing.is_ok(), match &timing {
        Ok(()) => format!(
            "settle by {} leaves {} blocks before H {} (needs {})",
            c.settle_by_height,
            offer.unlock_height.saturating_sub(c.settle_by_height),
            offer.unlock_height,
            floor.safe_window()
        ),
        Err(e) => e.to_string(),
    });
    match tip {
        Some(t) => line(&mut report, "tip", t < c.settle_by_height, if t < c.settle_by_height {
            format!("verified tip {t} is before settle by {}", c.settle_by_height)
        } else {
            format!("verified tip {t} is past settle by {}: the provider no longer completes it", c.settle_by_height)
        }),
        None => line(&mut report, "tip", false, "this chain is not synced: no verified tip".into()),
    }

    let outputs = escrow_api::node_outputs(wallet.http_client(), endpoints, shard_id, &c.escrow_outpoints).await;
    let answered = outputs.iter().map(|o| o.answers.len()).max().unwrap_or(0);
    let mut sum: u64 = 0;
    let mut out_ok = !endpoints.is_empty() && !outputs.is_empty();
    let mut why = Vec::new();
    for o in &outputs {
        match o.agreed() {
            Some(escrow_api::NodeOutput::Unspent { value_atoms, recipient_hex }) if Some(recipient_hex) == p_hex.as_ref() => {
                sum = sum.saturating_add(*value_atoms);
            }
            Some(escrow_api::NodeOutput::Unspent { .. }) => {
                out_ok = false;
                why.push(format!("{}:{} does not pay the escrow", o.height, o.output_idx));
            }
            Some(escrow_api::NodeOutput::Spent) => {
                out_ok = false;
                why.push(format!("{}:{} is already spent", o.height, o.output_idx));
            }
            Some(escrow_api::NodeOutput::Missing) => {
                out_ok = false;
                why.push(format!("{}:{} does not exist", o.height, o.output_idx));
            }
            None if o.answers.is_empty() => {
                out_ok = false;
                why.push(format!("{}:{}: no node answered", o.height, o.output_idx));
            }
            None => {
                out_ok = false;
                why.push(format!("{}:{}: the nodes disagree", o.height, o.output_idx));
            }
        }
    }
    let need = c.amount_atoms.saturating_add(c.fee_atoms);
    if out_ok && sum < need {
        out_ok = false;
        why.push(format!("outputs hold {sum} atoms, the payment needs {need}"));
    }
    line(&mut report, "outputs", out_ok, if endpoints.is_empty() {
        "no Keystone endpoint configured".into()
    } else if out_ok {
        format!(
            "{} output(s), {sum} atoms, unspent and paying the escrow on {answered} of {} node(s)",
            outputs.len(),
            endpoints.len()
        )
    } else {
        why.join("; ")
    });

    report.ok = report.lines.iter().all(|l| l.ok);
    report.commitment = Some(c);
    report.outputs = outputs;
    Ok(report)
}

fn line(r: &mut MerchantCheckReport, name: &'static str, ok: bool, detail: String) {
    r.lines.push(CheckLine { name, ok, detail });
}

// ─── Merchant inbox v0 (local store around check and delivery) ────────────────

fn inbox(dir: &std::path::Path) -> Result<MerchantInboxStore> {
    MerchantInboxStore::open(dir).map_err(|e| EscrowApiError::Internal(e.to_string()))
}

/// The provider key must be accepted under Accept & settlement unless the caller asks for a
/// one-off check of an unlisted key. Returns the merchant's agreement with that provider, if any.
pub fn merchant_gate(dir: &std::path::Path, req: &MerchantCheckRequest) -> Result<Option<MerchantAgreement>> {
    let store = MerchantAgreementStore::open(dir).map_err(|e| EscrowApiError::Internal(e.to_string()))?;
    match store.accepted(&req.provider_pk_hex) {
        Ok(Some(a)) => Ok(Some(a)),
        Ok(None) if req.allow_unlisted_provider => Ok(None),
        Ok(None) => Err(EscrowApiError::BadRequest(
            "this provider key is not accepted under Accept & settlement; add it there, or check it once as an unlisted provider"
                .into(),
        )),
        Err(e) => Err(EscrowApiError::Internal(e.to_string())),
    }
}

/// Two spellings of one endpoint (host case, default port, trailing slash) compare equal.
fn same_endpoint(a: &str, b: &str) -> bool {
    let norm = |u: &str| {
        let u = u.trim();
        reqwest::Url::parse(u).map_or_else(|_| u.to_string(), |p| p.to_string()).trim_end_matches('/').to_string()
    };
    norm(a) == norm(b)
}

/// The provider's address in an offer is the payer's word, and delivery is confirmed at that address:
/// a wrong one keeps the merchant from releasing the payment (CR-141). The address in the merchant's
/// agreement decides; without one, an address stored by an earlier check is never silently replaced.
/// Also says whether this payment was checked here before (CR-140).
pub fn compare_with_stored(
    dir: &std::path::Path,
    req: &MerchantCheckRequest,
    agreement: Option<&MerchantAgreement>,
    report: &mut MerchantCheckReport,
) -> Result<()> {
    let Some(rid) = report.commitment.as_ref().map(|c| c.payment_request_id.clone()) else { return Ok(()) };
    let row = match inbox(dir)?.get(&req.provider_pk_hex, &rid) {
        Ok(r) => Some(r),
        Err(MerchantInboxError::NotFound) => None,
        Err(e) => return Err(EscrowApiError::Internal(e.to_string())),
    };
    let offered = req.offer.provider_url.trim();
    let agreed = agreement.and_then(|a| a.provider_url.as_deref()).map(str::trim).filter(|u| !u.is_empty());
    let (ok, detail) = match (agreed, &row) {
        (Some(u), _) if same_endpoint(u, offered) => {
            report.provider_url = u.to_string();
            (true, format!("{u}, as in your agreement"))
        }
        (Some(u), _) => (false, format!("the offer says {offered}, your agreement says {u}")),
        (None, Some(r)) if !same_endpoint(&r.provider_url, offered) => (
            false,
            format!("the offer says {offered}, an earlier check of this payment said {}; add the provider's address under Accept & settlement", r.provider_url),
        ),
        (None, _) => (true, format!("{offered}, given by the payer: your agreement has no address to compare")),
    };
    line(report, "endpoint", ok, detail);
    report.ok = report.lines.iter().all(|l| l.ok);
    report.seen_before = row.map(|r| SeenBefore {
        checked_at_unix: r.checked_at_unix,
        delivered_at_unix: r.delivery.map(|d| d.delivered_at_unix),
    });
    Ok(())
}

/// Store a passed check in the merchant inbox. A failed check stores nothing.
pub fn record_check(dir: &std::path::Path, req: &MerchantCheckRequest, report: &MerchantCheckReport) -> Result<()> {
    let Some(commitment) = report.commitment.as_ref().filter(|_| report.ok) else {
        return Ok(());
    };
    inbox(dir)?
        .upsert_from_check(
            commitment.clone(),
            req.offer.commitment.clone(),
            report.provider_url.clone(),
            req.provider_pk_hex.clone(),
            req.offer.shard_id,
            req.offer.sender_pk_hex.clone(),
            req.offer.unlock_height,
            report.tip_height,
            escrow_total(report),
        )
        .map(|_| ())
        .map_err(|e| EscrowApiError::Internal(e.to_string()))
}

/// What the reserved outputs hold together, when every one was reported unspent.
fn escrow_total(report: &MerchantCheckReport) -> Option<u64> {
    report.outputs.iter().try_fold(0u64, |sum, o| match o.agreed() {
        Some(escrow_api::NodeOutput::Unspent { value_atoms, .. }) => sum.checked_add(*value_atoms),
        _ => None,
    })
}

/// [`merchant_check`] behind the Accept gate; a passed check lands in the merchant inbox.
pub async fn merchant_check_recorded(
    wallet: &FilamentWallet,
    client: &ClientLock,
    req: &MerchantCheckRequest,
    dir: &std::path::Path,
) -> Result<MerchantCheckReport> {
    let agreement = merchant_gate(dir, req)?;
    let mut report = merchant_check(wallet, client, req).await?;
    compare_with_stored(dir, req, agreement.as_ref(), &mut report)?;
    if let Err(e) = record_check(dir, req, &report) {
        log::warn!("merchant inbox: could not store the check: {e}");
    }
    Ok(report)
}

/// The inbox row a delivery confirm is for: the merchant has checked this payment from this
/// provider at this endpoint. Signing a confirm for anything else would release funds blind.
pub fn delivery_target(dir: &std::path::Path, req: &IppDeliveryRequest) -> Result<MerchantInboxRow> {
    let row = match inbox(dir)?.get(&req.provider_pk_hex, &req.payment_request_id) {
        Ok(r) => r,
        Err(MerchantInboxError::NotFound) => {
            return Err(EscrowApiError::BadRequest(format!(
                "payment {} from this provider has not passed a merchant check here; check the offer first",
                req.payment_request_id
            )))
        }
        Err(e) => return Err(EscrowApiError::Internal(e.to_string())),
    };
    if !same_endpoint(&row.provider_url, &req.provider_url) {
        return Err(EscrowApiError::BadRequest(format!(
            "the checked offer names provider endpoint {}, not {}",
            row.provider_url, req.provider_url
        )));
    }
    Ok(row)
}

/// An inbox row can still be confirmed at this verified tip (unknown tip: the provider decides).
pub fn settle_by_open(row: &MerchantInboxRow, tip: Option<u32>) -> Result<()> {
    match tip {
        Some(t) if t >= row.commitment.settle_by_height => Err(EscrowApiError::BadRequest(format!(
            "verified tip {t} reached settle by {}: the provider no longer completes payment {}",
            row.commitment.settle_by_height, row.payment_request_id
        ))),
        _ => Ok(()),
    }
}

/// [`delivery_confirm`] for a payment in the merchant inbox; the row records the provider's txid.
/// Refused once this wallet's verified tip reached the commitment's settle-by height: the provider
/// no longer completes it, and the payer recovers from H.
pub async fn delivery_confirm_recorded(
    wallet: &FilamentWallet,
    client: &ClientLock,
    req: &IppDeliveryRequest,
    dir: &std::path::Path,
) -> Result<BroadcastNotif> {
    check_provider_url(&req.provider_url)?;
    signing_key(wallet)?;
    let row = delivery_target(dir, req)?;
    settle_by_open(&row, escrow_api::tip_and_floor(client, row.shard_id).await.0)?;
    let notif = delivery_confirm(wallet, req).await?;
    if let Err(e) = inbox(dir)?.mark_delivery_confirmed(&req.provider_pk_hex, &req.payment_request_id, notif.clone()) {
        log::warn!("merchant inbox: delivery confirmed but not recorded: {e}");
    }
    Ok(notif)
}

// ─── The inbox as the chain sees it (CR-142) ──────────────────────────────────

/// Rows asked about at the same time.
const INBOX_LOOKUPS: usize = 8;

/// What this wallet's nodes say about the payment of an inbox row. The nodes' word, not a proof:
/// all that answered must agree (D12), anything else is `Unknown`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum PaymentOnChain {
    /// In a block. `final_` once it has the wallet's own finality margin on top.
    Received {
        height: u32,
        confirmations: u32,
        #[serde(rename = "final")]
        final_: bool,
    },
    /// Not in a block; the escrow outputs are unspent.
    Pending,
    /// Another transaction spent the escrow outputs.
    SpentElsewhere { spender_txid: Option<String> },
    /// No node answered, they disagree, or the payment can not be looked up.
    Unknown,
}

/// An inbox row with the state of its payment.
#[derive(Debug, Clone, Serialize)]
pub struct MerchantInboxView {
    #[serde(flatten)]
    pub row: MerchantInboxRow,
    pub on_chain: PaymentOnChain,
}

/// The merchant inbox. A payment the provider released at the window end arrives without any
/// message to the merchant, so each row is looked up on the wallet's nodes.
pub async fn merchant_inbox(wallet: &FilamentWallet, client: &ClientLock, dir: &std::path::Path) -> Result<Vec<MerchantInboxView>> {
    use futures_util::StreamExt;
    let store = inbox(dir)?;
    let rows = store.list().map_err(|e| EscrowApiError::Internal(e.to_string()))?;
    let views: Vec<MerchantInboxView> = futures_util::stream::iter(rows.into_iter().map(|row| async move {
        let finality = escrow_api::tip_and_floor(client, row.shard_id).await.1.finality_blocks;
        let on_chain = match row.received_final_height {
            Some(height) => PaymentOnChain::Received { height, confirmations: finality, final_: true },
            None => payment_on_chain(wallet.http_client(), wallet.keystone_endpoints(), &row, finality).await,
        };
        MerchantInboxView { row, on_chain }
    }))
    .buffered(INBOX_LOOKUPS)
    .collect()
    .await;
    for v in &views {
        if let (None, PaymentOnChain::Received { height, final_: true, .. }) = (v.row.received_final_height, &v.on_chain) {
            if let Err(e) = store.mark_received_final(&v.row.provider_pk_hex, &v.row.payment_request_id, *height) {
                log::warn!("merchant inbox: payment is final but not recorded: {e}");
            }
        }
    }
    Ok(views)
}

/// Rebuild the payment from the row (`wallet::escrow::payment_tx`) and ask every node about it.
async fn payment_on_chain(http: &reqwest::Client, endpoints: &[String], row: &MerchantInboxRow, finality: u32) -> PaymentOnChain {
    #[derive(PartialEq)]
    enum Answer {
        Included(u32, u32),
        Pending,
        Conflicted(Option<String>),
    }
    let Some(tx) = row_payment(row) else { return PaymentOnChain::Unknown };
    let query = match row.shard_id {
        Some(s) => format!("shard={s}"),
        None => "chain=beacon".into(),
    };
    let bytes = tx.serialize_with_witnesses();
    let ask = |ep: &String| {
        let request = http
            .post(format!("{}/tx/status?{query}", ep.trim_end_matches('/')))
            .timeout(std::time::Duration::from_secs(5))
            .body(bytes.clone());
        async move {
            let r = request.send().await.ok().filter(|r| r.status().is_success())?;
            let v: serde_json::Value = r.json().await.ok()?;
            match v["status"].as_str()? {
                "included" => Some(Answer::Included(
                    u32::try_from(v["height"].as_u64()?).ok()?,
                    u32::try_from(v["confirmations"].as_u64()?).ok()?,
                )),
                "pending" | "unknown" => Some(Answer::Pending),
                "conflicted" => Some(Answer::Conflicted(v["spender_txid"].as_str().map(str::to_string))),
                _ => None,
            }
        }
    };
    let answers: Vec<Answer> = futures_util::future::join_all(endpoints.iter().map(ask)).await.into_iter().flatten().collect();
    let Some(first) = answers.first() else { return PaymentOnChain::Unknown };
    match first {
        // Nodes at different tips count different confirmations; the lowest is what all agree on.
        Answer::Included(height, _) if answers.iter().all(|a| matches!(a, Answer::Included(h, _) if h == height)) => {
            let confirmations = answers.iter().filter_map(|a| if let Answer::Included(_, c) = a { Some(*c) } else { None }).min().unwrap_or(0);
            PaymentOnChain::Received { height: *height, confirmations, final_: confirmations >= finality }
        }
        Answer::Pending if answers.iter().all(|a| a == first) => PaymentOnChain::Pending,
        Answer::Conflicted(spender) if answers.iter().all(|a| a == first) => {
            PaymentOnChain::SpentElsewhere { spender_txid: spender.clone() }
        }
        _ => PaymentOnChain::Unknown,
    }
}

/// The payment a row is about, or `None` for a row stored before the escrow total was kept.
fn row_payment(row: &MerchantInboxRow) -> Option<network_common::transaction::Transaction> {
    let c = &row.commitment;
    let policy = EscrowPolicy {
        sender_pk: hex32(&row.sender_pk_hex, "sender key").ok()?,
        provider_pk: hex32(&row.provider_pk_hex, "provider key").ok()?,
        unlock_height: row.unlock_height,
    };
    let to = hex32(&c.merchant_id, "merchant").ok()?;
    crate::wallet::escrow::payment_tx(&c.escrow_outpoints, row.escrow_total_atoms?, policy.hash(), to, c.amount_atoms, c.fee_atoms).ok()
}

// ─── Delivery (merchant) ──────────────────────────────────────────────────────

#[derive(Debug, Clone, Deserialize)]
pub struct IppDeliveryRequest {
    pub provider_url: String,
    pub provider_pk_hex: String,
    pub payment_request_id: String,
}

/// Merchant side: confirm delivery. The provider completes the spend, broadcasts it and answers
/// with the txid; confirm the txid through your own nodes. Signed with this wallet's hot key, which
/// must be the payment's recipient.
pub async fn delivery_confirm(wallet: &FilamentWallet, req: &IppDeliveryRequest) -> Result<BroadcastNotif> {
    check_provider_url(&req.provider_url)?;
    let key = signing_key(wallet)?;
    IppClient::new(&req.provider_url, hex32(&req.provider_pk_hex, "provider_pk_hex")?)
        .delivery_confirm(&key, &req.payment_request_id, now_unix())
        .await
        .map_err(client_err)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_url_must_be_https_or_loopback() {
        for ok in ["https://provider.example", "https://provider.example:8443/ipp", "http://127.0.0.1:7700", "http://localhost", "http://[::1]:7700/x"] {
            assert!(check_provider_url(ok).is_ok(), "{ok}");
        }
        for bad in ["http://provider.example", "http://127.0.0.1.evil.example", "http://localhost.evil.example", "ftp://x", "provider.example", ""] {
            assert!(check_provider_url(bad).is_err(), "{bad}");
        }
    }
}
