// src/mmr_client/sent_api.rs
//
// The local routes over the sent-transaction record: list, detail, signed bytes, rebroadcast and
// fee replacement. Described in the technical reference, "Sent transactions".
//
// None of them is open to the Testnet Portal origin (`local_access::PORTAL_ROUTES`).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::{IntoResponse, Json, Response},
    routing::{get, post},
    Router,
};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::RwLock;

use crate::mmr_client::filament_server::{
    fetch_indexer_tx_status, parse_invoice_id_bytes, send_invoice_id, FilamentAppState, WalletSel,
};
use crate::mmr_client::invoice::{decode_hex33, InvoiceStore};
use crate::mmr_client::multi_chain_client::MultiChainClient;
use crate::mmr_client::filament_wallet::{FilamentWallet, SendRequest, UtxoEntry};
use crate::mmr_client::coin_holds::EXPIRY_MARGIN;
use crate::mmr_client::keystone_submit::{self, NodeResult};
use crate::mmr_client::sent_txs::{
    self, build_replacement, plan_replacement, stage_of, stuck_reasons, InvoiceLegRef, Observed, PendingPaymentProof,
    ReplaceError, SentStore, SentTx, Submission,
};
use network_common::transaction::invoice_commitment::InvoiceCommitmentInput;

/// Keystone URLs one request may name.
const MAX_NODES: usize = 8;
/// Entries one list request asks the indexer about.
const MAX_ASKED: usize = 20;
/// Older entries are not asked about from the list (the detail route still is).
const ASK_WINDOW_MS: u64 = 24 * 3600 * 1000;

const REPLACE_WARNING: &str = "Only one of the two can ever be included. A node that already holds the original \
will refuse the replacement (a node keeps the first spend), so send it to a different node, or wait until the \
original is dropped.";

pub use crate::mmr_client::sent_txs::now_ms;

/// The record of what was sent, with what is needed to judge it. The HTTP server and the desktop app each hold one.
#[derive(Clone)]
pub struct SentBook {
    pub sent: Arc<Mutex<SentStore>>,
    pub client: Arc<RwLock<MultiChainClient>>,
    /// The main wallet: its indexers are the ones asked.
    pub wallet: Arc<RwLock<FilamentWallet>>,
    /// Held from the check for an earlier payment of an invoice until the new one is recorded, so that of two
    /// requests at once the second sees the first.
    pub invoice_sends: Arc<tokio::sync::Mutex<()>>,
}

/// What a payment of an invoice on one chain adds to a plain payment.
pub struct InvoicePayment {
    /// Signed into the transaction (`0x1002`).
    pub commitment: InvoiceCommitmentInput,
    /// Owed to the merchant once the payment is in a block, when the invoice names a key to send it to.
    pub proof: Option<PendingPaymentProof>,
    /// Recorded with the payment, so that a second one is refused.
    pub leg: InvoiceLegRef,
}

/// The invoice part of a payment request, `None` when it names no invoice. `store` is the local invoice store:
/// an invoice it holds must agree with the payment.
pub fn invoice_payment(
    req: &SendRequest,
    invoice_id: Option<&str>,
    f2f_pubkey_hex: Option<&str>,
    store: Option<&InvoiceStore>,
) -> Result<Option<InvoicePayment>, String> {
    let id = send_invoice_id(invoice_id)?;
    let f2f = f2f_pubkey_hex.filter(|pk| !pk.is_empty());
    let Some(id) = id else {
        return match f2f {
            Some(_) => Err("invoice_id and f2f_pubkey_hex must both be set to schedule a PaymentProof".into()),
            None => Ok(None),
        };
    };
    if f2f.is_some_and(|pk| decode_hex33(pk).is_err()) {
        return Err("invalid f2f_pubkey_hex".into());
    }
    let merchant = hex::decode(&req.to)
        .ok()
        .and_then(|b| <[u8; 32]>::try_from(b).ok())
        .ok_or_else(|| "invalid recipient hex".to_string())?;
    if let Some(inv) = store.and_then(|s| s.load(&id).ok()) {
        if inv.recipient != merchant {
            return Err("invoice recipient does not match send `to`".into());
        }
        if inv.amount_atoms != 0 && inv.amount_atoms != req.amount_atoms {
            return Err("invoice amount does not match send amount".into());
        }
        if inv.shard_id != req.shard_id {
            return Err("invoice shard does not match send shard".into());
        }
    }
    let (invoice_id_hex, merchant_hex) = (hex::encode(id), hex::encode(merchant));
    Ok(Some(InvoicePayment {
        proof: f2f.map(|pk| PendingPaymentProof {
            invoice_id_hex: invoice_id_hex.clone(),
            to_hex: merchant_hex.clone(),
            f2f_pubkey_hex: pk.to_ascii_lowercase(),
            payee_output_idx: 0,
        }),
        leg: InvoiceLegRef {
            invoice_id_hex,
            merchant_hex,
            total_atoms: req.amount_atoms,
            allowed_shards: vec![req.shard_id],
        },
        commitment: InvoiceCommitmentInput {
            invoice_id: id,
            merchant,
            total_atoms: req.amount_atoms,
            allowed_shards: vec![req.shard_id],
        },
    }))
}

pub fn sent_routes() -> Router<FilamentAppState> {
    Router::new()
        .route("/wallet/sent", get(sent_list))
        .route("/wallet/sent/{txid}", get(sent_detail))
        .route("/wallet/sent/{txid}/hex", get(sent_hex))
        .route("/wallet/sent/{txid}/rebroadcast", post(sent_rebroadcast))
        .route("/wallet/sent/{txid}/replace", post(sent_replace))
        .route("/wallet/claim-bundle/{invoice_id}", get(claim_bundle))
}

/// `GET /wallet/claim-bundle/{invoice_id}` — the `multi_shard_invoice` portal claim for one invoice this
/// wallet paid with `/wallet/send-multi`, ready to paste into the hub. Asks the indexer about legs not
/// yet final. `claim.legs` is included-only; status `legs` list every live leg; `ready` once ≥2 shards
/// are included.
async fn claim_bundle(
    State(s): State<FilamentAppState>,
    WalletSel(wallet): WalletSel,
    Path(invoice_id): Path<String>,
) -> Response {
    let id = match parse_invoice_id_bytes(invoice_id.trim()) {
        Ok(b) => hex::encode(b),
        Err(e) => return fail(StatusCode::BAD_REQUEST, "invoice_id_invalid", e),
    };
    let (owner, utxos, _) = wallet_view(&wallet).await;
    let entries = s.sent.lock().map(|store| store.list(&owner)).unwrap_or_default();
    let mut legs = Vec::new();
    for entry in entries {
        // A payment on one chain is recorded with its invoice too, but it is no multi-shard claim.
        if entry.invoice_leg.as_ref().is_some_and(|r| r.invoice_id_hex == id && r.allowed_shards.len() > 1) {
            let ask = entry.replaced_by.is_none() && !entry.is_final();
            legs.push(assess(&s.sent_book(), entry, &utxos, ask).await.entry);
        }
    }
    match sent_txs::claim_bundle(&legs, &id) {
        Some(bundle) => Json(bundle).into_response(),
        None => fail(StatusCode::NOT_FOUND, "not_found", "this wallet sent no multi-shard leg for that invoice"),
    }
}

fn fail(status: StatusCode, code: &str, error: impl Into<String>) -> Response {
    (status, Json(json!({ "error": error.into(), "code": code }))).into_response()
}

/// The normalised list of named nodes; `Err` when any is not a plain http(s) URL.
pub fn parse_nodes(raw: &[String]) -> Result<Vec<String>, Response> {
    let mut nodes: Vec<String> = Vec::new();
    for url in raw {
        let Some(url) = keystone_submit::normalize_keystone_url(url) else {
            return Err(fail(StatusCode::BAD_REQUEST, "keystone_url_invalid", format!("not a node URL: {url}")));
        };
        if !nodes.contains(&url) {
            nodes.push(url);
        }
    }
    if nodes.len() > MAX_NODES {
        return Err(fail(StatusCode::BAD_REQUEST, "keystone_url_invalid", "at most 8 node URLs"));
    }
    Ok(nodes)
}

/// Keep a send that a node accepted, or that no node refused (it may have arrived: the answer was
/// lost, and it can be sent again from the list). A send a node refused is not kept.
pub fn record_send(s: &SentBook, mut entry: SentTx, results: &[NodeResult]) {
    let kept = results.iter().any(|r| r.ok) || (!results.is_empty() && results.iter().all(|r| !r.refused));
    if !kept {
        return;
    }
    let at_ms = now_ms();
    entry.submissions = results.iter().map(|r| Submission { at_ms, result: r.clone() }).collect();
    if let Ok(mut store) = s.sent.lock() {
        store.record(entry);
    }
}

/// Before coins are picked: the ones in recorded payments that may still be included are not free.
pub fn hold_sent_coins(s: &SentBook, wallet: &FilamentWallet) {
    let sent = s.sent.lock().map(|store| store.list_here(wallet.address())).unwrap_or_default();
    wallet.follow_sent_record(&sent);
}

fn find(s: &FilamentAppState, owner: &str, txid: &str) -> Result<SentTx, Response> {
    s.sent
        .lock()
        .ok()
        .and_then(|store| store.get(owner, txid))
        .ok_or_else(|| fail(StatusCode::NOT_FOUND, "not_found", "this wallet has no record of that transaction"))
}

fn inputs_unspent(utxos: &[UtxoEntry], t: &SentTx) -> bool {
    !t.spent_outpoints.is_empty()
        && t.spent_outpoints.iter().all(|op| {
            utxos.iter().any(|u| {
                u.height == op.height
                    && u.output_idx == op.output_idx
                    && u.beacon == t.beacon
                    && (t.beacon || u.shard_id == t.shard_id)
            })
        })
}

/// One entry as it stands now.
struct Assessment {
    entry: SentTx,
    /// The indexer's answer, an error, or `null` when it was not asked.
    status: Value,
    reasons: Vec<&'static str>,
    age_secs: u64,
}

/// Ask the indexer (never admitting: a status check must not rebroadcast), judge, and store the result.
///
/// A replaced original is never sent to the indexer: an indexer that admits what it is asked about would
/// put it back on the network against its replacement. It counts as included only when the replacement
/// reports it as the transaction that won. Only then is the indexer asked about it, for the place in the
/// block that the payment proof to the merchant needs.
async fn assess(s: &SentBook, mut entry: SentTx, utxos: &[UtxoEntry], ask: bool) -> Assessment {
    let age_secs = now_ms().saturating_sub(entry.created_at_ms) / 1000;
    let mut status = Value::Null;

    if entry.replaced_by.is_some() {
        // Any later send that lost to this one (a replacement, or a replacement of it).
        let won = s.sent.lock().map_or(false, |store| {
            store.list(&entry.owner).iter().any(|r| r.conflicted_by.as_deref() == Some(entry.txid.as_str()))
        });
        entry.stage = Some(if won { "included" } else { "replaced" }.to_string());
        if won && ask && entry.proof_pending() {
            if let Ok(report) = fetch_indexer_tx_status(&s.wallet, &entry.tx_hex, entry.shard_id, entry.beacon, false).await {
                if report["status"] == "included" {
                    maybe_send_payment_proof(s, &mut entry, &report).await;
                }
            }
        }
        save_stage(s, &entry);
        return Assessment { entry, status, reasons: Vec::new(), age_secs };
    }
    if entry.is_final() && !entry.proof_pending() {
        return Assessment { entry, status, reasons: Vec::new(), age_secs };
    }

    if ask {
        status = match fetch_indexer_tx_status(&s.wallet, &entry.tx_hex, entry.shard_id, entry.beacon, false).await {
            Ok(report) => report,
            Err((_, error)) => json!({ "status": "error", "error": error }),
        };
    }
    let word = status["status"].as_str().filter(|w| *w != "error");
    // Not asking, or an indexer that does not answer, must not forget what an earlier answer settled.
    if word.is_none() && matches!(entry.stage.as_deref(), Some("included") | Some("conflicted")) {
        return Assessment { entry, status, reasons: Vec::new(), age_secs };
    }
    let seen = Observed {
        status: word,
        at_risk: status["at_risk"].as_bool().unwrap_or(false),
        age_secs,
        any_accepted: entry.any_accepted(),
        inputs_unspent: inputs_unspent(utxos, &entry),
    };
    let reasons = stuck_reasons(&seen, sent_txs::stuck_after_secs());
    entry.stage = Some(stage_of(&seen, false, &reasons).to_string());
    entry.confirmations = status["confirmations"].as_u64().unwrap_or(0);
    entry.conflicted_by = status["spender_txid"].as_str().map(str::to_string);
    if entry.stage.as_deref() == Some("included") {
        maybe_send_payment_proof(s, &mut entry, &status).await;
    }
    save_stage(s, &entry);
    Assessment { entry, status, reasons, age_secs }
}

/// A6.3: if this send was linked to an invoice at `/wallet/send`, relay a hint-only
/// `PaymentProof` once `/tx/status` reports `included` with `out_start`.
async fn maybe_send_payment_proof(s: &SentBook, entry: &mut SentTx, status: &Value) {
    if entry.payment_proof_sent {
        return;
    }
    let Some(pending) = entry.payment_proof.clone() else {
        return;
    };
    let Some(height) = status["height"].as_u64().map(|h| h as u32) else {
        return;
    };
    let Some(out_start) = status["out_start"].as_u64().map(|v| v as u32) else {
        log::debug!(
            "payment proof for {}: included but no out_start yet — waiting for a newer indexer",
            entry.txid
        );
        return;
    };
    let Some(idx_hint) =
        crate::mmr_client::f2f::idx_hint_from_out_start(out_start, pending.payee_output_idx)
    else {
        return;
    };
    let Some(invoice_id) = hex::decode(&pending.invoice_id_hex).ok().and_then(|b| <[u8; 16]>::try_from(b).ok()) else {
        return;
    };
    let Some(txid) = hex::decode(&entry.txid).ok().and_then(|b| <[u8; 32]>::try_from(b).ok()) else {
        return;
    };
    let Some(to) = hex::decode(&pending.to_hex).ok().and_then(|b| <[u8; 32]>::try_from(b).ok()) else {
        return;
    };
    let Ok(recip_pk) = crate::mmr_client::invoice::decode_hex33(&pending.f2f_pubkey_hex) else {
        return;
    };
    let proof = crate::mmr_client::f2f::payment_proof_hints(invoice_id, txid, height, idx_hint);
    let plaintext =
        crate::mmr_client::f2f::f2f_encode(&crate::mmr_client::f2f::F2fMessage::PaymentProof(proof));
    let encrypted = match crate::mmr_client::f2f_crypto::f2f_encrypt(&recip_pk, &plaintext) {
        Ok(b) => b,
        Err(e) => {
            log::warn!("payment proof for {}: encrypt failed: {e}", entry.txid);
            return;
        }
    };
    // Not handed to any node: stay unsent, so the next status check tries again.
    if let Err(e) = s.client.read().await.send_relay_message(to, encrypted).await {
        log::warn!("payment proof for {}: {e}", entry.txid);
        return;
    }
    entry.payment_proof_sent = true;
    log::info!(
        "payment proof for {} relayed (invoice {}, height {height}, idx {idx_hint})",
        entry.txid,
        pending.invoice_id_hex
    );
}

/// What a send says about repeats. The page asks the user when a send is refused as a repeat, and sends it again
/// with `pay_again` if they want it.
#[derive(Debug, Clone, Copy, Default, serde::Deserialize)]
pub struct Repeat {
    /// The payment was filled in from a code or link that names an amount but no invoice.
    #[serde(default)]
    pub from_link: bool,
    /// The user confirmed that this pays a second time.
    #[serde(default)]
    pub pay_again: bool,
}

/// Before a send is signed: the refusal (as the reply shows it) when it repeats an earlier payment of the invoice, or
/// of the link, and the user has not confirmed it. Otherwise the lock on `invoice_sends`, when the send needs it, to
/// be held until the payment is recorded. A plain payment that did not come from a link is never held back.
pub async fn check_repeat<'a>(
    s: &'a SentBook,
    wallet: &RwLock<FilamentWallet>,
    req: &SendRequest,
    invoice: Option<&InvoicePayment>,
    repeat: Repeat,
) -> Result<Option<tokio::sync::MutexGuard<'a, ()>>, Value> {
    if invoice.is_none() && !repeat.from_link {
        return Ok(None);
    }
    let lock = s.invoice_sends.lock().await;
    let refusal = match invoice {
        _ if repeat.pay_again => None,
        Some(InvoicePayment { leg, .. }) => {
            refuse_repeated_invoice(s, wallet, &leg.invoice_id_hex, &leg.merchant_hex, leg.total_atoms).await
        }
        None => {
            let same = s.sent.lock().map(|b| b.same_payments(&req.to, req.amount_atoms, req.beacon)).unwrap_or_default();
            let live = live_payments(s, wallet, same).await;
            (!live.is_empty()).then(|| json!({
                "error": "the same amount was already sent from here to this address; paying this link again could pay twice. Nothing was sent.",
                "code": "link_already_paid",
                "broadcast": false,
                "legs": legs_json(&live),
            }))
        }
    };
    refusal.map_or(Ok(Some(lock)), Err)
}

/// The refusal, as the reply shows it, when this Filament already sent payments of the invoice that are in a block
/// or may still be ([`live_payments`]). Hold `invoice_sends` from this call until the new payment is recorded.
pub async fn refuse_repeated_invoice(
    s: &SentBook,
    wallet: &RwLock<FilamentWallet>,
    invoice_id_hex: &str,
    merchant_hex: &str,
    total_atoms: u64,
) -> Option<Value> {
    let legs = s.sent.lock().map(|store| store.invoice_legs(invoice_id_hex, merchant_hex)).unwrap_or_default();
    let live = live_payments(s, wallet, legs).await;
    if live.is_empty() {
        return None;
    }
    let paid = live.iter().fold(0u64, |sum, t| sum.saturating_add(t.amount_atoms));
    Some(json!({
        "error": "this invoice already has payments sent from here; paying it again could pay twice. Nothing was sent.",
        "code": "invoice_already_sent",
        "broadcast": false,
        "sent_atoms": paid,
        "remaining_atoms": total_atoms.saturating_sub(paid),
        "legs": legs_json(&live),
    }))
}

fn legs_json(live: &[SentTx]) -> Value {
    json!(live.iter().map(|t| json!({
        "shard_id": t.shard_id,
        "amount_atoms": t.amount_atoms,
        "txid": t.txid,
        "stage": t.stage.as_deref().unwrap_or("unchecked"),
    })).collect::<Vec<_>>())
}

/// Those of `legs` (newest first) that are in a block or may still be.
///
/// Every account counts, and every leg is checked with the indexer first. A leg stops counting only when another
/// transaction spent its coins, or when it expired some blocks ago, the indexer does not know it and the wallet
/// still holds its coins. With no indexer answer a leg counts: refusing costs a retry, paying twice costs the money.
async fn live_payments(s: &SentBook, wallet: &RwLock<FilamentWallet>, legs: Vec<SentTx>) -> Vec<SentTx> {
    if legs.is_empty() {
        return Vec::new();
    }
    let (owner, utxos, _) = wallet_view(wallet).await;
    let ids: Vec<String> = legs.iter().map(|t| t.txid.clone()).collect();
    let mut live = Vec::new();
    // Newest first, so a replacement is judged before the original it replaced.
    for leg in legs {
        let known: &[UtxoEntry] = if leg.owner == owner { &utxos } else { &[] };
        let a = assess(s, leg, known, true).await;
        let t = a.entry;
        let stage = t.stage.as_deref().unwrap_or("unchecked");
        // A replaced original is represented by its replacement, unless the original won after all.
        let replaced = stage == "replaced" && t.replaced_by.as_ref().is_some_and(|r| ids.contains(r));
        if replaced || stage == "conflicted" {
            continue;
        }
        if matches!(a.status["status"].as_str(), Some("unknown") | Some("dropped")) && inputs_unspent(known, &t) {
            let expiry = sent_txs::decode(&t.tx_hex).map(|tx| tx.expiration_height);
            let tip = crate::mmr_client::escrow_api::local_tip(&*s.client.read().await, shard_of(&t)).await;
            if matches!((expiry, tip), (Some(e), Some(tip)) if e > 0 && tip > e.saturating_add(EXPIRY_MARGIN)) {
                continue;
            }
        }
        live.push(t);
    }
    live
}

/// Ask the indexer about the recent payments that still owe a merchant their proof, and send it for those in a
/// block. The HTTP server does this when the list is read; the desktop app has no such list and calls it on a timer.
pub async fn deliver_payment_proofs(s: &SentBook) {
    let owed = s.sent.lock().map(|store| store.proofs_owed(now_ms().saturating_sub(ASK_WINDOW_MS))).unwrap_or_default();
    for entry in owed.into_iter().take(MAX_ASKED) {
        assess(s, entry, &[], true).await;
    }
}

fn save_stage(s: &SentBook, t: &SentTx) {
    if let Ok(mut store) = s.sent.lock() {
        let (stage, confirmations, conflicted_by, payment_proof_sent) = (
            t.stage.clone(),
            t.confirmations,
            t.conflicted_by.clone(),
            t.payment_proof_sent,
        );
        if store.get(&t.owner, &t.txid).map_or(false, |old| {
            old.stage != stage
                || old.confirmations != confirmations
                || old.conflicted_by != conflicted_by
                || old.payment_proof_sent != payment_proof_sent
        }) {
            store.update(&t.owner, &t.txid, |old| {
                old.stage = stage;
                old.confirmations = confirmations;
                old.conflicted_by = conflicted_by;
                old.payment_proof_sent = payment_proof_sent;
            });
        }
    }
}

/// The record as the UI reads it: everything but the signed bytes.
fn public(t: &SentTx) -> Value {
    let mut v = serde_json::to_value(t).unwrap_or(Value::Null);
    if let Some(o) = v.as_object_mut() {
        o.remove("tx_hex");
        o.remove("input_atoms");
        o.insert("stage".into(), json!(t.stage.as_deref().unwrap_or("unchecked")));
    }
    v
}

async fn wallet_view(wallet: &tokio::sync::RwLock<FilamentWallet>) -> (String, Vec<UtxoEntry>, Vec<String>) {
    let w = wallet.read().await;
    (w.address().to_string(), w.utxos().to_vec(), w.keystone_endpoints().to_vec())
}

async fn sent_list(
    State(s): State<FilamentAppState>,
    WalletSel(wallet): WalletSel,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let limit = q.get("limit").and_then(|v| v.parse().ok()).unwrap_or(50usize);
    let ask_indexer = q.get("status").map(|v| v == "1").unwrap_or(false);
    let (owner, utxos, nodes) = wallet_view(&wallet).await;
    let entries = s.sent.lock().map(|store| store.list(&owner)).unwrap_or_default();
    let mut asked = 0;
    let mut sent = Vec::new();
    // Newest first, so a replacement is judged before the original it replaced.
    for entry in entries.into_iter().take(limit) {
        let ask = ask_indexer
            && asked < MAX_ASKED
            // A replaced one may still owe the merchant its proof; `assess` asks about it only when it won.
            && (entry.replaced_by.is_none() || entry.proof_pending())
            && (!entry.is_final() || entry.proof_pending())
            && now_ms().saturating_sub(entry.created_at_ms) <= ASK_WINDOW_MS;
        asked += usize::from(ask);
        sent.push(public(&assess(&s.sent_book(), entry, &utxos, ask).await.entry));
    }
    Json(json!({ "sent": sent, "features": ["rebroadcast", "replace", "targeted"], "keystones": nodes }))
        .into_response()
}

async fn sent_detail(
    State(s): State<FilamentAppState>,
    WalletSel(wallet): WalletSel,
    Path(txid): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let (owner, utxos, configured) = wallet_view(&wallet).await;
    let entry = match find(&s, &owner, &txid) {
        Ok(e) => e,
        Err(r) => return r,
    };
    let ask = q.get("status").map(|v| v != "0").unwrap_or(true);
    let a = assess(&s.sent_book(), entry, &utxos, ask).await;
    let t = &a.entry;

    let mut urls = configured;
    for sub in &t.submissions {
        if !urls.contains(&sub.result.keystone) {
            urls.push(sub.result.keystone.clone());
        }
    }
    let nodes: Vec<Value> = urls
        .iter()
        .map(|url| {
            let attempts = || t.submissions.iter().filter(|s| &s.result.keystone == url);
            json!({ "url": url, "submitted": attempts().next().is_some(), "ok": attempts().any(|s| s.result.ok) })
        })
        .collect();

    let stuck = !a.reasons.is_empty();
    let min = t.fee_atoms.map(|f| sent_txs::min_replacement_fee(f, t.tx_hex.len() as u64 / 2));
    let replaceable = min.map_or(false, |m| plan_replacement(t, m).is_ok());
    let mut actions = Vec::new();
    if stuck {
        actions.push("rebroadcast");
        if replaceable {
            actions.push("replace");
        }
    }
    let suggested = match (min, t.fee_atoms, t.change_atoms) {
        (Some(min), Some(fee), Some(change)) => Some(min.max(fee.saturating_mul(2)).min(fee.saturating_add(change))),
        _ => None,
    };
    let hint = if stuck {
        format!(
            "Not in a block after {} minutes. The node that accepted it may be down or the fee too low.",
            a.age_secs / 60
        )
    } else {
        String::new()
    };
    Json(json!({
        "sent": public(t),
        "status": a.status,
        "stuck": {
            "is_stuck": stuck,
            "reasons": a.reasons,
            "age_secs": a.age_secs,
            "actions": actions,
            "min_replacement_fee_atoms": min,
            "suggested_fee_atoms": suggested,
            "keystones": nodes,
        },
        "hint": hint,
    }))
    .into_response()
}

async fn sent_hex(State(s): State<FilamentAppState>, WalletSel(wallet): WalletSel, Path(txid): Path<String>) -> Response {
    let owner = wallet.read().await.address().to_string();
    match find(&s, &owner, &txid) {
        Ok(t) => Json(json!({ "txid": t.txid, "shard_id": t.shard_id, "beacon": t.beacon, "tx_hex": t.tx_hex }))
            .into_response(),
        Err(r) => r,
    }
}

/// `Err` when the transaction is already settled one way or the other.
async fn refuse_if_settled(s: &FilamentAppState, entry: &SentTx, utxos: &[UtxoEntry]) -> Result<(), Response> {
    if entry.replaced_by.is_some() {
        return Err(fail(StatusCode::CONFLICT, "already_replaced", "this transaction was already replaced"));
    }
    let a = assess(&s.sent_book(), entry.clone(), utxos, true).await;
    match a.entry.stage.as_deref() {
        Some("included") => Err(fail(StatusCode::CONFLICT, "already_included", "it is already in a block")),
        Some("conflicted") => {
            Err(fail(StatusCode::CONFLICT, "conflicted", "another transaction spent these coins"))
        }
        _ => Ok(()),
    }
}

fn shard_of(t: &SentTx) -> Option<u16> {
    (!t.beacon).then_some(t.shard_id)
}

#[derive(Deserialize, Default)]
struct RebroadcastBody {
    #[serde(default)]
    keystones: Vec<String>,
}

/// The same bytes again. Nothing is signed.
async fn sent_rebroadcast(
    State(s): State<FilamentAppState>,
    WalletSel(wallet): WalletSel,
    Path(txid): Path<String>,
    Json(body): Json<RebroadcastBody>,
) -> Response {
    let named = match parse_nodes(&body.keystones) {
        Ok(n) => n,
        Err(r) => return r,
    };
    let (owner, utxos, configured) = wallet_view(&wallet).await;
    let entry = match find(&s, &owner, &txid) {
        Ok(e) => e,
        Err(r) => return r,
    };
    if let Err(r) = refuse_if_settled(&s, &entry, &utxos).await {
        return r;
    }
    let Ok(bytes) = hex::decode(&entry.tx_hex) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_check_failed", "the stored record is unreadable");
    };
    let nodes = if named.is_empty() { configured } else { named };
    let results = keystone_submit::submit_each(&reqwest::Client::new(), &nodes, shard_of(&entry), bytes).await;
    let at_ms = now_ms();
    if let Ok(mut store) = s.sent.lock() {
        store.update(&owner, &txid, |t| {
            t.submissions.extend(results.iter().map(|r| Submission { at_ms, result: r.clone() }));
        });
    }
    if !results.iter().any(|r| r.ok) {
        return (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "error": "no node accepted it", "code": "all_failed", "results": results })),
        )
            .into_response();
    }
    Json(json!({ "txid": txid, "results": results })).into_response()
}

#[derive(Deserialize)]
struct ReplaceBody {
    /// The new total fee.
    fee_atoms: u64,
    #[serde(default)]
    keystones: Vec<String>,
    #[serde(default)]
    dry_run: bool,
}

fn replace_refused(e: ReplaceError) -> Response {
    let text = match e {
        ReplaceError::FeeTooLow { min } => format!("the fee must be at least {min} atoms"),
        ReplaceError::NoChange | ReplaceError::ChangeTooSmall => "the change is too small to pay this fee".into(),
        ReplaceError::WrongKey => "the unlocked key did not make this transaction".into(),
        ReplaceError::CheckFailed => "the replacement did not pass its own check; nothing was sent".into(),
    };
    let status = if e == ReplaceError::CheckFailed { StatusCode::INTERNAL_SERVER_ERROR } else { StatusCode::BAD_REQUEST };
    fail(status, e.code(), text)
}

/// A second spend of the same coins that pays the same payees the same amounts with a higher fee.
async fn sent_replace(
    State(s): State<FilamentAppState>,
    WalletSel(sel): WalletSel,
    Path(txid): Path<String>,
    Json(body): Json<ReplaceBody>,
) -> Response {
    let named = match parse_nodes(&body.keystones) {
        Ok(n) => n,
        Err(r) => return r,
    };
    let (owner, utxos, configured) = wallet_view(&sel).await;
    let entry = match find(&s, &owner, &txid) {
        Ok(e) => e,
        Err(r) => return r,
    };
    if let Err(r) = refuse_if_settled(&s, &entry, &utxos).await {
        return r;
    }
    let plan = match plan_replacement(&entry, body.fee_atoms) {
        Ok(p) => p,
        Err(e) => return replace_refused(e),
    };
    if body.dry_run {
        return Json(json!({
            "old_fee_atoms": plan.old_fee,
            "new_fee_atoms": plan.new_fee,
            "change_before_atoms": plan.change_before,
            "change_after_atoms": plan.change_after,
            "payees_unchanged": true,
            "warnings": [REPLACE_WARNING],
        }))
        .into_response();
    }

    let Some(tip) = crate::mmr_client::escrow_api::local_tip(&*s.client.read().await, shard_of(&entry)).await else {
        return fail(StatusCode::SERVICE_UNAVAILABLE, "shard_tip_unverified", "this chain has no verified tip yet");
    };
    let chain_id = if entry.beacon {
        network_common::transaction::BEACON_CHAIN_ID
    } else {
        network_common::transaction::shard_chain_id(entry.shard_id)
    };
    let signed = {
        let wallet = sel.read().await;
        wallet.with_signing_key(|key| build_replacement(&entry, key, body.fee_atoms, tip, chain_id))
    };
    let tx = match signed {
        Err(e) => return fail(StatusCode::BAD_REQUEST, "no_signing_key", e),
        Ok(Err(e)) => return replace_refused(e),
        Ok(Ok(tx)) => tx,
    };

    let nodes = if named.is_empty() { configured } else { named };
    let results = keystone_submit::submit_each(
        &reqwest::Client::new(),
        &nodes,
        shard_of(&entry),
        tx.serialize_with_witnesses(),
    )
    .await;
    let new_id = hex::encode(tx.txid(chain_id).0);
    let mut next = SentTx::record(
        &tx,
        new_id.clone(),
        &owner,
        entry.shard_id,
        entry.beacon,
        entry.input_atoms.clone(),
        tip,
        now_ms(),
    );
    next.replaces = Some(txid.clone());
    // The replacement pays the same payees under the same extensions, so it stands in for the original here too.
    next.payment_proof = entry.payment_proof.clone();
    next.invoice_leg = entry.invoice_leg.clone();
    if !results.iter().any(|r| r.ok) {
        // Refused by every node that answered: nothing is kept. Unanswered ones keep it for a retry,
        // and the original stays current until a node accepts the replacement.
        record_send(&s.sent_book(), next, &results);
        return (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "error": "no node accepted the replacement", "code": "all_failed", "results": results })),
        )
            .into_response();
    }
    next.stage = Some("pending".into());
    let shown = public(&next);
    record_send(&s.sent_book(), next, &results);
    if let Ok(mut store) = s.sent.lock() {
        store.update(&owner, &txid, |t| {
            t.replaced_by = Some(new_id.clone());
            t.stage = Some("replaced".into());
        });
    }
    s.notify("INFO", "wallet", "Transaction replaced", &format!("fee raised to {} atoms", body.fee_atoms), Some("wallet"));
    s.watch_outbound(
        new_id.clone(),
        entry.shard_id,
        entry.amount_atoms,
        hex::encode(tx.serialize_with_witnesses()),
        entry.spent_outpoints.clone(),
        entry.beacon,
    );
    s.sent_by(&new_id, &owner);
    Json(json!({ "replacement": shown, "replaced": txid, "results": results, "warnings": [REPLACE_WARNING] }))
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mmr_client::filament_server::{wallet_account_routes, FilamentNodeConfig};
    use crate::mmr_client::multi_chain_client::MultiChainClient;
    use axum::body::Bytes;
    use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey};
    use network_common::common::proofs::types::{BeaconBlockData, BlockData};
    use network_common::transaction::Transaction;
    use std::sync::{Arc, Mutex};

    type Bodies = Arc<Mutex<Vec<Vec<u8>>>>;
    /// What the fake indexer was asked: (query string, transaction bytes).
    type Asked = Arc<Mutex<Vec<(String, Vec<u8>)>>>;

    async fn serve(app: Router) -> String {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        format!("http://{addr}")
    }

    /// A Keystone that records what it gets and accepts it, or refuses it.
    async fn node(seen: Bodies, accept: bool) -> String {
        serve(Router::new().route(
            "/mempool/submit/beacon",
            post(move |b: Bytes| {
                let seen = seen.clone();
                async move {
                    seen.lock().unwrap().push(b.to_vec());
                    if accept {
                        (StatusCode::OK, Json(json!({ "status": "accepted" })))
                    } else {
                        (StatusCode::BAD_REQUEST, Json(json!({ "status": "rejected", "reason": "double spend" })))
                    }
                }
            }),
        ))
        .await
    }

    /// An indexer whose answer per transaction is set by the test (default: pending).
    async fn indexer(asked: Asked, answers: Arc<Mutex<HashMap<Vec<u8>, Value>>>) -> String {
        serve(Router::new().route(
            "/tx/status",
            post(move |uri: axum::http::Uri, b: Bytes| {
                let (asked, answers) = (asked.clone(), answers.clone());
                async move {
                    asked.lock().unwrap().push((uri.query().unwrap_or("").to_string(), b.to_vec()));
                    let answer = answers.lock().unwrap().get(&b.to_vec()).cloned().unwrap_or_else(
                        || json!({ "status": "pending", "at_risk": false, "as_of_height": 0 }),
                    );
                    Json(answer)
                }
            }),
        ))
        .await
    }

    struct Rig {
        base: String,
        state: FilamentAppState,
        owner: String,
        a: (String, Bodies),
        b: (String, Bodies),
        asked: Asked,
        answers: Arc<Mutex<HashMap<Vec<u8>, Value>>>,
        _dir: tempfile::TempDir,
    }

    /// One 5-coin beacon output, two Keystones (`a` first in the configured list) and an indexer.
    async fn rig() -> Rig {
        let (seen_a, seen_b): (Bodies, Bodies) = Default::default();
        let (a, b) = (node(seen_a.clone(), true).await, node(seen_b.clone(), true).await);
        let asked: Asked = Default::default();
        let answers: Arc<Mutex<HashMap<Vec<u8>, Value>>> = Default::default();
        let ix = indexer(asked.clone(), answers.clone()).await;

        let mut client = MultiChainClient::new(Box::new(crate::mmr_client::storage::InMemoryStorage::new()));
        client
            .init_beacon_chain(BlockData::Beacon(BeaconBlockData {
                height: 0, block_hash: Default::default(), prev_mmr_root: Default::default(),
                current_mmr_root: Default::default(), version: 1, delta: 0, difficulty: 1, bits: 0x1d10_0000,
                nonce: 0, tx_merkle_root: [0u8; 32], merged_mining_root: [0u8; 32],
            }))
            .await
            .unwrap();
        let key = SecretKey::from_slice(&[0x61; 32]).unwrap();
        let owner = hex::encode(Keypair::from_secret_key(&Secp256k1::new(), &key).x_only_public_key().0.serialize());
        let mut wallet = FilamentWallet::new(owner.clone(), None);
        wallet.set_signing_key(key);
        wallet.set_keystone_endpoints(vec![a.clone(), b.clone()]);
        wallet.set_indexer_endpoints(vec![ix]);
        wallet.set_utxos(vec![UtxoEntry {
            height: 10, output_idx: 0, value: 5.0, confirmations: 3, coinbase: false, matures_in: 0, shard_id: 0, beacon: true,
        }]);
        let dir = tempfile::tempdir().unwrap();
        let config = FilamentNodeConfig {
            data_dir: dir.path().to_string_lossy().into_owned(),
            dns_seeds: Vec::new(),
            ..FilamentNodeConfig::default()
        };
        let state = FilamentAppState::new(client, wallet, config);
        let base = serve(wallet_account_routes().merge(sent_routes()).with_state(state.clone())).await;
        Rig { base, state, owner, a: (a, seen_a), b: (b, seen_b), asked, answers, _dir: dir }
    }

    impl Rig {
        async fn get(&self, path: &str) -> (u16, Value) {
            let r = reqwest::get(format!("{}{path}", self.base)).await.unwrap();
            (r.status().as_u16(), r.json().await.unwrap_or(Value::Null))
        }

        async fn post(&self, path: &str, body: Value) -> (u16, Value) {
            let r = reqwest::Client::new().post(format!("{}{path}", self.base)).json(&body).send().await.unwrap();
            (r.status().as_u16(), r.json().await.unwrap_or(Value::Null))
        }

        async fn send(&self, extra: Value) -> (u16, Value) {
            let mut body = json!({ "to": "77".repeat(32), "amount_atoms": 100_000_000u64, "fee_atoms": 1_000, "beacon": true });
            for (k, v) in extra.as_object().into_iter().flatten() {
                body[k] = v.clone();
            }
            self.post("/wallet/send", body).await
        }

        fn age(&self, txid: &str, secs: u64) {
            self.state.sent.lock().unwrap().update(&self.owner, txid, |t| t.created_at_ms -= secs * 1000);
        }
    }

    /// Two coins, so that a second payment is not stopped for want of one.
    async fn two_coins(r: &Rig) {
        let coin = |height| UtxoEntry {
            height, output_idx: 0, value: 5.0, confirmations: 3, coinbase: false, matures_in: 0, shard_id: 0, beacon: true,
        };
        r.state.wallet.write().await.set_utxos(vec![coin(10), coin(11)]);
    }

    #[tokio::test]
    async fn a_send_is_recorded_and_its_signed_bytes_can_be_copied() {
        let r = rig().await;
        let (code, sent) = r.send(json!({})).await;
        assert_eq!(code, 200, "{sent}");
        assert!(sent.get("results").is_none(), "no named nodes: the reply is as before");
        assert_eq!((r.a.1.lock().unwrap().len(), r.b.1.lock().unwrap().len()), (1, 0), "first accept wins");

        let (_, list) = r.get("/wallet/sent?status=1").await;
        assert_eq!(list["features"], json!(["rebroadcast", "replace", "targeted"]));
        assert_eq!(list["keystones"], json!([r.a.0, r.b.0]));
        let entry = &list["sent"][0];
        assert_eq!(entry["txid"], sent["txid"]);
        assert_eq!(entry["stage"], "pending");
        assert_eq!(entry["fee_atoms"], 1_000);
        assert_eq!(entry["change_atoms"], 399_999_000u64);
        assert!(entry.get("tx_hex").is_none(), "the list does not carry the signed bytes");

        let txid = sent["txid"].as_str().unwrap();
        let (code, copy) = r.get(&format!("/wallet/sent/{txid}/hex")).await;
        assert_eq!((code, copy["tx_hex"].as_str().unwrap()), (200, hex::encode(&r.a.1.lock().unwrap()[0]).as_str()));
        assert_eq!(r.get("/wallet/sent/00/hex").await.0, 404);
        assert!(r.asked.lock().unwrap().iter().all(|(q, _)| q.contains("admit=false")), "watching never rebroadcasts");
    }

    /// The proof used to be marked as sent although nothing carried it.
    #[tokio::test]
    async fn a_payment_proof_stays_owed_until_a_node_takes_it() {
        let r = rig().await;
        let pk = r.state.wallet.read().await.f2f_pubkey().to_owned();
        let (code, sent) =
            r.send(json!({ "beacon": true, "invoice_id": "ab".repeat(16), "f2f_pubkey_hex": hex::encode(pk) })).await;
        assert_eq!(code, 200, "{sent}");
        let txid = sent["txid"].as_str().unwrap().to_string();
        let bytes = r.a.1.lock().unwrap()[0].clone();
        let included = |confirmations: u64| json!({ "status": "included", "confirmations": confirmations, "height": 12, "out_start": 1 });
        r.answers.lock().unwrap().insert(bytes, included(sent_txs::FINAL_CONFIRMATIONS));
        let proof_sent = || r.state.sent.lock().unwrap().get(&r.owner, &txid).unwrap().payment_proof_sent;

        r.get("/wallet/sent?status=1").await;
        assert!(!proof_sent(), "no node is connected");

        // Connected later, when the send is already final: the proof still goes out, once.
        let taken: Arc<Mutex<Vec<[u8; 32]>>> = Default::default();
        let t = taken.clone();
        r.state.client.write().await.set_relay_send_fn(Arc::new(move |to, _| {
            t.lock().unwrap().push(to);
            Box::pin(async { Ok(()) })
        }));
        r.get("/wallet/sent?status=1").await;
        r.get("/wallet/sent?status=1").await;
        assert!(proof_sent());
        assert_eq!(taken.lock().unwrap().as_slice(), [[0x77; 32]]);
    }

    /// CR-49: the fee was raised, but the original was mined. The merchant still gets the proof, for the original.
    #[tokio::test]
    async fn a_mined_original_sends_its_payment_proof_after_a_fee_raise() {
        let r = rig().await;
        let pk = r.state.wallet.read().await.f2f_pubkey().to_owned();
        let (code, sent) =
            r.send(json!({ "beacon": true, "invoice_id": "ab".repeat(16), "f2f_pubkey_hex": hex::encode(pk) })).await;
        assert_eq!(code, 200, "{sent}");
        let first = sent["txid"].as_str().unwrap().to_string();
        let (code, done) = r.post(&format!("/wallet/sent/{first}/replace"), json!({ "fee_atoms": 3_000 })).await;
        assert_eq!(code, 200, "{done}");
        let second = done["replacement"]["txid"].as_str().unwrap().to_string();
        let bytes = |txid: &str| hex::decode(r.state.sent.lock().unwrap().get(&r.owner, txid).unwrap().tx_hex.clone()).unwrap();
        let (first_bytes, second_bytes) = (bytes(&first), bytes(&second));
        let taken: Arc<Mutex<Vec<[u8; 32]>>> = Default::default();
        let t = taken.clone();
        r.state.client.write().await.set_relay_send_fn(Arc::new(move |to, _| {
            t.lock().unwrap().push(to);
            Box::pin(async { Ok(()) })
        }));

        // Raising the fee asks about the original one last time; only what comes after counts here.
        r.asked.lock().unwrap().clear();
        r.get("/wallet/sent?status=1").await;
        assert!(!r.asked.lock().unwrap().iter().any(|(_, b)| *b == first_bytes), "a replaced payment is not asked about");
        r.answers.lock().unwrap().insert(second_bytes, json!({ "status": "conflicted", "spender_txid": first }));
        r.answers.lock().unwrap().insert(first_bytes, json!({ "status": "included", "confirmations": 2, "height": 12, "out_start": 1 }));
        for _ in 0..3 {
            r.get("/wallet/sent?status=1").await;
        }
        assert_eq!(taken.lock().unwrap().as_slice(), [[0x77; 32]], "sent once");
        assert!(r.state.sent.lock().unwrap().get(&r.owner, &first).unwrap().payment_proof_sent);
    }

    /// CR-145: the ordinary send refuses an invoice it already paid, like the multi-shard one.
    #[tokio::test]
    async fn an_invoice_paid_on_one_chain_is_not_paid_again() {
        let r = rig().await;
        two_coins(&r).await;
        let pay = json!({ "invoice_id": "ab".repeat(16) });
        let (code, sent) = r.send(pay.clone()).await;
        assert_eq!(code, 200, "{sent}");
        // The invoice names no key: the payment is still bound to it, and no proof is owed.
        let tx = sent_txs::decode(&hex::encode(&r.a.1.lock().unwrap()[0])).unwrap();
        assert!(network_common::transaction::invoice_commitment::parse_invoice_commitment(&tx).is_some());
        assert!(r.state.sent.lock().unwrap().proofs_owed(0).is_empty());
        let (code, refused) = r.send(pay).await;
        assert_eq!((code, refused["code"].as_str()), (409, Some("invoice_already_sent")), "{refused}");
        assert_eq!(refused["legs"][0]["txid"], sent["txid"]);
        assert_eq!(r.a.1.lock().unwrap().len(), 1, "nothing left the wallet the second time");
        // It is no multi-shard claim, and another invoice or a plain payment is not held back.
        assert_eq!(r.get(&format!("/wallet/claim-bundle/{}", "ab".repeat(16))).await.0, 404);
        assert_eq!(r.send(json!({ "invoice_id": "ac".repeat(16) })).await.0, 200);
    }

    /// CR-150: a code meant to be paid more than once is paid again when the user says so.
    #[tokio::test]
    async fn an_invoice_is_paid_again_when_the_user_confirms_it() {
        let r = rig().await;
        two_coins(&r).await;
        let id = "ab".repeat(16);
        assert_eq!(r.send(json!({ "invoice_id": id })).await.0, 200);
        assert_eq!(r.send(json!({ "invoice_id": id })).await.0, 409);
        let (code, again) = r.send(json!({ "invoice_id": id, "pay_again": true })).await;
        assert_eq!(code, 200, "{again}");
        let txs: Vec<_> = r.a.1.lock().unwrap().iter().map(|b| sent_txs::decode(&hex::encode(b)).unwrap()).collect();
        assert_eq!(txs.len(), 2);
        assert!(txs.iter().all(|t| network_common::transaction::invoice_commitment::parse_invoice_commitment(t).is_some()));
        assert_eq!(r.send(json!({ "invoice_id": id })).await.0, 409, "one yes is for one payment");
    }

    /// CR-150: a link with an amount and no invoice is known by its address and amount.
    #[tokio::test]
    async fn a_payment_link_without_an_invoice_is_not_paid_twice_unasked() {
        let r = rig().await;
        two_coins(&r).await;
        let link = json!({ "from_link": true });
        // An invoice of the same amount to the same address is another purchase.
        assert_eq!(r.send(json!({ "invoice_id": "ab".repeat(16) })).await.0, 200);
        let (code, sent) = r.send(link.clone()).await;
        assert_eq!(code, 200, "{sent}");
        let (code, refused) = r.send(link.clone()).await;
        assert_eq!((code, refused["code"].as_str()), (409, Some("link_already_paid")), "{refused}");
        assert_eq!(refused["legs"].as_array().unwrap().len(), 1);
        assert_eq!(refused["legs"][0]["txid"], sent["txid"]);
        assert_eq!(r.a.1.lock().unwrap().len(), 2, "nothing left the wallet");

        let coin = |height| UtxoEntry {
            height, output_idx: 0, value: 5.0, confirmations: 3, coinbase: false, matures_in: 0, shard_id: 0, beacon: true,
        };
        r.state.wallet.write().await.set_utxos((20..24).map(coin).collect());
        assert_eq!(r.send(json!({ "from_link": true, "amount_atoms": 7 })).await.0, 200, "another amount");
        assert_eq!(r.send(json!({ "from_link": true, "to": "78".repeat(32) })).await.0, 200, "another address");
        assert_eq!(r.send(json!({ "from_link": true, "pay_again": true })).await.0, 200, "the user said yes");
        assert_eq!(r.send(json!({})).await.0, 200, "a payment typed by hand is not held back");
    }

    /// CR-146: two requests at once for one invoice; the first is still waiting for its node when the second arrives.
    #[tokio::test]
    async fn of_two_payments_of_an_invoice_at_once_one_is_sent() {
        let r = rig().await;
        two_coins(&r).await;
        let seen: Bodies = Default::default();
        let taken = seen.clone();
        let slow = serve(Router::new().route(
            "/mempool/submit/beacon",
            post(move |b: Bytes| {
                let taken = taken.clone();
                async move {
                    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                    taken.lock().unwrap().push(b.to_vec());
                    Json(json!({ "status": "accepted" }))
                }
            }),
        ))
        .await;
        r.state.wallet.write().await.set_keystone_endpoints(vec![slow]);
        let pay = || r.send(json!({ "invoice_id": "ab".repeat(16) }));
        let (one, two) = tokio::join!(pay(), pay());
        let mut codes = [one.0, two.0];
        codes.sort();
        assert_eq!(codes, [200, 409], "{one:?} {two:?}");
        assert_eq!(seen.lock().unwrap().len(), 1);
    }

    /// The desktop app's timer: a payment in a block sends the proof it owes, once.
    #[tokio::test]
    async fn owed_proofs_are_delivered_without_reading_the_list() {
        let r = rig().await;
        let pk = r.state.wallet.read().await.f2f_pubkey().to_owned();
        let (code, sent) = r.send(json!({ "invoice_id": "ab".repeat(16), "f2f_pubkey_hex": hex::encode(pk) })).await;
        assert_eq!(code, 200, "{sent}");
        let taken: Arc<Mutex<Vec<[u8; 32]>>> = Default::default();
        let t = taken.clone();
        r.state.client.write().await.set_relay_send_fn(Arc::new(move |to, _| {
            t.lock().unwrap().push(to);
            Box::pin(async { Ok(()) })
        }));
        let book = r.state.sent_book();
        deliver_payment_proofs(&book).await;
        assert!(taken.lock().unwrap().is_empty(), "not in a block yet");
        let bytes = r.a.1.lock().unwrap()[0].clone();
        r.answers.lock().unwrap().insert(bytes, json!({ "status": "included", "confirmations": 1, "height": 12, "out_start": 1 }));
        deliver_payment_proofs(&book).await;
        deliver_payment_proofs(&book).await;
        assert_eq!(taken.lock().unwrap().as_slice(), [[0x77; 32]]);
    }

    /// A payer has no stored invoice, so its own record must stop a second payment of the same invoice.
    #[tokio::test]
    async fn an_invoice_is_not_paid_twice_from_the_payers_side() {
        let r = rig().await;
        let sent = r.send(json!({})).await.1;
        let (txid, bytes) = (sent["txid"].as_str().unwrap().to_string(), r.a.1.lock().unwrap()[0].clone());
        let (invoice, merchant) = ("cd".repeat(16), "77".repeat(32));
        r.state.sent.lock().unwrap().update(&r.owner, &txid, |t| {
            t.invoice_leg = Some(sent_txs::InvoiceLegRef {
                invoice_id_hex: invoice.clone(), merchant_hex: merchant.clone(), total_atoms: 250_000_000, allowed_shards: vec![0, 1],
            });
        });
        let body = |id: &str| json!({ "to": merchant, "total_atoms": 250_000_000u64, "fee_atoms": 1_000, "invoice_id": id });
        let answer = |v: Value| r.answers.lock().unwrap().insert(bytes.clone(), v);

        for status in ["pending", "included", "unknown"] {
            answer(json!({ "status": status, "confirmations": 1 }));
            let (code, refused) = r.post("/wallet/send-multi", body(&invoice)).await;
            assert_eq!((code, refused["code"].as_str()), (409, Some("invoice_already_sent")), "{status}: {refused}");
            assert_eq!((&refused["sent_atoms"], &refused["remaining_atoms"]), (&json!(100_000_000), &json!(150_000_000)));
            assert_eq!(refused["legs"][0]["txid"], json!(txid));
        }
        // Another invoice, or a leg whose coins another transaction spent, is not held back (this wallet then has
        // too few shards, which is the next check).
        assert_eq!(r.post("/wallet/send-multi", body(&"ce".repeat(16))).await.0, 400);
        answer(json!({ "status": "conflicted", "spender_txid": "00".repeat(32) }));
        let (code, next) = r.post("/wallet/send-multi", body(&invoice)).await;
        assert_eq!(code, 400, "{next}");
        assert!(next["error"].as_str().unwrap().contains("at least 2 shards"), "{next}");
    }

    /// A fee replacement is still the same payment of the invoice.
    #[tokio::test]
    async fn a_replaced_leg_still_counts_once() {
        let r = rig().await;
        let txid = r.send(json!({})).await.1["txid"].as_str().unwrap().to_string();
        let leg = sent_txs::InvoiceLegRef {
            invoice_id_hex: "cd".repeat(16), merchant_hex: "77".repeat(32), total_atoms: 250_000_000, allowed_shards: vec![0, 1],
        };
        r.state.sent.lock().unwrap().update(&r.owner, &txid, |t| t.invoice_leg = Some(leg.clone()));
        let (code, done) = r.post(&format!("/wallet/sent/{txid}/replace"), json!({ "fee_atoms": 3_000 })).await;
        assert_eq!(code, 200, "{done}");
        let (code, refused) = r
            .post("/wallet/send-multi", json!({ "to": leg.merchant_hex, "total_atoms": 250_000_000u64, "fee_atoms": 1_000, "invoice_id": leg.invoice_id_hex }))
            .await;
        assert_eq!(code, 409, "{refused}");
        assert_eq!(refused["sent_atoms"], 100_000_000);
        assert_eq!(refused["legs"][0]["txid"], done["replacement"]["txid"]);
    }

    #[tokio::test]
    async fn named_nodes_get_it_and_no_other_does() {
        let r = rig().await;
        let (code, sent) = r.send(json!({ "keystones": [r.b.0] })).await;
        assert_eq!(code, 200, "{sent}");
        assert_eq!(sent["results"][0]["ok"], true);
        assert_eq!((r.a.1.lock().unwrap().len(), r.b.1.lock().unwrap().len()), (0, 1));
        let (code, bad) = r.send(json!({ "keystones": ["ftp://x"] })).await;
        assert_eq!((code, bad["code"].as_str().unwrap()), (400, "keystone_url_invalid"));
    }

    #[tokio::test]
    async fn a_refused_send_is_not_kept_and_an_unanswered_one_is() {
        let r = rig().await;
        let seen: Bodies = Default::default();
        let refusing = node(seen, false).await;
        assert_eq!(r.send(json!({ "keystones": [refusing] })).await.0, 400);
        assert_eq!(r.get("/wallet/sent").await.1["sent"], json!([]));

        assert_eq!(r.send(json!({ "keystones": ["http://127.0.0.1:1"] })).await.0, 400);
        let (_, list) = r.get("/wallet/sent?status=0").await;
        assert_eq!(list["sent"].as_array().unwrap().len(), 1, "it may have arrived: keep it");
        let txid = list["sent"][0]["txid"].as_str().unwrap().to_string();
        let (_, detail) = r.get(&format!("/wallet/sent/{txid}?status=0")).await;
        assert!(detail["stuck"]["reasons"].as_array().unwrap().contains(&json!("no_accepting_keystone")), "{detail}");
    }

    #[tokio::test]
    async fn stuck_then_rebroadcast_then_replace() {
        let r = rig().await;
        let txid = r.send(json!({})).await.1["txid"].as_str().unwrap().to_string();
        let original = r.a.1.lock().unwrap()[0].clone();
        let (_, fresh) = r.get(&format!("/wallet/sent/{txid}")).await;
        assert_eq!(fresh["stuck"]["is_stuck"], false);

        r.age(&txid, 700);
        let (_, d) = r.get(&format!("/wallet/sent/{txid}")).await;
        assert_eq!(d["stuck"]["reasons"], json!(["pending_too_long"]), "{d}");
        assert_eq!(d["stuck"]["actions"], json!(["rebroadcast", "replace"]));
        let min = d["stuck"]["min_replacement_fee_atoms"].as_u64().unwrap();
        assert_eq!(d["stuck"]["keystones"][1], json!({ "url": r.b.0, "submitted": false, "ok": false }));

        // The same bytes again, to the second node only.
        let (code, again) = r.post(&format!("/wallet/sent/{txid}/rebroadcast"), json!({ "keystones": [r.b.0] })).await;
        assert_eq!(code, 200, "{again}");
        assert_eq!(r.a.1.lock().unwrap().len(), 1);
        assert_eq!(r.b.1.lock().unwrap().as_slice(), [original.clone()]);

        let path = format!("/wallet/sent/{txid}/replace");
        let (code, low) = r.post(&path, json!({ "fee_atoms": min - 1 })).await;
        assert_eq!((code, low["code"].as_str().unwrap()), (400, "fee_too_low"));
        let (code, big) = r.post(&path, json!({ "fee_atoms": 900_000_000u64 })).await;
        assert_eq!((code, big["code"].as_str().unwrap()), (400, "change_too_small"));
        let (code, plan) = r.post(&path, json!({ "fee_atoms": 3_000, "dry_run": true })).await;
        assert_eq!(code, 200, "{plan}");
        assert_eq!(plan["change_after_atoms"], 399_997_000u64);
        assert_eq!(plan["payees_unchanged"], true);
        assert_eq!((r.a.1.lock().unwrap().len(), r.b.1.lock().unwrap().len()), (1, 1), "a dry run sends nothing");

        let (code, done) = r.post(&path, json!({ "fee_atoms": 3_000, "keystones": [r.b.0] })).await;
        assert_eq!(code, 200, "{done}");
        let replacement = r.b.1.lock().unwrap()[1].clone();
        let (old, new) = (
            Transaction::deserialize_with_witnesses(&original).unwrap(),
            Transaction::deserialize_with_witnesses(&replacement).unwrap(),
        );
        assert_eq!(new.inputs[0].prev_height, old.inputs[0].prev_height);
        assert_eq!(new.outputs[0], old.outputs[0], "same payee, same amount");
        assert_eq!(new.outputs[1].value, old.outputs[1].value - 2_000);

        r.asked.lock().unwrap().clear();
        let (_, list) = r.get("/wallet/sent?status=1").await;
        assert_eq!(list["sent"][0]["replaces"], json!(txid));
        assert_eq!(list["sent"][1]["stage"], "replaced");
        let _ = r.get(&format!("/wallet/sent/{txid}")).await;
        assert!(r.asked.lock().unwrap().iter().all(|(_, body)| body != &original), "the replaced one is never asked about");

        let (code, twice) = r.post(&path, json!({ "fee_atoms": 5_000 })).await;
        assert_eq!((code, twice["code"].as_str().unwrap()), (409, "already_replaced"));

        // The original wins after all: the replacement reports it as the winner.
        r.answers.lock().unwrap().insert(replacement, json!({ "status": "conflicted", "spender_txid": txid }));
        let (_, list) = r.get("/wallet/sent?status=1").await;
        assert_eq!(list["sent"][0]["stage"], "conflicted");
        assert_eq!(list["sent"][1]["stage"], "included");
    }

    #[tokio::test]
    async fn nothing_is_replaced_once_it_is_in_a_block() {
        let r = rig().await;
        let txid = r.send(json!({})).await.1["txid"].as_str().unwrap().to_string();
        let original = r.a.1.lock().unwrap()[0].clone();
        r.answers.lock().unwrap().insert(original, json!({ "status": "included", "confirmations": 2 }));
        for (path, body) in [
            (format!("/wallet/sent/{txid}/replace"), json!({ "fee_atoms": 3_000 })),
            (format!("/wallet/sent/{txid}/rebroadcast"), json!({})),
        ] {
            let (code, answer) = r.post(&path, body).await;
            assert_eq!((code, answer["code"].as_str().unwrap()), (409, "already_included"), "{path}");
        }
        assert_eq!(r.a.1.lock().unwrap().len(), 1, "nothing more was sent");

        // The indexer stops answering: what it already settled stays settled.
        let original = r.a.1.lock().unwrap()[0].clone();
        r.answers.lock().unwrap().insert(original, json!({ "error": "down" }));
        r.age(&txid, 700);
        let (_, list) = r.get("/wallet/sent?status=1").await;
        assert_eq!(list["sent"][0]["stage"], "included");
    }

    #[tokio::test]
    async fn a_replacement_every_node_refuses_leaves_the_original_current() {
        let r = rig().await;
        let txid = r.send(json!({})).await.1["txid"].as_str().unwrap().to_string();
        let seen: Bodies = Default::default();
        let refusing = node(seen, false).await;
        let (code, answer) =
            r.post(&format!("/wallet/sent/{txid}/replace"), json!({ "fee_atoms": 3_000, "keystones": [refusing] })).await;
        assert_eq!((code, answer["code"].as_str().unwrap()), (502, "all_failed"));
        let (_, list) = r.get("/wallet/sent?status=1").await;
        assert_eq!(list["sent"].as_array().unwrap().len(), 1);
        assert_eq!(list["sent"][0]["replaced_by"], Value::Null);
    }
}
