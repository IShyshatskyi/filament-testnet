//! Alerts: the texts, and the list the app reads (`GET /notifications`, Tauri `get_notifications`).
//!
//! The HTTP server and the desktop app raise the same alerts, so their wording lives here once.
//! The app translates these sentences by their exact wording (`filament_app/src/locales/`, `server.n.*`):
//! after changing one, change its text there too (`filament_app/tests/i18n.test.mjs` fails until then).

use std::collections::{HashSet, VecDeque};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::mmr_client::escrow_api::EscrowView;

/// How many alerts are kept; the oldest goes first.
const MAX_ALERTS: usize = 200;

/// One alert before it is stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Alert {
    pub severity: &'static str,
    pub category: &'static str,
    pub title: String,
    pub body: String,
    /// The screen the alert belongs to.
    pub view: &'static str,
    /// Address of the account it is about; `None` for the whole service.
    pub account: Option<String>,
}

impl Alert {
    fn new(severity: &'static str, category: &'static str, title: &str, body: String, view: &'static str) -> Self {
        Self { severity, category, title: title.into(), body, view, account: None }
    }

    /// The alert is about the account with this address.
    pub fn of(mut self, address: &str) -> Self {
        self.account = (!address.is_empty()).then(|| address.to_string());
        self
    }
}

/// The first 8 characters, for ids and addresses.
fn short(s: &str) -> &str {
    s.get(..8).unwrap_or(s)
}

// ── Texts ─────────────────────────────────────────────────────────────────────

pub fn tx_submitted(amount_atoms: u64, to: &str) -> Alert {
    Alert::new("INFO", "wallet", "Transaction submitted", format!("Sent {amount_atoms} atoms to {}…", short(to)), "wallet")
}

/// `to` is neither a contact nor an account of this wallet.
pub fn tx_to_stranger(amount_atoms: u64, to: &str) -> Alert {
    Alert::new("WARN", "wallet", "Payment to an address not in your contacts", format!("{amount_atoms} atoms to {}…", short(to)), "contacts")
}

/// `error` is the reason the caller was given.
pub fn tx_failed(amount_atoms: u64, to: &str, error: &str) -> Alert {
    Alert::new("WARN", "wallet", "Payment not sent", format!("{amount_atoms} atoms to {}…: {error}", short(to)), "wallet")
}

pub fn tx_expired(txid: &str, expiry: u32) -> Alert {
    Alert::new("WARN", "wallet", "Payment expired",
        format!("txid {}… was not seen in a block up to height {expiry}, its last one. Check the history before you send it again.", short(txid)),
        "wallet")
}

pub fn tx_signed(txid: &str, to: &str) -> Alert {
    Alert::new("INFO", "wallet", "Transaction signed", format!("Schnorr-signed tx {} → {}…", short(txid), short(to)), "wallet")
}

pub fn portal_signed(address: &str) -> Alert {
    Alert::new("INFO", "wallet", "Portal auth challenge signed", format!("addr {}…", short(address)), "wallet")
}

pub fn tx_broadcast(txid: &str) -> Alert {
    Alert::new("INFO", "wallet", "Transaction broadcast", format!("tx {}… accepted by Keystone", short(txid)), "wallet")
}

pub fn tx_confirmed(txid: &str, confirmations: u32) -> Alert {
    Alert::new("INFO", "wallet", "Transaction confirmed",
        format!("txid {}… confirmed ({confirmations} confs)", short(txid)), "wallet")
}

pub fn tx_in_block(txid: &str, confirmations: u32, depth: u32) -> Alert {
    Alert::new("INFO", "wallet", "Payment is in a block",
        format!("txid {}… is in a block ({confirmations} of {depth} confirmations)", short(txid)), "wallet")
}

pub fn tx_left_block(txid: &str) -> Alert {
    Alert::new("WARN", "wallet", "Payment no longer seen in a block",
        format!("txid {}… was in a block and is not now; it may have been reorganised out. Still watching.", short(txid)),
        "wallet")
}

pub fn proof_checked(valid: bool, shard_id: u16, height: u32, output_idx: u16, assurance: &str) -> Alert {
    let (severity, title) = if valid { ("INFO", "Proof verified") } else { ("WARN", "Proof failed") };
    Alert::new(severity, "proof", title,
        format!("shard {shard_id} height {height} output {output_idx} ({assurance})"), "proofs")
}

pub fn sam_set_meta(slot_id: u16, meta_hash_hex: &str, owner: &str) -> Alert {
    Alert::new("INFO", "sam", "SAM SetMeta submitted",
        format!("slot {slot_id} meta_hash={}… (account {}…)", short(meta_hash_hex), short(owner)), "providers")
}

pub fn sam_rent(slot_id: u16, deposit_atoms: u64, owner: &str) -> Alert {
    Alert::new("INFO", "sam", "SAM Rent submitted",
        format!("slot {slot_id} deposit={deposit_atoms} atoms (account {}…)", short(owner)), "providers")
}

/// `what` is `Reassess` or `Release`.
pub fn sam_owner_op(what: &str, slot_id: u16, owner: &str) -> Alert {
    Alert::new("INFO", "sam", &format!("SAM {what} submitted"),
        format!("slot {slot_id} (account {}…)", short(owner)), "providers")
}

pub fn escrow_stored(id: &str) -> Alert {
    Alert::new("INFO", "wallet", "Escrow policy stored",
        format!("escrow {id} — back up the policy before funding"), "providers")
}

pub fn provider_balance_opened(id: &str, policy_hash_hex: &str) -> Alert {
    Alert::new("INFO", "wallet", "Balance opened with provider",
        format!("escrow {id} — fund {policy_hash_hex} (policy hash), then tell the provider"), "providers")
}

pub fn provider_committed(txid: &str) -> Alert {
    Alert::new("INFO", "wallet", "Payment committed by provider",
        format!("tx {}… — the provider completes it when the merchant confirms delivery", short(txid)), "providers")
}

pub fn dispute_opened(payment_request_id: &str, case_ref: &str) -> Alert {
    Alert::new("INFO", "wallet", "Dispute opened",
        format!("payment {payment_request_id} — case {case_ref}; the provider holds it"), "providers")
}

pub fn escrow_half_signed(txid: &str) -> Alert {
    Alert::new("INFO", "wallet", "Escrow payment signed (payer half)",
        format!("tx {}… — waiting for the provider's signature", short(txid)), "providers")
}

pub fn escrow_recovered(txid: &str, value_atoms: u64) -> Alert {
    Alert::new("INFO", "wallet", "Escrow recovery broadcast",
        format!("tx {}… returns {value_atoms} atoms", short(txid)), "providers")
}

pub fn wallet_endpoints_disagree() -> Alert {
    Alert::new("WARN", "wallet", "Keystone endpoints disagree",
        "Configured Keystone endpoints returned different wallet data for this address — one may be stale, lagging, or censoring. Cross-check before trusting a large balance change.".into(),
        "wallet")
}

/// `label` is `beacon` or `shard N`.
pub fn chain_peers_disagree(label: &str) -> Alert {
    Alert::new("WARN", "sync", "Keystone peers disagree on chain state",
        format!("Configured Keystone light-client endpoints reported different {label} chain weight or tip height — one may be stale, lagging, or withholding a heavier chain."),
        "sync")
}

/// The alert for a held payment that is `late`, `at_risk` or `recoverable`, with the key that marks it as raised.
fn held_payments(views: &[EscrowView]) -> Vec<(String, Alert)> {
    let mut out = Vec::new();
    for v in views {
        for p in &v.payments {
            let id = &p.payment.payment_request_id;
            let settle_by = p.payment.settle_by_height;
            let (severity, title, body) = match p.state {
                "late" => ("WARN", "Held payment not in a block yet", format!(
                    "payment {id} passed its settle-by height {settle_by} — the provider should have broadcast it")),
                "at_risk" => ("CRITICAL", "Held payment at risk", format!(
                    "payment {id} is still not in a block {} blocks after settle-by {settle_by}; contact {} — from height {} you can recover the escrow",
                    v.margins.inclusion_blocks, v.record.provider_label, v.record.unlock_height)),
                "recoverable" => ("CRITICAL", "Held payment never settled", format!(
                    "payment {id} was not completed before height {}; recover the escrow outputs",
                    v.record.unlock_height)),
                _ => continue,
            };
            out.push((format!("held:{id}:{}", p.state), Alert::new(severity, "wallet", title, body, "providers")));
        }
    }
    out
}

// ── The list ──────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Notification {
    pub id: u64,
    pub ts_ms: u64,
    pub severity: String,
    pub category: String,
    pub title: String,
    pub body: String,
    pub view_hint: Option<String>,
    /// Address of the account the alert is about; absent for the whole service.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
}

/// What the app reads: newest first.
#[derive(Debug, Clone, Serialize)]
pub struct NotificationPage {
    pub items: Vec<Notification>,
    pub critical_unread: usize,
    pub last_id: u64,
}

pub struct NotifRing {
    items: VecDeque<Notification>,
    next_id: u64,
    /// Keys of alerts that are raised once, and of conditions that hold now.
    raised: HashSet<String>,
}

impl Default for NotifRing {
    fn default() -> Self {
        Self::new()
    }
}

impl NotifRing {
    pub fn new() -> Self {
        Self { items: VecDeque::new(), next_id: 1, raised: HashSet::new() }
    }

    pub fn push(&mut self, severity: &str, category: &str, title: &str, body: &str, view_hint: Option<&str>) {
        self.push_for(severity, category, title, body, view_hint, None);
    }

    fn push_for(&mut self, severity: &str, category: &str, title: &str, body: &str, view_hint: Option<&str>, account: Option<String>) {
        let id = self.next_id;
        self.next_id += 1;
        self.items.push_front(Notification {
            id,
            ts_ms: SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64,
            severity: severity.into(),
            category: category.into(),
            title: title.into(),
            body: body.into(),
            view_hint: view_hint.map(String::from),
            account,
        });
        if self.items.len() > MAX_ALERTS {
            self.items.pop_back();
        }
    }

    pub fn alert(&mut self, a: Alert) {
        self.push_for(a.severity, a.category, &a.title, &a.body, Some(a.view), a.account);
    }

    /// Raise `a` when the condition `key` begins, not again while it holds.
    pub fn alert_while(&mut self, key: &str, holds: bool, a: Alert) {
        if !holds {
            self.raised.remove(key);
        } else if self.raised.insert(key.to_string()) {
            self.alert(a);
        }
    }

    /// One alert per held payment and state change into `late`, `at_risk` or `recoverable`.
    pub fn alert_held_payments(&mut self, views: &[EscrowView]) {
        for (key, a) in held_payments(views) {
            self.alert_while(&key, true, a);
        }
    }

    pub fn since(&self, since_id: u64, n: usize, severity_filter: Option<&str>) -> Vec<Notification> {
        self.items
            .iter()
            .filter(|item| item.id > since_id)
            .filter(|item| severity_filter.map_or(true, |s| item.severity == s))
            .take(n)
            .cloned()
            .collect()
    }

    pub fn page(&self, since_id: u64, n: usize, severity_filter: Option<&str>) -> NotificationPage {
        NotificationPage {
            items: self.since(since_id, n, severity_filter),
            critical_unread: self.critical_count(),
            last_id: self.next_id.saturating_sub(1),
        }
    }

    pub fn critical_count(&self) -> usize {
        self.items.iter().filter(|n| n.severity == "CRITICAL").count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_condition_is_announced_when_it_begins_and_again_after_it_ended() {
        let mut ring = NotifRing::new();
        for holds in [true, true, true] {
            ring.alert_while("k", holds, wallet_endpoints_disagree());
        }
        assert_eq!(ring.since(0, 50, None).len(), 1);
        ring.alert_while("k", false, wallet_endpoints_disagree());
        ring.alert_while("k", true, wallet_endpoints_disagree());
        assert_eq!(ring.since(0, 50, None).len(), 2);
    }

    #[test]
    fn the_page_holds_only_what_is_newer_and_names_the_last_id() {
        let mut ring = NotifRing::new();
        ring.alert(tx_submitted(5, "ab12cd34ef"));
        ring.alert(tx_left_block("9f3c11aa22"));
        let page = ring.page(1, 50, None);
        assert_eq!(page.last_id, 2);
        assert_eq!(page.items.len(), 1);
        assert_eq!(page.items[0].title, "Payment no longer seen in a block");
        assert_eq!(page.items[0].view_hint.as_deref(), Some("wallet"));
        assert_eq!(ring.since(0, 50, None)[1].body, "Sent 5 atoms to ab12cd34…");
    }

    #[test]
    fn short_ids_do_not_panic() {
        assert_eq!(tx_broadcast("ab").body, "tx ab… accepted by Keystone");
        assert_eq!(short("ünïcödé…x"), short("ünïcödé…x"));
    }
}
