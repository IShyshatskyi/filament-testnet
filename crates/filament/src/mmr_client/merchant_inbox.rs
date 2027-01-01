//! Merchant inbox — Filament-local store of verified IPP commitments (v0).
//!
//! Rows appear only after a successful `merchant_check`. Mark delivered patches
//! the row with the provider's `BroadcastNotif`. Atomic JSON next to contacts.
//! A row is keyed by `(provider_pk_hex, payment_request_id)`: request ids are chosen by
//! payers and providers, so two providers may reuse one.

use network_common::common::ipp::{BroadcastNotif, Commitment, SignedMessage};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

/// Serialises load-modify-save across the HTTP server and the desktop commands, which share
/// one process; without it a re-check racing a delivery confirm could drop the delivery.
static STORE_LOCK: Mutex<()> = Mutex::new(());

fn lock() -> std::sync::MutexGuard<'static, ()> {
    STORE_LOCK.lock().unwrap_or_else(|p| p.into_inner())
}

/// Lowercase, no `0x`: the form rows are stored and compared in.
pub fn norm_pk(pk: &str) -> String {
    pk.trim().trim_start_matches("0x").to_lowercase()
}

/// Local merchant status — only wire-backed values (no disputed / fiat_paid invent).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MerchantLocalStatus {
    Verified,
    DeliveryConfirmed,
}

/// Delivery record after a successful `delivery_confirm`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MerchantDeliveryRecord {
    pub delivered_at_unix: u64,
    pub broadcast: BroadcastNotif,
}

/// One inbox row: verified offer + commitment, optional delivery.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MerchantInboxRow {
    pub payment_request_id: String,
    pub commitment: Commitment,
    pub commitment_envelope: SignedMessage,
    pub provider_url: String,
    pub provider_pk_hex: String,
    /// `None` = beacon; `Some(n)` = shard n (0-indexed).
    pub shard_id: Option<u16>,
    pub sender_pk_hex: String,
    pub unlock_height: u32,
    pub checked_at_unix: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tip_at_check: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery: Option<MerchantDeliveryRecord>,
    pub local_status: MerchantLocalStatus,
    /// What the reserved escrow outputs held at the check; with it the payment can be looked up.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub escrow_total_atoms: Option<u64>,
    /// Block of the payment, once it was final on this wallet's nodes; not asked about again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub received_final_height: Option<u32>,
}

#[derive(Debug)]
pub enum MerchantInboxError {
    Io(std::io::Error),
    Json(serde_json::Error),
    NotFound,
    BadRequest(String),
}

impl std::fmt::Display for MerchantInboxError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::Json(e) => write!(f, "JSON error: {e}"),
            Self::NotFound => write!(f, "inbox row not found"),
            Self::BadRequest(s) => write!(f, "{s}"),
        }
    }
}

impl std::error::Error for MerchantInboxError {}

/// Atomic JSON merchant inbox (`merchant_inbox.json`).
pub struct MerchantInboxStore {
    path: PathBuf,
}

impl MerchantInboxStore {
    pub fn open(base_dir: &Path) -> Result<Self, MerchantInboxError> {
        fs::create_dir_all(base_dir).map_err(MerchantInboxError::Io)?;
        Ok(Self {
            path: base_dir.join("merchant_inbox.json"),
        })
    }

    fn load_all(&self) -> Result<Vec<MerchantInboxRow>, MerchantInboxError> {
        if !self.path.exists() {
            return Ok(Vec::new());
        }
        let data = fs::read(&self.path).map_err(MerchantInboxError::Io)?;
        serde_json::from_slice(&data).map_err(MerchantInboxError::Json)
    }

    fn save_all(&self, rows: &[MerchantInboxRow]) -> Result<(), MerchantInboxError> {
        let tmp = self.path.with_file_name(".merchant_inbox.json.tmp");
        let data = serde_json::to_vec_pretty(rows).map_err(MerchantInboxError::Json)?;
        fs::write(&tmp, &data).map_err(MerchantInboxError::Io)?;
        fs::rename(&tmp, &self.path).map_err(MerchantInboxError::Io)?;
        Ok(())
    }

    fn now_unix() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }

    /// List all rows (insertion order).
    pub fn list(&self) -> Result<Vec<MerchantInboxRow>, MerchantInboxError> {
        let _g = lock();
        self.load_all()
    }

    pub fn get(
        &self,
        provider_pk_hex: &str,
        payment_request_id: &str,
    ) -> Result<MerchantInboxRow, MerchantInboxError> {
        let _g = lock();
        let pk = norm_pk(provider_pk_hex);
        self.load_all()?
            .into_iter()
            .find(|r| r.provider_pk_hex == pk && r.payment_request_id == payment_request_id)
            .ok_or(MerchantInboxError::NotFound)
    }

    /// Upsert after a successful merchant check. Preserves an existing delivery record
    /// when the same `(provider, payment_request_id)` is re-checked.
    pub fn upsert_from_check(
        &self,
        commitment: Commitment,
        commitment_envelope: SignedMessage,
        provider_url: String,
        provider_pk_hex: String,
        shard_id: Option<u16>,
        sender_pk_hex: String,
        unlock_height: u32,
        tip_at_check: Option<u32>,
        escrow_total_atoms: Option<u64>,
    ) -> Result<MerchantInboxRow, MerchantInboxError> {
        let payment_request_id = commitment.payment_request_id.clone();
        if payment_request_id.trim().is_empty() {
            return Err(MerchantInboxError::BadRequest(
                "commitment has an empty payment_request_id".into(),
            ));
        }
        let pk = norm_pk(&provider_pk_hex);
        let _g = lock();
        let mut rows = self.load_all()?;
        let pos = rows
            .iter()
            .position(|r| r.provider_pk_hex == pk && r.payment_request_id == payment_request_id);
        let existing = pos.map(|i| rows[i].clone());
        let (delivery, local_status) = match &existing {
            Some(e) if e.local_status == MerchantLocalStatus::DeliveryConfirmed => {
                (e.delivery.clone(), MerchantLocalStatus::DeliveryConfirmed)
            }
            _ => (None, MerchantLocalStatus::Verified),
        };
        let row = MerchantInboxRow {
            payment_request_id: payment_request_id.clone(),
            commitment,
            commitment_envelope,
            provider_url,
            provider_pk_hex: pk,
            shard_id,
            sender_pk_hex: sender_pk_hex.to_lowercase(),
            unlock_height,
            checked_at_unix: Self::now_unix(),
            tip_at_check,
            delivery,
            local_status,
            escrow_total_atoms,
            received_final_height: None,
        };
        if let Some(pos) = pos {
            rows[pos] = row.clone();
        } else {
            rows.push(row.clone());
        }
        self.save_all(&rows)?;
        Ok(row)
    }

    /// The payment is in a block with the wallet's finality margin on top.
    pub fn mark_received_final(&self, provider_pk_hex: &str, payment_request_id: &str, height: u32) -> Result<(), MerchantInboxError> {
        let pk = norm_pk(provider_pk_hex);
        let _g = lock();
        let mut rows = self.load_all()?;
        let row = rows
            .iter_mut()
            .find(|r| r.provider_pk_hex == pk && r.payment_request_id == payment_request_id)
            .ok_or(MerchantInboxError::NotFound)?;
        row.received_final_height = Some(height);
        self.save_all(&rows)
    }

    /// Patch after a successful delivery confirm.
    pub fn mark_delivery_confirmed(
        &self,
        provider_pk_hex: &str,
        payment_request_id: &str,
        broadcast: BroadcastNotif,
    ) -> Result<MerchantInboxRow, MerchantInboxError> {
        let pk = norm_pk(provider_pk_hex);
        let _g = lock();
        let mut rows = self.load_all()?;
        let pos = rows
            .iter()
            .position(|r| r.provider_pk_hex == pk && r.payment_request_id == payment_request_id)
            .ok_or(MerchantInboxError::NotFound)?;
        rows[pos].delivery = Some(MerchantDeliveryRecord {
            delivered_at_unix: Self::now_unix(),
            broadcast,
        });
        rows[pos].local_status = MerchantLocalStatus::DeliveryConfirmed;
        let out = rows[pos].clone();
        self.save_all(&rows)?;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use network_common::common::ipp::{FeePayer, Outpoint, Settlement, IPP_VERSION};
    use tempfile::TempDir;

    fn sample_commitment(id: &str) -> Commitment {
        Commitment {
            version: IPP_VERSION,
            provider_id: 1,
            scheme: 0,
            merchant_id: "ab".repeat(32),
            payment_request_id: id.into(),
            chain_id: 2,
            escrow_outpoints: vec![Outpoint {
                height: 10,
                output_idx: 0,
            }],
            amount_atoms: 1_000_000,
            settlement: Settlement::Crypto,
            fiat: None,
            fee_atoms: 1000,
            fee_payer: FeePayer::Payer,
            category: "goods".into(),
            window_end_height: 100,
            window_end_unix: 1,
            settle_by_height: 200,
            agreement_hash_hex: "aa".repeat(32),
            kyc_level: "none".into(),
            compliance_profile: "none".into(),
            issued_at_unix: 1,
            expires_at_unix: u64::MAX,
        }
    }

    fn sample_envelope() -> SignedMessage {
        SignedMessage {
            msg_type: "commitment".into(),
            body: "{}".into(),
            signer_pk_hex: "cd".repeat(32),
            sig_hex: "ef".repeat(64),
        }
    }

    #[test]
    fn list_empty_on_fresh_store() {
        let dir = TempDir::new().unwrap();
        let store = MerchantInboxStore::open(dir.path()).unwrap();
        assert!(store.list().unwrap().is_empty());
    }

    #[test]
    fn upsert_and_list() {
        let dir = TempDir::new().unwrap();
        let store = MerchantInboxStore::open(dir.path()).unwrap();
        let row = store
            .upsert_from_check(
                sample_commitment("req-1"),
                sample_envelope(),
                "https://provider.example".into(),
                "ab".repeat(32),
                Some(0),
                "cd".repeat(32),
                500,
                Some(42),
                None,
            )
            .unwrap();
        assert_eq!(row.local_status, MerchantLocalStatus::Verified);
        assert_eq!(store.list().unwrap().len(), 1);
        let again = store
            .upsert_from_check(
                sample_commitment("req-1"),
                sample_envelope(),
                "https://provider.example".into(),
                "ab".repeat(32),
                Some(0),
                "cd".repeat(32),
                500,
                Some(43),
                None,
            )
            .unwrap();
        assert_eq!(again.tip_at_check, Some(43));
        assert_eq!(store.list().unwrap().len(), 1);
    }

    #[test]
    fn delivery_patches_status() {
        let dir = TempDir::new().unwrap();
        let store = MerchantInboxStore::open(dir.path()).unwrap();
        store
            .upsert_from_check(
                sample_commitment("req-d"),
                sample_envelope(),
                "http://127.0.0.1:9".into(),
                "ab".repeat(32),
                None,
                "cd".repeat(32),
                100,
                None,
                None,
            )
            .unwrap();
        let notif = BroadcastNotif {
            version: IPP_VERSION,
            payment_request_id: "req-d".into(),
            txid_hex: "11".repeat(32),
        };
        let row = store.mark_delivery_confirmed(&"ab".repeat(32), "req-d", notif).unwrap();
        assert_eq!(row.local_status, MerchantLocalStatus::DeliveryConfirmed);
        assert_eq!(
            row.delivery.as_ref().unwrap().broadcast.txid_hex,
            "11".repeat(32)
        );
        // Re-check preserves delivery.
        let again = store
            .upsert_from_check(
                sample_commitment("req-d"),
                sample_envelope(),
                "http://127.0.0.1:9".into(),
                "ab".repeat(32),
                None,
                "cd".repeat(32),
                100,
                Some(1),
                None,
            )
            .unwrap();
        assert_eq!(again.local_status, MerchantLocalStatus::DeliveryConfirmed);
        assert!(again.delivery.is_some());
    }

    #[test]
    fn delivery_without_row_is_not_found() {
        let dir = TempDir::new().unwrap();
        let store = MerchantInboxStore::open(dir.path()).unwrap();
        let notif = BroadcastNotif {
            version: IPP_VERSION,
            payment_request_id: "missing".into(),
            txid_hex: "11".repeat(32),
        };
        assert!(matches!(
            store.mark_delivery_confirmed(&"ab".repeat(32), "missing", notif),
            Err(MerchantInboxError::NotFound)
        ));
    }

    #[test]
    fn same_request_id_from_two_providers_are_two_rows() {
        let dir = TempDir::new().unwrap();
        let store = MerchantInboxStore::open(dir.path()).unwrap();
        for pk in ["ab".repeat(32), "AB".repeat(32), "12".repeat(32)] {
            store
                .upsert_from_check(
                    sample_commitment("req-x"),
                    sample_envelope(),
                    "https://provider.example".into(),
                    pk,
                    None,
                    "cd".repeat(32),
                    100,
                    None,
                    None,
                )
                .unwrap();
        }
        let rows = store.list().unwrap();
        assert_eq!(rows.len(), 2, "upper-case key is the same provider");
        let notif = BroadcastNotif {
            version: IPP_VERSION,
            payment_request_id: "req-x".into(),
            txid_hex: "22".repeat(32),
        };
        store.mark_delivery_confirmed(&"12".repeat(32), "req-x", notif).unwrap();
        assert_eq!(
            store.get(&"ab".repeat(32), "req-x").unwrap().local_status,
            MerchantLocalStatus::Verified
        );
        assert_eq!(
            store.get(&"12".repeat(32), "req-x").unwrap().local_status,
            MerchantLocalStatus::DeliveryConfirmed
        );
    }

    #[test]
    fn concurrent_recheck_never_drops_a_delivery() {
        let dir = TempDir::new().unwrap();
        let base = dir.path().to_path_buf();
        let store = MerchantInboxStore::open(&base).unwrap();
        store
            .upsert_from_check(
                sample_commitment("req-c"),
                sample_envelope(),
                "https://provider.example".into(),
                "ab".repeat(32),
                None,
                "cd".repeat(32),
                100,
                None,
                None,
            )
            .unwrap();
        let notif = BroadcastNotif {
            version: IPP_VERSION,
            payment_request_id: "req-c".into(),
            txid_hex: "33".repeat(32),
        };
        let checks: Vec<_> = (0..8)
            .map(|i| {
                let base = base.clone();
                std::thread::spawn(move || {
                    let s = MerchantInboxStore::open(&base).unwrap();
                    s.upsert_from_check(
                        sample_commitment("req-c"),
                        sample_envelope(),
                        "https://provider.example".into(),
                        "ab".repeat(32),
                        None,
                        "cd".repeat(32),
                        100,
                        Some(i),
                        None,
                    )
                    .unwrap();
                })
            })
            .collect();
        store.mark_delivery_confirmed(&"ab".repeat(32), "req-c", notif).unwrap();
        for t in checks {
            t.join().unwrap();
        }
        let row = store.get(&"ab".repeat(32), "req-c").unwrap();
        assert_eq!(row.local_status, MerchantLocalStatus::DeliveryConfirmed);
        assert!(row.delivery.is_some());
    }
}
