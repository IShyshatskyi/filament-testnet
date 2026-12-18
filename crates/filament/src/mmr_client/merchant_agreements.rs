//! Merchant–provider accept agreements — Filament-local JSON (v0).
//!
//! Supplies the provider key / endpoint the merchant accepts; not chain truth.

use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

static STORE_LOCK: Mutex<()> = Mutex::new(());

fn lock() -> std::sync::MutexGuard<'static, ()> {
    STORE_LOCK.lock().unwrap_or_else(|p| p.into_inner())
}

/// Settlement mode the merchant accepts from this provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MerchantSettlement {
    Crypto,
    Fiat,
}

/// One accept-row for Accept & settlement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerchantAgreement {
    pub id: String,
    /// Provider key the merchant accepts (64 hex). Required for merchant_check.
    pub provider_pk_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_slot_id: Option<u16>,
    #[serde(default)]
    pub label: String,
    pub accept: bool,
    pub settlement: MerchantSettlement,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terms_hash_hex: Option<String>,
    #[serde(default)]
    pub notes: String,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

/// Body for PUT upsert (id optional — matched by id or provider_pk_hex).
#[derive(Debug, Clone, Deserialize)]
pub struct MerchantAgreementUpsert {
    #[serde(default)]
    pub id: Option<String>,
    pub provider_pk_hex: String,
    #[serde(default)]
    pub provider_url: Option<String>,
    #[serde(default)]
    pub provider_slot_id: Option<u16>,
    #[serde(default)]
    pub label: String,
    #[serde(default = "default_accept")]
    pub accept: bool,
    #[serde(default)]
    pub settlement: Option<MerchantSettlement>,
    #[serde(default)]
    pub terms_hash_hex: Option<String>,
    #[serde(default)]
    pub notes: String,
}

fn default_accept() -> bool {
    true
}

#[derive(Debug)]
pub enum MerchantAgreementError {
    Io(std::io::Error),
    Json(serde_json::Error),
    NotFound,
    BadRequest(String),
}

impl std::fmt::Display for MerchantAgreementError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::Json(e) => write!(f, "JSON error: {e}"),
            Self::NotFound => write!(f, "agreement not found"),
            Self::BadRequest(s) => write!(f, "{s}"),
        }
    }
}

impl std::error::Error for MerchantAgreementError {}

/// Atomic JSON agreements (`merchant_agreements.json`).
pub struct MerchantAgreementStore {
    path: PathBuf,
}

impl MerchantAgreementStore {
    pub fn open(base_dir: &Path) -> Result<Self, MerchantAgreementError> {
        fs::create_dir_all(base_dir).map_err(MerchantAgreementError::Io)?;
        Ok(Self {
            path: base_dir.join("merchant_agreements.json"),
        })
    }

    fn load_all(&self) -> Result<Vec<MerchantAgreement>, MerchantAgreementError> {
        if !self.path.exists() {
            return Ok(Vec::new());
        }
        let data = fs::read(&self.path).map_err(MerchantAgreementError::Io)?;
        serde_json::from_slice(&data).map_err(MerchantAgreementError::Json)
    }

    fn save_all(&self, rows: &[MerchantAgreement]) -> Result<(), MerchantAgreementError> {
        let tmp = self.path.with_file_name(".merchant_agreements.json.tmp");
        let data = serde_json::to_vec_pretty(rows).map_err(MerchantAgreementError::Json)?;
        fs::write(&tmp, &data).map_err(MerchantAgreementError::Io)?;
        fs::rename(&tmp, &self.path).map_err(MerchantAgreementError::Io)?;
        Ok(())
    }

    fn now_ms() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64
    }

    fn new_id() -> String {
        let b = crate::mmr_client::invoice::new_invoice_id();
        format!(
            "{:08x}-{:04x}-{:04x}-{:04x}-{:012x}",
            u32::from_le_bytes(b[0..4].try_into().unwrap()),
            u16::from_le_bytes(b[4..6].try_into().unwrap()),
            u16::from_le_bytes(b[6..8].try_into().unwrap()),
            u16::from_le_bytes(b[8..10].try_into().unwrap()),
            {
                let mut v = 0u64;
                for &byte in &b[10..16] {
                    v = (v << 8) | (byte as u64);
                }
                v
            }
        )
    }

    fn validate_pk(hex: &str) -> Result<String, MerchantAgreementError> {
        let h = hex.trim().trim_start_matches("0x").to_lowercase();
        if h.len() != 64 || !h.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(MerchantAgreementError::BadRequest(
                "provider_pk_hex must be 64 hex characters".into(),
            ));
        }
        Ok(h)
    }

    pub fn list(&self) -> Result<Vec<MerchantAgreement>, MerchantAgreementError> {
        let _g = lock();
        self.load_all()
    }

    /// The accepted agreement for this provider key, if any (`accept: true`).
    pub fn accepted(&self, provider_pk_hex: &str) -> Result<Option<MerchantAgreement>, MerchantAgreementError> {
        let pk = provider_pk_hex.trim().trim_start_matches("0x").to_lowercase();
        let _g = lock();
        Ok(self.load_all()?.into_iter().find(|a| a.accept && a.provider_pk_hex == pk))
    }

    pub fn get(&self, id: &str) -> Result<MerchantAgreement, MerchantAgreementError> {
        let _g = lock();
        self.load_all()?
            .into_iter()
            .find(|a| a.id == id)
            .ok_or(MerchantAgreementError::NotFound)
    }

    pub fn upsert(
        &self,
        body: MerchantAgreementUpsert,
    ) -> Result<MerchantAgreement, MerchantAgreementError> {
        let pk = Self::validate_pk(&body.provider_pk_hex)?;
        if body.notes.len() > 512 {
            return Err(MerchantAgreementError::BadRequest(
                "notes exceed 512 characters".into(),
            ));
        }
        if body.label.len() > 128 {
            return Err(MerchantAgreementError::BadRequest(
                "label exceeds 128 characters".into(),
            ));
        }
        let url = body
            .provider_url
            .as_ref()
            .map(|u| u.trim().to_string())
            .filter(|u| !u.is_empty());
        let _g = lock();
        let mut rows = self.load_all()?;
        let now = Self::now_ms();
        let pos = body
            .id
            .as_ref()
            .and_then(|id| rows.iter().position(|a| a.id == *id))
            .or_else(|| rows.iter().position(|a| a.provider_pk_hex == pk));
        let row = if let Some(i) = pos {
            let mut existing = rows[i].clone();
            existing.provider_pk_hex = pk;
            existing.provider_url = url;
            existing.provider_slot_id = body.provider_slot_id;
            existing.label = body.label;
            existing.accept = body.accept;
            if let Some(s) = body.settlement {
                existing.settlement = s;
            }
            existing.terms_hash_hex = body.terms_hash_hex;
            existing.notes = body.notes;
            existing.updated_at_ms = now;
            rows[i] = existing.clone();
            existing
        } else {
            let row = MerchantAgreement {
                id: Self::new_id(),
                provider_pk_hex: pk,
                provider_url: url,
                provider_slot_id: body.provider_slot_id,
                label: body.label,
                accept: body.accept,
                settlement: body.settlement.unwrap_or(MerchantSettlement::Crypto),
                terms_hash_hex: body.terms_hash_hex,
                notes: body.notes,
                created_at_ms: now,
                updated_at_ms: now,
            };
            rows.push(row.clone());
            row
        };
        self.save_all(&rows)?;
        Ok(row)
    }

    pub fn delete(&self, id: &str) -> Result<(), MerchantAgreementError> {
        let _g = lock();
        let mut rows = self.load_all()?;
        let before = rows.len();
        rows.retain(|a| a.id != id);
        if rows.len() == before {
            return Err(MerchantAgreementError::NotFound);
        }
        self.save_all(&rows)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn empty_list_and_upsert() {
        let dir = TempDir::new().unwrap();
        let store = MerchantAgreementStore::open(dir.path()).unwrap();
        assert!(store.list().unwrap().is_empty());
        let a = store
            .upsert(MerchantAgreementUpsert {
                id: None,
                provider_pk_hex: "ab".repeat(32),
                provider_url: Some("https://p.example".into()),
                provider_slot_id: Some(7),
                label: "North".into(),
                accept: true,
                settlement: Some(MerchantSettlement::Fiat),
                terms_hash_hex: Some("cd".repeat(32)),
                notes: String::new(),
            })
            .unwrap();
        assert_eq!(a.settlement, MerchantSettlement::Fiat);
        assert_eq!(store.list().unwrap().len(), 1);
        // Same pk updates in place.
        let b = store
            .upsert(MerchantAgreementUpsert {
                id: None,
                provider_pk_hex: "ab".repeat(32),
                provider_url: None,
                provider_slot_id: None,
                label: "North2".into(),
                accept: false,
                settlement: Some(MerchantSettlement::Crypto),
                terms_hash_hex: None,
                notes: "n".into(),
            })
            .unwrap();
        assert_eq!(b.id, a.id);
        assert!(!b.accept);
        assert_eq!(store.list().unwrap().len(), 1);
        store.delete(&a.id).unwrap();
        assert!(store.list().unwrap().is_empty());
    }

    #[test]
    fn rejects_bad_pk() {
        let dir = TempDir::new().unwrap();
        let store = MerchantAgreementStore::open(dir.path()).unwrap();
        let err = store
            .upsert(MerchantAgreementUpsert {
                id: None,
                provider_pk_hex: "zz".into(),
                provider_url: None,
                provider_slot_id: None,
                label: String::new(),
                accept: true,
                settlement: None,
                terms_hash_hex: None,
                notes: String::new(),
            })
            .unwrap_err();
        assert!(matches!(err, MerchantAgreementError::BadRequest(_)));
    }
}
