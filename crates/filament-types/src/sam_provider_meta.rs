//! OQ-16 P-2: on-chain (committed) provider discovery record preimage.
//!
//! `meta_hash = BLAKE3("shisha/sam-slot-meta/v1" ‖ encode(record))` feeds the S4 leaf
//! (`sam_registry_root.rs`, P-4 option A). Absent metadata keeps
//! [`crate::transaction::EMPTY_SAM_SLOT_META_HASH`].

use crate::transaction::EMPTY_SAM_SLOT_META_HASH;

/// Domain tag hashed with the encoded record (not part of the wire body).
pub const SAM_PROVIDER_META_TAG: &[u8] = b"shisha/sam-slot-meta/v1";
pub const SAM_PROVIDER_META_VERSION: u8 = 1;
/// Hard cap on `encode` length (design §2).
pub const SAM_PROVIDER_META_MAX_LEN: usize = 512;
pub const SAM_PROVIDER_META_MAX_ENDPOINT: usize = 255;
pub const SAM_PROVIDER_META_MAX_SCHEMES: usize = 16;
pub const SAM_PROVIDER_META_MAX_LABEL: usize = 64;

/// Catalog scheme ids (BitGo / IPP multi-scheme; S0 is native escrow IPP).
pub const SAM_SCHEME_S0_NATIVE_ESCROW: u8 = 0;
pub const SAM_SCHEME_S1_FLOAT_CLEARING: u8 = 1;
pub const SAM_SCHEME_S2_POLICY_COSIGN: u8 = 2;
pub const SAM_SCHEME_S3_EXTERNAL_INSTANT: u8 = 3;

/// Provider discovery record committed under a SAM slot's `meta_hash`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SamProviderMeta {
    pub endpoint: String,
    pub terms_hash: [u8; 32],
    /// Strictly sorted unique scheme ids (at least one).
    pub schemes: Vec<u8>,
    pub label: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SamProviderMetaError {
    EmptyEndpoint,
    EndpointTooLong(usize),
    EndpointNotUtf8,
    EndpointNotAbsolute,
    BadSchemes(&'static str),
    LabelTooLong(usize),
    LabelNotUtf8,
    EncodedTooLong(usize),
    WrongVersion(u8),
    NonZeroFlags(u8),
    Truncated,
    TrailingBytes,
    HashMismatch,
}

impl std::fmt::Display for SamProviderMetaError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EmptyEndpoint => write!(f, "provider meta endpoint is empty"),
            Self::EndpointTooLong(n) => {
                write!(f, "provider meta endpoint is {n} bytes (max {SAM_PROVIDER_META_MAX_ENDPOINT})")
            }
            Self::EndpointNotUtf8 => write!(f, "provider meta endpoint is not UTF-8"),
            Self::EndpointNotAbsolute => {
                write!(f, "provider meta endpoint must be an absolute http(s) URL")
            }
            Self::BadSchemes(m) => write!(f, "provider meta schemes: {m}"),
            Self::LabelTooLong(n) => {
                write!(f, "provider meta label is {n} bytes (max {SAM_PROVIDER_META_MAX_LABEL})")
            }
            Self::LabelNotUtf8 => write!(f, "provider meta label is not UTF-8"),
            Self::EncodedTooLong(n) => {
                write!(f, "provider meta encodes to {n} bytes (max {SAM_PROVIDER_META_MAX_LEN})")
            }
            Self::WrongVersion(v) => {
                write!(f, "provider meta version {v} (expected {SAM_PROVIDER_META_VERSION})")
            }
            Self::NonZeroFlags(fl) => write!(f, "provider meta flags must be 0 in v1 (got {fl})"),
            Self::Truncated => write!(f, "provider meta record is truncated"),
            Self::TrailingBytes => write!(f, "provider meta record has trailing bytes"),
            Self::HashMismatch => write!(f, "provider meta bytes do not match the slot's meta_hash"),
        }
    }
}

impl std::error::Error for SamProviderMetaError {}

impl SamProviderMeta {
    pub fn new(
        endpoint: impl Into<String>,
        terms_hash: [u8; 32],
        schemes: Vec<u8>,
        label: impl Into<String>,
    ) -> Result<Self, SamProviderMetaError> {
        let meta = Self {
            endpoint: endpoint.into(),
            terms_hash,
            schemes,
            label: label.into(),
        };
        meta.validate()?;
        Ok(meta)
    }

    fn validate(&self) -> Result<(), SamProviderMetaError> {
        if self.endpoint.is_empty() {
            return Err(SamProviderMetaError::EmptyEndpoint);
        }
        if self.endpoint.len() > SAM_PROVIDER_META_MAX_ENDPOINT {
            return Err(SamProviderMetaError::EndpointTooLong(self.endpoint.len()));
        }
        if !(self.endpoint.starts_with("https://") || self.endpoint.starts_with("http://")) {
            return Err(SamProviderMetaError::EndpointNotAbsolute);
        }
        if self.schemes.is_empty() {
            return Err(SamProviderMetaError::BadSchemes("need at least one scheme id"));
        }
        if self.schemes.len() > SAM_PROVIDER_META_MAX_SCHEMES {
            return Err(SamProviderMetaError::BadSchemes("too many scheme ids"));
        }
        if !self.schemes.windows(2).all(|w| w[0] < w[1]) {
            return Err(SamProviderMetaError::BadSchemes("must be strictly sorted unique"));
        }
        if self.label.len() > SAM_PROVIDER_META_MAX_LABEL {
            return Err(SamProviderMetaError::LabelTooLong(self.label.len()));
        }
        Ok(())
    }

    /// Wire body (no domain tag). Length ≤ [`SAM_PROVIDER_META_MAX_LEN`].
    pub fn encode(&self) -> Result<Vec<u8>, SamProviderMetaError> {
        self.validate()?;
        let mut out = Vec::with_capacity(2 + 2 + self.endpoint.len() + 32 + 1 + self.schemes.len() + 1 + self.label.len());
        out.push(SAM_PROVIDER_META_VERSION);
        out.push(0); // flags
        out.extend_from_slice(&(self.endpoint.len() as u16).to_le_bytes());
        out.extend_from_slice(self.endpoint.as_bytes());
        out.extend_from_slice(&self.terms_hash);
        out.push(self.schemes.len() as u8);
        out.extend_from_slice(&self.schemes);
        out.push(self.label.len() as u8);
        out.extend_from_slice(self.label.as_bytes());
        if out.len() > SAM_PROVIDER_META_MAX_LEN {
            return Err(SamProviderMetaError::EncodedTooLong(out.len()));
        }
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, SamProviderMetaError> {
        if bytes.len() < 2 + 2 + 1 + 32 + 1 + 1 {
            return Err(SamProviderMetaError::Truncated);
        }
        let version = bytes[0];
        if version != SAM_PROVIDER_META_VERSION {
            return Err(SamProviderMetaError::WrongVersion(version));
        }
        let flags = bytes[1];
        if flags != 0 {
            return Err(SamProviderMetaError::NonZeroFlags(flags));
        }
        let mut i = 2;
        let ep_len = u16::from_le_bytes([bytes[i], bytes[i + 1]]) as usize;
        i += 2;
        if ep_len == 0 {
            return Err(SamProviderMetaError::EmptyEndpoint);
        }
        if ep_len > SAM_PROVIDER_META_MAX_ENDPOINT {
            return Err(SamProviderMetaError::EndpointTooLong(ep_len));
        }
        if bytes.len() < i + ep_len + 32 + 1 {
            return Err(SamProviderMetaError::Truncated);
        }
        let endpoint = std::str::from_utf8(&bytes[i..i + ep_len])
            .map_err(|_| SamProviderMetaError::EndpointNotUtf8)?
            .to_string();
        i += ep_len;
        let mut terms_hash = [0u8; 32];
        terms_hash.copy_from_slice(&bytes[i..i + 32]);
        i += 32;
        let n_schemes = bytes[i] as usize;
        i += 1;
        if n_schemes == 0 || n_schemes > SAM_PROVIDER_META_MAX_SCHEMES {
            return Err(SamProviderMetaError::BadSchemes("scheme_count out of range"));
        }
        if bytes.len() < i + n_schemes + 1 {
            return Err(SamProviderMetaError::Truncated);
        }
        let schemes = bytes[i..i + n_schemes].to_vec();
        i += n_schemes;
        let label_len = bytes[i] as usize;
        i += 1;
        if label_len > SAM_PROVIDER_META_MAX_LABEL {
            return Err(SamProviderMetaError::LabelTooLong(label_len));
        }
        if bytes.len() < i + label_len {
            return Err(SamProviderMetaError::Truncated);
        }
        let label = std::str::from_utf8(&bytes[i..i + label_len])
            .map_err(|_| SamProviderMetaError::LabelNotUtf8)?
            .to_string();
        i += label_len;
        if i != bytes.len() {
            return Err(SamProviderMetaError::TrailingBytes);
        }
        if bytes.len() > SAM_PROVIDER_META_MAX_LEN {
            return Err(SamProviderMetaError::EncodedTooLong(bytes.len()));
        }
        Self::new(endpoint, terms_hash, schemes, label)
    }

    /// Commitment that goes into the S4 leaf. Never returns the empty sentinel for a real record.
    pub fn meta_hash(&self) -> Result<[u8; 32], SamProviderMetaError> {
        Ok(meta_hash_of_encoded(&self.encode()?))
    }
}

/// Hash of an already-encoded v1 body.
pub fn meta_hash_of_encoded(encoded: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(SAM_PROVIDER_META_TAG);
    h.update(encoded);
    h.finalize().into()
}

/// `Some(meta)` when `meta_hash` is non-empty and `encoded` recomputes to it; `None` when the
/// leaf still uses the empty sentinel (no metadata published).
pub fn verify_meta_preimage(
    meta_hash: &[u8; 32],
    encoded: &[u8],
) -> Result<Option<SamProviderMeta>, SamProviderMetaError> {
    if meta_hash == &EMPTY_SAM_SLOT_META_HASH {
        return Ok(None);
    }
    if meta_hash_of_encoded(encoded) != *meta_hash {
        return Err(SamProviderMetaError::HashMismatch);
    }
    SamProviderMeta::decode(encoded).map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s0_https() -> SamProviderMeta {
        SamProviderMeta::new(
            "https://ipp.example/v1",
            [0x11; 32],
            vec![SAM_SCHEME_S0_NATIVE_ESCROW],
            "demo",
        )
        .unwrap()
    }

    #[test]
    fn round_trip_and_stable_hash() {
        let m = s0_https();
        let enc = m.encode().unwrap();
        assert!(enc.len() <= SAM_PROVIDER_META_MAX_LEN);
        assert_eq!(SamProviderMeta::decode(&enc).unwrap(), m);
        let h1 = m.meta_hash().unwrap();
        let h2 = meta_hash_of_encoded(&enc);
        assert_eq!(h1, h2);
        assert_ne!(h1, EMPTY_SAM_SLOT_META_HASH);
    }

    #[test]
    fn empty_sentinel_stays_zero_and_skips_preimage() {
        assert_eq!(EMPTY_SAM_SLOT_META_HASH, [0u8; 32]);
        assert!(verify_meta_preimage(&EMPTY_SAM_SLOT_META_HASH, &[]).unwrap().is_none());
        let m = s0_https();
        let enc = m.encode().unwrap();
        assert_eq!(
            verify_meta_preimage(&[1u8; 32], &enc).unwrap_err(),
            SamProviderMetaError::HashMismatch
        );
        let ok = verify_meta_preimage(&m.meta_hash().unwrap(), &enc).unwrap().unwrap();
        assert_eq!(ok.endpoint, m.endpoint);
    }

    #[test]
    fn refuses_unsorted_schemes_and_non_absolute_url() {
        assert!(SamProviderMeta::new("https://x", [0; 32], vec![1, 0], "").is_err());
        assert!(SamProviderMeta::new("ipp.example", [0; 32], vec![0], "").is_err());
    }

    #[test]
    fn multi_scheme_sorted() {
        let m = SamProviderMeta::new(
            "http://127.0.0.1:7700",
            [0; 32],
            vec![SAM_SCHEME_S0_NATIVE_ESCROW, SAM_SCHEME_S1_FLOAT_CLEARING],
            "",
        )
        .unwrap();
        assert!(m.encode().unwrap().len() < 80);
    }
}
