//! SAM client policy blob (POL-1): schema + Ed25519 verify.
//!
//! Product policy `Π(e)` is **not** consensus. A Filament (or compatible) release issuer
//! signs one blob per governance epoch; clients that adopt it refuse denied slots/addresses
//! for gated SAM features. Fetch, cache, and epoch gating are POL-2; ban enforcement at open
//! is POL-3.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

/// Wire `schema_version` accepted by this build.
pub const SCHEMA_VERSION: u32 = 1;

/// Max UTF-8 byte length of `issuer_id`.
pub const MAX_ISSUER_ID_LEN: usize = 64;

/// `features_gated` bit 0 — IPP / SAM discovery listing.
pub const FEATURE_DISCOVERY: u32 = 1 << 0;
/// `features_gated` bit 1 — short-address hint expansion in the send UI.
pub const FEATURE_HINT_EXPAND: u32 = 1 << 1;
/// `features_gated` bit 2 — escrow / IPP open against a slot or address.
pub const FEATURE_ESCROW_OPEN: u32 = 1 << 2;

/// A gated SAM feature bit from [`FEATURE_DISCOVERY`] / [`FEATURE_HINT_EXPAND`] /
/// [`FEATURE_ESCROW_OPEN`] (or a future bit).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SamPolicyFeature(pub u32);

impl SamPolicyFeature {
    pub const DISCOVERY: Self = Self(FEATURE_DISCOVERY);
    pub const HINT_EXPAND: Self = Self(FEATURE_HINT_EXPAND);
    pub const ESCROW_OPEN: Self = Self(FEATURE_ESCROW_OPEN);
}

/// Unsigned body of `Π(e)` — everything that enters the Ed25519 preimage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SamPolicyBody {
    pub schema_version: u32,
    pub issuer_id: String,
    pub epoch: u32,
    pub deny_slots: Vec<u16>,
    pub deny_addresses: Vec<[u8; 32]>,
    pub deny_meta_hashes: Vec<[u8; 32]>,
    pub allow_slots: Vec<u16>,
    pub features_gated: u32,
    pub issued_at_unix: u64,
}

/// A verified (or freshly signed) policy blob: body + 64-byte Ed25519 signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SamPolicy {
    pub body: SamPolicyBody,
    pub signature: [u8; 64],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SamPolicyError {
    Truncated,
    TrailingBytes,
    UnknownSchema(u32),
    EmptyIssuerId,
    IssuerIdTooLong(usize),
    IssuerIdNotUtf8,
    UnsortedOrDuplicateSlots,
    UnsortedOrDuplicateAddresses,
    UnsortedOrDuplicateMetaHashes,
    EmptyTrustedKeys,
    BadSignature,
    EmptySignature,
}

impl std::fmt::Display for SamPolicyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Truncated => write!(f, "policy blob is truncated"),
            Self::TrailingBytes => write!(f, "policy blob has trailing bytes after the signature"),
            Self::UnknownSchema(v) => write!(f, "unsupported policy schema_version {v}"),
            Self::EmptyIssuerId => write!(f, "issuer_id must be non-empty"),
            Self::IssuerIdTooLong(n) => write!(f, "issuer_id is {n} bytes (max {MAX_ISSUER_ID_LEN})"),
            Self::IssuerIdNotUtf8 => write!(f, "issuer_id is not valid UTF-8"),
            Self::UnsortedOrDuplicateSlots => write!(f, "slot set is not strictly sorted unique"),
            Self::UnsortedOrDuplicateAddresses => {
                write!(f, "address set is not strictly sorted unique")
            }
            Self::UnsortedOrDuplicateMetaHashes => {
                write!(f, "meta_hash set is not strictly sorted unique")
            }
            Self::EmptyTrustedKeys => write!(f, "no trusted issuer public keys configured"),
            Self::BadSignature => write!(f, "policy signature does not verify under any trusted key"),
            Self::EmptySignature => write!(f, "policy signature is all zeros"),
        }
    }
}

impl std::error::Error for SamPolicyError {}

fn is_strictly_sorted_unique_u16(v: &[u16]) -> bool {
    v.windows(2).all(|w| w[0] < w[1])
}

fn is_strictly_sorted_unique_32(v: &[[u8; 32]]) -> bool {
    v.windows(2).all(|w| w[0].as_slice() < w[1].as_slice())
}

impl SamPolicyBody {
    /// Validate field constraints (schema, issuer, sorted sets) without touching signatures.
    pub fn validate(&self) -> Result<(), SamPolicyError> {
        if self.schema_version != SCHEMA_VERSION {
            return Err(SamPolicyError::UnknownSchema(self.schema_version));
        }
        if self.issuer_id.is_empty() {
            return Err(SamPolicyError::EmptyIssuerId);
        }
        let id_len = self.issuer_id.len();
        if id_len > MAX_ISSUER_ID_LEN {
            return Err(SamPolicyError::IssuerIdTooLong(id_len));
        }
        if !is_strictly_sorted_unique_u16(&self.deny_slots)
            || !is_strictly_sorted_unique_u16(&self.allow_slots)
        {
            return Err(SamPolicyError::UnsortedOrDuplicateSlots);
        }
        if !is_strictly_sorted_unique_32(&self.deny_addresses) {
            return Err(SamPolicyError::UnsortedOrDuplicateAddresses);
        }
        if !is_strictly_sorted_unique_32(&self.deny_meta_hashes) {
            return Err(SamPolicyError::UnsortedOrDuplicateMetaHashes);
        }
        Ok(())
    }

    /// Canonical unsigned encoding (Ed25519 preimage).
    pub fn encode(&self) -> Result<Vec<u8>, SamPolicyError> {
        self.validate()?;
        let id = self.issuer_id.as_bytes();
        let mut buf = Vec::with_capacity(
            4 + 2
                + id.len()
                + 4
                + 2
                + self.deny_slots.len() * 2
                + 2
                + self.deny_addresses.len() * 32
                + 2
                + self.deny_meta_hashes.len() * 32
                + 2
                + self.allow_slots.len() * 2
                + 4
                + 8,
        );
        buf.extend_from_slice(&self.schema_version.to_le_bytes());
        buf.extend_from_slice(&(id.len() as u16).to_le_bytes());
        buf.extend_from_slice(id);
        buf.extend_from_slice(&self.epoch.to_le_bytes());
        write_u16_set(&mut buf, &self.deny_slots);
        write_hash_set(&mut buf, &self.deny_addresses);
        write_hash_set(&mut buf, &self.deny_meta_hashes);
        write_u16_set(&mut buf, &self.allow_slots);
        buf.extend_from_slice(&self.features_gated.to_le_bytes());
        buf.extend_from_slice(&self.issued_at_unix.to_le_bytes());
        Ok(buf)
    }

    /// Sign this body with an issuer signing key (for tests and the future POL-4 server).
    pub fn sign(&self, signing_key: &SigningKey) -> Result<SamPolicy, SamPolicyError> {
        let preimage = self.encode()?;
        let signature = signing_key.sign(&preimage).to_bytes();
        Ok(SamPolicy {
            body: self.clone(),
            signature,
        })
    }
}

impl SamPolicy {
    /// Full wire bytes: canonical body ‖ 64-byte signature.
    pub fn encode(&self) -> Result<Vec<u8>, SamPolicyError> {
        let mut buf = self.body.encode()?;
        buf.extend_from_slice(&self.signature);
        Ok(buf)
    }

    /// Parse a wire blob and verify the Ed25519 signature against one of `trusted_issuer_pks`.
    pub fn parse_and_verify(
        bytes: &[u8],
        trusted_issuer_pks: &[[u8; 32]],
    ) -> Result<Self, SamPolicyError> {
        if trusted_issuer_pks.is_empty() {
            return Err(SamPolicyError::EmptyTrustedKeys);
        }
        if bytes.len() < 64 {
            return Err(SamPolicyError::Truncated);
        }
        let (body_bytes, sig_bytes) = bytes.split_at(bytes.len() - 64);
        let signature: [u8; 64] = sig_bytes.try_into().expect("split_at leaves 64");
        if signature == [0u8; 64] {
            return Err(SamPolicyError::EmptySignature);
        }
        let (body, consumed) = parse_body(body_bytes)?;
        if consumed != body_bytes.len() {
            return Err(SamPolicyError::TrailingBytes);
        }
        body.validate()?;

        let sig = Signature::from_bytes(&signature);
        let mut ok = false;
        for pk in trusted_issuer_pks {
            let vk = match VerifyingKey::from_bytes(pk) {
                Ok(v) => v,
                Err(_) => continue,
            };
            if vk.verify(body_bytes, &sig).is_ok() {
                ok = true;
                break;
            }
        }
        if !ok {
            return Err(SamPolicyError::BadSignature);
        }
        Ok(SamPolicy { body, signature })
    }

    pub fn denies_slot(&self, slot_id: u16) -> bool {
        self.body.deny_slots.binary_search(&slot_id).is_ok()
    }

    pub fn denies_address(&self, addr: &[u8; 32]) -> bool {
        self.body
            .deny_addresses
            .binary_search_by(|a| a.as_slice().cmp(addr.as_slice()))
            .is_ok()
    }

    pub fn denies_meta(&self, meta_hash: &[u8; 32]) -> bool {
        self.body
            .deny_meta_hashes
            .binary_search_by(|a| a.as_slice().cmp(meta_hash.as_slice()))
            .is_ok()
    }

    /// True when this policy marks `feature` as requiring a fresh adopted `Π(e)`.
    pub fn gates(&self, feature: SamPolicyFeature) -> bool {
        self.body.features_gated & feature.0 != 0
    }

    /// When `allow_slots` is non-empty, only those slots pass the optional spotlight filter.
    /// An empty allow list means no allow filter (deny sets alone apply) — POL-6 may tighten this.
    pub fn allow_slots_admits(&self, slot_id: u16) -> bool {
        if self.body.allow_slots.is_empty() {
            return true;
        }
        self.body.allow_slots.binary_search(&slot_id).is_ok()
    }
}

fn write_u16_set(buf: &mut Vec<u8>, items: &[u16]) {
    buf.extend_from_slice(&(items.len() as u16).to_le_bytes());
    for x in items {
        buf.extend_from_slice(&x.to_le_bytes());
    }
}

fn write_hash_set(buf: &mut Vec<u8>, items: &[[u8; 32]]) {
    buf.extend_from_slice(&(items.len() as u16).to_le_bytes());
    for x in items {
        buf.extend_from_slice(x);
    }
}

fn take<'a>(buf: &'a [u8], n: usize) -> Result<(&'a [u8], &'a [u8]), SamPolicyError> {
    if buf.len() < n {
        return Err(SamPolicyError::Truncated);
    }
    Ok(buf.split_at(n))
}

fn read_u16(buf: &[u8]) -> Result<(u16, &[u8]), SamPolicyError> {
    let (h, rest) = take(buf, 2)?;
    Ok((u16::from_le_bytes([h[0], h[1]]), rest))
}

fn read_u32(buf: &[u8]) -> Result<(u32, &[u8]), SamPolicyError> {
    let (h, rest) = take(buf, 4)?;
    Ok((u32::from_le_bytes([h[0], h[1], h[2], h[3]]), rest))
}

fn read_u64(buf: &[u8]) -> Result<(u64, &[u8]), SamPolicyError> {
    let (h, rest) = take(buf, 8)?;
    Ok((u64::from_le_bytes(h.try_into().unwrap()), rest))
}

fn parse_body(mut buf: &[u8]) -> Result<(SamPolicyBody, usize), SamPolicyError> {
    let start_len = buf.len();
    let (schema_version, rest) = read_u32(buf)?;
    buf = rest;
    let (id_len, rest) = read_u16(buf)?;
    buf = rest;
    let id_len = id_len as usize;
    if id_len > MAX_ISSUER_ID_LEN {
        return Err(SamPolicyError::IssuerIdTooLong(id_len));
    }
    let (id_bytes, rest) = take(buf, id_len)?;
    buf = rest;
    let issuer_id = std::str::from_utf8(id_bytes)
        .map_err(|_| SamPolicyError::IssuerIdNotUtf8)?
        .to_string();
    let (epoch, rest) = read_u32(buf)?;
    buf = rest;
    let (deny_slots, rest) = read_u16_set(buf)?;
    buf = rest;
    let (deny_addresses, rest) = read_hash_set(buf)?;
    buf = rest;
    let (deny_meta_hashes, rest) = read_hash_set(buf)?;
    buf = rest;
    let (allow_slots, rest) = read_u16_set(buf)?;
    buf = rest;
    let (features_gated, rest) = read_u32(buf)?;
    buf = rest;
    let (issued_at_unix, rest) = read_u64(buf)?;
    let consumed = start_len - rest.len();
    Ok((
        SamPolicyBody {
            schema_version,
            issuer_id,
            epoch,
            deny_slots,
            deny_addresses,
            deny_meta_hashes,
            allow_slots,
            features_gated,
            issued_at_unix,
        },
        consumed,
    ))
}

fn read_u16_set(mut buf: &[u8]) -> Result<(Vec<u16>, &[u8]), SamPolicyError> {
    let (n, rest) = read_u16(buf)?;
    buf = rest;
    let mut out = Vec::with_capacity(n as usize);
    for _ in 0..n {
        let (x, rest) = read_u16(buf)?;
        buf = rest;
        out.push(x);
    }
    Ok((out, buf))
}

fn read_hash_set(mut buf: &[u8]) -> Result<(Vec<[u8; 32]>, &[u8]), SamPolicyError> {
    let (n, rest) = read_u16(buf)?;
    buf = rest;
    let mut out = Vec::with_capacity(n as usize);
    for _ in 0..n {
        let (h, rest) = take(buf, 32)?;
        buf = rest;
        out.push(h.try_into().unwrap());
    }
    Ok((out, buf))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn issuer_sk(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn issuer_pk(sk: &SigningKey) -> [u8; 32] {
        sk.verifying_key().to_bytes()
    }

    fn sample_body() -> SamPolicyBody {
        SamPolicyBody {
            schema_version: SCHEMA_VERSION,
            issuer_id: "filament".into(),
            epoch: 7,
            deny_slots: vec![42, 1204],
            deny_addresses: vec![[0x11; 32], [0x22; 32]],
            deny_meta_hashes: vec![],
            allow_slots: vec![],
            features_gated: FEATURE_DISCOVERY | FEATURE_ESCROW_OPEN,
            issued_at_unix: 1_765_000_000,
        }
    }

    #[test]
    fn honest_blob_verifies_and_answers_deny_gates() {
        let sk = issuer_sk(1);
        let pk = issuer_pk(&sk);
        let policy = sample_body().sign(&sk).unwrap();
        let bytes = policy.encode().unwrap();
        let got = SamPolicy::parse_and_verify(&bytes, &[pk]).unwrap();
        assert_eq!(got.body.epoch, 7);
        assert!(got.denies_slot(42));
        assert!(got.denies_slot(1204));
        assert!(!got.denies_slot(99));
        assert!(got.denies_address(&[0x11; 32]));
        assert!(!got.denies_address(&[0x33; 32]));
        assert!(!got.denies_meta(&[0; 32]));
        assert!(got.gates(SamPolicyFeature::DISCOVERY));
        assert!(!got.gates(SamPolicyFeature::HINT_EXPAND));
        assert!(got.gates(SamPolicyFeature::ESCROW_OPEN));
        assert!(got.allow_slots_admits(99)); // empty allow = no filter
    }

    #[test]
    fn bit_flip_in_body_fails_verify() {
        let sk = issuer_sk(2);
        let pk = issuer_pk(&sk);
        let mut bytes = sample_body().sign(&sk).unwrap().encode().unwrap();
        bytes[0] ^= 0x01; // flip schema_version LSB
        // schema may become unknown, or signature fails — either refusal is fine
        assert!(SamPolicy::parse_and_verify(&bytes, &[pk]).is_err());
    }

    #[test]
    fn wrong_trusted_key_fails() {
        let sk = issuer_sk(3);
        let other = issuer_pk(&issuer_sk(9));
        let bytes = sample_body().sign(&sk).unwrap().encode().unwrap();
        assert_eq!(
            SamPolicy::parse_and_verify(&bytes, &[other]).unwrap_err(),
            SamPolicyError::BadSignature
        );
    }

    #[test]
    fn second_trusted_key_is_enough() {
        let sk = issuer_sk(4);
        let pk = issuer_pk(&sk);
        let old = issuer_pk(&issuer_sk(8));
        let bytes = sample_body().sign(&sk).unwrap().encode().unwrap();
        assert!(SamPolicy::parse_and_verify(&bytes, &[old, pk]).is_ok());
    }

    #[test]
    fn unsorted_deny_slots_refuse_before_sign() {
        let mut body = sample_body();
        body.deny_slots = vec![9, 3];
        assert_eq!(
            body.encode().unwrap_err(),
            SamPolicyError::UnsortedOrDuplicateSlots
        );
    }

    #[test]
    fn duplicate_deny_address_refuses() {
        let mut body = sample_body();
        body.deny_addresses = vec![[0x11; 32], [0x11; 32]];
        assert_eq!(
            body.encode().unwrap_err(),
            SamPolicyError::UnsortedOrDuplicateAddresses
        );
    }

    #[test]
    fn wrong_schema_refuses() {
        let mut body = sample_body();
        body.schema_version = 99;
        assert_eq!(
            body.encode().unwrap_err(),
            SamPolicyError::UnknownSchema(99)
        );
    }

    #[test]
    fn empty_issuer_and_empty_sig_refuse() {
        let mut body = sample_body();
        body.issuer_id.clear();
        assert_eq!(body.encode().unwrap_err(), SamPolicyError::EmptyIssuerId);

        let sk = issuer_sk(5);
        let pk = issuer_pk(&sk);
        let mut bytes = sample_body().sign(&sk).unwrap().encode().unwrap();
        let n = bytes.len();
        bytes[n - 64..].fill(0);
        assert_eq!(
            SamPolicy::parse_and_verify(&bytes, &[pk]).unwrap_err(),
            SamPolicyError::EmptySignature
        );
    }

    #[test]
    fn empty_trusted_list_refuses() {
        let sk = issuer_sk(6);
        let bytes = sample_body().sign(&sk).unwrap().encode().unwrap();
        assert_eq!(
            SamPolicy::parse_and_verify(&bytes, &[]).unwrap_err(),
            SamPolicyError::EmptyTrustedKeys
        );
    }

    #[test]
    fn allow_slots_filter_when_non_empty() {
        let sk = issuer_sk(7);
        let pk = issuer_pk(&sk);
        let mut body = sample_body();
        body.allow_slots = vec![10, 20];
        let got = SamPolicy::parse_and_verify(&body.sign(&sk).unwrap().encode().unwrap(), &[pk])
            .unwrap();
        assert!(got.allow_slots_admits(10));
        assert!(!got.allow_slots_admits(11));
    }

    #[test]
    fn truncated_blob_refuses() {
        let sk = issuer_sk(1);
        let pk = issuer_pk(&sk);
        let bytes = sample_body().sign(&sk).unwrap().encode().unwrap();
        assert_eq!(
            SamPolicy::parse_and_verify(&bytes[..10], &[pk]).unwrap_err(),
            SamPolicyError::Truncated
        );
    }
}
