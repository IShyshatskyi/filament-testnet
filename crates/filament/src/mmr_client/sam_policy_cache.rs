//! SAM client policy fetch, on-device cache, and epoch gate (POL-2).
//!
//! Builds on [`super::sam_policy`] (POL-1 verify). Ban enforcement at open is POL-3;
//! status / refresh UX is POL-5; curated packs + SaaS entitlement are POL-6.
//!
//! **Defaults locked for POL-2 / POL-5 / POL-6 (Dec 11, 2026):**
//! - Grace: an adopted `Π(e)` or `Π(e-1)` satisfies trusted beacon epoch `e`.
//! - Local gate set when the channel is on: discovery + hint-expand + escrow open
//!   ([`DEFAULT_GATED_FEATURES`]).
//! - Channel off (no trusted issuer keys): gate is [`PolicyGate::Inactive`] —
//!   features stay available; no bans apply until keys are configured.
//! - Free pack: `GET {base}/epoch/{e}`. Curated pack: `GET {base}/pack/{pack}/epoch/{e}`
//!   with optional `Authorization: Bearer <entitlement>` (lapse ⇒ 401/403, same UX as stale).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use network_common::common::proofs::SamSlotsListResponse;

use super::sam_policy::{
    SamPolicy, SamPolicyError, SamPolicyFeature, FEATURE_DISCOVERY, FEATURE_ESCROW_OPEN,
    FEATURE_HINT_EXPAND,
};

/// How many prior epochs of adopted policy to keep on disk (current + grace + slack).
pub const MAX_CACHED_POLICIES: usize = 8;

/// Accept `Π(trusted)` or `Π(trusted - GRACE)` (owner open question §9.1 — POL-2 picks grace=1).
pub const POLICY_EPOCH_GRACE: u32 = 1;

/// Features that require a fresh adopted policy when the channel is configured.
pub const DEFAULT_GATED_FEATURES: u32 =
    FEATURE_DISCOVERY | FEATURE_HINT_EXPAND | FEATURE_ESCROW_OPEN;

/// How often the sync loop asks again for a policy it already holds, to pick up a reissue.
pub const REISSUE_CHECK_EVERY: std::time::Duration = std::time::Duration::from_secs(600);

/// One mirror request. The policy store is locked meanwhile, so a silent mirror must not hold it.
const FETCH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

const STORE_FILE: &str = "sam_policies.json";

/// Free / default pack id — fetches `{base}/epoch/{e}` (no entitlement required).
pub const FREE_POLICY_PACK: &str = "free";

/// Issuer / fetch settings (from `FilamentNodeConfig` or tests).
#[derive(Debug, Clone, Default)]
pub struct SamPolicyChannel {
    /// HTTPS (or loopback http) policy mirrors. Empty ⇒ no fetch attempts.
    pub urls: Vec<String>,
    /// Ed25519 verifying keys (32 B). Empty ⇒ channel inactive.
    pub trusted_issuer_pks: Vec<[u8; 32]>,
    /// Pack id. Empty / [`FREE_POLICY_PACK`] / `"default"` ⇒ free URL layout.
    pub pack: String,
    /// Optional SaaS entitlement (Bearer token). Never put this in status JSON.
    pub entitlement: Option<String>,
}

impl SamPolicyChannel {
    pub fn is_active(&self) -> bool {
        !self.trusted_issuer_pks.is_empty()
    }

    /// Normalised pack id used in URLs and status (`free` when unset / default).
    pub fn pack_id(&self) -> &str {
        let p = self.pack.trim();
        if p.is_empty() || p.eq_ignore_ascii_case("default") || p.eq_ignore_ascii_case(FREE_POLICY_PACK)
        {
            FREE_POLICY_PACK
        } else {
            p
        }
    }

    pub fn is_free_pack(&self) -> bool {
        self.pack_id() == FREE_POLICY_PACK
    }

    pub fn entitlement_configured(&self) -> bool {
        self.entitlement
            .as_ref()
            .is_some_and(|t| !t.trim().is_empty())
    }

    pub fn from_hex_keys(urls: Vec<String>, keys_hex: &[String]) -> Result<Self, String> {
        Self::from_config(urls, keys_hex, String::new(), None)
    }

    pub fn from_config(
        urls: Vec<String>,
        keys_hex: &[String],
        pack: String,
        entitlement: Option<String>,
    ) -> Result<Self, String> {
        let mut trusted_issuer_pks = Vec::with_capacity(keys_hex.len());
        for (i, h) in keys_hex.iter().enumerate() {
            let raw = hex::decode(h.trim().trim_start_matches("0x"))
                .map_err(|e| format!("sam_policy_issuer_pks[{i}]: {e}"))?;
            let pk: [u8; 32] = raw
                .try_into()
                .map_err(|_| format!("sam_policy_issuer_pks[{i}] must be 32 bytes"))?;
            trusted_issuer_pks.push(pk);
        }
        let entitlement = entitlement.and_then(|t| {
            let t = t.trim().to_string();
            if t.is_empty() {
                None
            } else {
                Some(t)
            }
        });
        Ok(Self {
            urls,
            trusted_issuer_pks,
            pack,
            entitlement,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DiskEntry {
    epoch: u32,
    blob_hex: String,
    adopted_at_unix: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct DiskStore {
    /// The pack the entries came from (the signed blob does not name it). Absent in files written before
    /// Dec 27, 2026: those entries are fetched again.
    #[serde(default)]
    pack: String,
    entries: Vec<DiskEntry>,
}

/// On-device adopted policies, re-verified on load against the configured issuer keys.
#[derive(Debug, Clone)]
pub struct SamPolicyStore {
    path: PathBuf,
    /// The pack `by_epoch` holds; policies of another pack are never used for this one.
    pack: String,
    /// epoch → verified policy
    by_epoch: BTreeMap<u32, SamPolicy>,
    /// Epoch and time of the last request, for [`Self::refresh_due`].
    asked: Option<(u32, std::time::Instant)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SamPolicyCacheError {
    Io(String),
    Json(String),
    Verify(SamPolicyError),
    Fetch(String),
    BadUrl(String),
    /// Issuer refused the entitlement (HTTP 401/403) — treat like a missed epoch update.
    Entitlement(String),
}

impl std::fmt::Display for SamPolicyCacheError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(s)
            | Self::Json(s)
            | Self::Fetch(s)
            | Self::BadUrl(s)
            | Self::Entitlement(s) => f.write_str(s),
            Self::Verify(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for SamPolicyCacheError {}

impl From<SamPolicyError> for SamPolicyCacheError {
    fn from(e: SamPolicyError) -> Self {
        Self::Verify(e)
    }
}

/// Outcome of the epoch gate for one SAM feature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyGate {
    /// No trusted issuer keys — product is not running a policy channel.
    Inactive,
    /// Channel on, but this feature is not in [`DEFAULT_GATED_FEATURES`].
    Ungated,
    /// Have `Π(e)` or `Π(e-1)` for the trusted beacon epoch.
    Ready {
        policy_epoch: u32,
        trusted_epoch: u32,
    },
    /// Channel on, feature gated, no suitable adopted policy.
    Stale {
        trusted_epoch: u32,
        have_epochs: Vec<u32>,
    },
}

impl PolicyGate {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Inactive => "inactive",
            Self::Ungated => "ungated",
            Self::Ready { .. } => "ready",
            Self::Stale { .. } => "stale",
        }
    }

    /// JSON shape for `GET /sam/policy` (and Tauri `sam_policy_status`).
    pub fn to_status_json(&self) -> Value {
        match self {
            Self::Inactive => json!({ "state": "inactive" }),
            Self::Ungated => json!({ "state": "ungated" }),
            Self::Ready {
                policy_epoch,
                trusted_epoch,
            } => json!({
                "state": "ready",
                "policy_epoch": policy_epoch,
                "trusted_epoch": trusted_epoch,
            }),
            Self::Stale {
                trusted_epoch,
                have_epochs,
            } => json!({
                "state": "stale",
                "trusted_epoch": trusted_epoch,
                "have_epochs": have_epochs,
                "message": format!(
                    "SAM policy required for epoch {trusted_epoch} (grace Π(e-1)); have {have_epochs:?} — fetch the issuer update"
                ),
            }),
        }
    }
}

/// Snapshot for the Providers status banner / refresh button (POL-5 / POL-6).
pub fn policy_status_json(
    store: &SamPolicyStore,
    channel: &SamPolicyChannel,
    trusted_epoch: u32,
) -> Value {
    let discovery = store.evaluate_gate(channel, trusted_epoch, SamPolicyFeature::DISCOVERY);
    let escrow_open = store.evaluate_gate(channel, trusted_epoch, SamPolicyFeature::ESCROW_OPEN);
    let hint_expand = store.evaluate_gate(channel, trusted_epoch, SamPolicyFeature::HINT_EXPAND);
    let issuer_ids: Vec<String> = store
        .epochs()
        .into_iter()
        .filter_map(|e| store.get(e).map(|p| p.body.issuer_id.clone()))
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    let adopted = store.policy_for_trusted_epoch(trusted_epoch);
    let allow_slots: Vec<u16> = adopted
        .map(|p| p.body.allow_slots.clone())
        .unwrap_or_default();
    let curated = !allow_slots.is_empty();
    let pack = channel.pack_id().to_string();
    let entitlement_configured = channel.entitlement_configured();
    let tier = if entitlement_configured || (!channel.is_free_pack() && curated) {
        "subscribed"
    } else if channel.is_free_pack() {
        "free"
    } else {
        "pack"
    };
    json!({
        "channel_active": channel.is_active(),
        "urls_configured": !channel.urls.is_empty(),
        "issuer_key_count": channel.trusted_issuer_pks.len(),
        "trusted_epoch": trusted_epoch,
        "have_epochs": store.epochs(),
        "issuer_ids": issuer_ids,
        "grace": POLICY_EPOCH_GRACE,
        "pack": pack,
        "entitlement_configured": entitlement_configured,
        "tier": tier,
        "allow_slots": allow_slots,
        "curated_allow": curated,
        "gate": {
            "discovery": discovery.to_status_json(),
            "escrow_open": escrow_open.to_status_json(),
            "hint_expand": hint_expand.to_status_json(),
        },
        // Convenience: escrow_open drives the open-balance UX.
        "state": escrow_open.as_str(),
        "escrow_open": escrow_open.to_status_json(),
    })
}

impl SamPolicyStore {
    pub fn open(base_dir: &Path) -> Result<Self, SamPolicyCacheError> {
        fs::create_dir_all(base_dir).map_err(|e| SamPolicyCacheError::Io(e.to_string()))?;
        let path = base_dir.join(STORE_FILE);
        Ok(Self {
            path,
            pack: FREE_POLICY_PACK.to_string(),
            by_epoch: BTreeMap::new(),
            asked: None,
        })
    }

    /// Load from disk and drop any blob that fails verify under `channel` keys.
    /// When the channel is inactive, the store stays empty (disk is not trusted alone).
    /// Entries of another pack are dropped too.
    pub fn reload(&mut self, channel: &SamPolicyChannel) -> Result<(), SamPolicyCacheError> {
        self.by_epoch.clear();
        self.asked = None;
        self.pack = channel.pack_id().to_string();
        if !channel.is_active() || !self.path.exists() {
            return Ok(());
        }
        let data = fs::read(&self.path).map_err(|e| SamPolicyCacheError::Io(e.to_string()))?;
        let disk: DiskStore =
            serde_json::from_slice(&data).map_err(|e| SamPolicyCacheError::Json(e.to_string()))?;
        if disk.pack != self.pack {
            return Ok(());
        }
        for ent in disk.entries {
            let bytes = match hex::decode(ent.blob_hex.trim()) {
                Ok(b) => b,
                Err(_) => continue,
            };
            match SamPolicy::parse_and_verify(&bytes, &channel.trusted_issuer_pks) {
                Ok(p) if p.body.epoch == ent.epoch => {
                    self.by_epoch.insert(p.body.epoch, p);
                }
                _ => continue,
            }
        }
        Ok(())
    }

    pub fn epochs(&self) -> Vec<u32> {
        self.by_epoch.keys().copied().collect()
    }

    pub fn get(&self, epoch: u32) -> Option<&SamPolicy> {
        self.by_epoch.get(&epoch)
    }

    /// Prefer exact `trusted_epoch`, else `trusted_epoch - GRACE` when grace > 0.
    pub fn policy_for_trusted_epoch(&self, trusted_epoch: u32) -> Option<&SamPolicy> {
        if let Some(p) = self.by_epoch.get(&trusted_epoch) {
            return Some(p);
        }
        if POLICY_EPOCH_GRACE > 0 && trusted_epoch >= POLICY_EPOCH_GRACE {
            let older = trusted_epoch - POLICY_EPOCH_GRACE;
            return self.by_epoch.get(&older);
        }
        None
    }

    /// Whether the sync loop should ask the mirrors now: the policy is missing, or it was last asked for
    /// [`REISSUE_CHECK_EVERY`] ago.
    pub fn refresh_due(&self, channel: &SamPolicyChannel, trusted_epoch: u32) -> bool {
        self.pack != channel.pack_id()
            || self.get(trusted_epoch).is_none()
            || !self.asked.is_some_and(|(e, at)| e == trusted_epoch && at.elapsed() < REISSUE_CHECK_EVERY)
    }

    /// Persist a verified policy and prune to [`MAX_CACHED_POLICIES`] newest epochs.
    pub fn adopt(&mut self, policy: SamPolicy) -> Result<(), SamPolicyCacheError> {
        let epoch = policy.body.epoch;
        self.by_epoch.insert(epoch, policy);
        while self.by_epoch.len() > MAX_CACHED_POLICIES {
            if let Some(oldest) = self.by_epoch.keys().next().copied() {
                self.by_epoch.remove(&oldest);
            } else {
                break;
            }
        }
        self.save()
    }

    fn save(&self) -> Result<(), SamPolicyCacheError> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let mut entries = Vec::with_capacity(self.by_epoch.len());
        for (epoch, p) in &self.by_epoch {
            let blob = p.encode().map_err(SamPolicyCacheError::from)?;
            entries.push(DiskEntry {
                epoch: *epoch,
                blob_hex: hex::encode(blob),
                adopted_at_unix: now,
            });
        }
        let disk = DiskStore { pack: self.pack.clone(), entries };
        let tmp = self.path.with_file_name(".sam_policies.json.tmp");
        let data = serde_json::to_vec_pretty(&disk).map_err(|e| SamPolicyCacheError::Json(e.to_string()))?;
        fs::write(&tmp, &data).map_err(|e| SamPolicyCacheError::Io(e.to_string()))?;
        fs::rename(&tmp, &self.path).map_err(|e| SamPolicyCacheError::Io(e.to_string()))?;
        Ok(())
    }

    /// Epoch gate for one feature (see [`PolicyGate`]).
    pub fn evaluate_gate(
        &self,
        channel: &SamPolicyChannel,
        trusted_epoch: u32,
        feature: SamPolicyFeature,
    ) -> PolicyGate {
        if !channel.is_active() {
            return PolicyGate::Inactive;
        }
        if DEFAULT_GATED_FEATURES & feature.0 == 0 {
            return PolicyGate::Ungated;
        }
        if trusted_epoch == 0 {
            return PolicyGate::Stale {
                trusted_epoch: 0,
                have_epochs: self.epochs(),
            };
        }
        match self.policy_for_trusted_epoch(trusted_epoch) {
            Some(p) => PolicyGate::Ready {
                policy_epoch: p.body.epoch,
                trusted_epoch,
            },
            None => PolicyGate::Stale {
                trusted_epoch,
                have_epochs: self.epochs(),
            },
        }
    }

    /// Ready policy for a gated feature, or an error string suitable for API surfaces.
    pub fn require_for_feature(
        &self,
        channel: &SamPolicyChannel,
        trusted_epoch: u32,
        feature: SamPolicyFeature,
    ) -> Result<Option<&SamPolicy>, String> {
        match self.evaluate_gate(channel, trusted_epoch, feature) {
            PolicyGate::Inactive | PolicyGate::Ungated => Ok(None),
            PolicyGate::Ready { policy_epoch, .. } => Ok(self.get(policy_epoch)),
            PolicyGate::Stale {
                trusted_epoch,
                have_epochs,
            } => Err(format!(
                "SAM policy required for epoch {trusted_epoch} (grace Π(e-1)); have {have_epochs:?} — fetch the issuer update"
            )),
        }
    }
}

/// Borrowed handles for POL-3 admit checks at escrow / IPP open (and discovery filters).
#[derive(Debug, Clone, Copy)]
pub struct PolicyAdmitCtx<'a> {
    pub store: &'a SamPolicyStore,
    /// `Err` holds what is wrong with the policy settings: gated features then stay closed.
    pub channel: Result<&'a SamPolicyChannel, &'a str>,
    pub trusted_epoch: u32,
}

/// Why a provider was refused under the adopted client policy (POL-3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyAdmitError {
    StalePolicy(String),
    /// The policy settings cannot be read (e.g. a mistyped issuer key).
    Misconfigured(String),
    DeniedSlot(u16),
    DeniedAddress,
    DeniedMeta,
    AllowListMiss(u16),
}

impl std::fmt::Display for PolicyAdmitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::StalePolicy(s) => f.write_str(s),
            Self::Misconfigured(s) => write!(
                f,
                "the SAM policy settings are invalid ({s}) — correct them in Settings or bypass (advanced)"
            ),
            Self::DeniedSlot(id) => write!(
                f,
                "SAM slot {id} is denied by the adopted client policy — pick another provider or bypass (advanced)"
            ),
            Self::DeniedAddress => write!(
                f,
                "this provider address is denied by the adopted client policy — pick another provider or bypass (advanced)"
            ),
            Self::DeniedMeta => write!(
                f,
                "this provider's metadata commitment is denied by the adopted client policy"
            ),
            Self::AllowListMiss(id) => write!(
                f,
                "SAM slot {id} is outside the policy allow list — pick a spotlighted slot or bypass (advanced)"
            ),
        }
    }
}

impl std::error::Error for PolicyAdmitError {}

/// Check slot / address / meta against an adopted `Π(e)` for a gated feature (POL-3).
///
/// - Policy settings that cannot be read → refuse: the user asked for a policy, so a typo in the
///   issuer key must not switch it off.
/// - Channel **inactive** or feature **ungated** → admit.
/// - `bypass_sam_policy` → admit (advanced escape; caller must label UX as bypassing the issuer).
/// - Otherwise require a ready policy, then apply deny sets and optional allow-slot filter.
///
/// **Receiving** payments is not gated here (POL-3 decision): bans apply to discovery and to
/// opening / expanding toward a provider, not to accepting inbound funds.
pub fn admit_provider(
    ctx: Option<&PolicyAdmitCtx<'_>>,
    feature: SamPolicyFeature,
    slot_id: Option<u16>,
    address: &[u8; 32],
    meta_hash: Option<&[u8; 32]>,
    bypass_sam_policy: bool,
) -> Result<(), PolicyAdmitError> {
    if bypass_sam_policy {
        return Ok(());
    }
    let Some(ctx) = ctx else {
        return Ok(());
    };
    let channel = ctx.channel.map_err(|e| PolicyAdmitError::Misconfigured(e.to_string()))?;
    let policy = match ctx
        .store
        .require_for_feature(channel, ctx.trusted_epoch, feature)
    {
        Ok(None) => return Ok(()),
        Ok(Some(p)) => p,
        Err(msg) => return Err(PolicyAdmitError::StalePolicy(msg)),
    };
    // Issuer may leave a feature ungated in this epoch's blob even when the local default
    // gate set includes it — still admit (product blob is authoritative once adopted).
    if !policy.gates(feature) {
        return Ok(());
    }
    if let Some(slot) = slot_id {
        if policy.denies_slot(slot) {
            return Err(PolicyAdmitError::DeniedSlot(slot));
        }
        if !policy.allow_slots_admits(slot) {
            return Err(PolicyAdmitError::AllowListMiss(slot));
        }
    }
    if policy.denies_address(address) {
        return Err(PolicyAdmitError::DeniedAddress);
    }
    if let Some(m) = meta_hash {
        if *m != [0u8; 32] && policy.denies_meta(m) {
            return Err(PolicyAdmitError::DeniedMeta);
        }
    }
    Ok(())
}

/// `GET /sam/policy` body when the policy settings cannot be read.
pub fn policy_misconfigured_json(error: &str) -> serde_json::Value {
    serde_json::json!({
        "channel_active": false,
        "urls_configured": false,
        "issuer_key_count": 0,
        "trusted_epoch": 0,
        "have_epochs": [],
        "issuer_ids": [],
        "state": "misconfigured",
        "error": error,
    })
}

/// `GET /sam/slots` for the wallet: the list as proved, with `policy_refusal` (the reason) on every slot
/// that the client policy keeps out of provider discovery.
pub fn slots_with_policy(list: &SamSlotsListResponse, ctx: &PolicyAdmitCtx<'_>) -> Value {
    let mut out = json!(list);
    if let Some(slots) = out["slots"].as_array_mut() {
        for (entry, slot) in slots.iter_mut().zip(&list.slots) {
            let mut address = [0u8; 32];
            let _ = hex::decode_to_slice(&slot.address_hex, &mut address);
            let admitted = admit_provider(Some(ctx), SamPolicyFeature::DISCOVERY, Some(slot.slot_id), &address, None, false);
            if let Err(e) = admitted {
                entry["policy_refusal"] = json!(e.to_string());
            }
        }
    }
    out
}

/// Whether the client policy lets a payment to `to_hex` carry short-address slot `slot_id`. The error is for the
/// user; the same payment without the short address is not the policy's business.
pub fn admit_hint(ctx: &PolicyAdmitCtx<'_>, slot_id: u16, to_hex: &str) -> Result<(), String> {
    let mut address = [0u8; 32];
    hex::decode_to_slice(to_hex.trim(), &mut address).map_err(|_| "invalid recipient hex".to_string())?;
    match admit_provider(Some(ctx), SamPolicyFeature::HINT_EXPAND, Some(slot_id), &address, None, false) {
        Ok(()) => Ok(()),
        Err(PolicyAdmitError::StalePolicy(_) | PolicyAdmitError::Misconfigured(_)) => Err(format!(
            "short address {slot_id} cannot be checked: the client policy is missing, outdated or invalid. Send without the short address, or refresh the policy"
        )),
        Err(_) => Err(format!(
            "short address {slot_id} is blocked by the client policy. Send without the short address"
        )),
    }
}

/// `https://` or loopback `http://` only (same rule as IPP provider URLs).
pub fn check_policy_url(url: &str) -> Result<(), SamPolicyCacheError> {
    let u = url.trim();
    let local = ["http://127.0.0.1", "http://localhost", "http://[::1]"];
    let ok = u.starts_with("https://")
        || local.iter().any(|p| {
            u.strip_prefix(p)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with(':') || rest.starts_with('/'))
        });
    if ok {
        Ok(())
    } else {
        Err(SamPolicyCacheError::BadUrl(
            "sam policy URL must be https:// (http:// only for 127.0.0.1, localhost or [::1])".into(),
        ))
    }
}

fn policy_url_for_epoch(base: &str, pack: &str, epoch: u32) -> String {
    let base = base.trim_end_matches('/');
    if pack == FREE_POLICY_PACK {
        format!("{base}/epoch/{epoch}")
    } else {
        format!("{base}/pack/{pack}/epoch/{epoch}")
    }
}

/// Decode a fetch body: raw wire bytes, or JSON `{"blob_hex":…}` / `{"policy_hex":…}`.
pub fn decode_fetched_body(bytes: &[u8]) -> Result<Vec<u8>, SamPolicyCacheError> {
    if bytes.first() == Some(&b'{') {
        let v: serde_json::Value = serde_json::from_slice(bytes)
            .map_err(|e| SamPolicyCacheError::Fetch(format!("policy JSON: {e}")))?;
        let hex_s = v
            .get("blob_hex")
            .or_else(|| v.get("policy_hex"))
            .and_then(|x| x.as_str())
            .ok_or_else(|| {
                SamPolicyCacheError::Fetch("policy JSON needs blob_hex or policy_hex".into())
            })?;
        return hex::decode(hex_s.trim().trim_start_matches("0x"))
            .map_err(|e| SamPolicyCacheError::Fetch(format!("policy hex: {e}")));
    }
    Ok(bytes.to_vec())
}

/// POL-7: GET `{base}/archive` or `{base}/archive/head` from the first mirror that answers.
/// Archive is public accountability — no entitlement header, no signature verify of the JSON
/// list itself (operators can run `sam-policy-server archive-verify` for the hash chain).
pub async fn fetch_archive_json(
    http: &reqwest::Client,
    channel: &SamPolicyChannel,
    path_and_query: &str,
) -> Result<Value, SamPolicyCacheError> {
    if channel.urls.is_empty() {
        return Err(SamPolicyCacheError::Fetch("no sam_policy_urls configured".into()));
    }
    let path = path_and_query.trim().trim_start_matches('/');
    if path.is_empty() || !path.starts_with("archive") {
        return Err(SamPolicyCacheError::Fetch(
            "archive path must start with archive".into(),
        ));
    }
    let mut last = String::from("no policy mirror answered");
    for base in &channel.urls {
        if let Err(e) = check_policy_url(base) {
            last = e.to_string();
            continue;
        }
        let url = format!("{}/{}", base.trim_end_matches('/'), path);
        match http.get(&url).send().await {
            Ok(resp) if resp.status().is_success() => match resp.json::<Value>().await {
                Ok(v) => {
                    return Ok(json!({
                        "mirror": base.trim_end_matches('/'),
                        "path": format!("/{path}"),
                        "body": v,
                    }));
                }
                Err(e) => last = format!("{url}: {e}"),
            },
            Ok(resp) => last = format!("{url}: HTTP {}", resp.status()),
            Err(e) => last = format!("{url}: {e}"),
        }
    }
    Err(SamPolicyCacheError::Fetch(last))
}

/// Fetch `Π(epoch)` from the first mirror that answers, verify, return (not yet adopted).
pub async fn fetch_policy(
    http: &reqwest::Client,
    channel: &SamPolicyChannel,
    epoch: u32,
) -> Result<SamPolicy, SamPolicyCacheError> {
    if !channel.is_active() {
        return Err(SamPolicyCacheError::Fetch(
            "no trusted issuer keys — policy channel inactive".into(),
        ));
    }
    if channel.urls.is_empty() {
        return Err(SamPolicyCacheError::Fetch("no sam_policy_urls configured".into()));
    }
    if epoch == 0 {
        return Err(SamPolicyCacheError::Fetch("epoch 0 has no policy blob".into()));
    }
    let pack = channel.pack_id().to_string();
    let mut last = String::from("no policy mirror answered");
    let mut entitlement_denied = None;
    for base in &channel.urls {
        if let Err(e) = check_policy_url(base) {
            last = e.to_string();
            continue;
        }
        let url = policy_url_for_epoch(base, &pack, epoch);
        let mut req = http.get(&url).timeout(FETCH_TIMEOUT);
        if let Some(tok) = channel.entitlement.as_ref() {
            req = req.header(reqwest::header::AUTHORIZATION, format!("Bearer {tok}"));
        }
        match req.send().await {
            Ok(resp) if resp.status().is_success() => match resp.bytes().await {
                Ok(body) => match decode_fetched_body(&body)
                    .and_then(|b| {
                        SamPolicy::parse_and_verify(&b, &channel.trusted_issuer_pks)
                            .map_err(SamPolicyCacheError::from)
                    }) {
                    Ok(p) if p.body.epoch == epoch => return Ok(p),
                    Ok(p) => {
                        last = format!(
                            "{url}: blob epoch {} != requested {epoch}",
                            p.body.epoch
                        );
                    }
                    Err(e) => last = format!("{url}: {e}"),
                },
                Err(e) => last = format!("{url}: {e}"),
            },
            Ok(resp) if matches!(resp.status().as_u16(), 401 | 403) => {
                let msg = format!(
                    "{url}: HTTP {} — subscription / entitlement required or lapsed for pack `{pack}`",
                    resp.status()
                );
                entitlement_denied = Some(msg.clone());
                last = msg;
            }
            Ok(resp) => last = format!("{url}: HTTP {}", resp.status()),
            Err(e) => last = format!("{url}: {e}"),
        }
    }
    if let Some(msg) = entitlement_denied {
        return Err(SamPolicyCacheError::Entitlement(msg));
    }
    Err(SamPolicyCacheError::Fetch(last))
}

/// Fetch `Π(trusted)`. A policy already held is replaced only by one the issuer issued later, so an old
/// copy on a mirror cannot undo a reissue, and a mirror that does not answer changes nothing. Also backfill `Π(trusted-1)` when
/// grace needs it and that epoch is absent.
pub async fn refresh_for_trusted_epoch(
    http: &reqwest::Client,
    store: &mut SamPolicyStore,
    channel: &SamPolicyChannel,
    trusted_epoch: u32,
) -> Result<PolicyGate, SamPolicyCacheError> {
    if !channel.is_active() {
        return Ok(PolicyGate::Inactive);
    }
    if trusted_epoch == 0 {
        return Ok(store.evaluate_gate(channel, 0, SamPolicyFeature::DISCOVERY));
    }
    if store.pack != channel.pack_id() {
        store.reload(channel)?;
    }
    store.asked = Some((trusted_epoch, std::time::Instant::now()));
    let mut entitlement_err = None;
    {
        let held = store.get(trusted_epoch).map(|p| p.body.issued_at_unix);
        match fetch_policy(http, channel, trusted_epoch).await {
            Ok(p) if held.is_some_and(|at| p.body.issued_at_unix <= at) => {}
            Ok(p) => store.adopt(p)?,
            Err(SamPolicyCacheError::Entitlement(e)) => {
                entitlement_err = Some(e.clone());
                log::warn!("sam policy fetch epoch {trusted_epoch}: {e}");
            }
            Err(e) => log::warn!("sam policy fetch epoch {trusted_epoch}: {e}"),
        }
    }
    if POLICY_EPOCH_GRACE > 0 && trusted_epoch >= POLICY_EPOCH_GRACE {
        let older = trusted_epoch - POLICY_EPOCH_GRACE;
        if store.get(older).is_none() && store.get(trusted_epoch).is_none() {
            match fetch_policy(http, channel, older).await {
                Ok(p) => store.adopt(p)?,
                Err(SamPolicyCacheError::Entitlement(e)) => {
                    entitlement_err = Some(e.clone());
                    log::warn!("sam policy fetch epoch {older} (grace): {e}");
                }
                Err(e) => log::warn!("sam policy fetch epoch {older} (grace): {e}"),
            }
        }
    }
    let gate = store.evaluate_gate(channel, trusted_epoch, SamPolicyFeature::DISCOVERY);
    if matches!(gate, PolicyGate::Stale { .. }) {
        if let Some(e) = entitlement_err {
            return Err(SamPolicyCacheError::Entitlement(e));
        }
    }
    Ok(gate)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mmr_client::sam_policy::{SamPolicyBody, SCHEMA_VERSION};
    use ed25519_dalek::SigningKey;

    use network_common::common::proofs::SamSlotListEntry;

    fn sk(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn channel_for(sk: &SigningKey, urls: Vec<String>) -> SamPolicyChannel {
        SamPolicyChannel {
            urls,
            trusted_issuer_pks: vec![sk.verifying_key().to_bytes()],
            pack: String::new(),
            entitlement: None,
        }
    }

    fn body(epoch: u32) -> SamPolicyBody {
        SamPolicyBody {
            schema_version: SCHEMA_VERSION,
            issuer_id: "filament".into(),
            epoch,
            deny_slots: vec![42],
            deny_addresses: vec![],
            deny_meta_hashes: vec![],
            allow_slots: vec![],
            features_gated: DEFAULT_GATED_FEATURES,
            issued_at_unix: 1,
        }
    }

    #[test]
    fn adopt_reload_and_grace_pick_e_or_e_minus_1() {
        let dir = tempfile::tempdir().unwrap();
        let sk = sk(1);
        let ch = channel_for(&sk, vec![]);
        let mut store = SamPolicyStore::open(dir.path()).unwrap();
        store.adopt(body(4).sign(&sk).unwrap()).unwrap();
        store.adopt(body(5).sign(&sk).unwrap()).unwrap();

        let mut store2 = SamPolicyStore::open(dir.path()).unwrap();
        store2.reload(&ch).unwrap();
        assert_eq!(store2.policy_for_trusted_epoch(5).unwrap().body.epoch, 5);
        assert_eq!(store2.policy_for_trusted_epoch(6).unwrap().body.epoch, 5); // grace
        assert!(store2.policy_for_trusted_epoch(7).is_none());
    }

    #[test]
    fn inactive_channel_clears_use_of_disk() {
        let dir = tempfile::tempdir().unwrap();
        let sk = sk(2);
        let ch = channel_for(&sk, vec![]);
        let mut store = SamPolicyStore::open(dir.path()).unwrap();
        store.adopt(body(3).sign(&sk).unwrap()).unwrap();
        let mut store2 = SamPolicyStore::open(dir.path()).unwrap();
        store2.reload(&SamPolicyChannel::default()).unwrap();
        assert!(store2.epochs().is_empty());
        assert_eq!(
            store2.evaluate_gate(&SamPolicyChannel::default(), 3, SamPolicyFeature::ESCROW_OPEN),
            PolicyGate::Inactive
        );
        let _ = ch;
    }

    #[test]
    fn gate_stale_when_missing_and_ready_when_present() {
        let dir = tempfile::tempdir().unwrap();
        let sk = sk(3);
        let ch = channel_for(&sk, vec![]);
        let mut store = SamPolicyStore::open(dir.path()).unwrap();
        assert!(matches!(
            store.evaluate_gate(&ch, 9, SamPolicyFeature::DISCOVERY),
            PolicyGate::Stale { trusted_epoch: 9, .. }
        ));
        store.adopt(body(9).sign(&sk).unwrap()).unwrap();
        assert_eq!(
            store.evaluate_gate(&ch, 9, SamPolicyFeature::DISCOVERY),
            PolicyGate::Ready {
                policy_epoch: 9,
                trusted_epoch: 9
            }
        );
        assert_eq!(
            store.evaluate_gate(&ch, 9, SamPolicyFeature::HINT_EXPAND),
            PolicyGate::Ready {
                policy_epoch: 9,
                trusted_epoch: 9,
            }
        );
        let stale = policy_status_json(&SamPolicyStore::open(dir.path()).unwrap(), &ch, 9);
        assert_eq!(stale["state"], "stale");
        assert_eq!(stale["trusted_epoch"], 9);
        let ready = policy_status_json(&store, &ch, 9);
        assert_eq!(ready["state"], "ready");
        assert_eq!(ready["escrow_open"]["policy_epoch"], 9);
        assert_eq!(ready["issuer_ids"][0], "filament");
        assert_eq!(ready["pack"], FREE_POLICY_PACK);
        assert_eq!(ready["tier"], "free");
        assert_eq!(ready["entitlement_configured"], false);
        assert_eq!(ready["curated_allow"], false);
    }

    #[test]
    fn pack_url_and_status_tier_for_curated() {
        assert_eq!(
            policy_url_for_epoch("https://pol.example", FREE_POLICY_PACK, 3),
            "https://pol.example/epoch/3"
        );
        assert_eq!(
            policy_url_for_epoch("https://pol.example/", "curated", 3),
            "https://pol.example/pack/curated/epoch/3"
        );
        let dir = tempfile::tempdir().unwrap();
        let sk = sk(11);
        let mut ch = channel_for(&sk, vec![]);
        ch.pack = "curated".into();
        ch.entitlement = Some("sub-token".into());
        let mut store = SamPolicyStore::open(dir.path()).unwrap();
        let mut b = body(4);
        b.allow_slots = vec![10, 20];
        store.adopt(b.sign(&sk).unwrap()).unwrap();
        let st = policy_status_json(&store, &ch, 4);
        assert_eq!(st["pack"], "curated");
        assert_eq!(st["tier"], "subscribed");
        assert_eq!(st["entitlement_configured"], true);
        assert_eq!(st["curated_allow"], true);
        assert_eq!(st["allow_slots"], json!([10, 20]));
    }

    #[test]
    fn decode_raw_and_json_wrappers() {
        let sk = sk(4);
        let p = body(2).sign(&sk).unwrap();
        let raw = p.encode().unwrap();
        assert_eq!(decode_fetched_body(&raw).unwrap(), raw);
        let json = serde_json::json!({ "blob_hex": hex::encode(&raw) });
        assert_eq!(
            decode_fetched_body(json.to_string().as_bytes()).unwrap(),
            raw
        );
    }

    #[test]
    fn check_policy_url_https_and_loopback() {
        assert!(check_policy_url("https://policy.example/v1").is_ok());
        assert!(check_policy_url("http://127.0.0.1:9").is_ok());
        assert!(check_policy_url("http://evil.example").is_err());
    }

    #[tokio::test]
    async fn fetch_archive_json_rejects_empty_urls_and_bad_path() {
        let http = reqwest::Client::new();
        let empty = SamPolicyChannel {
            urls: vec![],
            ..Default::default()
        };
        assert!(matches!(
            fetch_archive_json(&http, &empty, "archive/head").await,
            Err(SamPolicyCacheError::Fetch(_))
        ));
        let ch = SamPolicyChannel {
            urls: vec!["https://policy.example/v1".into()],
            ..Default::default()
        };
        assert!(matches!(
            fetch_archive_json(&http, &ch, "epoch/1").await,
            Err(SamPolicyCacheError::Fetch(_))
        ));
    }

    #[tokio::test]
    async fn fetch_and_adopt_from_local_mirror() {
        use axum::{routing::get, Router};
        let sk = sk(5);
        let ch_keys = channel_for(&sk, vec![]);
        let policy = body(11).sign(&sk).unwrap();
        let blob = policy.encode().unwrap();
        let app = Router::new().route(
            "/epoch/{epoch}",
            get({
                let blob = blob.clone();
                move |axum::extract::Path(epoch): axum::extract::Path<u32>| {
                    let blob = blob.clone();
                    async move {
                        if epoch == 11 {
                            blob
                        } else {
                            vec![]
                        }
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let ch = SamPolicyChannel {
            urls: vec![url],
            trusted_issuer_pks: ch_keys.trusted_issuer_pks,
            pack: String::new(),
            entitlement: None,
        };
        let http = reqwest::Client::new();
        let dir = tempfile::tempdir().unwrap();
        let mut store = SamPolicyStore::open(dir.path()).unwrap();
        let gate = refresh_for_trusted_epoch(&http, &mut store, &ch, 11)
            .await
            .unwrap();
        assert_eq!(
            gate,
            PolicyGate::Ready {
                policy_epoch: 11,
                trusted_epoch: 11
            }
        );
        assert!(store.get(11).unwrap().denies_slot(42));
    }

    /// CR-29: a reissue for the same epoch is picked up, an older copy is not, and each pack has its own policy.
    #[tokio::test]
    async fn a_reissue_is_picked_up_and_packs_do_not_mix() {
        use axum::{extract::Path as P, routing::get, Router};
        use std::sync::{Arc, Mutex};
        let sk = sk(12);
        let blob = |slot: u16, issued: u64| {
            let mut b = body(11);
            (b.deny_slots, b.issued_at_unix) = (vec![slot], issued);
            b.sign(&sk).unwrap().encode().unwrap()
        };
        let free = Arc::new(Mutex::new(blob(1, 100)));
        let (f, curated) = (free.clone(), blob(9, 50));
        let app = Router::new()
            .route("/epoch/{e}", get(move |P(_): P<u32>| { let b = f.lock().unwrap().clone(); async move { b } }))
            .route("/pack/curated/epoch/{e}", get(move |P(_): P<u32>| { let b = curated.clone(); async move { b } }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ch = channel_for(&sk, vec![format!("http://{}", listener.local_addr().unwrap())]);
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let http = reqwest::Client::new();
        let dir = tempfile::tempdir().unwrap();
        let mut store = SamPolicyStore::open(dir.path()).unwrap();
        assert!(store.refresh_due(&ch, 11));

        for (served, denied) in [(blob(1, 100), 1), (blob(2, 200), 2), (blob(1, 100), 2)] {
            *free.lock().unwrap() = served;
            refresh_for_trusted_epoch(&http, &mut store, &ch, 11).await.unwrap();
            assert_eq!(store.get(11).unwrap().body.deny_slots, [denied]);
        }
        assert!(!store.refresh_due(&ch, 11), "the loop does not ask every round");
        assert!(store.refresh_due(&ch, 12));

        // The curated policy was issued earlier than the free one that is held, and still replaces it.
        let curated = SamPolicyChannel { pack: "curated".into(), ..ch.clone() };
        assert!(store.refresh_due(&curated, 11));
        let mut from_disk = SamPolicyStore::open(dir.path()).unwrap();
        from_disk.reload(&curated).unwrap();
        assert!(from_disk.epochs().is_empty(), "the free pack's policy is not used for another pack");
        refresh_for_trusted_epoch(&http, &mut store, &curated, 11).await.unwrap();
        assert_eq!(store.get(11).unwrap().body.deny_slots, [9]);
        from_disk.reload(&curated).unwrap();
        assert_eq!(from_disk.get(11).unwrap().body.deny_slots, [9]);
    }

    #[test]
    fn admit_denies_slot_address_and_honours_bypass() {
        let dir = tempfile::tempdir().unwrap();
        let sk = sk(7);
        let ch = channel_for(&sk, vec![]);
        let mut store = SamPolicyStore::open(dir.path()).unwrap();
        let mut b = body(5);
        b.deny_slots = vec![7];
        b.deny_addresses = vec![[9u8; 32]];
        b.features_gated = DEFAULT_GATED_FEATURES;
        store.adopt(b.sign(&sk).unwrap()).unwrap();
        let ctx = PolicyAdmitCtx {
            store: &store,
            channel: Ok(&ch),
            trusted_epoch: 5,
        };
        assert!(matches!(
            admit_provider(
                Some(&ctx),
                SamPolicyFeature::ESCROW_OPEN,
                Some(7),
                &[1u8; 32],
                None,
                false
            ),
            Err(PolicyAdmitError::DeniedSlot(7))
        ));
        assert!(matches!(
            admit_provider(
                Some(&ctx),
                SamPolicyFeature::ESCROW_OPEN,
                Some(1),
                &[9u8; 32],
                None,
                false
            ),
            Err(PolicyAdmitError::DeniedAddress)
        ));
        assert!(admit_provider(
            Some(&ctx),
            SamPolicyFeature::ESCROW_OPEN,
            Some(7),
            &[9u8; 32],
            None,
            true
        )
        .is_ok());
        assert!(admit_provider(
            Some(&ctx),
            SamPolicyFeature::ESCROW_OPEN,
            Some(1),
            &[1u8; 32],
            None,
            false
        )
        .is_ok());
        // The slot list names the refused slots, by number and by address.
        let entry = |slot_id, b: u8| SamSlotListEntry { slot_id, address_hex: hex::encode([b; 32]), pending: false };
        let list = SamSlotsListResponse {
            epoch: 5,
            registry_root: [0; 32],
            slots: vec![entry(1, 1), entry(7, 1), entry(8, 9)],
        };
        let refused = |ctx: &PolicyAdmitCtx<'_>| -> Vec<bool> {
            let v = slots_with_policy(&list, ctx);
            assert_eq!(v["epoch"], 5);
            v["slots"].as_array().unwrap().iter().map(|s| s["policy_refusal"].is_string()).collect()
        };
        assert_eq!(refused(&ctx), [false, true, true]);
        // The same for a payment that carries the short address.
        assert!(admit_hint(&ctx, 1, &"01".repeat(32)).is_ok());
        assert!(admit_hint(&ctx, 7, &"01".repeat(32)).unwrap_err().contains("blocked by the client policy"));
        assert!(admit_hint(&ctx, 1, &"09".repeat(32)).is_err());
        // No policy for the epoch: closed. No issuer set: everything as without a policy.
        let stale = PolicyAdmitCtx { trusted_epoch: 9, ..ctx };
        assert_eq!(refused(&stale), [true, true, true]);
        assert!(admit_hint(&stale, 1, &"01".repeat(32)).unwrap_err().contains("cannot be checked"));
        let off = SamPolicyChannel::from_config(vec![], &[], String::new(), None).unwrap();
        let off = PolicyAdmitCtx { channel: Ok(&off), ..ctx };
        assert_eq!(refused(&off), [false, false, false]);
        assert!(admit_hint(&off, 7, &"09".repeat(32)).is_ok());
    }

    #[test]
    fn a_mistyped_issuer_key_keeps_opens_closed() {
        let dir = tempfile::tempdir().unwrap();
        let store = SamPolicyStore::open(dir.path()).unwrap();
        let err = SamPolicyChannel::from_config(vec![], &["abcd".into()], String::new(), None).unwrap_err();
        let ctx = PolicyAdmitCtx { store: &store, channel: Err(&err), trusted_epoch: 3 };
        let admit = |bypass| {
            admit_provider(Some(&ctx), SamPolicyFeature::ESCROW_OPEN, Some(1), &[1u8; 32], None, bypass)
        };
        assert!(matches!(admit(false), Err(PolicyAdmitError::Misconfigured(m)) if m.contains("must be 32 bytes")));
        assert!(admit(true).is_ok(), "the advanced bypass still works");
        let st = policy_misconfigured_json(&err);
        assert_eq!((st["state"].as_str(), st["error"].as_str()), (Some("misconfigured"), Some(err.as_str())));
        // No keys at all is a choice, not a mistake: the channel is simply off.
        let off = SamPolicyChannel::from_config(vec![], &[], String::new(), None).unwrap();
        let ctx = PolicyAdmitCtx { store: &store, channel: Ok(&off), trusted_epoch: 3 };
        assert!(admit_provider(Some(&ctx), SamPolicyFeature::ESCROW_OPEN, Some(1), &[1u8; 32], None, false).is_ok());
    }

    #[test]
    fn admit_stale_without_policy_when_channel_on() {
        let dir = tempfile::tempdir().unwrap();
        let sk = sk(8);
        let ch = channel_for(&sk, vec![]);
        let store = SamPolicyStore::open(dir.path()).unwrap();
        let ctx = PolicyAdmitCtx {
            store: &store,
            channel: Ok(&ch),
            trusted_epoch: 3,
        };
        assert!(matches!(
            admit_provider(
                Some(&ctx),
                SamPolicyFeature::DISCOVERY,
                Some(1),
                &[1u8; 32],
                None,
                false
            ),
            Err(PolicyAdmitError::StalePolicy(_))
        ));
        assert!(admit_provider(None, SamPolicyFeature::DISCOVERY, Some(1), &[1u8; 32], None, false).is_ok());
    }

    #[tokio::test]
    async fn forged_mirror_blob_is_refused() {
        use axum::{routing::get, Router};
        let issuer = sk(6);
        let other = sk(9);
        let bad = body(3).sign(&other).unwrap().encode().unwrap();
        let app = Router::new().route(
            "/epoch/{epoch}",
            get({
                let bad = bad.clone();
                move || {
                    let bad = bad.clone();
                    async move { bad }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let ch = channel_for(&issuer, vec![url]);
        let err = fetch_policy(&reqwest::Client::new(), &ch, 3)
            .await
            .unwrap_err();
        assert!(matches!(err, SamPolicyCacheError::Fetch(_)), "{err}");
    }
}
