//! Tip-divergence escalation (design 2026-11-26).
//!
//! When Keystones disagree on tips, Filament already warns (`PeerDisagreement`).
//! This module runs the expensive ladder only then:
//!
//! 1. Prefer a **fork proof** for shallow forks.
//! 2. Else choose **headers linking to a cached weight proof** vs a **fresh
//!    chain-weight proof** by a traffic-cost estimate.
//!
//! Outcome language is **pow-checked** / **weight-checked**, never “verified”.
//! See `docs/plan/Filament_Tip_Divergence_Escalation_Design_2026-11-26.md`.

use std::collections::HashMap;

use network_common::common::blocks::beacon_wire_header::WIRE_BEACON_HEADER_SIZE;
use serde::{Deserialize, Serialize};

/// Thin-sync recent-header window: forks this deep or less prefer a fork proof.
pub const SHALLOW_FORK_MAX_DEPTH: u32 = 16;

/// JSON / framing overhead per HTTP header record (hex-encoded wire header).
pub const HEADER_JSON_OVERHEAD_BYTES: usize = 64;

/// Bytes per WeightedHash in a JSON weight-proof (hex + punctuation estimate).
pub const WEIGHTED_HASH_JSON_BYTES: usize = 72;

/// Fixed JSON wrapper around a `WeightedChainWeightProof` body.
pub const WEIGHT_PROOF_JSON_FIXED_BYTES: usize = 256;

/// Peak count grows as O(log N); use popcount upper bound ≈ 32 for cost model.
pub const WEIGHT_PROOF_PEAK_BUDGET: usize = 32;

/// Sibling path length budget for inclusion proof (log₂ of chain length).
pub const WEIGHT_PROOF_SIBLING_BUDGET: usize = 40;

/// Which chain the escalation tracks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EscalationChain {
    Beacon,
    Shard(u16),
}

impl EscalationChain {
    pub fn label(self) -> String {
        match self {
            Self::Beacon => "beacon".to_string(),
            Self::Shard(id) => format!("shard-{id}"),
        }
    }
}

/// Ladder phase (design §6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EscalationPhase {
    /// Disagreement seen; UI warn already emitted (or about to be).
    Warned,
    /// Asking heaviest-tip Keystone(s) for a fork proof.
    ForkProofPending,
    /// Fetching a fresh weight proof or headers that link tip → cached proof.
    WeightOrLinkPending,
    /// Heaviest tip adopted after pow-/weight-check.
    PowChecked,
    /// Escalation exhausted without a pow-checked tip.
    Failed,
}

/// What the executor should do next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NextAction {
    /// Request a fork proof from `heaviest_peer` relative to local tip.
    RequestForkProof {
        heaviest_peer: String,
        our_height: u32,
        peer_height: u32,
        fork_depth: u32,
    },
    /// Walk headers from `from_height` (exclusive of cached anchor) toward tip.
    LinkHeaders {
        heaviest_peer: String,
        from_height: u32,
        to_height: u32,
        estimated_bytes: usize,
    },
    /// Download a fresh `GET /chain/weightproof/{height}`.
    FreshWeightProof {
        heaviest_peer: String,
        tip_height: u32,
        estimated_bytes: usize,
    },
    /// Nothing left to do (already terminal).
    Idle,
}

/// Snapshot of one peer’s independently checked tip claim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerTipClaim {
    pub peer_id: String,
    pub weight: u128,
    pub height: u32,
}

/// Optional cached chain-weight proof Filament already verified for this chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CachedWeightProof {
    /// Height the proof anchors (inclusion / root height).
    pub height: u32,
}

/// Mutable per-chain escalation record.
#[derive(Debug, Clone)]
pub struct EscalationState {
    pub chain: EscalationChain,
    pub phase: EscalationPhase,
    pub peers: Vec<PeerTipClaim>,
    pub heaviest_peer: String,
    pub heaviest_weight: u128,
    pub heaviest_height: u32,
    pub local_height: u32,
    pub cached_weight: Option<CachedWeightProof>,
    pub last_reason: String,
}

impl EscalationState {
    pub fn is_terminal(&self) -> bool {
        matches!(self.phase, EscalationPhase::PowChecked | EscalationPhase::Failed)
    }

    pub fn is_active(&self) -> bool {
        !self.is_terminal()
    }
}

/// In-memory registry (one escalation per chain).
#[derive(Debug, Default)]
pub struct EscalationRegistry {
    by_chain: HashMap<EscalationChain, EscalationState>,
}

impl EscalationRegistry {
    pub fn get(&self, chain: EscalationChain) -> Option<&EscalationState> {
        self.by_chain.get(&chain)
    }

    pub fn get_mut(&mut self, chain: EscalationChain) -> Option<&mut EscalationState> {
        self.by_chain.get_mut(&chain)
    }

    /// Start (or refresh) escalation after a disagreement warn.
    /// Does not clear an in-flight non-terminal escalation unless peers change heaviest tip.
    pub fn begin(
        &mut self,
        chain: EscalationChain,
        peers: Vec<PeerTipClaim>,
        local_height: u32,
        cached_weight: Option<CachedWeightProof>,
    ) -> &EscalationState {
        let Some(heaviest) = pick_heaviest(&peers) else {
            let st = EscalationState {
                chain,
                phase: EscalationPhase::Failed,
                peers,
                heaviest_peer: String::new(),
                heaviest_weight: 0,
                heaviest_height: 0,
                local_height,
                cached_weight,
                last_reason: "no peer claims".into(),
            };
            self.by_chain.insert(chain, st);
            return self.by_chain.get(&chain).expect("just inserted");
        };

        let same_heaviest = self.by_chain.get(&chain).is_some_and(|existing| {
            existing.is_active()
                && existing.heaviest_peer == heaviest.peer_id
                && existing.heaviest_height == heaviest.height
                && existing.heaviest_weight == heaviest.weight
        });
        if same_heaviest {
            return self.by_chain.get(&chain).expect("checked above");
        }

        let st = EscalationState {
            chain,
            phase: EscalationPhase::Warned,
            heaviest_peer: heaviest.peer_id.clone(),
            heaviest_weight: heaviest.weight,
            heaviest_height: heaviest.height,
            peers,
            local_height,
            cached_weight,
            last_reason: "disagreement warned; escalating".into(),
        };
        self.by_chain.insert(chain, st);
        self.by_chain.get(&chain).expect("just inserted")
    }

    pub fn mark_pow_checked(&mut self, chain: EscalationChain, reason: impl Into<String>) {
        if let Some(st) = self.by_chain.get_mut(&chain) {
            st.phase = EscalationPhase::PowChecked;
            st.last_reason = reason.into();
        }
    }

    pub fn mark_failed(&mut self, chain: EscalationChain, reason: impl Into<String>) {
        if let Some(st) = self.by_chain.get_mut(&chain) {
            st.phase = EscalationPhase::Failed;
            st.last_reason = reason.into();
        }
    }

    pub fn set_cached_weight(&mut self, chain: EscalationChain, proof: CachedWeightProof) {
        if let Some(st) = self.by_chain.get_mut(&chain) {
            st.cached_weight = Some(proof);
        }
    }

    pub fn clear_if_pow_checked(&mut self, chain: EscalationChain) -> bool {
        matches!(
            self.by_chain.get(&chain).map(|s| s.phase),
            Some(EscalationPhase::PowChecked)
        ) && self.by_chain.remove(&chain).is_some()
    }
}

/// Heaviest claim wins; ties prefer higher height then peer_id for stability.
pub fn pick_heaviest(peers: &[PeerTipClaim]) -> Option<&PeerTipClaim> {
    peers.iter().max_by(|a, b| {
        a.weight
            .cmp(&b.weight)
            .then_with(|| a.height.cmp(&b.height))
            .then_with(|| a.peer_id.cmp(&b.peer_id))
    })
}

/// Estimated bytes to download `count` consecutive headers over JSON HTTP.
pub fn estimate_header_walk_bytes(count: u32) -> usize {
    let n = count as usize;
    n * (WIRE_BEACON_HEADER_SIZE * 2 + HEADER_JSON_OVERHEAD_BYTES) // hex ≈ 2× wire
}

/// Estimated bytes for a fresh `WeightedChainWeightProof` JSON response.
///
/// Model: fixed envelope + peaks + sibling path (+ one leaf). Grows slowly with
/// height via `log2(height)` siblings, capped by budgets.
pub fn estimate_weight_proof_bytes(tip_height: u32) -> usize {
    let log_sib = ((tip_height.max(1) as f64).log2().ceil() as usize)
        .min(WEIGHT_PROOF_SIBLING_BUDGET)
        .max(1);
    WEIGHT_PROOF_JSON_FIXED_BYTES
        + WEIGHT_PROOF_PEAK_BUDGET * WEIGHTED_HASH_JSON_BYTES
        + log_sib * WEIGHTED_HASH_JSON_BYTES
        + WEIGHTED_HASH_JSON_BYTES
}

/// Choose link-headers vs fresh weight proof when a usable cached proof exists.
pub fn choose_weight_or_link(
    tip_height: u32,
    cached: CachedWeightProof,
) -> NextActionKind {
    if tip_height <= cached.height {
        // Already at or behind the cached proof — treat as needing a fresh proof
        // at tip (caller may still verify the cache covers the tip).
        return NextActionKind::FreshWeightProof {
            estimated_bytes: estimate_weight_proof_bytes(tip_height),
        };
    }
    let gap = tip_height - cached.height;
    let link = estimate_header_walk_bytes(gap);
    let fresh = estimate_weight_proof_bytes(tip_height);
    if link > fresh {
        NextActionKind::FreshWeightProof {
            estimated_bytes: fresh,
        }
    } else {
        NextActionKind::LinkHeaders {
            from_height: cached.height,
            to_height: tip_height,
            estimated_bytes: link,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NextActionKind {
    LinkHeaders {
        from_height: u32,
        to_height: u32,
        estimated_bytes: usize,
    },
    FreshWeightProof {
        estimated_bytes: usize,
    },
}

/// Fork depth for the cost/preference decision: how far the heaviest tip sits
/// above Filament’s local tip (0 if local is ahead or equal).
pub fn fork_depth_estimate(local_height: u32, heaviest_height: u32) -> u32 {
    heaviest_height.saturating_sub(local_height)
}

/// Advance the state machine one step and return the action to execute.
///
/// Pure: does not perform I/O. The caller applies the action and then calls
/// [`EscalationRegistry::mark_pow_checked`] / `mark_failed` / phase updates.
pub fn plan_next(state: &mut EscalationState) -> NextAction {
    if state.is_terminal() {
        return NextAction::Idle;
    }

    let depth = fork_depth_estimate(state.local_height, state.heaviest_height);
    let peer = state.heaviest_peer.clone();

    match state.phase {
        EscalationPhase::Warned => {
            if depth > 0 && depth <= SHALLOW_FORK_MAX_DEPTH {
                state.phase = EscalationPhase::ForkProofPending;
                state.last_reason = format!("shallow fork depth {depth}; requesting fork proof");
                NextAction::RequestForkProof {
                    heaviest_peer: peer,
                    our_height: state.local_height,
                    peer_height: state.heaviest_height,
                    fork_depth: depth,
                }
            } else {
                plan_weight_or_link(state)
            }
        }
        EscalationPhase::ForkProofPending => {
            // Caller should only re-enter here after fork proof failed / unavailable.
            state.last_reason = "fork proof unavailable or failed; escalating to weight/link".into();
            plan_weight_or_link(state)
        }
        EscalationPhase::WeightOrLinkPending => {
            // Re-plan if still pending (e.g. after a failed attempt).
            plan_weight_or_link(state)
        }
        EscalationPhase::PowChecked | EscalationPhase::Failed => NextAction::Idle,
    }
}

fn plan_weight_or_link(state: &mut EscalationState) -> NextAction {
    state.phase = EscalationPhase::WeightOrLinkPending;
    let peer = state.heaviest_peer.clone();
    match state.cached_weight {
        Some(cached) => match choose_weight_or_link(state.heaviest_height, cached) {
            NextActionKind::LinkHeaders {
                from_height,
                to_height,
                estimated_bytes,
            } => {
                state.last_reason = format!(
                    "link headers {from_height}→{to_height} (~{estimated_bytes} B) cheaper than fresh weight proof"
                );
                NextAction::LinkHeaders {
                    heaviest_peer: peer,
                    from_height,
                    to_height,
                    estimated_bytes,
                }
            }
            NextActionKind::FreshWeightProof { estimated_bytes } => {
                state.last_reason = format!(
                    "fresh weight proof (~{estimated_bytes} B) cheaper than header walk"
                );
                NextAction::FreshWeightProof {
                    heaviest_peer: peer,
                    tip_height: state.heaviest_height,
                    estimated_bytes,
                }
            }
        },
        None => {
            let estimated_bytes = estimate_weight_proof_bytes(state.heaviest_height);
            state.last_reason = format!("no cached weight proof; request fresh (~{estimated_bytes} B)");
            NextAction::FreshWeightProof {
                heaviest_peer: peer,
                tip_height: state.heaviest_height,
                estimated_bytes,
            }
        }
    }
}

/// Convert thin-sync / MNT disagreement tuples into claims.
pub fn claims_from_verified_peers(peers: &[(String, u128, u32)]) -> Vec<PeerTipClaim> {
    peers
        .iter()
        .map(|(id, w, h)| PeerTipClaim {
            peer_id: id.clone(),
            weight: *w,
            height: *h,
        })
        .collect()
}

/// Result of executing one ladder I/O step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LadderOutcome {
    /// Heaviest tip is now pow-/weight-checked.
    PowChecked { reason: String },
    /// Step failed; escalation marked Failed.
    Failed { reason: String },
    /// Still in progress (e.g. soft status update); caller may retry next tick.
    Pending { reason: String, phase: EscalationPhase },
}

/// HTTP path for a weight-proof request (beacon or shard).
pub fn weightproof_path(chain: EscalationChain, height: u32) -> String {
    match chain {
        EscalationChain::Beacon => format!("/chain/weightproof/{height}"),
        EscalationChain::Shard(id) => format!("/shard/{id}/chain/weightproof/{height}"),
    }
}

/// HTTP path for the sibling-segment fork route (not a full `ForkProof`).
pub fn fork_siblings_path(chain: EscalationChain, from: u32, to: u32) -> String {
    match chain {
        EscalationChain::Beacon => format!("/chain/fork/{from}/{to}"),
        EscalationChain::Shard(id) => format!("/shard/{id}/chain/fork/{from}/{to}"),
    }
}

/// Headers catch-up path used by the link-headers ladder step.
pub fn headers_path(chain: EscalationChain, from: u32) -> String {
    match chain {
        EscalationChain::Beacon => format!("/chain/headers/{from}?max=64"),
        EscalationChain::Shard(id) => format!("/shard/{id}/chain/headers/{from}"),
    }
}

/// Fetch + cryptographically check a `WeightedChainWeightProof` from `base`.
pub async fn fetch_and_check_weightproof(
    http: &reqwest::Client,
    base: &str,
    chain: EscalationChain,
    height: u32,
    genesis_anchor: [u8; 32],
) -> Result<network_common::common::proofs::WeightedChainWeightProof, String> {
    use network_common::common::proofs::WeightedChainWeightProof;

    let url = format!("{}{}", base.trim_end_matches('/'), weightproof_path(chain, height));
    let proof: WeightedChainWeightProof = crate::mmr_client::thin_sync::fetch_json(http, &url).await?;
    if proof.height != height {
        return Err(format!(
            "weightproof height mismatch: got {} want {height}",
            proof.height
        ));
    }
    if !crate::mmr_client::verify_weighted_chain_weight_proof(&proof, genesis_anchor) {
        return Err("weightproof failed genesis-anchor check".into());
    }
    Ok(proof)
}

/// Probe the HTTP sibling fork route. A 2xx does **not** mean a full ForkProof
/// (Keystone `/chain/fork` is siblings-only); callers should fall through.
pub async fn probe_fork_siblings_http(
    http: &reqwest::Client,
    base: &str,
    chain: EscalationChain,
    from: u32,
    to: u32,
) -> Result<(), String> {
    if from >= to {
        return Err("fork probe needs from < to".into());
    }
    let url = format!(
        "{}{}",
        base.trim_end_matches('/'),
        fork_siblings_path(chain, from, to)
    );
    let _: serde_json::Value = crate::mmr_client::thin_sync::fetch_json(http, &url).await?;
    Ok(())
}

/// Best-effort header walk covering heights `(from_height, to_height]` as
/// consecutive batches. Returns Ok when every batch answered; does not by
/// itself pow-check the tip (caller still runs a tip weightproof).
pub async fn fetch_header_walk(
    http: &reqwest::Client,
    base: &str,
    chain: EscalationChain,
    from_height: u32,
    to_height: u32,
) -> Result<(), String> {
    use network_common::common::proofs::{
        decode_shard_blocks, ThinHeadersResponse, ThinShardBlocksResponse,
    };

    // Tip height → exclusive end leaf index for the walk.
    let end_exclusive = to_height.saturating_add(1);
    let mut from = from_height.saturating_add(1); // first missing leaf/height after cache
    if from >= end_exclusive {
        return Ok(());
    }
    while from < end_exclusive {
        let url = format!(
            "{}{}",
            base.trim_end_matches('/'),
            headers_path(chain, from)
        );
        let batch = match chain {
            EscalationChain::Beacon => {
                let resp: ThinHeadersResponse =
                    crate::mmr_client::thin_sync::fetch_json(http, &url).await?;
                if resp.from != from {
                    return Err(format!(
                        "headers from mismatch: got {} want {from}",
                        resp.from
                    ));
                }
                if resp.headers_hex.is_empty() {
                    return Err("empty headers batch".into());
                }
                let bytes = hex::decode(&resp.headers_hex)
                    .map_err(|e| format!("headers hex: {e}"))?;
                if bytes.len() % WIRE_BEACON_HEADER_SIZE != 0 {
                    return Err("headers length not a multiple of wire header size".into());
                }
                bytes.len() / WIRE_BEACON_HEADER_SIZE
            }
            EscalationChain::Shard(_) => {
                let resp: ThinShardBlocksResponse =
                    crate::mmr_client::thin_sync::fetch_json(http, &url).await?;
                if resp.from != from {
                    return Err(format!(
                        "blocks from mismatch: got {} want {from}",
                        resp.from
                    ));
                }
                if resp.blocks_hex.is_empty() {
                    return Err("empty blocks batch".into());
                }
                decode_shard_blocks(&resp.blocks_hex)
                    .map_err(|e| format!("decode shard blocks: {e}"))?
                    .len()
            }
        };
        if batch == 0 {
            return Err("header walk made no progress".into());
        }
        from = from.saturating_add(batch as u32);
    }
    Ok(())
}

/// Execute the next planned action (I/O). Updates `state` phase on success/failure.
///
/// v1 notes (design §7): full `ForkProof` is not served over HTTP (`/chain/fork`
/// is siblings-only), so a shallow-fork step always falls through to weight/link.
/// Link-headers still finishes with a tip weightproof check so the outcome is
/// genuinely pow-/weight-checked.
pub async fn execute_planned_action(
    http: &reqwest::Client,
    state: &mut EscalationState,
    genesis_anchor: [u8; 32],
) -> LadderOutcome {
    let action = plan_next(state);
    match action {
        NextAction::Idle => {
            if state.phase == EscalationPhase::PowChecked {
                LadderOutcome::PowChecked {
                    reason: state.last_reason.clone(),
                }
            } else if state.phase == EscalationPhase::Failed {
                LadderOutcome::Failed {
                    reason: state.last_reason.clone(),
                }
            } else {
                LadderOutcome::Pending {
                    reason: "idle".into(),
                    phase: state.phase,
                }
            }
        }
        NextAction::RequestForkProof {
            heaviest_peer,
            our_height,
            peer_height,
            ..
        } => {
            let probe = probe_fork_siblings_http(
                http,
                &heaviest_peer,
                state.chain,
                our_height,
                peer_height,
            )
            .await;
            match probe {
                Ok(()) => {
                    state.last_reason =
                        "HTTP /chain/fork is siblings-only (not a full ForkProof); falling through"
                            .into();
                }
                Err(e) => {
                    state.last_reason = format!("fork siblings probe failed ({e}); falling through");
                }
            }
            // Fall through to weight/link in the same call.
            Box::pin(execute_planned_action(http, state, genesis_anchor)).await
        }
        NextAction::LinkHeaders {
            heaviest_peer,
            from_height,
            to_height,
            ..
        } => {
            if let Err(e) =
                fetch_header_walk(http, &heaviest_peer, state.chain, from_height, to_height).await
            {
                state.last_reason = format!("header walk failed ({e}); trying fresh weightproof");
                // Force fresh weight path.
                state.cached_weight = None;
                Box::pin(execute_planned_action(http, state, genesis_anchor)).await
            } else {
                match fetch_and_check_weightproof(
                    http,
                    &heaviest_peer,
                    state.chain,
                    to_height,
                    genesis_anchor,
                )
                .await
                {
                    Ok(proof) => {
                        state.cached_weight = Some(CachedWeightProof {
                            height: proof.height,
                        });
                        state.phase = EscalationPhase::PowChecked;
                        state.last_reason = format!(
                            "headers linked {from_height}→{to_height}; tip weightproof pow-checked"
                        );
                        LadderOutcome::PowChecked {
                            reason: state.last_reason.clone(),
                        }
                    }
                    Err(e) => {
                        state.phase = EscalationPhase::Failed;
                        state.last_reason = format!("tip weightproof after header walk failed: {e}");
                        LadderOutcome::Failed {
                            reason: state.last_reason.clone(),
                        }
                    }
                }
            }
        }
        NextAction::FreshWeightProof {
            heaviest_peer,
            tip_height,
            ..
        } => {
            match fetch_and_check_weightproof(
                http,
                &heaviest_peer,
                state.chain,
                tip_height,
                genesis_anchor,
            )
            .await
            {
                Ok(proof) => {
                    state.cached_weight = Some(CachedWeightProof {
                        height: proof.height,
                    });
                    state.phase = EscalationPhase::PowChecked;
                    state.last_reason =
                        format!("fresh weightproof at height {tip_height} pow-checked");
                    LadderOutcome::PowChecked {
                        reason: state.last_reason.clone(),
                    }
                }
                Err(e) => {
                    state.phase = EscalationPhase::Failed;
                    state.last_reason = format!("fresh weightproof failed: {e}");
                    LadderOutcome::Failed {
                        reason: state.last_reason.clone(),
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peers(pairs: &[(&str, u128, u32)]) -> Vec<PeerTipClaim> {
        pairs
            .iter()
            .map(|(id, w, h)| PeerTipClaim {
                peer_id: (*id).into(),
                weight: *w,
                height: *h,
            })
            .collect()
    }

    #[test]
    fn pick_heaviest_by_weight() {
        let p = peers(&[("a", 10, 100), ("b", 50, 90), ("c", 50, 95)]);
        let h = pick_heaviest(&p).unwrap();
        assert_eq!(h.peer_id, "c"); // same weight, higher height
    }

    #[test]
    fn shallow_fork_requests_fork_proof() {
        let mut reg = EscalationRegistry::default();
        let p = peers(&[("light", 10, 100), ("heavy", 20, 108)]);
        reg.begin(EscalationChain::Beacon, p, 100, None);
        let st = reg.get_mut(EscalationChain::Beacon).unwrap();
        let action = plan_next(st);
        match action {
            NextAction::RequestForkProof {
                heaviest_peer,
                fork_depth,
                ..
            } => {
                assert_eq!(heaviest_peer, "heavy");
                assert_eq!(fork_depth, 8);
            }
            other => panic!("expected fork proof, got {other:?}"),
        }
        assert_eq!(st.phase, EscalationPhase::ForkProofPending);
    }

    #[test]
    fn deep_fork_skips_to_fresh_weight_without_cache() {
        let mut reg = EscalationRegistry::default();
        let p = peers(&[("a", 10, 100), ("b", 20, 200)]);
        reg.begin(EscalationChain::Beacon, p, 100, None);
        let st = reg.get_mut(EscalationChain::Beacon).unwrap();
        let action = plan_next(st);
        match action {
            NextAction::FreshWeightProof {
                tip_height,
                heaviest_peer,
                ..
            } => {
                assert_eq!(tip_height, 200);
                assert_eq!(heaviest_peer, "b");
            }
            other => panic!("expected fresh weight, got {other:?}"),
        }
        assert_eq!(st.phase, EscalationPhase::WeightOrLinkPending);
    }

    #[test]
    fn short_link_beats_fresh_when_cheaper() {
        // gap of 2 headers is tiny vs weight proof envelope
        let kind = choose_weight_or_link(102, CachedWeightProof { height: 100 });
        match kind {
            NextActionKind::LinkHeaders {
                from_height,
                to_height,
                estimated_bytes,
            } => {
                assert_eq!(from_height, 100);
                assert_eq!(to_height, 102);
                assert!(estimated_bytes < estimate_weight_proof_bytes(102));
            }
            other => panic!("expected link, got {other:?}"),
        }
    }

    #[test]
    fn deep_gap_prefers_fresh_weight_proof() {
        let tip = 100_000u32;
        let cached = CachedWeightProof { height: 1 };
        let kind = choose_weight_or_link(tip, cached);
        match kind {
            NextActionKind::FreshWeightProof { estimated_bytes } => {
                assert_eq!(estimated_bytes, estimate_weight_proof_bytes(tip));
                assert!(estimate_header_walk_bytes(tip - 1) > estimated_bytes);
            }
            other => panic!("expected fresh, got {other:?}"),
        }
    }

    #[test]
    fn fork_proof_failure_falls_through_to_weight() {
        let mut reg = EscalationRegistry::default();
        let p = peers(&[("a", 10, 100), ("b", 20, 105)]);
        reg.begin(EscalationChain::Beacon, p, 100, None);
        {
            let st = reg.get_mut(EscalationChain::Beacon).unwrap();
            let _ = plan_next(st);
            assert_eq!(st.phase, EscalationPhase::ForkProofPending);
        }
        // Simulate unavailable fork proof over HTTP → plan again.
        let st = reg.get_mut(EscalationChain::Beacon).unwrap();
        let action = plan_next(st);
        assert!(matches!(action, NextAction::FreshWeightProof { .. }));
        assert_eq!(st.phase, EscalationPhase::WeightOrLinkPending);
    }

    #[test]
    fn pow_checked_is_terminal_and_idle() {
        let mut reg = EscalationRegistry::default();
        let p = peers(&[("a", 1, 1)]);
        reg.begin(EscalationChain::Beacon, p, 1, None);
        reg.mark_pow_checked(EscalationChain::Beacon, "ok");
        let st = reg.get_mut(EscalationChain::Beacon).unwrap();
        assert!(st.is_terminal());
        assert!(matches!(plan_next(st), NextAction::Idle));
    }

    #[test]
    fn disagreement_clears_only_after_pow_checked() {
        let mut reg = EscalationRegistry::default();
        let p = peers(&[("a", 1, 10), ("b", 2, 12)]);
        reg.begin(EscalationChain::Beacon, p, 10, None);
        assert!(!reg.clear_if_pow_checked(EscalationChain::Beacon));
        reg.mark_pow_checked(EscalationChain::Beacon, "weight ok");
        assert!(reg.clear_if_pow_checked(EscalationChain::Beacon));
        assert!(reg.get(EscalationChain::Beacon).is_none());
    }

    #[test]
    fn cached_short_link_path_from_warned() {
        let mut reg = EscalationRegistry::default();
        let p = peers(&[("a", 10, 100), ("b", 20, 200)]); // deep → skip fork
        reg.begin(
            EscalationChain::Shard(0),
            p,
            100,
            Some(CachedWeightProof { height: 198 }),
        );
        let st = reg.get_mut(EscalationChain::Shard(0)).unwrap();
        match plan_next(st) {
            NextAction::LinkHeaders {
                from_height,
                to_height,
                ..
            } => {
                assert_eq!(from_height, 198);
                assert_eq!(to_height, 200);
            }
            other => panic!("expected link headers, got {other:?}"),
        }
    }

    #[test]
    fn header_walk_bytes_scale_with_count() {
        assert!(estimate_header_walk_bytes(10) > estimate_header_walk_bytes(1));
        assert_eq!(
            estimate_header_walk_bytes(2),
            2 * (WIRE_BEACON_HEADER_SIZE * 2 + HEADER_JSON_OVERHEAD_BYTES)
        );
    }
}
