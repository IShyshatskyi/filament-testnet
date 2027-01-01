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

use std::collections::{HashMap, HashSet};

use network_common::common::blocks::beacon_wire_header::WIRE_BEACON_HEADER_SIZE;
use network_common::common::crypto::weighted_hash::{u128_to_rbits, WeightedHash};
use network_common::common::proofs::WeightedChainWeightProof;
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

impl EscalationPhase {
    /// Name in the events; the app has a text for each (`trust.phase.*`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Warned => "warned",
            Self::ForkProofPending => "fork_proof_pending",
            Self::WeightOrLinkPending => "weight_or_link_pending",
            Self::PowChecked => "pow_checked",
            Self::Failed => "failed",
        }
    }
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
    /// MMR root of the claimed tip, when the caller knows it.
    pub root: Option<[u8; 32]>,
}

/// The last chain-weight proof Filament checked for this chain: enough to append headers to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedWeightProof {
    /// Height of the proven tip.
    pub height: u32,
    pub root: WeightedHash,
    /// Peaks of the chain up to `height`, left to right.
    pub peaks: Vec<WeightedHash>,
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
    pub heaviest_root: Option<[u8; 32]>,
    pub local_height: u32,
    /// MMR root of the tip Filament itself holds.
    pub local_root: Option<[u8; 32]>,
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

    /// The disputed tip is checked and Filament holds that tip itself.
    pub fn is_settled(&self) -> bool {
        self.phase == EscalationPhase::PowChecked
            && self.heaviest_root.is_some()
            && self.heaviest_root == self.local_root
    }

    /// Whether `other` is about the same disputed tip.
    pub fn same_tip(&self, other: &Self) -> bool {
        (&self.heaviest_peer, self.heaviest_height, self.heaviest_weight, self.heaviest_root)
            == (&other.heaviest_peer, other.heaviest_height, other.heaviest_weight, other.heaviest_root)
    }

    /// Does a chain of `height + 1` blocks with this root have the height, weight and root in dispute?
    fn check_claim(&self, height: u32, root: WeightedHash) -> Result<(), String> {
        if height != self.heaviest_height {
            return Err(format!("proof is for height {height}, the disputed tip is at {}", self.heaviest_height));
        }
        if root.rbits() != u128_to_rbits(self.heaviest_weight) {
            return Err("proven weight differs from the weight the Keystone claimed".into());
        }
        if self.heaviest_root.is_some_and(|r| r != <[u8; 32]>::from(root)) {
            return Err("proven root differs from the disputed tip's root".into());
        }
        Ok(())
    }
}

/// In-memory registry (one escalation per chain).
#[derive(Debug, Default)]
pub struct EscalationRegistry {
    by_chain: HashMap<EscalationChain, EscalationState>,
    /// Chains whose disagreement the user was told about and which is not over yet.
    open: HashSet<EscalationChain>,
}

impl EscalationRegistry {
    pub fn get(&self, chain: EscalationChain) -> Option<&EscalationState> {
        self.by_chain.get(&chain)
    }

    pub fn get_mut(&mut self, chain: EscalationChain) -> Option<&mut EscalationState> {
        self.by_chain.get_mut(&chain)
    }

    /// Remember that the user sees a disagreement on `chain`.
    pub fn mark_open(&mut self, chain: EscalationChain) {
        self.open.insert(chain);
    }

    /// The disagreement on `chain` is over. `true` when it was the last open one, so the message can go.
    pub fn close(&mut self, chain: EscalationChain) -> bool {
        self.open.remove(&chain) && self.open.is_empty()
    }

    /// Store the result of a step that ran on a copy of the state. `false` when the disputed tip
    /// changed in the meantime: the result is about another tip and is dropped.
    pub fn store_result(&mut self, state: EscalationState) -> bool {
        match self.by_chain.get_mut(&state.chain) {
            Some(held) if held.is_active() && held.same_tip(&state) => {
                let (local_height, local_root) = (held.local_height, held.local_root);
                *held = EscalationState { local_height, local_root, ..state };
                true
            }
            _ => false,
        }
    }

    /// Start (or refresh) escalation after a disagreement warn. The same disputed tip keeps its
    /// state, unless the last attempt failed; a tip already checked is not checked again.
    pub fn begin(
        &mut self,
        chain: EscalationChain,
        peers: Vec<PeerTipClaim>,
        local_height: u32,
        local_root: Option<[u8; 32]>,
    ) -> &EscalationState {
        let cached_weight = self.by_chain.get(&chain).and_then(|s| s.cached_weight.clone());
        let Some(heaviest) = pick_heaviest(&peers) else {
            let st = EscalationState {
                chain,
                phase: EscalationPhase::Failed,
                peers,
                heaviest_peer: String::new(),
                heaviest_weight: 0,
                heaviest_height: 0,
                heaviest_root: None,
                local_height,
                local_root,
                cached_weight,
                last_reason: "no peer claims".into(),
            };
            self.by_chain.insert(chain, st);
            return self.by_chain.get(&chain).expect("just inserted");
        };

        let st = EscalationState {
            chain,
            phase: EscalationPhase::Warned,
            heaviest_peer: heaviest.peer_id.clone(),
            heaviest_weight: heaviest.weight,
            heaviest_height: heaviest.height,
            heaviest_root: heaviest.root,
            peers,
            local_height,
            local_root,
            cached_weight,
            last_reason: "disagreement warned; escalating".into(),
        };
        if let Some(held) = self.by_chain.get_mut(&chain) {
            if held.phase != EscalationPhase::Failed && held.same_tip(&st) {
                (held.peers, held.local_height, held.local_root) = (st.peers, local_height, local_root);
                return self.by_chain.get(&chain).expect("checked above");
            }
        }
        self.by_chain.insert(chain, st);
        self.by_chain.get(&chain).expect("just inserted")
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
    cached: &CachedWeightProof,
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
/// [`EscalationRegistry::store_result`].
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
    match &state.cached_weight {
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
            root: None,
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

/// Check a chain-weight proof against the genesis anchor and the tip in dispute. Returns what later
/// headers can be appended to.
pub fn check_weightproof(
    proof: &WeightedChainWeightProof,
    state: &EscalationState,
    genesis_anchor: [u8; 32],
) -> Result<CachedWeightProof, String> {
    // `verify` accepts a proof without the inclusion part, which shows nothing.
    let inner = proof.inclusion_proof.as_ref().ok_or("weightproof carries no inclusion proof")?;
    if !crate::mmr_client::verify_weighted_chain_weight_proof(proof, genesis_anchor) {
        return Err("weightproof failed genesis-anchor check".into());
    }
    if inner.root != proof.root || Some(inner.leaf_count) != proof.height.checked_add(1) {
        return Err("weightproof's inclusion proof is for another root or height".into());
    }
    state.check_claim(proof.height, proof.root)?;
    Ok(CachedWeightProof { height: proof.height, root: proof.root, peaks: inner.peaks.clone() })
}

async fn fetch_and_check_weightproof(
    http: &reqwest::Client,
    base: &str,
    state: &EscalationState,
    genesis_anchor: [u8; 32],
) -> Result<CachedWeightProof, String> {
    let url = format!(
        "{}{}",
        base.trim_end_matches('/'),
        weightproof_path(state.chain, state.heaviest_height)
    );
    let proof: WeightedChainWeightProof = crate::mmr_client::thin_sync::fetch_json(http, &url).await?;
    check_weightproof(&proof, state, genesis_anchor)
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

/// Append one block to a checked chain. Its `prev_mmr_root` must be the root so far.
fn append_leaf(
    chain: &mut CachedWeightProof,
    prev_root: WeightedHash,
    leaf: WeightedHash,
    genesis_anchor: [u8; 32],
) -> Result<(), String> {
    if prev_root != chain.root {
        return Err(format!("block {} does not link to the checked proof", chain.height.saturating_add(1)));
    }
    let count = chain.height.checked_add(1).ok_or("height overflow")?;
    let (peaks, root, _) = network_common::mmr_math::compute_peaks_after_append(
        &chain.peaks,
        count,
        leaf,
        WeightedHash::from_anchor(&genesis_anchor),
    );
    (chain.height, chain.root, chain.peaks) = (count, root, peaks);
    Ok(())
}

/// Extend an already checked proof by headers up to the disputed tip, and compare the result with
/// that tip. No new weight proof is needed: the peaks of the old one plus the headers give the root.
async fn link_headers(
    http: &reqwest::Client,
    base: &str,
    state: &EscalationState,
    mut chain: CachedWeightProof,
    genesis_anchor: [u8; 32],
) -> Result<CachedWeightProof, String> {
    use network_common::common::proofs::{
        decode_shard_blocks, ThinHeadersResponse, ThinShardBlocksResponse,
    };

    let to = state.heaviest_height;
    while chain.height < to {
        let from = chain.height + 1;
        let url = format!("{}{}", base.trim_end_matches('/'), headers_path(state.chain, from));
        // (height, prev root, leaf) of each block sent.
        let blocks: Vec<(u32, WeightedHash, WeightedHash)> = match state.chain {
            EscalationChain::Beacon => {
                let resp: ThinHeadersResponse =
                    crate::mmr_client::thin_sync::fetch_json(http, &url).await?;
                crate::mmr_client::thin_chain::decode_headers_hex(&resp.headers_hex)
                    .map_err(|e| e.to_string())?
                    .iter()
                    .map(|h| (h.height, h.prev_mmr_root, WeightedHash::from_leaf_rbits(&h.pow_hash(), h.bits)))
                    .collect()
            }
            EscalationChain::Shard(id) => {
                let resp: ThinShardBlocksResponse =
                    crate::mmr_client::thin_sync::fetch_json(http, &url).await?;
                decode_shard_blocks(&resp.blocks_hex)?
                    .iter()
                    .map(|b| {
                        let leaf = WeightedHash::from_leaf_rbits(&b.to_header(id).hash(), b.difficulty);
                        (b.height, b.prev_mmr_root, leaf)
                    })
                    .collect()
            }
        };
        if blocks.is_empty() {
            return Err("empty headers batch".into());
        }
        for (height, prev, leaf) in blocks {
            if chain.height == to {
                break; // the Keystone's chain has grown past the disputed tip
            }
            if Some(height) != chain.height.checked_add(1) {
                return Err("headers are not consecutive".into());
            }
            append_leaf(&mut chain, prev, leaf, genesis_anchor)?;
        }
    }
    state.check_claim(chain.height, chain.root)?;
    Ok(chain)
}

/// Execute the next planned action (I/O). Updates `state` phase on success/failure.
///
/// v1 note (design §7): full `ForkProof` is not served over HTTP (`/chain/fork` is siblings-only), so
/// a shallow-fork step always falls through to weight/link.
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
        NextAction::LinkHeaders { heaviest_peer, from_height, to_height, .. } => {
            let linked = match state.cached_weight.clone() {
                Some(c) => link_headers(http, &heaviest_peer, state, c, genesis_anchor).await,
                None => Err("no checked proof to link to".into()),
            };
            match linked {
                Ok(c) => pow_checked(state, c, format!("headers linked {from_height}→{to_height} to a checked weightproof")),
                Err(e) => {
                    log::debug!("divergence escalation: header link failed ({e}); trying a fresh weightproof");
                    state.cached_weight = None;
                    Box::pin(execute_planned_action(http, state, genesis_anchor)).await
                }
            }
        }
        NextAction::FreshWeightProof { heaviest_peer, tip_height, .. } => {
            match fetch_and_check_weightproof(http, &heaviest_peer, state, genesis_anchor).await {
                Ok(c) => pow_checked(state, c, format!("fresh weightproof at height {tip_height} pow-checked")),
                Err(e) => {
                    state.phase = EscalationPhase::Failed;
                    state.last_reason = format!("fresh weightproof failed: {e}");
                    LadderOutcome::Failed { reason: state.last_reason.clone() }
                }
            }
        }
    }
}

fn pow_checked(state: &mut EscalationState, proof: CachedWeightProof, reason: String) -> LadderOutcome {
    state.cached_weight = Some(proof);
    state.phase = EscalationPhase::PowChecked;
    state.last_reason = reason.clone();
    LadderOutcome::PowChecked { reason }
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
                root: Some([*w as u8; 32]),
            })
            .collect()
    }

    fn cached(height: u32) -> CachedWeightProof {
        CachedWeightProof { height, root: WeightedHash::zero(), peaks: vec![] }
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
        let kind = choose_weight_or_link(102, &cached(100));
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
        let kind = choose_weight_or_link(tip, &cached(1));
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
    fn a_checked_tip_is_kept_and_not_checked_again() {
        let mut reg = EscalationRegistry::default();
        let p = peers(&[("a", 1, 10), ("b", 2, 12)]);
        let mut st = reg.begin(EscalationChain::Beacon, p.clone(), 10, Some([1; 32])).clone();
        pow_checked(&mut st, cached(12), "ok".into());
        assert!(reg.store_result(st));
        let st = reg.get_mut(EscalationChain::Beacon).unwrap();
        assert!(st.is_terminal() && !st.is_settled());
        assert!(matches!(plan_next(st), NextAction::Idle));
        // Same dispute next round: still checked. Settled once Filament holds that tip.
        assert!(reg.begin(EscalationChain::Beacon, p, 12, Some([2; 32])).is_settled());
        // A new disputed tip starts again and can link to the checked proof.
        let p = peers(&[("a", 1, 10), ("b", 3, 13)]);
        reg.begin(EscalationChain::Beacon, p, 13, None);
        let st = reg.get_mut(EscalationChain::Beacon).unwrap();
        assert!(st.is_active());
        assert!(matches!(plan_next(st), NextAction::LinkHeaders { from_height: 12, to_height: 13, .. }));
    }

    #[test]
    fn a_result_for_another_tip_is_dropped() {
        let mut reg = EscalationRegistry::default();
        let mut st = reg.begin(EscalationChain::Beacon, peers(&[("a", 1, 10), ("b", 2, 12)]), 10, None).clone();
        reg.begin(EscalationChain::Beacon, peers(&[("a", 1, 10), ("b", 3, 13)]), 10, None);
        pow_checked(&mut st, cached(12), "ok".into());
        assert!(!reg.store_result(st));
        assert!(reg.get(EscalationChain::Beacon).unwrap().is_active());
    }

    #[test]
    fn the_message_goes_with_the_last_open_disagreement() {
        let mut reg = EscalationRegistry::default();
        assert!(!reg.close(EscalationChain::Beacon));
        reg.mark_open(EscalationChain::Beacon);
        reg.mark_open(EscalationChain::Shard(3));
        assert!(!reg.close(EscalationChain::Beacon));
        assert!(reg.close(EscalationChain::Shard(3)));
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
