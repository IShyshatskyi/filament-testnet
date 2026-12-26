//! Short-address registry slot proofs for Filament (S4 / D-4).
//!
//! After [`super::thin_epoch::verify_epoch_record`] accepts an epoch-start beacon block, the same
//! [`ThinEpochRecordResponse`]'s `record_proof.sam_registry_root` (when present) is the Merkle root
//! over `S(e)`. Keystone serves `GET /sam/slots/{id}?epoch=N` as a [`ThinSamSlotResponse`]; Filament
//! checks the depth-15 path against that root and never trusts the node's bare address claim.
//!
//! IPP discovery (D6 / OQ-16 P-2): `provider_pk = slot.address` once the proof verifies. When the
//! response carries `meta_hex`, Filament verifies it against `proof.meta_hash` and may open with
//! that endpoint (no pasted URL). Free (zero-address) slots are refused for escrow open.

use network_common::common::proofs::{SamSlotsListResponse, SamWorkingSlotResponse, ThinSamSlotResponse};
use network_common::transaction::{
    verify_meta_preimage, SamProviderMeta, SamSlotProof, EMPTY_SAM_SLOT_META_HASH,
};

use crate::mmr_client::thin_chain::{ThinBeaconState, ThinSyncError};
use crate::mmr_client::thin_epoch::{
    fetch_epoch_record_catching_up, newest_trusted_epoch,
};
use crate::mmr_client::thin_sync::fetch_json;

/// Proven SAM slot plus optional verified provider metadata (P2-FILAMENT-1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedSamSlot {
    pub proof: SamSlotProof,
    pub meta: Option<SamProviderMeta>,
}

/// `proof` places `slot_id → address` (+ `meta_hash`) under `root` (the SAM registry root from a
/// verified epoch record). Refuses a mismatched epoch, a proof for another slot than the one asked,
/// a wrong root, or a path that does not recompute to `root`. When `meta_hex` is present it must match `proof.meta_hash`.
pub fn verify_sam_slot(
    epoch: u32,
    slot_id: u16,
    root: &[u8; 32],
    resp: &ThinSamSlotResponse,
) -> Result<ResolvedSamSlot, ThinSyncError> {
    let bad = |m: &str| ThinSyncError::BadResponse(m.to_string());
    if resp.epoch != epoch {
        return Err(bad("the slot response is not for the epoch asked"));
    }
    if resp.proof.slot_id != slot_id {
        return Err(bad("the slot response is not for the slot asked"));
    }
    if &resp.registry_root != root {
        return Err(bad("the slot response carries a different registry root than the verified epoch"));
    }
    if !resp.proof.verify(root) {
        return Err(bad("the SAM slot proof does not verify under the registry root"));
    }
    let meta = match (&resp.meta_hex, resp.proof.meta_hash == EMPTY_SAM_SLOT_META_HASH) {
        (None, true) => None,
        (Some(hex_s), false) => {
            let bytes = hex::decode(hex_s.trim()).map_err(|_| bad("meta_hex is not valid hex"))?;
            verify_meta_preimage(&resp.proof.meta_hash, &bytes)
                .map_err(|e| bad(&format!("slot meta preimage: {e}")))?
        }
        (None, false) => {
            return Err(bad(
                "slot commits a non-empty meta_hash but the response has no meta_hex preimage",
            ));
        }
        (Some(_), true) => {
            return Err(bad("slot meta_hex is present but meta_hash is the empty sentinel"));
        }
    };
    Ok(ResolvedSamSlot {
        proof: resp.proof.clone(),
        meta,
    })
}

/// Fetch and verify one slot against a registry root Filament already trusts from an epoch record.
pub async fn fetch_sam_slot(
    http: &reqwest::Client,
    urls: &[String],
    epoch: u32,
    slot_id: u16,
    root: &[u8; 32],
) -> Result<ResolvedSamSlot, String> {
    let mut last = String::from("no Keystone answered");
    for url in urls {
        let resp: Result<ThinSamSlotResponse, String> =
            fetch_json(http, &format!("{url}/sam/slots/{slot_id}?epoch={epoch}"))
                .await
                .map_err(|e| e.to_string());
        match resp.and_then(|r| verify_sam_slot(epoch, slot_id, root, &r).map_err(|e| e.to_string())) {
            Ok(resolved) => return Ok(resolved),
            Err(e) => last = format!("{url}: {e}"),
        }
    }
    Err(last)
}

/// Occupied SAM slots under the newest trusted epoch (discovery browser).
///
/// Fetches Keystone `GET /sam/slots?epoch=N` and refuses a response whose `registry_root` does not
/// match the verified epoch coinbase root. Entries are address-only; open still proves each slot.
pub async fn list_provider_slots(
    http: &reqwest::Client,
    urls: &[String],
    beacon: &ThinBeaconState,
    bitcoin_anchor_hash: [u8; 32],
    epoch_length: u32,
) -> Result<SamSlotsListResponse, String> {
    let epoch = newest_trusted_epoch(beacon, epoch_length);
    if epoch == 0 {
        return Err(
            "no trusted beacon epoch yet — wait until the chain is at least one full epoch deep"
                .into(),
        );
    }
    let resp =
        fetch_epoch_record_catching_up(http, urls, beacon, bitcoin_anchor_hash, epoch_length, epoch)
            .await?;
    let root = resp.record_proof.sam_registry_root.ok_or_else(|| {
        format!("epoch {epoch}'s coinbase has no SAM registry root (0x0022) — cannot list slots")
    })?;
    let mut last = String::from("no Keystone answered");
    for url in urls {
        let list: Result<SamSlotsListResponse, String> =
            fetch_json(http, &format!("{url}/sam/slots?epoch={epoch}"))
                .await
                .map_err(|e| e.to_string());
        match list {
            Ok(body) if body.epoch == epoch && body.registry_root == root => return Ok(body),
            Ok(body) if body.epoch != epoch => {
                last = format!("{url}: slot list epoch {} ≠ trusted {epoch}", body.epoch);
            }
            Ok(_) => {
                last = format!("{url}: slot list registry_root does not match the verified epoch");
            }
            Err(e) => last = format!("{url}: {e}"),
        }
    }
    Err(last)
}

/// Live working-ledger fields for an occupied slot (`GET /sam/working-slots/{id}`).
///
/// Used by Release to resolve the SAR-10 refund from Keystone rather than trusting a typed or
/// localStorage amount. Not proof-backed — the ledger still refuses a wrong refund at apply time.
pub async fn fetch_working_slot(
    http: &reqwest::Client,
    urls: &[String],
    slot_id: u16,
) -> Result<SamWorkingSlotResponse, String> {
    if urls.is_empty() {
        return Err("no Keystone endpoints configured — cannot look up the slot deposit".into());
    }
    let mut last = String::from("no Keystone answered");
    for url in urls {
        let resp: Result<SamWorkingSlotResponse, String> =
            fetch_json(http, &format!("{url}/sam/working-slots/{slot_id}"))
                .await
                .map_err(|e| e.to_string());
        match resp {
            Ok(body) if body.slot_id == slot_id => return Ok(body),
            Ok(body) => {
                last = format!(
                    "{url}: working-slot response is for slot {} (asked {slot_id})",
                    body.slot_id
                );
            }
            Err(e) => last = format!("{url}: {e}"),
        }
    }
    Err(last)
}

/// Resolve `refund_atoms` against the live working-ledger deposit (SAR-10 authority).
///
/// When `claimed` is `Some`, it must equal the live deposit; when `None`, the live deposit is used.
pub async fn resolve_release_refund(
    http: &reqwest::Client,
    urls: &[String],
    slot_id: u16,
    claimed: Option<u64>,
) -> Result<u64, String> {
    let live = fetch_working_slot(http, urls, slot_id).await?;
    if live.deposit_atoms == 0 {
        return Err(format!(
            "short-address slot {slot_id} reports deposit 0 — cannot Release"
        ));
    }
    if let Some(claimed) = claimed {
        if claimed != live.deposit_atoms {
            return Err(format!(
                "refund_atoms {claimed} does not match the live deposit {} for slot {slot_id}",
                live.deposit_atoms
            ));
        }
    }
    Ok(live.deposit_atoms)
}

/// Resolve an occupied SAM slot to its provider address (and optional meta) for IPP open.
///
/// Uses the newest **trusted** beacon governance epoch, requires that epoch's coinbase to carry a
/// SAM registry root, verifies a depth-15 slot proof against it, and refuses a free (zero) address.
pub async fn resolve_provider_slot(
    http: &reqwest::Client,
    urls: &[String],
    beacon: &ThinBeaconState,
    bitcoin_anchor_hash: [u8; 32],
    epoch_length: u32,
    slot_id: u16,
) -> Result<ResolvedSamSlot, String> {
    let epoch = newest_trusted_epoch(beacon, epoch_length);
    if epoch == 0 {
        return Err(
            "no trusted beacon epoch yet — wait until the chain is at least one full epoch deep"
                .into(),
        );
    }
    let resp =
        fetch_epoch_record_catching_up(http, urls, beacon, bitcoin_anchor_hash, epoch_length, epoch)
            .await?;
    let root = resp.record_proof.sam_registry_root.ok_or_else(|| {
        format!(
            "epoch {epoch}'s coinbase has no SAM registry root (0x0022) — cannot resolve slot {slot_id}"
        )
    })?;
    let resolved = fetch_sam_slot(http, urls, epoch, slot_id, &root).await?;
    if resolved.proof.address == [0u8; 32] {
        return Err(format!(
            "SAM slot {slot_id} is free in epoch {epoch} — pick an occupied provider slot"
        ));
    }
    Ok(resolved)
}

#[cfg(test)]
mod tests {
    use super::*;
    use network_common::transaction::{
        empty_registry_merkle_root, meta_hash_of_encoded, prove_sam_slot, registry_merkle_root,
        SamProviderMeta, SamSlotTable, SamTableSlot,
    };
    use secp256k1::{Keypair, Secp256k1, SecretKey};

    fn addr(seed: u8) -> [u8; 32] {
        let secp = Secp256k1::new();
        let mut sk = [0u8; 32];
        sk[31] = seed.max(1);
        let kp = Keypair::from_secret_key(&secp, &SecretKey::from_slice(&sk).unwrap());
        kp.x_only_public_key().0.serialize()
    }

    #[test]
    fn a_honest_slot_proof_verifies_and_a_tampered_one_does_not() {
        let a = addr(4);
        let table = SamSlotTable::from_entries([(2, a)]).unwrap();
        let root = registry_merkle_root(&table);
        let proof = prove_sam_slot(&table, 2).unwrap();
        let resp = ThinSamSlotResponse {
            epoch: 3,
            registry_root: root,
            proof: proof.clone(),
            meta_hex: None,
        };
        assert_eq!(verify_sam_slot(3, 2, &root, &resp).unwrap().proof, proof);

        let mut wrong_epoch = resp.clone();
        wrong_epoch.epoch = 4;
        assert!(verify_sam_slot(3, 2, &root, &wrong_epoch).is_err());

        let mut wrong_root = resp.clone();
        wrong_root.registry_root = empty_registry_merkle_root();
        assert!(verify_sam_slot(3, 2, &root, &wrong_root).is_err());

        let mut forged = resp;
        forged.proof.address = addr(9);
        assert!(verify_sam_slot(3, 2, &root, &forged).is_err());
    }

    #[test]
    fn a_valid_proof_of_another_slot_is_refused() {
        let table = SamSlotTable::from_entries([(2, addr(4)), (7, addr(9))]).unwrap();
        let root = registry_merkle_root(&table);
        let resp = ThinSamSlotResponse {
            epoch: 3,
            registry_root: root,
            proof: prove_sam_slot(&table, 7).unwrap(),
            meta_hex: None,
        };
        assert!(verify_sam_slot(3, 7, &root, &resp).is_ok());
        let err = verify_sam_slot(3, 2, &root, &resp).unwrap_err().to_string();
        assert!(err.contains("not for the slot asked"), "{err}");
    }

    #[test]
    fn occupied_slot_address_is_nonzero() {
        let a = addr(7);
        let table = SamSlotTable::from_entries([(42, a)]).unwrap();
        let proof = prove_sam_slot(&table, 42).unwrap();
        assert_ne!(proof.address, [0u8; 32]);
        let free = prove_sam_slot(&table, 99).unwrap();
        assert_eq!(free.address, [0u8; 32]);
    }

    #[test]
    fn meta_hex_must_match_the_proven_meta_hash() {
        let a = addr(4);
        let meta = SamProviderMeta {
            endpoint: "https://p.example".into(),
            terms_hash: [3u8; 32],
            schemes: vec![0, 1],
            label: String::new(),
        };
        let enc = meta.encode().unwrap();
        let hash = meta_hash_of_encoded(&enc);
        let table = SamSlotTable::from_slot_entries([(
            2,
            SamTableSlot {
                address: a,
                meta_hash: hash,
                meta: Some(enc.clone()),
            },
        )])
        .unwrap();
        let root = registry_merkle_root(&table);
        let proof = prove_sam_slot(&table, 2).unwrap();
        let resp = ThinSamSlotResponse {
            epoch: 1,
            registry_root: root,
            proof: proof.clone(),
            meta_hex: Some(hex::encode(&enc)),
        };
        let resolved = verify_sam_slot(1, 2, &root, &resp).unwrap();
        assert_eq!(resolved.proof, proof);
        assert_eq!(resolved.meta.as_ref().unwrap().endpoint, "https://p.example");

        let mut missing = resp.clone();
        missing.meta_hex = None;
        assert!(verify_sam_slot(1, 2, &root, &missing).is_err());

        let mut bad = resp;
        bad.meta_hex = Some(hex::encode(b"not-a-meta-record"));
        assert!(verify_sam_slot(1, 2, &root, &bad).is_err());
    }
}
