//! SAM operator publish paths: `Rent`, `Reassess`, `Release` and `SetMeta` (OQ-16 P-2).
//!
//! - `POST /sam/set-meta` — owners publish provider meta so Filament can open without a paste
//!   once the next epoch puts the slot's meta into `S(e)`.
//! - `POST /sam/rent` — take a free assignable slot; the deposit leaves the transaction's value
//!   (SAR-10) and is held by the registry until `Release`.
//! - `POST /sam/reassess` — owner restates the value and optionally points the slot elsewhere.
//! - `POST /sam/release` — owner frees the slot; the deposit enters the transaction's value.

use bitcoin::secp256k1::SecretKey;
use network_common::blocks::ShardBlockBody;
use network_common::transaction::{
    meta_hash_of_encoded, ExtensionRecord, SamOp, SamProviderMeta, EMPTY_SAM_SLOT_META_HASH,
    FIRST_ASSIGNABLE_SAM_SLOT, MAX_SAM_SLOTS, VALIDITY_EXTENSION_PAYLOAD_LEN,
};
use network_common::transaction::types::{Transaction, TxInput, TxOutput};
use serde::{Deserialize, Serialize};

use crate::mmr_client::filament_wallet::{
    min_fee_atoms_for_size, FilamentWallet, SignedSend, UtxoEntry, ATOMS_PER_COIN,
};
use crate::wallet::transaction_builder::SchnorrSigner;

/// Request body for `POST /sam/set-meta` (and [`FilamentWallet::sign_sam_set_meta`]).
#[derive(Debug, Clone, Deserialize)]
pub struct SamSetMetaRequest {
    pub slot_id: u16,
    /// Absolute provider URL. Required unless [`Self::clear`] is true.
    #[serde(default)]
    pub endpoint: String,
    /// 64-hex terms document hash; omitted / empty ⇒ all-zero (“no terms yet”).
    #[serde(default)]
    pub terms_hash_hex: String,
    /// Scheme catalog ids (default `[0]` = native escrow IPP). Ignored when clearing.
    #[serde(default)]
    pub schemes: Option<Vec<u8>>,
    #[serde(default)]
    pub label: String,
    /// Clear on-chain meta (`meta_hash = 0³²`).
    #[serde(default)]
    pub clear: bool,
    /// Fee override in atoms; when omitted, TX-12 floor for the signed size is used.
    #[serde(default)]
    pub fee_atoms: Option<u64>,
}

/// Result of a signed (not yet submitted) SetMeta transaction.
#[derive(Debug, Clone, Serialize)]
pub struct SamSetMetaSigned {
    pub txid: String,
    pub tx_hex: String,
    pub fee_atoms: u64,
    pub slot_id: u16,
    pub meta_hash_hex: String,
    pub cleared: bool,
    #[serde(skip)]
    pub tx: Transaction,
    #[serde(skip)]
    pub bytes: Vec<u8>,
    #[serde(skip)]
    pub spent_outpoints: Vec<crate::mmr_client::filament_wallet::SpentOutpoint>,
}

impl SamSetMetaSigned {
    pub fn from_signed(signed: SignedSend, slot_id: u16, meta_hash: [u8; 32], cleared: bool, fee_atoms: u64) -> Self {
        Self {
            txid: signed.txid,
            tx_hex: hex::encode(&signed.bytes),
            fee_atoms,
            slot_id,
            meta_hash_hex: hex::encode(meta_hash),
            cleared,
            tx: signed.tx,
            bytes: signed.bytes,
            spent_outpoints: signed.spent_outpoints,
        }
    }
}

/// Encode the meta body (or `None` when clearing). Refuses a clear+endpoint mix and bad shapes.
pub fn encode_set_meta_body(req: &SamSetMetaRequest) -> Result<(Option<Vec<u8>>, [u8; 32]), String> {
    if !(FIRST_ASSIGNABLE_SAM_SLOT..MAX_SAM_SLOTS).contains(&req.slot_id) {
        return Err(format!(
            "slot_id {} is outside assignable range {FIRST_ASSIGNABLE_SAM_SLOT}..{MAX_SAM_SLOTS}",
            req.slot_id
        ));
    }
    if req.clear {
        if !req.endpoint.trim().is_empty() {
            return Err("clear=true cannot be combined with an endpoint".into());
        }
        return Ok((None, EMPTY_SAM_SLOT_META_HASH));
    }
    let endpoint = req.endpoint.trim();
    if endpoint.is_empty() {
        return Err("endpoint is required unless clear=true".into());
    }
    let terms_hash = parse_terms_hash(&req.terms_hash_hex)?;
    let schemes = req.schemes.clone().unwrap_or_else(|| vec![0]);
    let meta = SamProviderMeta::new(endpoint, terms_hash, schemes, req.label.trim())
        .map_err(|e| e.to_string())?;
    let enc = meta.encode().map_err(|e| e.to_string())?;
    let hash = meta_hash_of_encoded(&enc);
    Ok((Some(enc), hash))
}

fn parse_terms_hash(hex_s: &str) -> Result<[u8; 32], String> {
    let t = hex_s.trim();
    if t.is_empty() {
        return Ok([0u8; 32]);
    }
    let bytes = hex::decode(t).map_err(|e| format!("terms_hash_hex: {e}"))?;
    if bytes.len() != 32 {
        return Err(format!("terms_hash_hex must be 32 bytes, got {}", bytes.len()));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn parse_xonly_hex(hex_s: &str, what: &str) -> Result<[u8; 32], String> {
    let t = hex_s.trim();
    if t.is_empty() {
        return Err(format!("{what} is required"));
    }
    let bytes = hex::decode(t).map_err(|e| format!("{what}: {e}"))?;
    if bytes.len() != 32 {
        return Err(format!("{what} must be 32 bytes, got {}", bytes.len()));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    // Shape check matches SamOp::check_shape (valid x-only).
    secp256k1::XOnlyPublicKey::from_slice(&out)
        .map_err(|_| format!("{what} is not a valid x-only public key"))?;
    Ok(out)
}

/// Request body for `POST /sam/rent` (and [`FilamentWallet::sign_sam_rent`]).
#[derive(Debug, Clone, Deserialize)]
pub struct SamRentRequest {
    pub slot_id: u16,
    /// SHI atoms locked with the registry until `Release`.
    pub deposit_atoms: u64,
    /// Self-assessed value recorded on the slot (S2: no tax yet; S3 Harberger uses this).
    pub self_assessed_value_atoms: u64,
    /// Optional 64-hex short address; omitted / empty ⇒ this wallet's address.
    #[serde(default)]
    pub address_hex: String,
    /// Fee override in atoms; when omitted, TX-12 floor for the signed size is used.
    #[serde(default)]
    pub fee_atoms: Option<u64>,
}

/// Result of a signed (not yet submitted) Rent transaction.
#[derive(Debug, Clone, Serialize)]
pub struct SamRentSigned {
    pub txid: String,
    pub tx_hex: String,
    pub fee_atoms: u64,
    pub slot_id: u16,
    pub deposit_atoms: u64,
    pub self_assessed_value_atoms: u64,
    pub address_hex: String,
    pub owner_hex: String,
    #[serde(skip)]
    pub tx: Transaction,
    #[serde(skip)]
    pub bytes: Vec<u8>,
    #[serde(skip)]
    pub spent_outpoints: Vec<crate::mmr_client::filament_wallet::SpentOutpoint>,
}

impl SamRentSigned {
    fn from_signed(
        signed: SignedSend,
        slot_id: u16,
        deposit: u64,
        self_assessed: u64,
        address: [u8; 32],
        owner: [u8; 32],
        fee_atoms: u64,
    ) -> Self {
        Self {
            txid: signed.txid,
            tx_hex: hex::encode(&signed.bytes),
            fee_atoms,
            slot_id,
            deposit_atoms: deposit,
            self_assessed_value_atoms: self_assessed,
            address_hex: hex::encode(address),
            owner_hex: hex::encode(owner),
            tx: signed.tx,
            bytes: signed.bytes,
            spent_outpoints: signed.spent_outpoints,
        }
    }
}

fn check_assignable(slot_id: u16) -> Result<(), String> {
    if (FIRST_ASSIGNABLE_SAM_SLOT..MAX_SAM_SLOTS).contains(&slot_id) {
        Ok(())
    } else {
        Err(format!(
            "slot_id {slot_id} is outside assignable range {FIRST_ASSIGNABLE_SAM_SLOT}..{MAX_SAM_SLOTS}"
        ))
    }
}

/// Request body for `POST /sam/reassess` (owner only).
#[derive(Debug, Clone, Deserialize)]
pub struct SamReassessRequest {
    pub slot_id: u16,
    /// New self-assessed value recorded on the slot.
    pub self_assessed_value_atoms: u64,
    /// Optional new 64-hex short address; omitted / empty keeps the current one.
    #[serde(default)]
    pub address_hex: String,
    #[serde(default)]
    pub fee_atoms: Option<u64>,
}

/// Request body for `POST /sam/release` (owner only).
#[derive(Debug, Clone, Deserialize)]
pub struct SamReleaseRequest {
    pub slot_id: u16,
    /// Optional client hint; when set it must equal the live working-ledger deposit. When omitted,
    /// Filament's HTTP/Tauri handlers resolve the refund from Keystone `GET /sam/working-slots/{id}`.
    #[serde(default)]
    pub refund_atoms: Option<u64>,
    #[serde(default)]
    pub fee_atoms: Option<u64>,
}

/// Result of a signed (not yet submitted) `Reassess` or `Release`.
#[derive(Debug, Clone, Serialize)]
pub struct SamOwnerOpSigned {
    pub txid: String,
    pub tx_hex: String,
    pub fee_atoms: u64,
    pub slot_id: u16,
    /// `reassess` or `release`.
    pub op: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub self_assessed_value_atoms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refund_atoms: Option<u64>,
    #[serde(skip)]
    pub tx: Transaction,
    #[serde(skip)]
    pub bytes: Vec<u8>,
    #[serde(skip)]
    pub spent_outpoints: Vec<crate::mmr_client::filament_wallet::SpentOutpoint>,
}

impl SamOwnerOpSigned {
    fn from_signed(signed: SignedSend, op: &SamOp, fee_atoms: u64) -> Self {
        let (name, value, address, refund) = match op {
            SamOp::Reassess { self_assessed_value, address, .. } => {
                ("reassess", Some(*self_assessed_value), address.map(hex::encode), None)
            }
            SamOp::Release { refund, .. } => ("release", None, None, Some(*refund)),
            SamOp::Rent { .. } => ("rent", None, None, None),
            SamOp::SetMeta { .. } => ("set_meta", None, None, None),
        };
        Self {
            txid: signed.txid,
            tx_hex: hex::encode(&signed.bytes),
            fee_atoms,
            slot_id: op.slot_id(),
            op: name,
            self_assessed_value_atoms: value,
            address_hex: address,
            refund_atoms: refund,
            tx: signed.tx,
            bytes: signed.bytes,
            spent_outpoints: signed.spent_outpoints,
        }
    }
}

/// TX-12 size for fee estimation, before signing: the slot operation's record and the validity window (these
/// transactions always carry an expiry) are counted, witnesses assumed Schnorr.
fn estimate_size(n_inputs: usize, n_outputs: usize, op: &SamOp) -> u64 {
    let record = |payload: usize| (ExtensionRecord::HEADER_SIZE + payload) as u64;
    let wit: u64 = n_inputs as u64 * (4 + 65);
    28 + n_outputs as u64 * 40 + n_inputs as u64 * 6 + wit
        + record(VALIDITY_EXTENSION_PAYLOAD_LEN)
        + record(op.to_extension().payload.len())
}

impl FilamentWallet {
    /// Build and Schnorr-sign a beacon `SetMeta` using one or more of this wallet's beacon UTXOs.
    ///
    /// The wallet's hot key must be the slot's **owner** (SAR-8); the ledger refuses otherwise.
    /// Change returns to the wallet address. Nothing is submitted.
    pub fn sign_sam_set_meta(
        &self,
        req: &SamSetMetaRequest,
        current_height: u32,
    ) -> Result<SamSetMetaSigned, String> {
        let (meta_body, meta_hash) = encode_set_meta_body(req)?;
        let op = SamOp::SetMeta {
            slot_id: req.slot_id,
            meta: meta_body,
        };
        let (signed, fee) = self.sign_owner_op(&op, req.fee_atoms, current_height)?;
        Ok(SamSetMetaSigned::from_signed(
            signed,
            req.slot_id,
            meta_hash,
            req.clear,
            fee,
        ))
    }

    /// Build and Schnorr-sign a beacon `Reassess`: restate the slot's value and optionally point it
    /// at a new address. The wallet's hot key must be the slot's owner (SAR-8). Nothing is submitted.
    pub fn sign_sam_reassess(
        &self,
        req: &SamReassessRequest,
        current_height: u32,
    ) -> Result<SamOwnerOpSigned, String> {
        check_assignable(req.slot_id)?;
        if req.self_assessed_value_atoms == 0 {
            return Err("self_assessed_value_atoms must be greater than 0".into());
        }
        let address = if req.address_hex.trim().is_empty() {
            None
        } else {
            Some(parse_xonly_hex(&req.address_hex, "address_hex")?)
        };
        let op = SamOp::Reassess {
            slot_id: req.slot_id,
            self_assessed_value: req.self_assessed_value_atoms,
            address,
        };
        let (signed, fee) = self.sign_owner_op(&op, req.fee_atoms, current_height)?;
        Ok(SamOwnerOpSigned::from_signed(signed, &op, fee))
    }

    /// Build and Schnorr-sign a beacon `Release`: free the slot and take its deposit back.
    ///
    /// `refund` must equal the deposit the registry holds for the slot (SAR-10, no tax in S2);
    /// the ledger refuses any other amount. Callers that talk to Keystone should resolve `refund`
    /// via [`crate::mmr_client::thin_sam::resolve_release_refund`] first — this signer only checks
    /// `refund > 0`. The refund enters the transaction's value and returns to the wallet with the
    /// change. Nothing is submitted.
    pub fn sign_sam_release(
        &self,
        req: &SamReleaseRequest,
        refund: u64,
        current_height: u32,
    ) -> Result<SamOwnerOpSigned, String> {
        check_assignable(req.slot_id)?;
        if refund == 0 {
            return Err("refund must equal the slot's deposit (greater than 0)".into());
        }
        if let Some(claimed) = req.refund_atoms {
            if claimed != refund {
                return Err(format!(
                    "refund_atoms {claimed} does not match the resolved deposit {refund}"
                ));
            }
        }
        let op = SamOp::Release {
            slot_id: req.slot_id,
            refund,
        };
        let (signed, fee) = self.sign_owner_op(&op, req.fee_atoms, current_height)?;
        Ok(SamOwnerOpSigned::from_signed(signed, &op, fee))
    }

    /// Sign a beacon transaction that carries one owner-only `SamOp` (`SetMeta`, `Reassess`,
    /// `Release`). Every input pays this wallet, so the owner input of SAR-8 is present; one change
    /// output returns `inputs + refund − fee` to the wallet.
    fn sign_owner_op(
        &self,
        op: &SamOp,
        fee_override: Option<u64>,
        current_height: u32,
    ) -> Result<(SignedSend, u64), String> {
        let key = self.with_signing_key(|k| *k).map_err(|_| {
            "no signing key attached — unlock the hot key (desktop) or start Filament with --signing-key-file"
                .to_string()
        })?;
        op.check_shape().map_err(|e| e.to_string())?;
        let (_, refund) = op.registry_flow();

        let own = bitcoin::secp256k1::Keypair::from_secret_key(&bitcoin::secp256k1::Secp256k1::new(), &key)
            .x_only_public_key()
            .0
            .serialize();
        let self_addr = self.own_recipient()?;
        if self_addr != own {
            return Err(
                "wallet address does not match the hot key — cannot prove slot ownership".into(),
            );
        }

        let fee_guess = fee_override.unwrap_or_else(|| min_fee_atoms_for_size(estimate_size(1, 2, op)));
        let selected = self.select_beacon_utxos(0, fee_guess)?;
        let in_atoms: Vec<u64> = selected
            .iter()
            .map(|u| (u.value * ATOMS_PER_COIN).round() as u64)
            .collect();
        let total_in: u64 = in_atoms.iter().sum();

        let fee = fee_override.unwrap_or_else(|| min_fee_atoms_for_size(estimate_size(selected.len(), 2, op)));
        let available = total_in
            .checked_add(refund)
            .ok_or_else(|| "inputs + refund overflow".to_string())?;
        if available <= fee {
            return Err(format!(
                "insufficient beacon funds for fee: have {available} need more than {fee}"
            ));
        }
        let change = available - fee;

        let inputs: Vec<TxInput> = selected
            .iter()
            .map(|u| TxInput {
                prev_height: u.height,
                prev_output_idx: u.output_idx,
            })
            .collect();
        let outputs = vec![TxOutput {
            value: change,
            recipient: self_addr,
        }];

        let tx = Transaction {
            version: 1,
            inputs,
            outputs,
            locktime: current_height,
            expiration_height: current_height.saturating_add(144),
            witnesses: Vec::new(),
            extensions: vec![op.to_extension()],
        };

        let keys: Vec<SecretKey> = (0..tx.inputs.len()).map(|_| key).collect();
        let prevouts: Vec<(u64, [u8; 32])> = in_atoms.iter().map(|&v| (v, own)).collect();
        let witnesses = SchnorrSigner::sign_transaction(&tx, &keys, 0, &prevouts)?;
        let mut signed_tx = tx;
        signed_tx.witnesses = witnesses;

        let size = ShardBlockBody::tx_wire_size(&signed_tx) as u64;
        let floor = min_fee_atoms_for_size(size);
        if fee < floor {
            return Err(format!("fee {fee} is below TX-12 floor {floor} for a {size}-byte tx"));
        }

        let bytes = signed_tx.serialize_with_witnesses();
        let txid = hex::encode(signed_tx.txid(0).0);
        let spent = signed_tx
            .inputs
            .iter()
            .map(|i| crate::mmr_client::filament_wallet::SpentOutpoint {
                height: i.prev_height,
                output_idx: i.prev_output_idx,
            })
            .collect();
        Ok((
            SignedSend {
                txid,
                tx: signed_tx,
                bytes,
                spent_outpoints: spent,
                input_atoms: in_atoms,
            },
            fee,
        ))
    }

    /// Build and Schnorr-sign a beacon `Rent` that takes a free slot.
    ///
    /// The wallet's hot key becomes the slot **owner**. `address_hex` may point elsewhere;
    /// when empty it defaults to this wallet. The deposit leaves the transaction's value
    /// (`inputs = outputs + fee + deposit`). Nothing is submitted.
    pub fn sign_sam_rent(
        &self,
        req: &SamRentRequest,
        current_height: u32,
    ) -> Result<SamRentSigned, String> {
        if !(FIRST_ASSIGNABLE_SAM_SLOT..MAX_SAM_SLOTS).contains(&req.slot_id) {
            return Err(format!(
                "slot_id {} is outside assignable range {FIRST_ASSIGNABLE_SAM_SLOT}..{MAX_SAM_SLOTS}",
                req.slot_id
            ));
        }
        if req.deposit_atoms == 0 {
            return Err("deposit_atoms must be greater than 0".into());
        }
        if req.self_assessed_value_atoms == 0 {
            return Err("self_assessed_value_atoms must be greater than 0".into());
        }

        let key = self.with_signing_key(|k| *k).map_err(|_| {
            "no signing key attached — unlock the hot key (desktop) or start Filament with --signing-key-file"
                .to_string()
        })?;
        let own = bitcoin::secp256k1::Keypair::from_secret_key(&bitcoin::secp256k1::Secp256k1::new(), &key)
            .x_only_public_key()
            .0
            .serialize();
        let self_addr = self.own_recipient()?;
        if self_addr != own {
            return Err(
                "wallet address does not match the hot key — cannot prove ownership of rented slot".into(),
            );
        }
        let address = if req.address_hex.trim().is_empty() {
            self_addr
        } else {
            parse_xonly_hex(&req.address_hex, "address_hex")?
        };
        let owner = self_addr;

        let op = SamOp::Rent {
            slot_id: req.slot_id,
            address,
            owner,
            self_assessed_value: req.self_assessed_value_atoms,
            deposit: req.deposit_atoms,
        };
        op.check_shape().map_err(|e| e.to_string())?;

        // +1 atom so selection leaves room for a positive change output (ST-2).
        let fee_guess = req
            .fee_atoms
            .unwrap_or_else(|| min_fee_atoms_for_size(estimate_size(1, 2, &op)))
            .saturating_add(1);
        let selected = self.select_beacon_utxos(req.deposit_atoms, fee_guess)?;
        let in_atoms: Vec<u64> = selected
            .iter()
            .map(|u| (u.value * ATOMS_PER_COIN).round() as u64)
            .collect();
        let total_in: u64 = in_atoms.iter().sum();

        let fee = req.fee_atoms.unwrap_or_else(|| {
            min_fee_atoms_for_size(estimate_size(selected.len(), 2, &op))
        });
        let need = req
            .deposit_atoms
            .checked_add(fee)
            .ok_or_else(|| "deposit + fee overflow".to_string())?;
        // ST-2 needs ≥1 output; zero-value change is refused — keep a positive change output.
        if total_in <= need {
            return Err(format!(
                "insufficient beacon funds for rent: have {total_in} need more than {need} (deposit + fee + change)"
            ));
        }
        let change = total_in - need;

        let inputs: Vec<TxInput> = selected
            .iter()
            .map(|u| TxInput {
                prev_height: u.height,
                prev_output_idx: u.output_idx,
            })
            .collect();
        let outputs = vec![TxOutput {
            value: change,
            recipient: self_addr,
        }];

        let tx = Transaction {
            version: 1,
            inputs,
            outputs,
            locktime: current_height,
            expiration_height: current_height.saturating_add(144),
            witnesses: Vec::new(),
            extensions: vec![op.to_extension()],
        };

        let keys: Vec<SecretKey> = (0..tx.inputs.len()).map(|_| key).collect();
        let prevouts: Vec<(u64, [u8; 32])> = in_atoms.iter().map(|&v| (v, own)).collect();
        let witnesses = SchnorrSigner::sign_transaction(&tx, &keys, 0, &prevouts)?;
        let mut signed_tx = tx;
        signed_tx.witnesses = witnesses;

        let size = ShardBlockBody::tx_wire_size(&signed_tx) as u64;
        let floor = min_fee_atoms_for_size(size);
        if fee < floor {
            return Err(format!("fee {fee} is below TX-12 floor {floor} for a {size}-byte tx"));
        }

        let bytes = signed_tx.serialize_with_witnesses();
        let txid = hex::encode(signed_tx.txid(0).0);
        let spent = signed_tx
            .inputs
            .iter()
            .map(|i| crate::mmr_client::filament_wallet::SpentOutpoint {
                height: i.prev_height,
                output_idx: i.prev_output_idx,
            })
            .collect();
        let signed = SignedSend {
            txid,
            tx: signed_tx,
            bytes,
            spent_outpoints: spent,
            input_atoms: in_atoms,
        };
        Ok(SamRentSigned::from_signed(
            signed,
            req.slot_id,
            req.deposit_atoms,
            req.self_assessed_value_atoms,
            address,
            owner,
            fee,
        ))
    }

    fn own_recipient(&self) -> Result<[u8; 32], String> {
        let bytes = hex::decode(self.address()).map_err(|e| format!("wallet address hex: {e}"))?;
        if bytes.len() != 32 {
            return Err(format!("wallet address must be 32 bytes, got {}", bytes.len()));
        }
        let mut a = [0u8; 32];
        a.copy_from_slice(&bytes);
        Ok(a)
    }
}

/// Helper for unit tests: one confirmed beacon coin.
#[cfg(test)]
pub fn test_beacon_utxo(height: u32, coins: f64) -> UtxoEntry {
    UtxoEntry {
        height,
        output_idx: 0,
        value: coins,
        confirmations: 10,
        coinbase: false,
        matures_in: 0,
        shard_id: 0,
        beacon: true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use network_common::transaction::{find_sam_op, SamOp};

    fn wallet_with_coin(seed: u8, coins: f64) -> FilamentWallet {
        let key = SecretKey::from_slice(&[seed; 32]).unwrap();
        let me = bitcoin::secp256k1::Keypair::from_secret_key(&bitcoin::secp256k1::Secp256k1::new(), &key)
            .x_only_public_key()
            .0
            .serialize();
        let mut w = FilamentWallet::new(hex::encode(me), None);
        w.attach_hot_key(key).unwrap();
        w.set_utxos(vec![test_beacon_utxo(20, coins)]);
        w
    }

    #[test]
    fn set_meta_signs_and_carries_the_op() {
        let w = wallet_with_coin(0x42, 1.0);
        let req = SamSetMetaRequest {
            slot_id: 4,
            endpoint: "https://provider.example/sam".into(),
            terms_hash_hex: hex::encode([9u8; 32]),
            schemes: Some(vec![0, 1]),
            label: "demo".into(),
            clear: false,
            fee_atoms: None,
        };
        let signed = w.sign_sam_set_meta(&req, 100).unwrap();
        assert!(!signed.cleared);
        assert_ne!(signed.meta_hash_hex, hex::encode(EMPTY_SAM_SLOT_META_HASH));
        let op = find_sam_op(&signed.tx.extensions, 0, false)
            .unwrap()
            .expect("SetMeta present");
        match op {
            SamOp::SetMeta { slot_id, meta: Some(m) } => {
                assert_eq!(slot_id, 4);
                assert!(!m.is_empty());
            }
            other => panic!("expected SetMeta, got {other:?}"),
        }
    }

    #[test]
    fn clear_publishes_empty_hash() {
        let w = wallet_with_coin(0x43, 1.0);
        let req = SamSetMetaRequest {
            slot_id: 9,
            endpoint: String::new(),
            terms_hash_hex: String::new(),
            schemes: None,
            label: String::new(),
            clear: true,
            fee_atoms: Some(1_000),
        };
        let signed = w.sign_sam_set_meta(&req, 50).unwrap();
        assert!(signed.cleared);
        assert_eq!(signed.meta_hash_hex, hex::encode(EMPTY_SAM_SLOT_META_HASH));
        let op = find_sam_op(&signed.tx.extensions, 0, false).unwrap().unwrap();
        assert!(matches!(op, SamOp::SetMeta { meta: None, .. }));
    }

    #[test]
    fn encode_refuses_bad_slot_and_clear_with_endpoint() {
        let bad = SamSetMetaRequest {
            slot_id: 0,
            endpoint: "https://x.example".into(),
            terms_hash_hex: String::new(),
            schemes: None,
            label: String::new(),
            clear: false,
            fee_atoms: None,
        };
        assert!(encode_set_meta_body(&bad).is_err());
        let mix = SamSetMetaRequest {
            slot_id: 4,
            endpoint: "https://x.example".into(),
            terms_hash_hex: String::new(),
            schemes: None,
            label: String::new(),
            clear: true,
            fee_atoms: None,
        };
        assert!(encode_set_meta_body(&mix).is_err());
    }

    #[test]
    fn rent_signs_and_locks_the_deposit() {
        let w = wallet_with_coin(0x44, 2.0);
        let req = SamRentRequest {
            slot_id: 4,
            deposit_atoms: 50_000_000, // 0.5 SHI
            self_assessed_value_atoms: 1_000_000_000,
            address_hex: String::new(),
            fee_atoms: Some(1_008),
        };
        let signed = w.sign_sam_rent(&req, 100).unwrap();
        assert_eq!(signed.slot_id, 4);
        assert_eq!(signed.deposit_atoms, 50_000_000);
        assert_eq!(signed.owner_hex, w.address());
        assert_eq!(signed.address_hex, w.address());
        let op = find_sam_op(&signed.tx.extensions, 0, false)
            .unwrap()
            .expect("Rent present");
        match &op {
            SamOp::Rent {
                slot_id,
                deposit,
                self_assessed_value,
                address,
                owner,
            } => {
                assert_eq!(*slot_id, 4);
                assert_eq!(*deposit, 50_000_000);
                assert_eq!(*self_assessed_value, 1_000_000_000);
                assert_eq!(hex::encode(address), w.address());
                assert_eq!(hex::encode(owner), w.address());
            }
            other => panic!("expected Rent, got {other:?}"),
        }
        // One 2.0 SHI beacon coin funded the wallet fixture.
        let in_sum = 200_000_000u64;
        let out_sum: u64 = signed.tx.outputs.iter().map(|o| o.value).sum();
        assert_eq!(
            network_common::transaction::fee_with_registry_flow(in_sum, out_sum, Some(&op)),
            Some(1_008)
        );
    }

    #[test]
    fn rent_refuses_zero_deposit_and_reserved_slot() {
        let w = wallet_with_coin(0x45, 1.0);
        let zero = SamRentRequest {
            slot_id: 4,
            deposit_atoms: 0,
            self_assessed_value_atoms: 1,
            address_hex: String::new(),
            fee_atoms: None,
        };
        assert!(w.sign_sam_rent(&zero, 10).is_err());
        let reserved = SamRentRequest {
            slot_id: 0,
            deposit_atoms: 1,
            self_assessed_value_atoms: 1,
            address_hex: String::new(),
            fee_atoms: None,
        };
        assert!(w.sign_sam_rent(&reserved, 10).is_err());
    }

    #[test]
    fn reassess_signs_with_optional_new_address() {
        let w = wallet_with_coin(0x46, 1.0);
        let other = wallet_with_coin(0x47, 1.0).address().to_string();
        let req = SamReassessRequest {
            slot_id: 6,
            self_assessed_value_atoms: 7_000,
            address_hex: other.clone(),
            fee_atoms: Some(1_000),
        };
        let signed = w.sign_sam_reassess(&req, 40).unwrap();
        assert_eq!(signed.op, "reassess");
        assert_eq!(signed.address_hex.as_deref(), Some(other.as_str()));
        let op = find_sam_op(&signed.tx.extensions, 0, false).unwrap().unwrap();
        assert!(matches!(op, SamOp::Reassess { slot_id: 6, self_assessed_value: 7_000, address: Some(_) }));
        let keep = SamReassessRequest { address_hex: String::new(), ..req };
        let op = find_sam_op(&w.sign_sam_reassess(&keep, 40).unwrap().tx.extensions, 0, false).unwrap().unwrap();
        assert!(matches!(op, SamOp::Reassess { address: None, .. }));
        assert!(w.sign_sam_reassess(&SamReassessRequest { self_assessed_value_atoms: 0, ..keep }, 40).is_err());
    }

    #[test]
    fn release_returns_the_refund_to_the_wallet() {
        let w = wallet_with_coin(0x48, 1.0);
        let req = SamReleaseRequest {
            slot_id: 4,
            refund_atoms: Some(50_000_000),
            fee_atoms: Some(1_000),
        };
        let signed = w.sign_sam_release(&req, 50_000_000, 90).unwrap();
        assert_eq!(signed.op, "release");
        assert_eq!(signed.refund_atoms, Some(50_000_000));
        let op = find_sam_op(&signed.tx.extensions, 0, false).unwrap().unwrap();
        assert_eq!(op, SamOp::Release { slot_id: 4, refund: 50_000_000 });
        let out_sum: u64 = signed.tx.outputs.iter().map(|o| o.value).sum();
        assert_eq!(out_sum, 100_000_000 + 50_000_000 - 1_000);
        assert_eq!(signed.tx.outputs[0].recipient.to_vec(), hex::decode(w.address()).unwrap());
        assert_eq!(
            network_common::transaction::fee_with_registry_flow(100_000_000, out_sum, Some(&op)),
            Some(1_000)
        );
        assert!(w.sign_sam_release(&req, 0, 90).is_err());
        assert!(w
            .sign_sam_release(&SamReleaseRequest { refund_atoms: Some(1), ..req.clone() }, 50_000_000, 90)
            .is_err());
        assert!(w.sign_sam_release(&SamReleaseRequest { slot_id: 1, ..req }, 50_000_000, 90).is_err());
    }
}
