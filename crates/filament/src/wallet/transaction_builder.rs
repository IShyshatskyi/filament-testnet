// src/wallet/transaction_builder.rs
//
// Trimmed 2026-07-04 (RF-20 follow-up): this file used to also hold
// `TransactionBuilder`/`TransactionSigner`/`TransactionHelper`, built on top
// of the dead `MultiShardWallet`/`WalletManager`/`AddressConfig` subsystem
// (see the extraction notes for the full history
// — that subsystem predates the FV-3 flat-vector migration and was never
// updated to match it). Those three types had zero callers outside their own
// tests and were deleted along with the rest of that subsystem.
// `SchnorrSigner` is the one real, load-bearing piece of this file — it's
// used directly by `mmr_client::filament_wallet`, which builds its own
// transactions against the current flat-vector `Transaction`/`WitnessEntry`
// types without going through the deleted builder.
//
// SAM-11: `with_short_recipient` is the thin replacement for the deleted
// `TransactionBuilder::with_short_recipient` — it wraps
// `network_common::attach_short_addr_hints` against a one-slot snapshot taken
// from the output's already-filled recipient.

use network_common::transaction::types::{Transaction, WitnessEntry};
use network_common::transaction::{attach_short_addr_hints, SamSlotTable, ShortAddrHint};
use bitcoin::secp256k1::{Secp256k1, Message, SecretKey, Keypair};
use bitcoin::secp256k1::rand::rngs::OsRng;

/// Attach a short-address hint for output `out_idx` → `slot_id` before signing (SAM-11).
///
/// Builds a one-slot snapshot from the output's current full recipient so the
/// attach check matches what the sender already put on the wire. The caller must
/// have set that recipient to the slot's registered address; otherwise this
/// returns an error (same as a mismatched `attach_short_addr_hints`).
pub fn with_short_recipient(
    tx: &mut Transaction,
    out_idx: u16,
    slot_id: u16,
) -> Result<(), String> {
    let recipient = tx
        .outputs
        .get(out_idx as usize)
        .ok_or_else(|| format!("short-address hint: output {out_idx} is missing"))?
        .recipient;
    let snap = SamSlotTable::from_entries([(slot_id, recipient)])
        .map_err(|e| format!("short-address snapshot: {e}"))?;
    attach_short_addr_hints(tx, vec![ShortAddrHint { out_idx, slot_id }], &snap)
        .map_err(|e| format!("short-address hint: {e}"))
}

// ── FA-13: Schnorr signing path (FV-W witnesses[] architecture) ──────────────

/// Signs transactions using Schnorr signatures, producing `WitnessEntry` items
/// for the `ShardBlockBody::witnesses[]` vector (SegWit-style separation).
///
/// Wire format per input: `0x01` (Schnorr type) || 64-byte Schnorr sig.
pub struct SchnorrSigner;

impl SchnorrSigner {
    /// Sign a transaction with sighash v2, returning one `WitnessEntry` per
    /// input (TX-5). `tx.version` must be 2 (TX-11).
    ///
    /// `keys[i]` signs input `i`. `prevouts[i]` is the `(value, recipient)` of
    /// the output input `i` spends; they are committed, so a wrong value
    /// makes every signature invalid.
    pub fn sign_transaction(
        tx: &Transaction,
        keys: &[SecretKey],
        chain_id: u16,
        prevouts: &[(u64, [u8; 32])],
    ) -> Result<Vec<WitnessEntry>, String> {
        if prevouts.len() != tx.inputs.len() {
            return Err(format!(
                "prevout count {} != input count {}",
                prevouts.len(), tx.inputs.len()
            ));
        }
        let txid = tx.txid(chain_id).0;
        let prev = network_common::common::crypto::prevouts_hash(prevouts);
        Self::sign_with(tx, keys, |i| {
            Ok(network_common::common::crypto::sighash_v2(&txid, &prev, i as u32))
        })
    }

    /// The sighash v2 for input `input_index`.
    pub fn sighash(
        tx: &Transaction,
        input_index: usize,
        chain_id: u16,
        prevouts: &[(u64, [u8; 32])],
    ) -> [u8; 32] {
        network_common::common::crypto::sighash_v2(
            &tx.txid(chain_id).0,
            &network_common::common::crypto::prevouts_hash(prevouts),
            input_index as u32,
        )
    }

    fn sign_with(
        tx: &Transaction,
        keys: &[SecretKey],
        sighash_for: impl Fn(usize) -> Result<[u8; 32], String>,
    ) -> Result<Vec<WitnessEntry>, String> {
        if tx.inputs.len() != keys.len() {
            return Err(format!(
                "key count {} != input count {}",
                keys.len(), tx.inputs.len()
            ));
        }
        let secp = Secp256k1::new();
        let mut witnesses = Vec::with_capacity(keys.len());

        for (i, key) in keys.iter().enumerate() {
            let sighash = sighash_for(i)?;
            let msg = Message::from_digest(sighash);
            let keypair = Keypair::from_secret_key(&secp, key);
            let sig = secp.sign_schnorr_with_rng(&msg, &keypair, &mut OsRng);

            // witness_data = 0x01 (type=Schnorr) || 64 bytes
            let mut data = Vec::with_capacity(65);
            data.push(0x01u8);
            data.extend_from_slice(sig.as_ref());
            witnesses.push(WitnessEntry { witness_data: data });
        }
        Ok(witnesses)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::secp256k1::rand::rngs::OsRng as TestOsRng;
    use bitcoin::secp256k1::Secp256k1 as TestSecp256k1;
    use network_common::transaction::types::{TxInput, TxOutput};

    fn make_tx(n_inputs: usize, n_outputs: usize) -> Transaction {
        Transaction {
            version: 1,
            inputs: (0..n_inputs)
                .map(|i| TxInput { prev_height: 1, prev_output_idx: i as u16 })
                .collect(),
            outputs: (0..n_outputs)
                .map(|_| TxOutput { value: 100, recipient: [7u8; 32] })
                .collect(),
            locktime: 0,
            expiration_height: 0,
            witnesses: Vec::new(),
            extensions: Vec::new(),
        }
    }

    #[test]
    fn sign_transaction_rejects_key_count_mismatch() {
        let tx = make_tx(2, 1);
        let secp = TestSecp256k1::new();
        let key = SecretKey::new(&mut TestOsRng);
        let _ = &secp;
        let err = SchnorrSigner::sign_transaction(&tx, &[key], 0, &[(1, [7u8; 32]); 2]).unwrap_err();
        assert!(err.contains("key count"));
    }

    #[test]
    fn sign_transaction_produces_one_witness_per_input() {
        let tx = make_tx(2, 1);
        let keys = vec![SecretKey::new(&mut TestOsRng), SecretKey::new(&mut TestOsRng)];
        let witnesses = SchnorrSigner::sign_transaction(&tx, &keys, 0, &[(1, [7u8; 32]); 2]).unwrap();
        assert_eq!(witnesses.len(), 2);
        for w in &witnesses {
            assert_eq!(w.witness_data.len(), 65);
            assert_eq!(w.witness_data[0], 0x01);
        }
    }

    #[test]
    fn sighash_differs_by_chain_id() {
        let tx = make_tx(1, 1);
        let h0 = SchnorrSigner::sighash(&tx, 0, 0, &[(1, [7u8; 32])]);
        let h1 = SchnorrSigner::sighash(&tx, 0, 1, &[(1, [7u8; 32])]);
        assert_ne!(h0, h1, "chain_id must provide cross-shard replay protection");
    }

    #[test]
    fn with_short_recipient_attaches_hint_for_matching_output() {
        use network_common::transaction::{
            find_short_addr_hints, CONSENSUS_EXT_SHORT_ADDR_HINTS,
        };
        let secp = TestSecp256k1::new();
        let sk = SecretKey::new(&mut TestOsRng);
        let pk = Keypair::from_secret_key(&secp, &sk)
            .x_only_public_key()
            .0
            .serialize();
        let mut tx = make_tx(1, 1);
        tx.outputs[0].recipient = pk;
        with_short_recipient(&mut tx, 0, 7).unwrap();
        assert!(tx
            .extensions
            .iter()
            .any(|e| e.header.extension_type == CONSENSUS_EXT_SHORT_ADDR_HINTS));
        let hints = find_short_addr_hints(&tx.extensions, tx.outputs.len())
            .unwrap()
            .expect("hint record");
        assert_eq!(hints.entries(), &[ShortAddrHint { out_idx: 0, slot_id: 7 }]);
    }

    #[test]
    fn with_short_recipient_refuses_missing_output_and_protocol_slot() {
        let secp = TestSecp256k1::new();
        let sk = SecretKey::new(&mut TestOsRng);
        let pk = Keypair::from_secret_key(&secp, &sk)
            .x_only_public_key()
            .0
            .serialize();
        let mut tx = make_tx(1, 1);
        tx.outputs[0].recipient = pk;
        assert!(with_short_recipient(&mut tx, 3, 7)
            .unwrap_err()
            .contains("output 3 is missing"));
        // Slot 0 is protocol-reserved (burn) — not assignable in a snapshot.
        let err = with_short_recipient(&mut tx, 0, 0).unwrap_err();
        assert!(
            err.contains("short-address snapshot") || err.contains("outside"),
            "{err}"
        );
    }
}
