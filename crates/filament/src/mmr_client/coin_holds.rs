// src/mmr_client/coin_holds.rs
//
// Coins that a payment already uses while no block shows it yet. The indexer lists such coins as unspent, so
// without this record the next payment would spend them again, and only one of the two could be included.
//
// Coins are held while their payment is on its way to the nodes, and after a node accepted it. When no node
// accepted it they are free at once, also when the answer was lost: a second try then spends the same coins, so
// the payee cannot be paid twice.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use network_common::common::coinbase_maturity::{beacon_coinbase_maturity, shard_coinbase_maturity};
use network_common::transaction::Transaction;
use serde::{Deserialize, Serialize};

use crate::mmr_client::filament_wallet::UtxoEntry;
use crate::mmr_client::sent_txs::{self, SentTx};

/// Blocks past a payment's expiry before an indexer's "not seen" is taken as final (it may be behind).
pub const EXPIRY_MARGIN: u32 = 20;
/// Coins of accepted payments that are remembered; the oldest go first.
const MAX_HOLDS: usize = 2_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct Coin {
    /// `None` = the beacon chain.
    shard: Option<u16>,
    height: u32,
    output_idx: u16,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
struct Hold {
    coin: Coin,
    /// Last height at which the payment can be included; 0 = it does not expire.
    until: u32,
    /// The attempt that holds the coin; `None` once a node accepted the payment.
    #[serde(skip)]
    attempt: Option<u64>,
}

#[derive(Default)]
struct State {
    holds: Vec<Hold>,
    attempts: u64,
    /// The beacon genesis hash (hex) of the network the coins are on, when known.
    network: Option<String>,
    file: Option<PathBuf>,
    /// Blocks a block reward waits before it can be spent: (beacon, shards). `None` until the network is known.
    maturity: Option<(u32, u32)>,
}

/// `coin_holds.json`: the coins of accepted payments.
#[derive(Serialize, Deserialize)]
struct HoldsFile {
    network: Option<String>,
    holds: Vec<Hold>,
}

impl State {
    fn save(&mut self) {
        let accepted = self.holds.iter().filter(|h| h.attempt.is_none()).count();
        let mut extra = accepted.saturating_sub(MAX_HOLDS);
        self.holds.retain(|h| {
            let drop = extra > 0 && h.attempt.is_none();
            extra -= usize::from(drop);
            !drop
        });
        let Some(path) = &self.file else { return };
        let holds = self.holds.iter().filter(|h| h.attempt.is_none()).copied().collect();
        let saved = serde_json::to_vec(&HoldsFile { network: self.network.clone(), holds })
            .map_err(std::io::Error::from)
            .and_then(|bytes| sent_txs::write_private(path, &bytes));
        if let Err(e) = saved {
            log::warn!("held coins {path:?} not saved: {e}");
        }
    }
}

#[derive(Default)]
pub struct CoinHolds {
    state: Mutex<State>,
    selecting: Mutex<()>,
}

fn coins_of(tx: &Transaction, shard: Option<u16>) -> Vec<Coin> {
    tx.inputs.iter().map(|i| Coin { shard, height: i.prev_height, output_idx: i.prev_output_idx }).collect()
}

fn locked<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl CoinHolds {
    /// Remember the coins of accepted payments in `file`, and take over the ones it already holds.
    pub fn keep_in(&self, file: &Path) {
        let mut s = locked(&self.state);
        if let Some(old) = sent_txs::read_or_set_aside::<HoldsFile>(file) {
            s.network = s.network.take().or(old.network);
            s.holds.splice(0..0, old.holds);
        }
        s.file = Some(file.to_path_buf());
    }

    /// The network in use (beacon genesis hash, hex). Coins held on another network mean nothing here: the same
    /// height and output there is a different coin.
    pub fn on_network(&self, genesis_hash: &str) {
        let mut s = locked(&self.state);
        if s.network.as_deref() == Some(genesis_hash) {
            return;
        }
        let changed = s.network.replace(genesis_hash.to_string()).is_some();
        if changed {
            s.holds.clear();
        }
        if changed || !s.holds.is_empty() {
            s.save();
        }
    }

    /// The waiting time of block rewards on this network, from its genesis settings.
    pub fn set_maturity(&self, epoch_length: u32, shard_calibration: u32) {
        locked(&self.state).maturity =
            Some((beacon_coinbase_maturity(epoch_length), shard_coinbase_maturity(epoch_length, shard_calibration)));
    }

    /// Blocks until nodes accept a spend of `u` (0 = now). Their rule: the tip is at least the maturity above the
    /// height of the reward.
    pub fn matures_in(&self, u: &UtxoEntry) -> u32 {
        let Some((beacon, shard)) = locked(&self.state).maturity.filter(|_| u.coinbase) else { return 0 };
        let maturity = if u.beacon { beacon } else { shard };
        maturity.saturating_sub(u.confirmations.saturating_sub(1))
    }

    /// Keep this while selecting, signing and holding, so that two payments cannot pick the same coins.
    pub fn select_one_at_a_time(&self) -> MutexGuard<'_, ()> {
        locked(&self.selecting)
    }

    /// Is `u` used by a payment that can still be included?
    pub fn holds(&self, u: &UtxoEntry) -> bool {
        let coin = Coin { shard: (!u.beacon).then_some(u.shard_id), height: u.height, output_idx: u.output_idx };
        // The height up to which the indexer says the coin is unspent.
        let seen_to = u.height.saturating_add(u.confirmations.saturating_sub(1));
        locked(&self.state)
            .holds
            .iter()
            .any(|h| h.coin == coin && (h.until == 0 || seen_to <= h.until.saturating_add(EXPIRY_MARGIN)))
    }

    /// Hold the inputs of `tx` until the returned value is dropped, or for good with [`HeldCoins::accepted`].
    pub fn hold_attempt(self: &Arc<Self>, tx: &Transaction, shard: Option<u16>) -> HeldCoins {
        let mut s = locked(&self.state);
        s.attempts += 1;
        let attempt = s.attempts;
        let until = tx.expiration_height;
        s.holds.extend(coins_of(tx, shard).into_iter().map(|coin| Hold { coin, until, attempt: Some(attempt) }));
        HeldCoins { holds: Arc::clone(self), attempt }
    }

    /// Hold the inputs of a payment that a node accepted.
    pub fn hold_accepted(&self, tx: &Transaction, shard: Option<u16>) {
        let mut s = locked(&self.state);
        for coin in coins_of(tx, shard) {
            // A replacement spends the same coins and may stay valid for longer.
            s.holds.retain(|h| !(h.coin == coin && h.attempt.is_none() && h.until != 0 && h.until <= tx.expiration_height));
            if !s.holds.iter().any(|h| h.coin == coin && h.attempt.is_none()) {
                s.holds.push(Hold { coin, until: tx.expiration_height, attempt: None });
            }
        }
        s.save();
    }

    /// Take over what the sent-transaction record knows (it survives a restart): accepted payments hold their
    /// coins, and one that lost to another transaction holds them no longer. Only its own holds go: a freed coin may be in use
    /// again by a later transaction that this record does not know, and that one expires later.
    pub fn follow_record(&self, sent: &[SentTx]) {
        let (lost, live): (Vec<&SentTx>, Vec<&SentTx>) =
            sent.iter().filter(|t| t.any_accepted() && !t.is_final()).partition(|t| t.stage.as_deref() == Some("conflicted"));
        let shard = |t: &SentTx| (!t.beacon).then_some(t.shard_id);
        for t in lost {
            if let Some(tx) = sent_txs::decode(&t.tx_hex) {
                let coins = coins_of(&tx, shard(t));
                let mut s = locked(&self.state);
                s.holds.retain(|h| h.attempt.is_some() || h.until != tx.expiration_height || !coins.contains(&h.coin));
                s.save();
            }
        }
        for t in live {
            if let Some(tx) = sent_txs::decode(&t.tx_hex) {
                self.hold_accepted(&tx, shard(t));
            }
        }
    }
}

/// The coins of one payment on its way to the nodes. Dropping it frees them.
#[must_use = "dropping this frees the coins"]
pub struct HeldCoins {
    holds: Arc<CoinHolds>,
    attempt: u64,
}

impl HeldCoins {
    /// A node accepted the payment: keep its coins held.
    pub fn accepted(self) {
        let mut s = locked(&self.holds.state);
        for h in s.holds.iter_mut().filter(|h| h.attempt == Some(self.attempt)) {
            h.attempt = None;
        }
        s.save();
    }
}

impl Drop for HeldCoins {
    fn drop(&mut self) {
        locked(&self.holds.state).holds.retain(|h| h.attempt != Some(self.attempt));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mmr_client::filament_wallet::{FilamentWallet, SendRequest, SignedSend};
    use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey};

    const COIN: u64 = 100_000_000;

    fn utxo(shard_id: u16, height: u32, coins: f64) -> UtxoEntry {
        UtxoEntry { height, output_idx: 0, value: coins, confirmations: 3, coinbase: false, matures_in: 0, shard_id, beacon: false }
    }

    fn wallet(utxos: Vec<UtxoEntry>) -> FilamentWallet {
        let key = SecretKey::from_slice(&[0x61; 32]).unwrap();
        let me = Keypair::from_secret_key(&Secp256k1::new(), &key).x_only_public_key().0.serialize();
        let mut w = FilamentWallet::new(hex::encode(me), None);
        w.set_signing_key(key);
        w.set_utxos(utxos);
        w
    }

    fn pay(w: &FilamentWallet, shard_id: u16, coins: u64) -> Result<(SignedSend, HeldCoins), String> {
        let req = SendRequest {
            to: "77".repeat(32), amount_atoms: coins * COIN, fee_atoms: 10_000, shard_id, beacon: false, short_slot_id: None,
        };
        w.sign_send_held(&req, 50, None, None)
    }

    fn spent(s: &SignedSend) -> Vec<u32> {
        s.spent_outpoints.iter().map(|o| o.height).collect()
    }

    fn record(w: &FilamentWallet, s: &SignedSend, shard: u16, ok: bool) -> SentTx {
        let mut t = SentTx::record(&s.tx, s.txid.clone(), w.address(), shard, false, s.input_atoms.clone(), 50, 0);
        t.submissions.push(sent_txs::Submission {
            at_ms: 0,
            result: crate::mmr_client::keystone_submit::NodeResult {
                keystone: "k".into(), ok, answer: None, error: None, refused: false,
            },
        });
        t
    }

    #[test]
    fn the_next_payment_takes_other_coins_or_says_why_not() {
        let w = wallet(vec![utxo(0, 10, 5.0), utxo(0, 11, 4.0), utxo(1, 10, 3.0)]);
        let (first, held) = pay(&w, 0, 1).unwrap();
        assert_eq!(spent(&first), [10]);
        held.accepted();
        let (second, held) = pay(&w, 0, 1).unwrap();
        assert_eq!(spent(&second), [11], "not the coins of the first payment");
        held.accepted();
        let e = pay(&w, 0, 1).map(|_| ()).unwrap_err();
        assert_eq!(
            e,
            "Insufficient balance: need 100010000 atoms, have 0 atoms; another 900000000 atoms are used by payments that are not confirmed yet"
        );
        assert_eq!(w.spendable_atoms_on_shard(0), 0);
        assert_eq!(spent(&pay(&w, 1, 1).unwrap().0), [10], "the same position on another shard is another coin");
    }

    /// Nothing accepted, or no answer: a second try spends the same coins, so only one of the two can be included.
    #[test]
    fn a_payment_no_node_accepted_frees_its_coins() {
        let w = wallet(vec![utxo(0, 10, 5.0), utxo(0, 11, 4.0)]);
        let (first, held) = pay(&w, 0, 1).unwrap();
        assert_eq!(spent(&pay(&w, 0, 1).unwrap().0), [11], "still on its way: held");
        drop(held);
        assert_eq!(spent(&pay(&w, 0, 1).unwrap().0), [10]);
        w.follow_sent_record(&[record(&w, &first, 0, false)]);
        assert_eq!(spent(&pay(&w, 0, 1).unwrap().0), [10]);
    }

    /// A wallet opened again knows its payments from the record only.
    #[test]
    fn the_record_holds_coins_until_the_payment_lost_or_expired() {
        let coins = || vec![utxo(0, 10, 5.0), utxo(0, 11, 4.0)];
        let (first, _held) = pay(&wallet(coins()), 0, 1).unwrap();
        let mut w = wallet(coins());
        let mut sent = record(&w, &first, 0, true);
        w.follow_sent_record(std::slice::from_ref(&sent));
        assert_eq!(spent(&pay(&w, 0, 1).unwrap().0), [11]);

        // Still unspent this far past the expiry: the payment can no longer be included.
        let expiry = first.tx.expiration_height;
        assert!(expiry > 0);
        for (seen_to, picked) in [(expiry + EXPIRY_MARGIN, 11), (expiry + EXPIRY_MARGIN + 1, 10)] {
            let mut later = coins();
            later.iter_mut().for_each(|u| u.confirmations = seen_to - u.height + 1);
            w.set_utxos(later);
            assert_eq!(spent(&pay(&w, 0, 1).unwrap().0), [picked], "seen unspent up to {seen_to}");
        }

        w.set_utxos(coins());
        sent.stage = Some("conflicted".into());
        w.follow_sent_record(std::slice::from_ref(&sent));
        assert_eq!(spent(&pay(&w, 0, 1).unwrap().0), [10], "it lost to another transaction");

        // A later transaction outside this record takes the freed coin. The record still says "lost" at every send.
        let mut later = first.tx.clone();
        later.expiration_height += 5;
        w.coin_holds().hold_accepted(&later, Some(0));
        w.follow_sent_record(&[sent]);
        assert_eq!(spent(&pay(&w, 0, 1).unwrap().0), [11], "the coin is in use again");
    }

    /// The desktop app has no sent-transaction record: a file remembers the coins of its accepted payments.
    /// CR-80: a block reward is not picked before nodes accept it; other coins and mature rewards are.
    #[test]
    fn a_block_reward_waits_until_it_is_mature() {
        let holds = CoinHolds::default();
        let coin = |confirmations, coinbase, beacon| UtxoEntry { confirmations, coinbase, beacon, ..utxo(0, 100, 1.0) };
        assert_eq!(holds.matures_in(&coin(1, true, false)), 0, "network not known yet");
        holds.set_maturity(64, 16); // beacon 4 blocks, shards 64
        assert_eq!([1, 4, 5].map(|c| holds.matures_in(&coin(c, true, true))), [4, 1, 0]);
        assert_eq!([1, 64, 65].map(|c| holds.matures_in(&coin(c, true, false))), [64, 1, 0]);
        assert_eq!(holds.matures_in(&coin(1, false, false)), 0, "not a reward");

        let fresh = UtxoEntry { matures_in: 3, ..utxo(0, 10, 5.0) };
        let w = wallet(vec![fresh, utxo(0, 11, 1.0)]);
        let picked = w.select_utxos_for_amount(50_000_000, 1_000, Some(0)).unwrap();
        assert_eq!(picked.iter().map(|u| u.height).collect::<Vec<_>>(), [11], "the larger coin is an immature reward");
        assert!(w.select_utxos_for_amount(200_000_000, 1_000, Some(0)).is_err());
        assert_eq!(w.spendable_atoms_on_shard(0), 100_000_000);
    }

    #[test]
    fn a_file_holds_coins_over_a_restart_on_the_same_network_only() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("coin_holds.json");
        let open = |network: &str| {
            let w = wallet(vec![utxo(0, 10, 5.0), utxo(0, 11, 4.0), utxo(0, 12, 3.0)]);
            w.coin_holds().keep_in(&file);
            w.coin_holds().on_network(network);
            w
        };
        let w = open("aa");
        let (first, held) = pay(&w, 0, 1).unwrap();
        held.accepted();
        let (_, unanswered) = pay(&w, 0, 1).unwrap();

        let w = open("aa");
        assert_eq!(spent(&first), [10]);
        let (second, held) = pay(&w, 0, 1).unwrap();
        assert_eq!(spent(&second), [11], "the accepted payment holds its coin, the unanswered one does not");
        held.accepted();
        drop(unanswered);
        assert_eq!(spent(&pay(&open("aa"), 0, 1).unwrap().0), [12]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
        }

        assert_eq!(spent(&pay(&open("bb"), 0, 1).unwrap().0), [10], "a new network has other coins");
        std::fs::write(&file, b"not json").unwrap();
        assert_eq!(spent(&pay(&open("bb"), 0, 1).unwrap().0), [10]);
        let aside = std::fs::read_dir(dir.path()).unwrap().filter(|e| e.as_ref().unwrap().file_name().to_string_lossy().contains("corrupt")).count();
        assert_eq!(aside, 1, "an unreadable file is set aside");
    }

    #[test]
    fn the_newest_holds_are_kept() {
        let w = wallet(vec![utxo(0, 10, 5.0)]);
        let (signed, _held) = pay(&w, 0, 1).unwrap();
        let mut tx = signed.tx.clone();
        let holds = CoinHolds::default();
        for i in 0..MAX_HOLDS as u32 + 5 {
            tx.inputs[0].prev_height = i;
            holds.hold_accepted(&tx, Some(0));
        }
        let s = locked(&holds.state);
        assert_eq!((s.holds.len(), s.holds[0].coin.height), (MAX_HOLDS, 5));
    }

    #[test]
    fn a_multi_shard_plan_counts_free_coins_only() {
        let w = wallet(vec![utxo(0, 10, 5.0), utxo(1, 10, 5.0), utxo(2, 10, 5.0)]);
        let (_, held) = pay(&w, 0, 1).unwrap();
        held.accepted();
        let shards: Vec<u16> = w.plan_multi_shard_pay(6 * COIN, 10_000, &[]).unwrap().iter().map(|l| l.shard_id).collect();
        assert_eq!(shards, [1, 2]);
    }

    #[test]
    fn payments_made_at_the_same_time_never_share_coins() {
        let w = wallet((0..8).map(|i| utxo(0, 10 + i, 2.0)).collect());
        let mut all: Vec<u32> = std::thread::scope(|s| {
            let jobs: Vec<_> = (0..8).map(|_| s.spawn(|| pay(&w, 0, 1).map(|(t, h)| { h.accepted(); spent(&t) }).unwrap())).collect();
            jobs.into_iter().flat_map(|j| j.join().unwrap()).collect()
        });
        all.sort();
        assert_eq!(all, (10..18).collect::<Vec<_>>());
    }
}
