// src/mmr_client/keystone_submit.rs
//
// Submit a signed transaction to Keystone the way Keystone accepts it: raw
// `Transaction::serialize_with_witnesses` bytes to `POST /mempool/submit?shard=N`
// (`/mempool/submit/beacon` for the beacon chain). Used by wallet sends, raw broadcasts and
// escrow recovery. (Keystone's `/wallet/send` is a stub that returns a zero txid and
// `/wallet/broadcast` does not exist — FIL-SEND-1 / FIL-BCAST-1.)

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// What one node answered.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeResult {
    pub keystone: String,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answer: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// The node answered and refused, as opposed to not being reached.
    #[serde(default)]
    pub refused: bool,
}

async fn post_to(http: &reqwest::Client, endpoint: &str, shard_id: Option<u16>, bytes: Vec<u8>) -> NodeResult {
    let base = endpoint.trim_end_matches('/');
    let url = match shard_id {
        Some(s) => format!("{base}/mempool/submit?shard={s}"),
        None => format!("{base}/mempool/submit/beacon"),
    };
    let mut result = NodeResult { keystone: base.to_string(), ok: false, answer: None, error: None, refused: false };
    match http
        .post(&url)
        .header("content-type", "application/octet-stream")
        .body(bytes)
        .timeout(std::time::Duration::from_secs(10))
        .send()
        .await
    {
        Ok(resp) => {
            let ok = resp.status().is_success();
            let status = resp.status().as_u16();
            let body: Value = resp.json().await.unwrap_or_else(|_| serde_json::json!({ "status": status }));
            if ok {
                result.ok = true;
                result.answer = Some(body);
            } else {
                result.refused = true;
                // A node answers `{"status":"rejected","reason":…}`: show the reason, not the JSON.
                result.error = Some(body["reason"].as_str().map(str::to_string).unwrap_or_else(|| body.to_string()));
            }
        }
        Err(e) => result.error = Some(e.to_string()),
    }
    result
}

/// Try the endpoints in order and stop at the first that accepts. MNT-7 propagation redundancy, not a
/// trust check: one accept is enough. Returns the answer (or the last refusal) and every attempt made.
pub async fn submit_first_accept(
    http: &reqwest::Client,
    endpoints: &[String],
    shard_id: Option<u16>,
    bytes: &[u8],
) -> (Result<Value, String>, Vec<NodeResult>) {
    let mut tried = Vec::new();
    for ep in endpoints {
        let result = post_to(http, ep, shard_id, bytes.to_vec()).await;
        let answer = result.answer.clone().filter(|_| result.ok);
        tried.push(result);
        if let Some(answer) = answer {
            return (Ok(answer), tried);
        }
    }
    (Err(no_accept(&tried)), tried)
}

/// Send to every one of the named endpoints, and to no other.
pub async fn submit_each(
    http: &reqwest::Client,
    endpoints: &[String],
    shard_id: Option<u16>,
    bytes: Vec<u8>,
) -> Vec<NodeResult> {
    futures_util::future::join_all(endpoints.iter().map(|ep| post_to(http, ep, shard_id, bytes.clone()))).await
}

/// The error text when nothing accepted: the last answer (`{"status":"rejected","reason":…}`).
pub fn no_accept(tried: &[NodeResult]) -> String {
    match tried.last() {
        None => "no Keystone endpoint configured".into(),
        Some(r) => format!(
            "no Keystone accepted the transaction ({}: {})",
            r.keystone,
            r.error.as_deref().unwrap_or("no answer")
        ),
    }
}

/// Post `bytes` to the first endpoint that accepts them.
pub async fn submit_raw_tx(
    http: &reqwest::Client,
    endpoints: &[String],
    shard_id: Option<u16>,
    bytes: Vec<u8>,
) -> Result<Value, String> {
    submit_first_accept(http, endpoints, shard_id, &bytes).await.0
}

/// A node URL a request may name: `http(s)://host[:port][/path]`, scheme and host lower-cased, no
/// trailing slash, no user, query or fragment.
pub fn normalize_keystone_url(raw: &str) -> Option<String> {
    let url = reqwest::Url::parse(raw.trim()).ok()?;
    let plain = matches!(url.scheme(), "http" | "https")
        && url.host_str().is_some()
        && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none();
    plain.then(|| url.as_str().trim_end_matches('/').to_string())
}

/// Decode a signed transaction given as hex and check that every input has a witness.
pub fn parse_signed(tx_hex: &str) -> Result<(Vec<u8>, network_common::transaction::Transaction), String> {
    let bytes = hex::decode(tx_hex.trim()).map_err(|_| "transaction must be hex".to_string())?;
    let tx = network_common::transaction::Transaction::deserialize_with_witnesses(&bytes).map_err(|e| {
        format!("not a signed transaction (expected serialize_with_witnesses bytes): {e:?}")
    })?;
    if tx.witnesses.len() != tx.inputs.len() {
        return Err(format!("{} inputs but {} witnesses — sign every input first", tx.inputs.len(), tx.witnesses.len()));
    }
    Ok((bytes, tx))
}

/// Broadcast a signed transaction given as hex. The bytes must be
/// `Transaction::serialize_with_witnesses` (what `/mempool/submit` decodes); they are parsed
/// here first so a wrong format is refused with a clear message instead of a node error.
/// Returns Keystone's answer with `txid` (chain-separated, VF-3) filled in.
pub async fn broadcast_hex(
    http: &reqwest::Client,
    endpoints: &[String],
    shard_id: u16,
    tx_hex: &str,
) -> Result<Value, String> {
    broadcast_hex_chain(http, endpoints, Some(shard_id), tx_hex).await
}

/// [`broadcast_hex`] for either chain: `Some(shard)` posts to `/mempool/submit?shard=N`, `None` to
/// `/mempool/submit/beacon` (FIL-BEACON-1); the txid is bound to the matching chain id.
pub async fn broadcast_hex_chain(
    http: &reqwest::Client,
    endpoints: &[String],
    shard_id: Option<u16>,
    tx_hex: &str,
) -> Result<Value, String> {
    let (bytes, tx) = parse_signed(tx_hex)?;
    let chain_id = match shard_id {
        Some(s) => network_common::transaction::shard_chain_id(s),
        None => network_common::transaction::BEACON_CHAIN_ID,
    };
    let txid = hex::encode(tx.txid(chain_id).0);
    let mut answer = submit_raw_tx(http, endpoints, shard_id, bytes).await?;
    if let Some(obj) = answer.as_object_mut() {
        obj.entry("txid").or_insert(Value::String(txid));
    }
    Ok(answer)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mmr_client::filament_wallet::{FilamentWallet, SendRequest, UtxoEntry};
    use axum::{body::Bytes, extract::Query, routing::post, Json, Router};
    use network_common::transaction::{shard_chain_id, Transaction};
    use std::sync::{Arc, Mutex};

    type Seen = Arc<Mutex<Vec<(Option<u16>, Vec<u8>)>>>;

    /// A fake Keystone `/mempool/submit` (shard) and `/mempool/submit/beacon` that records what it receives
    /// (`None` = the beacon route).
    async fn fake_keystone(seen: Seen) -> String {
        let seen_beacon = seen.clone();
        let app = Router::new()
            .route(
                "/mempool/submit",
                post(move |q: Query<std::collections::HashMap<String, String>>, body: Bytes| {
                    let seen = seen.clone();
                    async move {
                        let shard = q.get("shard").and_then(|s| s.parse().ok());
                        seen.lock().unwrap().push((shard, body.to_vec()));
                        Json(serde_json::json!({ "status": "accepted", "shard": shard }))
                    }
                }),
            )
            .route(
                "/mempool/submit/beacon",
                post(move |body: Bytes| {
                    let seen = seen_beacon.clone();
                    async move {
                        seen.lock().unwrap().push((None, body.to_vec()));
                        Json(serde_json::json!({ "status": "accepted", "chain": "beacon" }))
                    }
                }),
            );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        format!("http://{addr}")
    }

    fn utxo(shard_id: u16, height: u32, idx: u16, coins: f64) -> UtxoEntry {
        UtxoEntry { height, output_idx: idx, value: coins, confirmations: 3, coinbase: false, matures_in: 0, shard_id, beacon: false }
    }

    /// FIL-SEND-1: the wallet signs locally, the node gets raw bytes it admits, and only the
    /// requested shard's outputs are spent.
    #[tokio::test]
    async fn send_is_signed_locally_and_submitted_raw() {
        let seen: Seen = Arc::default();
        let ep = fake_keystone(seen.clone()).await;
        let key = bitcoin::secp256k1::SecretKey::from_slice(&[0x33; 32]).unwrap();
        let me = bitcoin::secp256k1::Keypair::from_secret_key(&bitcoin::secp256k1::Secp256k1::new(), &key)
            .x_only_public_key().0.serialize();
        let mut wallet = FilamentWallet::new(String::new(), None);
        wallet.attach_hot_key(key).unwrap();
        wallet.set_keystone_endpoints(vec![ep]);
        // Shard 1 has more money, but the send is on shard 0.
        wallet.set_utxos(vec![utxo(0, 40, 0, 0.6), utxo(1, 41, 0, 50.0), utxo(0, 42, 1, 0.5)]);

        let req = SendRequest { to: "77".repeat(32), amount_atoms: 100_000_000, fee_atoms: 10_000, shard_id: 0, beacon: false, short_slot_id: None };
        let resp = wallet.submit_transaction(&req, 50).await.unwrap();
        assert_eq!(resp.status, "accepted");
        assert!(!resp.tx_hex.is_empty(), "F-IDX-2: send keeps the signed record");
        assert_eq!(resp.shard_id, 0);
        assert!(!resp.beacon);

        let (shard, bytes) = seen.lock().unwrap()[0].clone();
        assert_eq!(shard, Some(0));
        assert_eq!(resp.tx_hex, hex::encode(&bytes));
        let tx = Transaction::deserialize_with_witnesses(&bytes).unwrap();
        assert_eq!(resp.txid, hex::encode(tx.txid(shard_chain_id(0)).0));
        let mut spent: Vec<(u32, u16)> = tx.inputs.iter().map(|i| (i.prev_height, i.prev_output_idx)).collect();
        spent.sort();
        assert_eq!(spent, vec![(40, 0), (42, 1)], "shard 0 outputs only");

        // Not enough on shard 0 alone: refused, never topped up from shard 1.
        let big = SendRequest { amount_atoms: 2_000_000_000, ..req };
        assert!(wallet.submit_transaction(&big, 50).await.unwrap_err().contains("Insufficient"));
    }

    /// FIL-BEACON-1: a beacon send spends beacon outputs only, is signed for chain id 0 (so it does not
    /// verify as a shard transaction and the reverse), and goes to `/mempool/submit/beacon`.
    #[tokio::test]
    async fn beacon_send_is_bound_to_chain_zero_and_posted_to_the_beacon_route() {
        use network_common::crypto::tx_sighash::{prevouts_hash, sighash_v2, verify_schnorr_witness};
        let seen: Seen = Arc::default();
        let ep = fake_keystone(seen.clone()).await;
        let key = bitcoin::secp256k1::SecretKey::from_slice(&[0x44; 32]).unwrap();
        let me = bitcoin::secp256k1::Keypair::from_secret_key(&bitcoin::secp256k1::Secp256k1::new(), &key)
            .x_only_public_key().0.serialize();
        let mut wallet = FilamentWallet::new(String::new(), None);
        wallet.attach_hot_key(key).unwrap();
        wallet.set_keystone_endpoints(vec![ep]);
        let mut b1 = utxo(0, 70, 2, 3.0); b1.beacon = true;
        let mut b2 = utxo(0, 71, 0, 1.0); b2.beacon = true;
        // A shard output with far more money must not be touched by a beacon send.
        wallet.set_utxos(vec![b1, utxo(0, 40, 0, 500.0), b2]);

        let req = SendRequest { to: "88".repeat(32), amount_atoms: 350_000_000, fee_atoms: 10_000, shard_id: 0, beacon: true, short_slot_id: None };
        assert_eq!(req.chain_id(), network_common::transaction::BEACON_CHAIN_ID);
        let resp = wallet.submit_transaction(&req, 900).await.unwrap();
        assert_eq!(resp.status, "accepted");
        assert_eq!(resp.tx_hex, hex::encode(&seen.lock().unwrap()[0].1));
        assert!(resp.beacon);

        let (route, bytes) = seen.lock().unwrap()[0].clone();
        assert_eq!(route, None, "the beacon route");
        let tx = Transaction::deserialize_with_witnesses(&bytes).unwrap();
        assert_eq!(resp.txid, hex::encode(tx.txid(network_common::transaction::BEACON_CHAIN_ID).0));
        let mut spent: Vec<(u32, u16)> = tx.inputs.iter().map(|i| (i.prev_height, i.prev_output_idx)).collect();
        spent.sort();
        assert_eq!(spent, vec![(70, 2), (71, 0)], "beacon outputs only");
        assert_eq!(tx.outputs[0].value, 350_000_000);

        let prevouts: Vec<(u64, [u8; 32])> = tx.inputs.iter()
            .map(|i| (if i.prev_height == 70 { 300_000_000 } else { 100_000_000 }, me)).collect();
        let ph = prevouts_hash(&prevouts);
        for (i, w) in tx.witnesses.iter().enumerate() {
            verify_schnorr_witness(w, &me, &sighash_v2(&tx.txid(0).0, &ph, i as u32), i)
                .expect("signed for the beacon chain");
            assert!(
                verify_schnorr_witness(w, &me, &sighash_v2(&tx.txid(shard_chain_id(0)).0, &ph, i as u32), i).is_err(),
                "not valid as a shard-0 transaction (replay protection)"
            );
        }

        // Not enough beacon coins: refused, never topped up from shard coins.
        let big = SendRequest { amount_atoms: 9_000_000_000, ..req };
        assert!(wallet.submit_transaction(&big, 900).await.unwrap_err().contains("Insufficient"));
        // The generic broadcast helper takes the same route and reports the beacon txid.
        let hex_tx = hex::encode(&bytes);
        let out = broadcast_hex_chain(&reqwest::Client::new(), &wallet.keystone_endpoints().to_vec(), None, &hex_tx).await.unwrap();
        assert_eq!(out["txid"], serde_json::json!(resp.txid));
    }

    #[tokio::test]
    async fn a_refusal_carries_the_nodes_reason_as_plain_text() {
        let app = Router::new().route(
            "/mempool/submit",
            post(|| async {
                (axum::http::StatusCode::BAD_REQUEST, Json(serde_json::json!({ "status": "rejected", "reason": "fee too low" })))
            }),
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ep = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        let results = submit_each(&reqwest::Client::new(), &[ep], Some(0), vec![1]).await;
        assert!(results[0].refused && !results[0].ok);
        assert_eq!(results[0].error.as_deref(), Some("fee too low"));
    }

    #[test]
    fn node_urls_are_normalised_and_odd_ones_refused() {
        assert_eq!(normalize_keystone_url(" HTTP://Node.Example:18180/ ").as_deref(), Some("http://node.example:18180"));
        assert_eq!(normalize_keystone_url("https://host/keystone/").as_deref(), Some("https://host/keystone"));
        for bad in ["", "node:18180", "ftp://x", "http://u@host", "http://host/?a=1", "javascript:alert(1)"] {
            assert_eq!(normalize_keystone_url(bad), None, "{bad}");
        }
    }

    #[tokio::test]
    async fn send_without_key_is_refused_and_broadcast_checks_format() {
        let seen: Seen = Arc::default();
        let ep = fake_keystone(seen.clone()).await;
        let wallet = FilamentWallet::new("aa".repeat(32), None);
        let req = SendRequest { to: "77".repeat(32), amount_atoms: 1, fee_atoms: 1, shard_id: 0, beacon: false, short_slot_id: None };
        assert!(wallet.submit_transaction(&req, 5).await.unwrap_err().contains("no signing key"));

        let http = reqwest::Client::new();
        assert!(broadcast_hex(&http, &[ep.clone()], 0, "zz").await.unwrap_err().contains("hex"));
        assert!(broadcast_hex(&http, &[ep.clone()], 0, "deadbeef").await.unwrap_err().contains("not a signed transaction"));
        assert!(seen.lock().unwrap().is_empty(), "nothing malformed reaches the node");
        assert!(submit_raw_tx(&http, &[], Some(0), vec![1]).await.unwrap_err().contains("no Keystone"));
    }
}
