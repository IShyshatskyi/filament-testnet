// src/mmr_client/ipp_client.rs
//
// HTTPS client for an instant payment provider endpoint. Wire types and the signed
// envelope: `network_common::ipp`.
//
// * Every request is a `SignedMessage` POSTed to `{base}/ipp/v1/{type}`; the answer is a
//   `SignedMessage` too. Both directions are verified here, and the answer must be signed by
//   the provider key the caller passed in (the registry record). A message never introduces
//   its own trusted key (§2), so there is no "trust whoever answers" mode.
// * What a provider says about the chain is not a fact: the caller still checks the escrow
//   output, payment inclusion and depth through its own nodes (§1). This client checks only
//   what it can without chain state: signer, message type and version, the policy and
//   its hash, and that a commitment is about the payment that was sent.
// * The payer's key is passed per call and never stored; the wallet hands it out through
//   `FilamentWallet::with_signing_key`.
//
// Not here yet (IPP_PROTOCOL §2: auth, retries and TLS pinning are deferred): retries, TLS
// pinning of the provider certificate, SAM registry lookup of `base_url` and `provider_pk`.

use network_common::common::ipp::{
    BroadcastNotif, Commitment, DeliveryConfirm, DisputeOpen, FundingNotif, IppError, IppMessage, NearHMargins, OpenBalanceAck,
    OpenBalanceRequest, Outpoint, PayHalfSign, SignedMessage, IPP_VERSION,
};
use network_common::transaction::Transaction;
use secp256k1::SecretKey;

use crate::wallet::escrow::{new_policy, own_xonly, EscrowError};
use network_common::crypto::escrow::EscrowPolicy;

#[derive(Debug)]
pub enum IppClientError {
    /// No connection was made: the provider did not get the message.
    Connect(String),
    /// Failed after the connection was made (time-out, dropped answer): the provider may have
    /// acted on the message.
    Http(String),
    /// The provider answered with an error status.
    Status { code: u16, body: String },
    /// Signature, signer, type or version of a message did not check out.
    Message(IppError),
    /// The answer is valid but is not what we asked about.
    Mismatch(String),
    /// A wallet-side policy check refused the provider's terms.
    Escrow(EscrowError),
}

impl std::fmt::Display for IppClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Connect(e) | Self::Http(e) => write!(f, "provider unreachable: {e}"),
            Self::Status { code, body } => write!(f, "provider answered HTTP {code}: {body}"),
            Self::Message(e) => write!(f, "provider message refused: {e}"),
            Self::Mismatch(s) => write!(f, "provider answer does not match the request: {s}"),
            Self::Escrow(e) => write!(f, "provider terms refused: {e}"),
        }
    }
}

impl std::error::Error for IppClientError {}

impl IppClientError {
    /// The provider certainly did not take the message: it was never reached, or it refused.
    /// 408 is left out: a server sends it for a message it stopped waiting for.
    pub fn not_taken(&self) -> bool {
        match self {
            Self::Connect(_) => true,
            Self::Status { code, .. } => (400..500).contains(code) && *code != 408,
            _ => false,
        }
    }
}

impl From<IppError> for IppClientError {
    fn from(e: IppError) -> Self {
        Self::Message(e)
    }
}

impl From<EscrowError> for IppClientError {
    fn from(e: EscrowError) -> Self {
        Self::Escrow(e)
    }
}

/// An opened balance as the payer sees it: the provider's session and the policy both sides
/// computed. Fund `policy.hash()` (see `wallet::escrow::funding_output`), then call
/// [`IppClient::funding_notif`].
#[derive(Debug, Clone)]
pub struct OpenedBalance {
    pub session_id: String,
    pub policy: EscrowPolicy,
    pub ack: OpenBalanceAck,
    /// The provider's margins raised to the caller's floor: what the wallet applies from now on.
    pub margins: NearHMargins,
}

/// Per-request limit on a provider round trip; a hung provider must not hold open, pay or
/// delivery confirm indefinitely.
pub const IPP_REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);

/// Requests for one open while the provider names escrow addresses that can not be paid.
const MAX_OPEN_TRIES: u32 = 8;

/// The latest H the wallet takes for a lock of `lock_blocks`. Until H the payer gets the money back only with the
/// provider's signature, so the provider may not choose a much later one. A quarter more (at least 144 blocks) leaves
/// room for a provider that is ahead of this wallet's tip and for the next usable address (I-17).
fn max_unlock_height(tip_height: u32, lock_blocks: u32) -> u32 {
    tip_height.saturating_add(lock_blocks).saturating_add((lock_blocks / 4).max(144))
}

pub struct IppClient {
    base: String,
    http: reqwest::Client,
    provider_pk: [u8; 32],
}

impl IppClient {
    /// `base_url` is the provider endpoint (no trailing path); `provider_pk` its registry key.
    pub fn new(base_url: &str, provider_pk: [u8; 32]) -> Self {
        Self::with_timeout(base_url, provider_pk, IPP_REQUEST_TIMEOUT)
    }

    pub fn with_timeout(base_url: &str, provider_pk: [u8; 32], timeout: std::time::Duration) -> Self {
        let http = reqwest::Client::builder()
            .timeout(timeout)
            .connect_timeout(std::time::Duration::from_secs(5))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self { base: base_url.trim_end_matches('/').to_string(), http, provider_pk }
    }

    fn url(&self, msg_type: &str) -> String {
        format!("{}/ipp/v1/{msg_type}", self.base)
    }

    async fn send<M: IppMessage>(&self, msg: &M, key: &SecretKey) -> Result<reqwest::Response, IppClientError> {
        let signed = SignedMessage::sign(msg, key)?;
        let resp = self
            .http
            .post(self.url(M::TYPE))
            .json(&signed)
            .send()
            .await
            .map_err(|e| if e.is_connect() { IppClientError::Connect(e.to_string()) } else { IppClientError::Http(e.to_string()) })?;
        if !resp.status().is_success() {
            let code = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            return Err(IppClientError::Status { code, body });
        }
        Ok(resp)
    }

    /// Send `msg` signed with `key`; open the provider's answer as `R` (signed by the provider).
    async fn call<M: IppMessage, R: IppMessage>(&self, msg: &M, key: &SecretKey) -> Result<R, IppClientError> {
        Ok(self.call_signed(msg, key).await?.0)
    }

    /// [`Self::call`], also returning the provider's signed envelope as received.
    async fn call_signed<M: IppMessage, R: IppMessage>(
        &self,
        msg: &M,
        key: &SecretKey,
    ) -> Result<(R, SignedMessage), IppClientError> {
        let resp = self.send(msg, key).await?;
        let signed: SignedMessage = resp.json().await.map_err(|e| IppClientError::Http(e.to_string()))?;
        let out: R = signed.open(Some(&self.provider_pk))?;
        Ok((out, signed))
    }

    /// Open a balance. `tip_height` is the caller's own verified tip (never the provider's) and
    /// `floor` the caller's own near-H margins. H must leave room above the tip for the
    /// provider's longest window: `max_W + R + SAFE_WINDOW` with the provider's margins raised
    /// to `floor`, or `min_lead_blocks` if that is larger.
    #[allow(clippy::too_many_arguments)]
    pub async fn open_balance(
        &self,
        payer_key: &SecretKey,
        chain_id: u16,
        amount_atoms: u64,
        slots: u32,
        lock_blocks: u32,
        tip_height: u32,
        floor: NearHMargins,
        min_lead_blocks: u32,
    ) -> Result<OpenedBalance, IppClientError> {
        // I-17: a provider may name an H whose escrow address no node pays; ask again for the next usable one. The
        // provider's tip can move between two requests, so more than one more may be needed.
        let max_unlock = max_unlock_height(tip_height, lock_blocks);
        let mut lock_blocks = lock_blocks;
        for _ in 0..MAX_OPEN_TRIES - 1 {
            match self.open_balance_once(payer_key, chain_id, amount_atoms, slots, lock_blocks, tip_height, floor, min_lead_blocks, max_unlock).await {
                Err(IppClientError::Escrow(EscrowError::NotFundable { unlock_height, next })) => {
                    lock_blocks = lock_blocks.saturating_add(next - unlock_height);
                }
                other => return other,
            }
        }
        self.open_balance_once(payer_key, chain_id, amount_atoms, slots, lock_blocks, tip_height, floor, min_lead_blocks, max_unlock).await
    }

    #[allow(clippy::too_many_arguments)]
    async fn open_balance_once(
        &self,
        payer_key: &SecretKey,
        chain_id: u16,
        amount_atoms: u64,
        slots: u32,
        lock_blocks: u32,
        tip_height: u32,
        floor: NearHMargins,
        min_lead_blocks: u32,
        max_unlock_height: u32,
    ) -> Result<OpenedBalance, IppClientError> {
        let req = OpenBalanceRequest {
            version: IPP_VERSION,
            chain_id,
            amount_atoms,
            slots,
            lock_blocks,
            payer_pk_hex: hex::encode(own_xonly(payer_key)),
        };
        let ack: OpenBalanceAck = self.call(&req, payer_key).await?;
        if ack.version != IPP_VERSION {
            return Err(IppError::UnsupportedVersion(ack.version).into());
        }
        if ack.provider_pk_hex != hex::encode(self.provider_pk) {
            return Err(IppClientError::Mismatch("the ack names a different provider key than the registry record".into()));
        }
        // The wallet's own checks (spec §5.1): valid keys, H leaves room above the tip and is about what was asked.
        if ack.unlock_height > max_unlock_height {
            return Err(EscrowError::UnlockTooLate { unlock_height: ack.unlock_height, max_unlock_height }.into());
        }
        let margins = ack.margins.at_least(floor);
        let lead = margins.acceptance_blocks(ack.max_window_blocks).max(min_lead_blocks);
        let policy = new_policy(payer_key, self.provider_pk, ack.unlock_height, tip_height, lead)?;
        if hex::encode(policy.hash()) != ack.policy_hash_hex {
            return Err(IppClientError::Mismatch("the provider's policy hash differs from the one computed here".into()));
        }
        Ok(OpenedBalance { session_id: ack.session_id.clone(), policy, ack, margins })
    }

    /// Tell the provider the funding is in a block. The provider checks it through its own nodes.
    pub async fn funding_notif(
        &self,
        payer_key: &SecretKey,
        session_id: &str,
        funding_txid: [u8; 32],
        outpoints: Vec<Outpoint>,
    ) -> Result<(), IppClientError> {
        let msg = FundingNotif {
            version: IPP_VERSION,
            session_id: session_id.to_string(),
            funding_txid_hex: hex::encode(funding_txid),
            outpoints,
        };
        self.send(&msg, payer_key).await.map(|_| ())
    }

    /// Hand the provider the payer's half and get the commitment back. The commitment is
    /// checked against the payment that was sent: signer, request id, chain, the reserved
    /// outpoints (= the transaction's inputs), the amount, and the timing rules of
    /// `Commitment::check` against the escrow's H with `margins` (the wallet's applied margins).
    pub async fn pay_half_sign(
        &self,
        payer_key: &SecretKey,
        msg: &PayHalfSign,
        policy: &EscrowPolicy,
        margins: &NearHMargins,
        now_unix: u64,
    ) -> Result<Commitment, IppClientError> {
        Ok(self.pay_half_sign_signed(payer_key, msg, policy, margins, now_unix).await?.0)
    }

    /// [`Self::pay_half_sign`], also returning the signed commitment for the merchant.
    pub async fn pay_half_sign_signed(
        &self,
        payer_key: &SecretKey,
        msg: &PayHalfSign,
        policy: &EscrowPolicy,
        margins: &NearHMargins,
        now_unix: u64,
    ) -> Result<(Commitment, SignedMessage), IppClientError> {
        let tx_bytes = hex::decode(&msg.tx_hex).map_err(|_| IppClientError::Mismatch("tx_hex is not hex".into()))?;
        let tx = Transaction::deserialize_with_witnesses(&tx_bytes)
            .map_err(|e| IppClientError::Mismatch(format!("tx_hex does not parse: {e:?}")))?;
        let (commitment, signed): (Commitment, SignedMessage) = self.call_signed(msg, payer_key).await?;
        commitment.check(policy.unlock_height, margins, now_unix)?;
        if commitment.payment_request_id != msg.payment_request_id {
            return Err(IppClientError::Mismatch("commitment is for another payment request".into()));
        }
        if commitment.chain_id != msg.chain_id {
            return Err(IppClientError::Mismatch("commitment is for another chain".into()));
        }
        let want: Vec<Outpoint> =
            tx.inputs.iter().map(|i| Outpoint { height: i.prev_height, output_idx: i.prev_output_idx }).collect();
        if commitment.escrow_outpoints != want {
            return Err(IppClientError::Mismatch("commitment reserves other escrow outputs than the payment spends".into()));
        }
        if tx.outputs.first().map(|o| o.value) != Some(commitment.amount_atoms) {
            return Err(IppClientError::Mismatch("commitment amount differs from the payment's first output".into()));
        }
        if tx.outputs.first().map(|o| hex::encode(o.recipient)) != Some(commitment.merchant_id.clone()) {
            return Err(IppClientError::Mismatch("commitment names another merchant than the payment pays".into()));
        }
        Ok((commitment, signed))
    }

    /// Merchant side: mark the payment delivered. The provider completes the spend, broadcasts
    /// it and answers with the txid; the caller confirms the txid through its own nodes.
    pub async fn delivery_confirm(
        &self,
        merchant_key: &SecretKey,
        payment_request_id: &str,
        delivered_at_unix: u64,
    ) -> Result<BroadcastNotif, IppClientError> {
        let msg = DeliveryConfirm {
            version: IPP_VERSION,
            payment_request_id: payment_request_id.to_string(),
            delivered_at_unix,
        };
        let out: BroadcastNotif = self.call(&msg, merchant_key).await?;
        if out.payment_request_id != payment_request_id {
            return Err(IppClientError::Mismatch("broadcast notification is for another payment request".into()));
        }
        Ok(out)
    }

    /// Payer side: open a dispute before the payment is released. The provider then holds it
    /// at the window end instead of releasing it (§3.6).
    pub async fn dispute_open(
        &self,
        payer_key: &SecretKey,
        payment_request_id: &str,
        case_ref: &str,
        reason: &str,
    ) -> Result<(), IppClientError> {
        let msg = DisputeOpen {
            version: IPP_VERSION,
            payment_request_id: payment_request_id.to_string(),
            case_ref: case_ref.to_string(),
            reason: reason.to_string(),
        };
        self.send(&msg, payer_key).await.map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_provider_that_never_answers_times_out() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hold = tokio::spawn(async move {
            let mut held = Vec::new();
            loop {
                let (sock, _) = listener.accept().await.unwrap();
                held.push(sock);
            }
        });
        let client = IppClient::with_timeout(&format!("http://{addr}"), [7u8; 32], std::time::Duration::from_millis(300));
        let key = SecretKey::from_slice(&[0x11; 32]).unwrap();
        let started = std::time::Instant::now();
        let r = client.delivery_confirm(&key, "r1", 1).await;
        assert!(matches!(r, Err(IppClientError::Http(_))), "{r:?}");
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        hold.abort();
    }
}
