use alloy::{
    consensus::{
        TxEnvelope,
        transaction::{SignableTransaction, SignerRecoverable},
    },
    eips::{Decodable2718, eip2930::AccessList},
    network::TxSigner,
    primitives::{Address, B256, Bytes, Signature, U256},
    signers::{Error as SignerError, Result as SignerResult},
};
use anyhow::Error;
use async_trait::async_trait;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::path::PathBuf;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;
use tracing::info;

/// PEM files for mutual TLS with the remote signer, as op-signer requires: the CA that the
/// signer's server certificate must chain to, and the client certificate and key that identify
/// this node to the signer.
#[derive(Debug, Clone)]
pub struct SignerTls {
    pub ca_file: PathBuf,
    pub cert_file: PathBuf,
    pub key_file: PathBuf,
}

impl SignerTls {
    fn read(&self) -> Result<TlsPem, Error> {
        let read = |path: &PathBuf| {
            std::fs::read(path)
                .map_err(|e| anyhow::anyhow!("Web3Signer: failed to read {}: {e}", path.display()))
        };
        Ok(TlsPem {
            ca: read(&self.ca_file)?,
            cert: read(&self.cert_file)?,
            key: read(&self.key_file)?,
        })
    }
}

/// Contents of the [`SignerTls`] files.
#[derive(PartialEq)]
struct TlsPem {
    ca: Vec<u8>,
    cert: Vec<u8>,
    key: Vec<u8>,
}

/// Leaves out the contents, which include the private key.
impl std::fmt::Debug for TlsPem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TlsPem")
    }
}

impl TlsPem {
    /// HTTPS client that trusts only the CA and presents the client certificate.
    fn client(&self) -> Result<reqwest::Client, Error> {
        let roots = reqwest::Certificate::from_pem_bundle(&self.ca)?;
        let identity = reqwest::Identity::from_pem(
            &[self.cert.as_slice(), b"\n", self.key.as_slice()].concat(),
        )?;
        Ok(reqwest::Client::builder()
            .https_only(true)
            .tls_certs_only(roots)
            .identity(identity)
            .build()?)
    }
}

/// How requests reach the signer.
#[derive(Debug)]
enum Transport {
    /// HTTP, or HTTPS that trusts the system roots, with no client certificate. This is how
    /// Consensys Web3Signer is reached.
    Plain(reqwest::Client),
    /// HTTPS with mutual TLS, as op-signer requires.
    Mtls {
        tls: SignerTls,
        /// The TLS files as last read, and the client built from them.
        current: Mutex<(TlsPem, reqwest::Client)>,
    },
}

impl Transport {
    fn new(tls: Option<SignerTls>) -> Result<Self, Error> {
        let Some(tls) = tls else {
            return Ok(Self::Plain(reqwest::Client::builder().build()?));
        };
        let pem = tls.read()?;
        let client = pem.client()?;
        Ok(Self::Mtls {
            tls,
            current: Mutex::new((pem, client)),
        })
    }

    /// With mutual TLS, the client for the TLS files now on disk. It is rebuilt only when their
    /// contents change, so open connections are reused and every new handshake presents the
    /// current certificate.
    fn client(&self) -> Result<reqwest::Client, Error> {
        let (tls, current) = match self {
            Self::Plain(client) => return Ok(client.clone()),
            Self::Mtls { tls, current } => (tls, current),
        };
        let pem = tls.read()?;
        let mut current = current.lock().unwrap_or_else(PoisonError::into_inner);
        if current.0 != pem {
            let client = pem.client()?;
            *current = (pem, client);
            info!("Web3Signer: TLS files changed, new connections use them");
        }
        Ok(current.1.clone())
    }
}

/// Signs transactions for one configured address through a JSON-RPC `eth_signTransaction`
/// signer: op-signer over mutual TLS, or Consensys Web3Signer.
#[derive(Debug)]
pub struct Web3Signer {
    url: reqwest::Url,
    address: Address,
    timeout: Duration,
    transport: Transport,
}

/// `eth_signTransaction` parameters with geth `TransactionArgs` field names. Blobs, KZG
/// commitments and proofs are never sent: the caller keeps the sidecar and attaches it after
/// signing.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct TransactionArgs {
    from: Address,
    #[serde(skip_serializing_if = "Option::is_none")]
    to: Option<Address>,
    #[serde(with = "alloy::serde::quantity")]
    gas: u64,
    #[serde(with = "alloy::serde::quantity")]
    max_fee_per_gas: u128,
    #[serde(
        with = "alloy::serde::quantity::opt",
        skip_serializing_if = "Option::is_none"
    )]
    max_priority_fee_per_gas: Option<u128>,
    value: U256,
    #[serde(with = "alloy::serde::quantity")]
    nonce: u64,
    data: Bytes,
    #[serde(
        with = "alloy::serde::quantity::opt",
        skip_serializing_if = "Option::is_none"
    )]
    chain_id: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    access_list: Option<AccessList>,
    #[serde(
        with = "alloy::serde::quantity::opt",
        skip_serializing_if = "Option::is_none"
    )]
    max_fee_per_blob_gas: Option<u128>,
    #[serde(skip_serializing_if = "Option::is_none")]
    blob_versioned_hashes: Option<Vec<B256>>,
}

impl TransactionArgs {
    fn new(from: Address, tx: &dyn SignableTransaction<Signature>) -> Result<Self, Error> {
        if !tx.is_eip1559() && !tx.is_eip4844() {
            return Err(anyhow::anyhow!(
                "Web3Signer: transaction type {} is not supported (EIP-1559, EIP-4844)",
                tx.ty()
            ));
        }
        Ok(Self {
            from,
            to: tx.to(),
            gas: tx.gas_limit(),
            max_fee_per_gas: tx.max_fee_per_gas(),
            max_priority_fee_per_gas: tx.max_priority_fee_per_gas(),
            value: tx.value(),
            nonce: tx.nonce(),
            data: tx.input().clone(),
            chain_id: tx.chain_id(),
            access_list: tx.access_list().filter(|list| !list.is_empty()).cloned(),
            max_fee_per_blob_gas: tx.max_fee_per_blob_gas(),
            blob_versioned_hashes: tx.blob_versioned_hashes().map(<[B256]>::to_vec),
        })
    }
}

#[derive(Deserialize)]
struct JsonRpcResponse<T> {
    result: Option<T>,
    error: Option<Value>,
}

/// The `error` member of a JSON-RPC response.
#[derive(Debug)]
struct JsonRpcError(Value);

impl std::fmt::Display for JsonRpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "JSON-RPC error: {}", self.0)
    }
}

impl std::error::Error for JsonRpcError {}

/// op-signer's code for a transaction that the caller's policy does not allow. The same request
/// gets the same answer, so it is not retried. op-signer's other code, -32010, also reports a
/// failed call to its key backend, such as a KMS quota error, so it is retried.
const POLICY_REFUSAL: i64 = -32011;

fn is_policy_refusal(error: &Error) -> bool {
    error
        .downcast_ref::<JsonRpcError>()
        .and_then(|error| error.0["code"].as_i64())
        == Some(POLICY_REFUSAL)
}

impl Web3Signer {
    /// With `tls` (op-signer), the URL must be `https` and `health_status` is called once.
    /// Without `tls` (Web3Signer), the URL is `http` or `https` and `eth_accounts` must list
    /// `address`. Either way a wrong URL or credential fails here rather than at the first
    /// signature.
    pub async fn new(
        url: &str,
        tls: Option<SignerTls>,
        timeout: Duration,
        address: Address,
    ) -> Result<Self, Error> {
        if address.is_zero() {
            return Err(anyhow::anyhow!(
                "Web3Signer: the preconfer address must not be the zero address"
            ));
        }
        let url = reqwest::Url::parse(url)
            .map_err(|e| anyhow::anyhow!("Web3Signer: invalid URL {url}: {e}"))?;
        match (url.scheme(), &tls) {
            ("https", _) | ("http", None) => {}
            (scheme, _) => {
                return Err(anyhow::anyhow!(
                    "Web3Signer: URL scheme {scheme} is not supported: use https with the TLS files, http or https without them"
                ));
            }
        }
        let signer = Self {
            url,
            address,
            timeout,
            transport: Transport::new(tls)?,
        };
        if let Transport::Mtls { .. } = signer.transport {
            tokio::time::timeout(timeout, signer.call::<Value>("health_status", &json!([])))
                .await
                .map_err(|_| {
                    anyhow::anyhow!("Web3Signer: health_status got no response within {timeout:?}")
                })?
                .map_err(|e| anyhow::anyhow!("Web3Signer: health_status failed: {e:#}"))?;
        } else {
            let accounts: Vec<Address> = signer.call_with_retry("eth_accounts", &json!([])).await?;
            if !accounts.contains(&address) {
                return Err(anyhow::anyhow!(
                    "Web3Signer: eth_accounts does not list {address}"
                ));
            }
        }
        info!("Web3Signer: signing as {address} through {}", signer.url);
        Ok(signer)
    }

    /// One JSON-RPC request, with no retry and no deadline.
    async fn call<T: DeserializeOwned>(&self, method: &str, params: &Value) -> Result<T, Error> {
        let body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        });
        let response: JsonRpcResponse<T> = self
            .transport
            .client()?
            .post(self.url.clone())
            .json(&body)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        match (response.result, response.error) {
            (Some(result), None) => Ok(result),
            (_, Some(error)) => Err(JsonRpcError(error).into()),
            (None, None) => Err(anyhow::anyhow!("JSON-RPC response has no result")),
        }
    }

    /// Signs remotely, then accepts the result only if it is the requested transaction signed
    /// by the configured address.
    async fn sign(&self, tx: &dyn SignableTransaction<Signature>) -> Result<Signature, Error> {
        let args = TransactionArgs::new(self.address, tx)?;
        let raw: Bytes = self
            .call_with_retry("eth_signTransaction", &json!([args]))
            .await?;
        let signed = TxEnvelope::decode_2718_exact(&raw)
            .map_err(|e| anyhow::anyhow!("Web3Signer: failed to decode signed transaction: {e}"))?;
        if signed.signature_hash() != tx.signature_hash() {
            return Err(anyhow::anyhow!(
                "Web3Signer: signed transaction differs from the requested transaction"
            ));
        }
        let sender = signed.recover_signer()?;
        if sender != self.address {
            return Err(anyhow::anyhow!(
                "Web3Signer: transaction signed by {sender}, expected {}",
                self.address
            ));
        }
        Ok(*signed.signature())
    }

    /// Retries failed requests with backoff, except a policy refusal. The call, retries
    /// included, ends within `timeout`.
    async fn call_with_retry<T: DeserializeOwned>(
        &self,
        method: &str,
        params: &Value,
    ) -> Result<T, Error> {
        let mut last_error = None;
        let attempts = async {
            let mut delay = Duration::from_millis(10);
            loop {
                match self.call(method, params).await {
                    Ok(result) => return Ok(result),
                    Err(e) if is_policy_refusal(&e) => return Err(e),
                    Err(e) => last_error = Some(e),
                }
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(Duration::from_secs(1));
            }
        };
        let result = tokio::time::timeout(self.timeout, attempts).await;
        let Ok(result) = result else {
            return Err(anyhow::anyhow!(
                "Web3Signer: no {method} result within {:?}, last error: {}",
                self.timeout,
                last_error.map_or("none".to_string(), |e| format!("{e:#}"))
            ));
        };
        result.map_err(|e| anyhow::anyhow!("Web3Signer: {method} refused: {e:#}"))
    }
}

#[async_trait]
impl TxSigner<Signature> for Web3Signer {
    fn address(&self) -> Address {
        self.address
    }

    async fn sign_transaction(
        &self,
        tx: &mut dyn SignableTransaction<Signature>,
    ) -> SignerResult<Signature> {
        self.sign(tx)
            .await
            .map_err(|e| SignerError::Other(e.into()))
    }
}

#[cfg(test)]
mod tests {
    use super::Web3Signer;
    use crate::signer::tls_fake::{Behavior, FakeSigner, Pki, TEST_KEY, TlsDir, test_address};
    use crate::signer::{Signer, create_signer};
    use alloy::{
        consensus::{TxEip1559, TxEip4844, TxEip4844WithSidecar, TxEnvelope, TypedTransaction},
        eips::{
            Encodable2718,
            eip2930::{AccessList, AccessListItem},
            eip4844::{Blob, BlobTransactionSidecar, Bytes48},
            eip7594::BlobTransactionSidecarVariant,
        },
        network::{Ethereum, NetworkWallet, TxSigner},
        primitives::{Address, B256, Bytes, TxKind, U256, address},
    };
    use serde_json::{Value, json};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    const TO: Address = address!("0x1670000000000000000000000000000000010001");

    async fn remote_signer(fake: &FakeSigner, tls: &TlsDir) -> Result<Arc<Signer>, anyhow::Error> {
        create_signer(
            Some(fake.url.clone()),
            Some(tls.files()),
            None,
            Some(test_address()),
        )
        .await
    }

    /// A fake op-signer, and a remote signer connected to it with a client certificate.
    async fn connect(behavior: Behavior) -> (FakeSigner, TlsDir, Arc<Signer>) {
        let pki = Pki::new();
        let fake = FakeSigner::start(&pki, behavior).await;
        let tls = TlsDir::new(&pki, &pki.issue("catalyst"));
        let signer = remote_signer(&fake, &tls).await.unwrap();
        (fake, tls, signer)
    }

    /// A fake Web3Signer over plain HTTP, and a remote signer without TLS files connected to it.
    async fn connect_web3signer(behavior: Behavior) -> (FakeSigner, Arc<Signer>) {
        let fake = FakeSigner::start_web3signer(behavior).await;
        let signer = create_signer(Some(fake.url.clone()), None, None, Some(test_address()))
            .await
            .unwrap();
        (fake, signer)
    }

    fn sign_requests(fake: &FakeSigner) -> usize {
        fake.seen()
            .iter()
            .filter(|seen| seen.body["method"] == "eth_signTransaction")
            .count()
    }

    async fn sign(
        signer: &Signer,
        tx: TypedTransaction,
    ) -> Result<TxEnvelope, alloy::signers::Error> {
        NetworkWallet::<Ethereum>::sign_transaction_from(
            &signer.wallet().unwrap(),
            signer.get_address(),
            tx,
        )
        .await
    }

    fn eip1559_tx() -> TxEip1559 {
        TxEip1559 {
            chain_id: 167_000,
            nonce: 7,
            gas_limit: 500_000,
            max_fee_per_gas: 30_000_000_000,
            max_priority_fee_per_gas: 1_000_000_000,
            to: TxKind::Call(TO),
            value: U256::from(1_000_000_000_000_000_000u128),
            access_list: AccessList::default(),
            input: Bytes::from_static(&[0xde, 0xad, 0xbe, 0xef]),
        }
    }

    fn eip4844_tx() -> TxEip4844WithSidecar {
        TxEip4844WithSidecar {
            tx: TxEip4844 {
                chain_id: 1,
                nonce: 8,
                gas_limit: 1_000_000,
                max_fee_per_gas: 30_000_000_000,
                max_priority_fee_per_gas: 1_000_000_000,
                to: TO,
                value: U256::ZERO,
                access_list: AccessList(vec![AccessListItem {
                    address: TO,
                    storage_keys: vec![B256::repeat_byte(2)],
                }]),
                blob_versioned_hashes: vec![B256::repeat_byte(1)],
                max_fee_per_blob_gas: 2_000_000_000,
                input: Bytes::from_static(&[0x01]),
            },
            sidecar: BlobTransactionSidecarVariant::Eip4844(BlobTransactionSidecar {
                blobs: vec![Blob::ZERO],
                commitments: vec![Bytes48::ZERO],
                proofs: vec![Bytes48::ZERO],
            }),
        }
    }

    /// Signs `tx` with the local key, and through a fake op-signer and a fake Web3Signer, and
    /// checks the requests each fake received.
    async fn assert_remote_matches_local(tx: TypedTransaction, expected_args: Value) {
        let local = create_signer(None, None, Some(TEST_KEY.to_string()), None)
            .await
            .unwrap();
        let local_signed = sign(&local, tx.clone()).await.unwrap().encoded_2718();
        let health_status =
            json!({"jsonrpc": "2.0", "id": 1, "method": "health_status", "params": []});
        let eth_accounts =
            json!({"jsonrpc": "2.0", "id": 1, "method": "eth_accounts", "params": []});
        let sign_request = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "eth_signTransaction",
            "params": [expected_args],
        });
        let bodies = |fake: &FakeSigner| -> Vec<Value> {
            fake.seen().into_iter().map(|seen| seen.body).collect()
        };

        let (op_signer, _tls, remote) = connect(Behavior::Honest).await;
        let remote_signed = sign(&remote, tx.clone()).await.unwrap().encoded_2718();
        assert_eq!(remote_signed, local_signed, "op-signer");
        assert_eq!(
            bodies(&op_signer),
            vec![health_status, sign_request.clone()]
        );

        let (web3signer, remote) = connect_web3signer(Behavior::Honest).await;
        let remote_signed = sign(&remote, tx).await.unwrap().encoded_2718();
        assert_eq!(remote_signed, local_signed, "Web3Signer");
        assert_eq!(bodies(&web3signer), vec![eth_accounts, sign_request]);
    }

    #[tokio::test]
    async fn remote_eip1559_signature_matches_local_key() {
        let expected_args = json!({
            "from": test_address(),
            "to": TO,
            "gas": "0x7a120",
            "maxFeePerGas": "0x6fc23ac00",
            "maxPriorityFeePerGas": "0x3b9aca00",
            "value": "0xde0b6b3a7640000",
            "nonce": "0x7",
            "data": "0xdeadbeef",
            "chainId": "0x28c58",
        });
        assert_remote_matches_local(eip1559_tx().into(), expected_args).await;
    }

    #[tokio::test]
    async fn remote_eip4844_signature_matches_local_key_without_sending_blobs() {
        let expected_args = json!({
            "from": test_address(),
            "to": TO,
            "gas": "0xf4240",
            "maxFeePerGas": "0x6fc23ac00",
            "maxPriorityFeePerGas": "0x3b9aca00",
            "value": "0x0",
            "nonce": "0x8",
            "data": "0x01",
            "chainId": "0x1",
            "accessList": [{"address": TO, "storageKeys": [B256::repeat_byte(2)]}],
            "maxFeePerBlobGas": "0x77359400",
            "blobVersionedHashes": [B256::repeat_byte(1)],
        });
        assert_remote_matches_local(eip4844_tx().into(), expected_args).await;
    }

    async fn sign_with(behavior: Behavior) -> Result<TxEnvelope, alloy::signers::Error> {
        let (_fake, _tls, remote) = connect(behavior).await;
        sign(&remote, eip1559_tx().into()).await
    }

    #[tokio::test]
    async fn rejects_transaction_signed_by_another_key() {
        assert!(sign_with(Behavior::OtherKey).await.is_err());
    }

    #[tokio::test]
    async fn rejects_signed_transaction_with_changed_fields() {
        assert!(sign_with(Behavior::ChangedNonce).await.is_err());
    }

    #[tokio::test]
    async fn policy_refusal_is_not_retried() {
        let (fake, _tls, remote) = connect(Behavior::FailsOnce(-32011)).await;

        assert!(sign(&remote, eip1559_tx().into()).await.is_err());
        assert_eq!(sign_requests(&fake), 1);
    }

    /// op-signer also answers -32010 when its key backend fails, for example on a KMS quota error.
    #[tokio::test]
    async fn other_json_rpc_errors_are_retried() {
        for code in [-32000, -32010] {
            let (fake, _tls, remote) = connect(Behavior::FailsOnce(code)).await;

            sign(&remote, eip1559_tx().into()).await.unwrap();
            assert_eq!(sign_requests(&fake), 2, "code {code}");
        }
    }

    #[tokio::test]
    async fn startup_fails_with_a_client_certificate_from_another_ca() {
        let pki = Pki::new();
        let fake = FakeSigner::start(&pki, Behavior::Honest).await;
        let tls = TlsDir::new(&pki, &Pki::new().issue("catalyst"));

        assert!(remote_signer(&fake, &tls).await.is_err());
        assert!(fake.seen().is_empty());
    }

    #[tokio::test]
    async fn startup_fails_without_the_client_certificate() {
        let pki = Pki::new();
        let fake = FakeSigner::start(&pki, Behavior::Honest).await;
        let tls = TlsDir::new(&pki, &pki.issue("catalyst"));
        std::fs::remove_file(tls.files().cert_file).unwrap();

        assert!(remote_signer(&fake, &tls).await.is_err());
        assert!(fake.seen().is_empty());
    }

    #[tokio::test]
    async fn new_connection_presents_the_client_certificate_replaced_on_disk() {
        let pki = Pki::new();
        let fake = FakeSigner::start(&pki, Behavior::Honest).await;
        let first = pki.issue("catalyst");
        let tls = TlsDir::new(&pki, &first);
        let remote = remote_signer(&fake, &tls).await.unwrap();
        sign(&remote, eip1559_tx().into()).await.unwrap();

        let second = pki.issue("catalyst");
        tls.replace_client(&second);
        sign(&remote, eip1559_tx().into()).await.unwrap();

        let seen: Vec<_> = fake
            .seen()
            .into_iter()
            .map(|seen| {
                (
                    seen.body["method"].clone(),
                    seen.connection,
                    seen.client_cert,
                )
            })
            .collect();
        let first_cert = Some(first.cert.der().clone());
        let second_cert = Some(second.cert.der().clone());
        assert_eq!(
            seen,
            vec![
                (json!("health_status"), 0, first_cert.clone()),
                (json!("eth_signTransaction"), 0, first_cert),
                (json!("eth_signTransaction"), 1, second_cert),
            ]
        );
    }

    #[tokio::test]
    async fn without_tls_files_https_trusts_the_system_roots_only() {
        let fake = FakeSigner::start(&Pki::new(), Behavior::Honest).await;
        let timeout = Duration::from_millis(300);

        let err = Web3Signer::new(&fake.url, None, timeout, test_address())
            .await
            .unwrap_err();
        assert!(format!("{err:#}").contains("UnknownIssuer"), "{err:#}");
        assert!(fake.seen().is_empty());
    }

    #[tokio::test]
    async fn url_must_be_https_with_tls_files_and_http_or_https_without() {
        let pki = Pki::new();
        let tls = TlsDir::new(&pki, &pki.issue("catalyst"));
        let web3signer = FakeSigner::start_web3signer(Behavior::Honest).await;
        let (timeout, address) = (Duration::from_millis(100), test_address());

        let http_with_tls = Web3Signer::new(&web3signer.url, Some(tls.files()), timeout, address);
        assert!(http_with_tls.await.is_err());
        let ftp = Web3Signer::new("ftp://127.0.0.1:1", None, timeout, address);
        assert!(ftp.await.is_err());
        assert!(web3signer.seen().is_empty());
        let http = Web3Signer::new(&web3signer.url, None, timeout, address);
        assert!(http.await.is_ok());
    }

    #[tokio::test]
    async fn web3signer_startup_requires_the_address_in_eth_accounts() {
        let fake = FakeSigner::start_web3signer(Behavior::Honest).await;
        let startup = |address| create_signer(Some(fake.url.clone()), None, None, Some(address));

        assert!(startup(test_address()).await.is_ok());
        assert!(startup(Address::repeat_byte(0x22)).await.is_err());
        let methods: Vec<_> = fake
            .seen()
            .into_iter()
            .map(|seen| seen.body["method"].clone())
            .collect();
        assert_eq!(methods, vec![json!("eth_accounts"), json!("eth_accounts")]);
    }

    #[tokio::test]
    async fn web3signer_startup_fails_when_the_signer_is_offline() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        drop(listener);
        let timeout = Duration::from_millis(300);

        let started = Instant::now();
        assert!(
            Web3Signer::new(&url, None, timeout, test_address())
                .await
                .is_err()
        );
        assert!(started.elapsed() < timeout + Duration::from_millis(250));
    }

    #[tokio::test]
    async fn startup_rejects_the_zero_address_without_calling_the_signer() {
        let pki = Pki::new();
        let op_signer = FakeSigner::start(&pki, Behavior::Honest).await;
        let tls = TlsDir::new(&pki, &pki.issue("catalyst"));
        let web3signer = FakeSigner::start_web3signer(Behavior::Honest).await;

        for (fake, tls) in [(&op_signer, Some(tls.files())), (&web3signer, None)] {
            let startup = create_signer(Some(fake.url.clone()), tls, None, Some(Address::ZERO));
            assert!(startup.await.is_err(), "{}", fake.url);
            assert!(fake.seen().is_empty(), "{}", fake.url);
        }
    }

    #[tokio::test]
    async fn signing_fails_within_the_deadline_when_the_signer_never_answers() {
        let pki = Pki::new();
        let fake = FakeSigner::start(&pki, Behavior::NeverAnswersSigning).await;
        let tls = TlsDir::new(&pki, &pki.issue("catalyst"));
        let timeout = Duration::from_millis(500);
        let remote = Web3Signer::new(&fake.url, Some(tls.files()), timeout, test_address())
            .await
            .unwrap();

        let started = Instant::now();
        let result = remote.sign_transaction(&mut eip1559_tx()).await;

        assert!(result.is_err());
        assert!(started.elapsed() < timeout + Duration::from_millis(250));
    }
}
