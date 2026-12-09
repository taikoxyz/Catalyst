use super::id_token::IdTokenSource;
use crate::utils::retry::backoff_retry_with_timeout;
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
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::time::Duration;
use tracing::info;

/// Signs transactions for one configured address through a JSON-RPC signer that implements
/// `eth_signTransaction`, such as Web3Signer.
#[derive(Debug)]
pub struct Web3Signer {
    url: reqwest::Url,
    address: Address,
    timeout: Duration,
    http: reqwest::Client,
    id_token: Option<IdTokenSource>,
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
struct JsonRpcResponse {
    result: Option<Bytes>,
    error: Option<Value>,
}

impl Web3Signer {
    /// With `id_token_audience` set, each request carries a Google ID token for that audience
    /// from the GCE metadata server.
    pub fn new(
        url: &str,
        timeout: Duration,
        address: Address,
        id_token_audience: Option<String>,
    ) -> Result<Self, Error> {
        info!(
            "Web3Signer: signing as {} through {}, ID token auth: {}",
            address,
            url,
            id_token_audience.is_some()
        );
        let url = reqwest::Url::parse(url)
            .map_err(|e| anyhow::anyhow!("Web3Signer: invalid URL {url}: {e}"))?;
        let http = reqwest::Client::builder().timeout(timeout).build()?;
        let id_token = id_token_audience
            .map(|audience| IdTokenSource::new(http.clone(), &audience))
            .transpose()?;
        Ok(Self {
            url,
            address,
            timeout,
            http,
            id_token,
        })
    }

    /// Signs remotely, then accepts the result only if it is the requested transaction signed
    /// by the configured address.
    async fn sign(&self, tx: &dyn SignableTransaction<Signature>) -> Result<Signature, Error> {
        let args = TransactionArgs::new(self.address, tx)?;
        let raw = self.eth_sign_transaction(&args).await?;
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

    async fn eth_sign_transaction(&self, args: &TransactionArgs) -> Result<Bytes, Error> {
        let body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "eth_signTransaction",
            "params": [args],
        });
        backoff_retry_with_timeout(
            || async {
                let mut request = self.http.post(self.url.clone()).json(&body);
                if let Some(id_token) = &self.id_token {
                    request = request.bearer_auth(id_token.token().await?);
                }
                let response: JsonRpcResponse =
                    request.send().await?.error_for_status()?.json().await?;
                match (response.result, response.error) {
                    (Some(raw), None) => Ok(raw),
                    (_, Some(error)) => Err(anyhow::anyhow!("JSON-RPC error: {error}")),
                    (None, None) => Err(anyhow::anyhow!("JSON-RPC response has no result")),
                }
            },
            Duration::from_millis(10),
            Duration::from_secs(1),
            self.timeout,
        )
        .await
        .map_err(|e| anyhow::anyhow!("Web3Signer: eth_signTransaction failed: {e}"))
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
    use super::super::id_token::tests::{AUDIENCE, fake_id_token, identity_mock};
    use crate::signer::{Signer, create_signer};
    use alloy::{
        consensus::{
            SignableTransaction, TxEip1559, TxEip4844, TxEip4844WithSidecar, TxEnvelope,
            TypedTransaction,
        },
        eips::{
            Encodable2718,
            eip2930::{AccessList, AccessListItem},
            eip4844::{Blob, BlobTransactionSidecar, Bytes48},
            eip7594::BlobTransactionSidecarVariant,
        },
        network::{Ethereum, NetworkWallet},
        primitives::{Address, B256, Bytes, TxKind, U256, address},
        rpc::types::TransactionRequest,
        signers::{SignerSync, local::PrivateKeySigner},
    };
    use mockito::Matcher;
    use serde_json::{Value, json};
    use std::str::FromStr;
    use std::sync::Arc;
    use std::time::Duration;

    const TEST_KEY: &str = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
    const OTHER_KEY: &str = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d";
    const TO: Address = address!("0x1670000000000000000000000000000000010001");
    /// Set only in the child process of `sends_cached_id_token_from_metadata_server`.
    const FAKE_SIGNER_URL_ENV: &str = "CATALYST_TEST_FAKE_WEB3SIGNER_URL";

    fn test_address() -> Address {
        PrivateKeySigner::from_str(TEST_KEY).unwrap().address()
    }

    #[derive(Clone, Copy)]
    enum FakeSigner {
        Honest,
        OtherKey,
        ChangedNonce,
    }

    /// Rebuilds the transaction from the request's `TransactionArgs` and signs it, the way a
    /// signing service does.
    fn fake_sign(request: &mockito::Request, fake: FakeSigner) -> Vec<u8> {
        let body: Value = serde_json::from_slice(request.body().unwrap()).unwrap();
        let mut args: TransactionRequest =
            serde_json::from_value(body["params"][0].clone()).unwrap();
        let key = match fake {
            FakeSigner::OtherKey => OTHER_KEY,
            FakeSigner::Honest | FakeSigner::ChangedNonce => TEST_KEY,
        };
        if let FakeSigner::ChangedNonce = fake {
            args.nonce = args.nonce.map(|nonce| nonce + 1);
        }
        let tx = args.build_consensus_tx().unwrap();
        let signature = PrivateKeySigner::from_str(key)
            .unwrap()
            .sign_hash_sync(&tx.signature_hash())
            .unwrap();
        let signed = TxEnvelope::from(tx.into_signed(signature));
        serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": body["id"],
            "result": Bytes::from(signed.encoded_2718()),
        }))
        .unwrap()
    }

    fn fake_signer(server: &mut mockito::Server, fake: FakeSigner) -> mockito::Mock {
        server
            .mock("POST", "/")
            .with_header("content-type", "application/json")
            .with_body_from_request(move |request| fake_sign(request, fake))
    }

    fn remote_signer(url: String, id_token_audience: Option<String>) -> Arc<Signer> {
        create_signer(Some(url), id_token_audience, None, Some(test_address())).unwrap()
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

    /// Signs `tx` with the local key and through the fake signer, which only answers a request
    /// whose `TransactionArgs` equal `expected_args`.
    async fn assert_remote_matches_local(tx: TypedTransaction, expected_args: Value) {
        let mut server = mockito::Server::new_async().await;
        let mock = fake_signer(&mut server, FakeSigner::Honest)
            .match_body(Matcher::Json(json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "eth_signTransaction",
                "params": [expected_args],
            })))
            .expect(1)
            .create_async()
            .await;
        let remote = remote_signer(server.url(), None);
        let local = create_signer(None, None, Some(TEST_KEY.to_string()), None).unwrap();

        let remote_signed = sign(&remote, tx.clone()).await.unwrap();
        let local_signed = sign(&local, tx).await.unwrap();

        assert_eq!(remote_signed.encoded_2718(), local_signed.encoded_2718());
        mock.assert_async().await;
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

    async fn sign_with(fake: FakeSigner) -> Result<TxEnvelope, alloy::signers::Error> {
        let mut server = mockito::Server::new_async().await;
        let _mock = fake_signer(&mut server, fake).create_async().await;
        sign(&remote_signer(server.url(), None), eip1559_tx().into()).await
    }

    #[tokio::test]
    async fn rejects_transaction_signed_by_another_key() {
        assert!(sign_with(FakeSigner::OtherKey).await.is_err());
    }

    #[tokio::test]
    async fn rejects_signed_transaction_with_changed_fields() {
        assert!(sign_with(FakeSigner::ChangedNonce).await.is_err());
    }

    #[tokio::test]
    async fn sends_no_authorization_header_without_audience() {
        let mut server = mockito::Server::new_async().await;
        let mock = fake_signer(&mut server, FakeSigner::Honest)
            .match_header("authorization", Matcher::Missing)
            .expect(1)
            .create_async()
            .await;

        sign(&remote_signer(server.url(), None), eip1559_tx().into())
            .await
            .unwrap();
        mock.assert_async().await;
    }

    /// `std::env::set_var` is unsafe in edition 2024, so the signing half runs in a child test
    /// process started with `GCE_METADATA_HOST` pointing at the fake metadata server.
    #[tokio::test]
    async fn sends_cached_id_token_from_metadata_server() {
        if let Ok(signer_url) = std::env::var(FAKE_SIGNER_URL_ENV) {
            let remote = remote_signer(signer_url, Some(AUDIENCE.to_string()));
            sign(&remote, eip1559_tx().into()).await.unwrap();
            sign(&remote, eip1559_tx().into()).await.unwrap();
            return;
        }

        let token = fake_id_token(Duration::from_secs(3600));
        let mut metadata = mockito::Server::new_async().await;
        let metadata_mock = identity_mock(&mut metadata, &token)
            .expect(1)
            .create_async()
            .await;
        let mut signer = mockito::Server::new_async().await;
        let signer_mock = fake_signer(&mut signer, FakeSigner::Honest)
            .match_header("authorization", format!("Bearer {token}").as_str())
            .expect(2)
            .create_async()
            .await;

        let (_, module) = module_path!().split_once("::").unwrap();
        let test_name = format!("{module}::sends_cached_id_token_from_metadata_server");
        let child = tokio::process::Command::new(std::env::current_exe().unwrap())
            .args([test_name.as_str(), "--exact", "--nocapture"])
            .env("GCE_METADATA_HOST", metadata.host_with_port())
            .env(FAKE_SIGNER_URL_ENV, signer.url())
            .output()
            .await
            .unwrap();

        assert!(
            child.status.success(),
            "child test failed:\n{}\n{}",
            String::from_utf8_lossy(&child.stdout),
            String::from_utf8_lossy(&child.stderr)
        );
        metadata_mock.assert_async().await;
        signer_mock.assert_async().await;
    }
}
