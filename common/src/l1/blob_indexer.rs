use std::{error::Error as std_error, time::Duration};

use alloy::{
    consensus::{Blob, BlobTransactionSidecar, EnvKzgSettings},
    primitives::B256,
};
use anyhow::Error;
use reqwest;

pub struct BlobIndexer {
    client: reqwest::Client,
    url: reqwest::Url,
}

impl BlobIndexer {
    pub fn new(rpc_url: &str, timeout: Duration) -> Result<Self, Error> {
        let client = reqwest::Client::builder().timeout(timeout).build()?;
        Ok(Self {
            client,
            url: reqwest::Url::parse(rpc_url)?,
        })
    }

    /// Returns the blob whose versioned hash is `hash`.
    ///
    /// The indexer's response is not verified by the consensus layer, so the blob's versioned
    /// hash is recomputed and a blob that does not match is returned as an error, like
    /// taiko-client does for its blob server.
    pub async fn get_blob(&self, hash: B256) -> Result<Blob, Error> {
        let response = self.get(&format!("v1/blobs/{hash}")).await?;

        let blob = self.parse_blob_from_response(response)?;
        // The sidecar keeps the 128 KiB blob on the heap while the commitment is computed.
        let mut sidecar = BlobTransactionSidecar::try_from_blobs_with_settings(
            vec![blob],
            EnvKzgSettings::Default.get(),
        )
        .map_err(|e| anyhow::anyhow!("Failed to compute KZG commitment of blob {hash}: {e}"))?;
        let versioned_hash = sidecar.versioned_hash_for_blob(0);
        if versioned_hash != Some(hash) {
            return Err(anyhow::anyhow!(
                "Blob Indexer returned a blob with versioned hash {versioned_hash:?}, expected {hash}"
            ));
        }
        sidecar
            .blobs
            .pop()
            .ok_or_else(|| anyhow::anyhow!("Blob sidecar for {hash} is empty"))
    }

    fn parse_blob_from_response(&self, response: serde_json::Value) -> Result<Blob, Error> {
        let data_hex = response
            .get("data")
            .and_then(|data| data.as_str())
            .ok_or_else(|| anyhow::anyhow!("Missing or invalid 'data' field in blob response"))?;

        let data_bytes = self.decode_hex_data(data_hex)?;

        Blob::try_from(data_bytes.as_slice())
            .map_err(|e| anyhow::anyhow!("Failed to deserialize blob data: {}", e))
    }

    fn decode_hex_data(&self, hex_str: &str) -> Result<Vec<u8>, Error> {
        let trimmed_hex = hex_str.trim_start_matches("0x");
        hex::decode(trimmed_hex)
            .map_err(|e| anyhow::anyhow!("Failed to decode hex data '{}': {}", hex_str, e))
    }

    async fn get(&self, path: &str) -> Result<serde_json::Value, Error> {
        let response = self
            .client
            .get(self.url.join(path)?)
            .send()
            .await
            .map_err(|e| {
                if e.is_timeout() {
                    anyhow::anyhow!("Blob Indexer request timed out: {}", path)
                } else {
                    anyhow::anyhow!(
                        "Blob Indexer request failed with error: {}. Source: {:?}",
                        e,
                        e.source()
                    )
                }
            })?;

        if !response.status().is_success() {
            return Err(anyhow::anyhow!(
                "Blob Indexer request ({}) failed with status: {}",
                path,
                response.status()
            ));
        }

        let body = response.text().await?;
        let v: serde_json::Value = serde_json::from_str(&body)?;
        Ok(v)
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use hex::FromHex;
    use tokio;

    #[tokio::test]
    async fn test_get_blob() {
        let hash = B256::from(
            <[u8; 32]>::from_hex(
                "018263025dafb83e4d0ae0ae8ce123ac4d32ca515901e74cc3c6dd9abb676aa6",
            )
            .unwrap(),
        );

        let server = setup_server().await;
        let cl = BlobIndexer::new(server.url().as_str(), Duration::from_secs(1)).unwrap();

        let blob = cl.get_blob(hash).await.unwrap();
        let sidecar =
            alloy::consensus::BlobTransactionSidecar::try_from_blobs_bytes(vec![blob]).unwrap();
        let versioned_hash = sidecar.versioned_hash_for_blob(0).unwrap();

        assert_eq!(
            versioned_hash, hash,
            "The versioned hash derived from the blob does not match the expected hash"
        );
    }

    #[tokio::test]
    async fn get_blob_rejects_a_blob_that_does_not_match_the_requested_hash() {
        let hash = B256::from(
            <[u8; 32]>::from_hex(
                "018263025dafb83e4d0ae0ae8ce123ac4d32ca515901e74cc3c6dd9abb676aa6",
            )
            .unwrap(),
        );
        let mut response: serde_json::Value =
            serde_json::from_str(include_str!("test_data/blob_indexer_response.json")).unwrap();
        let mut data =
            hex::decode(response["data"].as_str().unwrap().trim_start_matches("0x")).unwrap();
        // Still a canonical field element, so only the commitment tells the blobs apart.
        data[31] ^= 0x01;
        response["data"] = serde_json::Value::String(format!("0x{}", hex::encode(data)));

        let mut server = mockito::Server::new_async().await;
        server
            .mock("GET", format!("/v1/blobs/{hash}").as_str())
            .with_body(response.to_string())
            .create();
        let indexer = BlobIndexer::new(server.url().as_str(), Duration::from_secs(1)).unwrap();

        let err = indexer.get_blob(hash).await.unwrap_err();

        assert!(err.to_string().contains("versioned hash"), "{err}");
        // A wrong blob is a fetch failure to retry, not malformed on-chain data.
        assert!(
            err.downcast_ref::<crate::blob::blob_parser::InvalidBlobEncoding>()
                .is_none()
        );
    }

    async fn setup_server() -> mockito::ServerGuard {
        let mut server = mockito::Server::new_async().await;
        server
            .mock(
                "GET",
                "/v1/blobs/0x018263025dafb83e4d0ae0ae8ce123ac4d32ca515901e74cc3c6dd9abb676aa6",
            )
            .with_body(include_str!("test_data/blob_indexer_response.json"))
            .create();

        server
    }
}
