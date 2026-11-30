use crate::l1::execution_layer::ExecutionLayer;
use alloy::{
    consensus::{
        TxEnvelope,
        transaction::{Recovered, SignerRecoverable},
    },
    rpc::types::Transaction,
};
use anyhow::Error;
use common::{
    blob::blob_parser::{InvalidBlobEncoding, get_bytes_from_blobs},
    l1::ethereum_l1::EthereumL1,
};
use std::sync::Arc;

mod manifest;
#[cfg(test)]
mod test_vectors;

pub struct InboxForcedInclusionState {
    pub next_proposal_id: u64,
    pub head: u64,
    pub tail: u64,
}

pub struct ForcedInclusion {
    ethereum_l1: Arc<EthereumL1<ExecutionLayer>>,
    index: u64,
}

impl ForcedInclusion {
    pub async fn new(ethereum_l1: Arc<EthereumL1<ExecutionLayer>>) -> Result<Self, Error> {
        let index = ethereum_l1
            .execution_layer
            .get_forced_inclusion_head()
            .await?;
        Ok(Self { ethereum_l1, index })
    }

    pub fn new_with_index(ethereum_l1: Arc<EthereumL1<ExecutionLayer>>, index: u64) -> Self {
        Self { ethereum_l1, index }
    }

    pub fn set_index(&mut self, index: u64) {
        self.index = index;
    }

    pub async fn sync_queue_index_with_head(&mut self) -> Result<u64, Error> {
        let head = self
            .ethereum_l1
            .execution_layer
            .get_forced_inclusion_head()
            .await?;
        self.index = head;

        tracing::debug!("sync_queue_index_with_head head: {}", head);
        Ok(head)
    }

    pub async fn decode_current_forced_inclusion(&self) -> Result<Option<Vec<Transaction>>, Error> {
        let tail = self
            .ethereum_l1
            .execution_layer
            .get_forced_inclusion_tail()
            .await?;
        tracing::debug!(
            "Decode forced inclusion at index {}, tail: {}",
            self.index,
            tail
        );
        if self.index >= tail {
            return Ok(None);
        }
        let forced_inclusion = self
            .ethereum_l1
            .execution_layer
            .get_forced_inclusion(self.index)
            .await?;

        let fetched = get_bytes_from_blobs(
            self.ethereum_l1.clone(),
            forced_inclusion.blobSlice.timestamp.to::<u64>(),
            forced_inclusion.blobSlice.blobHashes,
        )
        .await;

        transactions_from_fetched_blob(fetched, forced_inclusion.blobSlice.offset.to::<usize>())
            .map(Some)
    }

    pub async fn consume_forced_inclusion(&mut self) -> Result<Option<Vec<Transaction>>, Error> {
        let start = std::time::Instant::now();
        let fi = self.decode_current_forced_inclusion().await?;
        if fi.is_some() {
            self.increment_index();
        }
        tracing::debug!(
            "Decoded forced inclusion in {} ms",
            start.elapsed().as_millis()
        );
        Ok(fi)
    }

    fn increment_index(&mut self) {
        self.index += 1;
    }

    pub async fn release_forced_inclusion(&mut self) {
        if self.index > 0 {
            self.index -= 1;
        } else {
            tracing::error!("Attempted to release forced inclusion index below zero");
        }
    }
}

/// Derivation replaces a forced inclusion whose data is malformed with the default manifest, a
/// block with no transactions (Derivation.md, "Per-Source Manifest Extraction"), so only a
/// failure to fetch the blob is returned as an error.
fn transactions_from_fetched_blob(
    fetched: Result<Vec<u8>, Error>,
    offset: usize,
) -> Result<Vec<Transaction>, Error> {
    let blob_bytes = match fetched {
        Ok(blob_bytes) => blob_bytes,
        Err(err) if err.downcast_ref::<InvalidBlobEncoding>().is_some() => {
            tracing::warn!(
                error = %err,
                "Forced inclusion blob is not valid blob encoding; returning empty transaction vector"
            );
            return Ok(vec![]);
        }
        Err(err) => return Err(err),
    };

    extract_transactions_from_blob_bytes(&blob_bytes, offset).or_else(|err| {
        tracing::warn!(
            error = ?err,
            "Failed to extract transactions from blob bytes; returning empty transaction vector"
        );
        Ok(vec![])
    })
}

fn extract_transactions_from_blob_bytes(
    blob_bytes: &[u8],
    offset: usize,
) -> Result<Vec<Transaction>, Error> {
    let blocks = manifest::decode_block_transactions(blob_bytes, offset)?;

    let [transactions]: [_; 1] = blocks.try_into().map_err(|b: Vec<_>| {
        anyhow::anyhow!(
            "Expected exactly one block in forced inclusion manifest, found {}",
            b.len()
        )
    })?;
    Ok(into_block_transactions(transactions))
}

/// Keeps every decoded transaction, including those whose signer cannot be recovered.
/// Derivation hands all of them to the engine, which skips the invalid ones, so dropping any
/// here would build a different block. The block builder encodes only the envelopes, so the
/// signer is informational on this path and an unrecoverable one is left as the zero address.
fn into_block_transactions(envelopes: Vec<TxEnvelope>) -> Vec<Transaction> {
    envelopes
        .into_iter()
        .map(|tx| {
            let signer = tx.recover_signer().unwrap_or_default();
            Transaction {
                inner: Recovered::new_unchecked(tx, signer),
                block_hash: None,
                block_number: None,
                transaction_index: None,
                effective_gas_price: None,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::primitives::{B256, U256};
    use common::shared::l2_tx_lists::decompose_pending_lists_json_from_geth;
    use taiko_protocol::shasta::{
        constants::SHASTA_PAYLOAD_VERSION,
        manifest::{BlockManifest, DerivationSourceManifest},
    };

    /// Two signed EIP-1559 transactions in the format of geth's tx pool API.
    const PENDING_TX_LISTS_JSON: &str = r#"[{"BytesLength":220,"EstimatedGasUsed":0,"TxList":[{"accessList":[],"chainId":"0x28c59","gas":"0x33450","gasPrice":null,"hash":"0xf629a812d6aa6e9980dc4345f9cb922d3ebab9fb4cd37d2f5e5f39084c0edf3f","input":"0x","maxFeePerGas":"0x6fc23ac00","maxPriorityFeePerGas":"0x77359400","nonce":"0x2","r":"0xad528609b97f7ba8b8775aaf97d2229907ad2eac1b95f76fb567a3ae3bde46b9","s":"0x56e6fbe4b033c9c5d2098d21dfb0115a7ce7d5be760f947da30fee18c255546d","to":"0x5291a539174785fadc93effe9c9ceb7a54719ae4","type":"0x2","v":"0x1","value":"0x1550f7dca70000","yParity":"0x1"},{"accessList":[],"chainId":"0x28c59","gas":"0x33450","gasPrice":null,"hash":"0xca77045ed7340eaa0cc465f100c0470e162af9106acf56285729529ddee0e743","input":"0x","maxFeePerGas":"0x6fc23ac00","maxPriorityFeePerGas":"0x77359400","nonce":"0x3","r":"0xc79c04f7aa8d01eaa607ed9b69446fa8b3c3b9c0774d87ce7ed331df34bf8cc7","s":"0x19ba8dc8d6c6c3c3f69e54ea6fa61ec898deb1ec2ad412353756ea300aa1bc5a","to":"0x5291a539174785fadc93effe9c9ceb7a54719ae4","type":"0x2","v":"0x1","value":"0x1550f7dca70000","yParity":"0x1"}]}]"#;

    fn sample_transactions() -> Vec<Transaction> {
        let value = serde_json::from_str(PENDING_TX_LISTS_JSON).unwrap();
        decompose_pending_lists_json_from_geth(value).unwrap()[0]
            .get_tx_list()
            .clone()
    }

    fn single_block_manifest(transactions: &[Transaction]) -> DerivationSourceManifest {
        let block = BlockManifest {
            transactions: transactions
                .iter()
                .map(|tx| tx.inner.inner().clone())
                .collect(),
            ..Default::default()
        };
        DerivationSourceManifest {
            blocks: vec![block],
        }
    }

    fn encoded_single_block_manifest(transactions: &[Transaction]) -> Vec<u8> {
        single_block_manifest(transactions)
            .encode_and_compress()
            .unwrap()
    }

    /// Frames already compressed manifest bytes with a version word and a size word.
    fn manifest_payload(compressed: &[u8]) -> Vec<u8> {
        let mut payload = vec![0u8; 32];
        payload[31] = SHASTA_PAYLOAD_VERSION;
        payload.extend(U256::from(compressed.len()).to_be_bytes::<32>());
        payload.extend(compressed);
        payload
    }

    fn zlib_compress(bytes: &[u8]) -> Vec<u8> {
        use std::io::Write;

        let mut encoder =
            flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(bytes).unwrap();
        encoder.finish().unwrap()
    }

    fn with_byte(mut payload: Vec<u8>, index: usize, value: u8) -> Vec<u8> {
        payload[index] = value;
        payload
    }

    fn hashes(transactions: &[Transaction]) -> Vec<B256> {
        transactions.iter().map(|tx| *tx.inner.tx_hash()).collect()
    }

    #[test]
    fn decodes_the_transactions_of_a_single_block_manifest() {
        let transactions = sample_transactions();
        let blob_bytes = encoded_single_block_manifest(&transactions);

        let decoded = transactions_from_fetched_blob(Ok(blob_bytes), 0).unwrap();

        assert_eq!(hashes(&decoded), hashes(&transactions));
    }

    #[test]
    fn decodes_a_manifest_that_starts_at_a_non_zero_offset() {
        let transactions = sample_transactions();
        let mut blob_bytes = vec![0xAB; 100];
        blob_bytes.extend(encoded_single_block_manifest(&transactions));

        let decoded = transactions_from_fetched_blob(Ok(blob_bytes), 100).unwrap();

        assert_eq!(hashes(&decoded), hashes(&transactions));
    }

    #[test]
    fn oversized_size_field_yields_an_empty_block() {
        let mut blob_bytes = vec![0u8; 64];
        blob_bytes[31] = SHASTA_PAYLOAD_VERSION;
        blob_bytes[56..64].fill(0xFF);

        let decoded = transactions_from_fetched_blob(Ok(blob_bytes), 0).unwrap();

        assert!(decoded.is_empty());
    }

    #[test]
    fn size_word_uses_only_its_low_64_bits() {
        // taiko-client reads the size word with `big.Int.Uint64`, which keeps the low 64 bits.
        let transactions = sample_transactions();
        let blob_bytes = with_byte(encoded_single_block_manifest(&transactions), 32, 0x01);

        let decoded = transactions_from_fetched_blob(Ok(blob_bytes), 0).unwrap();

        assert_eq!(hashes(&decoded), hashes(&transactions));
    }

    #[test]
    fn version_word_is_truncated_to_32_bits() {
        // taiko-client requires the version word to fit in 64 bits, then truncates it to 32.
        // Setting byte 27 makes the word 2^32 + 1, which truncates to version 1.
        let transactions = sample_transactions();
        let blob_bytes = with_byte(encoded_single_block_manifest(&transactions), 27, 0x01);

        let decoded = transactions_from_fetched_blob(Ok(blob_bytes), 0).unwrap();

        assert_eq!(hashes(&decoded), hashes(&transactions));
    }

    #[test]
    fn version_word_wider_than_64_bits_yields_an_empty_block() {
        // Setting byte 23 makes the version word 2^64 + 1.
        let blob_bytes = with_byte(
            encoded_single_block_manifest(&sample_transactions()),
            23,
            0x01,
        );

        let decoded = transactions_from_fetched_blob(Ok(blob_bytes), 0).unwrap();

        assert!(decoded.is_empty());
    }

    #[test]
    fn bytes_after_the_manifest_rlp_yield_an_empty_block() {
        // taiko-client decodes the manifest with `rlp.DecodeBytes`, which rejects trailing input.
        let mut manifest_rlp = alloy::rlp::encode(single_block_manifest(&sample_transactions()));
        manifest_rlp.push(0x80);
        let blob_bytes = manifest_payload(&zlib_compress(&manifest_rlp));

        let decoded = transactions_from_fetched_blob(Ok(blob_bytes), 0).unwrap();

        assert!(decoded.is_empty());
    }

    #[test]
    fn invalid_blob_encoding_yields_an_empty_block() {
        let err = Error::from(InvalidBlobEncoding {
            blob_hash: B256::repeat_byte(0x11),
        });

        let decoded = transactions_from_fetched_blob(Err(err), 0).unwrap();

        assert!(decoded.is_empty());
    }

    #[test]
    fn forced_inclusion_blocks_match_the_shared_manifest_vectors() {
        use alloy::eips::eip2718::Encodable2718;

        let vectors = test_vectors::manifest_vectors();

        let mismatches: Vec<&str> = vectors
            .iter()
            .filter(|vector| {
                // Derivation keeps a forced inclusion's transactions only when its manifest
                // decodes to exactly one block.
                let expected = match vector.expected_blocks.as_deref() {
                    Some([block]) => block.clone(),
                    _ => vec![],
                };
                let decoded: Vec<Vec<u8>> =
                    transactions_from_fetched_blob(Ok(vector.payload.clone()), vector.offset)
                        .unwrap()
                        .iter()
                        .map(|tx| tx.inner.inner().encoded_2718())
                        .collect();
                decoded != expected
            })
            .map(|vector| vector.name.as_str())
            .collect();

        assert!(
            mismatches.is_empty(),
            "{} of {} vectors decode differently from taiko-client: {mismatches:?}",
            mismatches.len(),
            vectors.len()
        );
    }

    #[test]
    fn blob_fetch_failure_is_returned_so_the_caller_retries() {
        let err = anyhow::anyhow!("beacon node unavailable");

        let result = transactions_from_fetched_blob(Err(err), 0);

        assert!(result.is_err());
    }
}
