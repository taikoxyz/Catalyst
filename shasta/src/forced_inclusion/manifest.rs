//! Decoding of derivation source manifest payloads, ported from taiko-mono's
//! `packages/taiko-client-rs/crates/protocol/src/shasta/manifest.rs` at commit
//! 7471d53d7ac15e76eb7eb353e4c155e2d1410261, the commit the deployed taiko-client is built from.
//!
//! The rules match taiko-client's `DerivationSourceFetcher.manifestFromBlobBytes`, and taiko-mono
//! checks both decoders against its shared manifest corpus, which this crate's tests also run.
//! The pinned `taiko_protocol` predates this decoder. Once the pin includes it, this module can
//! be replaced by `taiko_protocol::shasta::manifest::DerivationSourceManifest`.

use alloy::{
    consensus::{TxEip4844Variant, TxEnvelope, TxLegacy, transaction::RlpEcdsaDecodableTx},
    primitives::Address,
    rlp::{self, Decodable, Header},
};
use anyhow::{Error, anyhow};
use flate2::{Decompress, FlushDecompress, Status};
use taiko_protocol::shasta::constants::SHASTA_PAYLOAD_VERSION;

/// A manifest payload starts with a 32-byte version word and a 32-byte size word.
const HEADER_LEN: usize = 64;

/// Decodes the manifest payload at `offset` into the transaction lists of its blocks.
///
/// Returns an error in every case where taiko-client replaces the source with the default
/// manifest. Block fields other than the transactions are validated and then dropped, because
/// derivation overwrites them for forced inclusions.
pub(super) fn decode_block_transactions(
    bytes: &[u8],
    offset: usize,
) -> Result<Vec<Vec<TxEnvelope>>, Error> {
    let decoded = decompress_zlib(compressed_manifest(bytes, offset)?)?;
    let manifest = rlp::decode_exact::<Manifest>(&decoded)?;
    if manifest
        .blocks
        .iter()
        .flat_map(|block| &block.transactions)
        .any(is_blob_sidecar_wrapper)
    {
        return Err(anyhow!("Manifest contains a blob sidecar wrapper"));
    }
    Ok(manifest
        .blocks
        .into_iter()
        .map(|block| block.transactions)
        .collect())
}

/// Returns the compressed manifest that the header at `offset` describes.
fn compressed_manifest(bytes: &[u8], offset: usize) -> Result<&[u8], Error> {
    let start = offset
        .checked_add(HEADER_LEN)
        .filter(|start| *start <= bytes.len())
        .ok_or_else(|| {
            anyhow!(
                "Manifest header at offset {offset} does not fit in {} bytes",
                bytes.len()
            )
        })?;
    let version_word = &bytes[offset..offset + 32];
    let size_word = &bytes[offset + 32..start];

    // taiko-client requires the version word to fit in 64 bits, then truncates it to 32 bits.
    if version_word[..24].iter().any(|byte| *byte != 0) {
        return Err(anyhow!("Manifest version word exceeds 64 bits"));
    }
    let version = u32::from_be_bytes(<[u8; 4]>::try_from(&version_word[28..])?);
    if version != u32::from(SHASTA_PAYLOAD_VERSION) {
        return Err(anyhow!("Unsupported manifest version {version}"));
    }

    // taiko-client keeps only the low 64 bits of the size word.
    let size = usize::try_from(u64::from_be_bytes(<[u8; 8]>::try_from(&size_word[24..])?))?;
    bytes[start..].get(..size).ok_or_else(|| {
        anyhow!(
            "Manifest declares {size} bytes but only {} follow its header",
            bytes.len() - start
        )
    })
}

/// Decompresses the first complete zlib stream and verifies its checksum, like Go's
/// `zlib.NewReader`. Input that ends before the stream does is an error, even if it already
/// produced a whole manifest. Bytes after the stream are ignored.
fn decompress_zlib(compressed: &[u8]) -> Result<Vec<u8>, Error> {
    let mut chunk = [0u8; 8192];
    let mut decoder = Decompress::new(true);
    let mut dictionary_set = false;
    let mut decoded = Vec::new();

    loop {
        let input_before = decoder.total_in();
        let output_before = decoder.total_out();
        let input = compressed
            .get(usize::try_from(input_before)?..)
            .ok_or_else(|| anyhow!("zlib decoder consumed more than its input"))?;
        let status = match decoder.decompress(input, &mut chunk, FlushDecompress::None) {
            Ok(status) => status,
            Err(err) if !dictionary_set && err.needs_dictionary() == Some(1) => {
                // Go's zlib.NewReader uses a nil dictionary, whose Adler-32 is 1. C zlib asks
                // for that dictionary explicitly even though it holds no history.
                decoder.set_dictionary(&[])?;
                dictionary_set = true;
                continue;
            }
            Err(err) => return Err(anyhow!("Failed to decompress zlib data: {err}")),
        };
        let produced = usize::try_from(decoder.total_out() - output_before)?;
        decoded.extend_from_slice(&chunk[..produced]);

        if status == Status::StreamEnd {
            return Ok(decoded);
        }
        if decoder.total_in() == input_before && produced == 0 {
            return Err(anyhow!("Incomplete zlib stream"));
        }
    }
}

/// The engine decodes bare EIP-4844 transactions only, so a sidecar wrapper would make it
/// discard the entire list.
fn is_blob_sidecar_wrapper(tx: &TxEnvelope) -> bool {
    matches!(
        tx,
        TxEnvelope::Eip4844(signed)
            if matches!(signed.tx(), TxEip4844Variant::TxEip4844WithSidecar(_))
    )
}

/// RLP form of `DerivationSourceManifest`: a list holding the list of blocks.
struct Manifest {
    blocks: Vec<Block>,
}

impl Decodable for Manifest {
    fn decode(buf: &mut &[u8]) -> rlp::Result<Self> {
        let mut fields = Header::decode_bytes(buf, true)?;
        let blocks = Vec::<Block>::decode(&mut fields)?;
        if !fields.is_empty() {
            return Err(rlp::Error::UnexpectedLength);
        }
        Ok(Self { blocks })
    }
}

/// RLP form of `BlockManifest`, keeping only the transactions.
struct Block {
    transactions: Vec<TxEnvelope>,
}

impl Decodable for Block {
    fn decode(buf: &mut &[u8]) -> rlp::Result<Self> {
        let mut fields = Header::decode_bytes(buf, true)?;
        u64::decode(&mut fields)?; // timestamp
        Address::decode(&mut fields)?; // coinbase
        u64::decode(&mut fields)?; // anchor block number
        u64::decode(&mut fields)?; // gas limit
        let transactions = decode_transactions(&mut fields)?;
        if !fields.is_empty() {
            return Err(rlp::Error::UnexpectedLength);
        }
        Ok(Self { transactions })
    }
}

/// Decodes a transaction list the way Go's transaction decoder does: each entry is a legacy
/// transaction list, or an RLP string holding exactly one typed transaction of type 1 to 4.
/// Each transaction is decoded within its own frame, so it cannot read into the next one, and
/// a frame with bytes left over is rejected.
fn decode_transactions(buf: &mut &[u8]) -> rlp::Result<Vec<TxEnvelope>> {
    let mut list = Header::decode_bytes(buf, true)?;
    let mut transactions = Vec::new();
    while !list.is_empty() {
        let mut payload = list;
        let header = Header::decode(&mut payload)?;
        if !header.list
            && (header.payload_length < 2
                || !matches!(payload[..header.payload_length].first(), Some(1..=4)))
        {
            return Err(rlp::Error::Custom("invalid manifest transaction envelope"));
        }
        let frame_len = list.len() - payload.len() + header.payload_length;
        let (mut frame, rest) = list.split_at(frame_len);
        // Go reads a list only as a legacy transaction. Alloy's generic envelope decoder could
        // try typed variants after a failed legacy decode has advanced the cursor.
        let transaction = if header.list {
            TxEnvelope::Legacy(TxLegacy::rlp_decode_signed(&mut frame)?)
        } else {
            TxEnvelope::decode(&mut frame)?
        };
        if !frame.is_empty() {
            return Err(rlp::Error::UnexpectedLength);
        }
        transactions.push(transaction);
        list = rest;
    }
    Ok(transactions)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::forced_inclusion::test_vectors::manifest_vectors;
    use alloy::eips::eip2718::Encodable2718;

    #[test]
    fn decodes_the_shared_manifest_vectors_like_taiko_client() {
        let vectors = manifest_vectors();

        let mismatches: Vec<&str> = vectors
            .iter()
            .filter(|vector| {
                let decoded = decode_block_transactions(&vector.payload, vector.offset).ok();
                let decoded: Option<Vec<Vec<Vec<u8>>>> = decoded.map(|blocks| {
                    blocks
                        .iter()
                        .map(|block| block.iter().map(|tx| tx.encoded_2718()).collect())
                        .collect()
                });
                decoded != vector.expected_blocks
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
}
