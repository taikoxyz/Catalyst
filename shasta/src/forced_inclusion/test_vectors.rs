//! taiko-mono's shared manifest decoding corpus (`testdata/derivation_vectors`), copied from
//! commit 7471d53d7ac15e76eb7eb353e4c155e2d1410261, which the deployed taiko-client and
//! taiko-client-rs images are built from. Both clients run their decoders against this file.

use alloy::{eips::eip2718::Encodable2718, rlp::Decodable};
use taiko_protocol::shasta::manifest::DerivationSourceManifest;

const MANIFEST_VECTORS_JSON: &str = include_str!("testdata/manifest_cases.json");

pub(super) struct ManifestVector {
    pub(super) name: String,
    pub(super) payload: Vec<u8>,
    pub(super) offset: usize,
    /// The EIP-2718 encoded transactions of each block taiko-client decodes, or `None` when it
    /// falls back to the default manifest.
    pub(super) expected_blocks: Option<Vec<Vec<Vec<u8>>>>,
}

pub(super) fn manifest_vectors() -> Vec<ManifestVector> {
    let corpus: serde_json::Value = serde_json::from_str(MANIFEST_VECTORS_JSON).unwrap();
    assert_eq!(corpus["schema_version"], 1);
    let cases = corpus["cases"].as_array().unwrap();
    assert!(!cases.is_empty());

    cases
        .iter()
        .map(|case| {
            let hex_field = |key: &str| hex::decode(case[key].as_str().unwrap()).unwrap();
            let expected_blocks = (!case["expect_default"].as_bool().unwrap()).then(|| {
                let rlp = hex_field("expected_manifest_rlp_hex");
                DerivationSourceManifest::decode(&mut rlp.as_slice())
                    .unwrap()
                    .blocks
                    .iter()
                    .map(|block| {
                        block
                            .transactions
                            .iter()
                            .map(|tx| tx.encoded_2718())
                            .collect()
                    })
                    .collect()
            });
            ManifestVector {
                name: case["name"].as_str().unwrap().to_string(),
                payload: hex_field("payload_hex"),
                offset: usize::try_from(case["offset"].as_u64().unwrap()).unwrap(),
                expected_blocks,
            }
        })
        .collect()
}
