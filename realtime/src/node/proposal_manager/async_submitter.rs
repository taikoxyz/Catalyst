use crate::l1::execution_layer::ExecutionLayer;
use crate::node::proposal_manager::bridge_handler::{UserOpStatus, UserOpStatusStore};
use crate::node::proposal_manager::proposal::Proposal;
use crate::raiko::{
    RaikoBlobSlice, RaikoCheckpoint, RaikoClient, RaikoDerivationSource, RaikoProofRequest,
};
use alloy::consensus::SidecarBuilder;
use alloy::primitives::B256;
use anyhow::Error;
use common::{
    l1::ethereum_l1::EthereumL1,
    shared::transaction_monitor::{TxMonitorHandles, TxResult},
};
use std::sync::Arc;
use taiko_protocol::shasta::BlobCoder;
use taiko_protocol::shasta::manifest::{BlockManifest, DerivationSourceManifest};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tracing::{info, warn};

pub struct SubmissionResult {
    pub new_last_finalized_block_hash: B256,
    pub new_last_finalized_block_number: u64,
}

struct InFlightSubmission {
    result_rx: oneshot::Receiver<Result<SubmissionResult, Error>>,
    handle: JoinHandle<()>,
}

pub struct AsyncSubmitter {
    in_flight: Option<InFlightSubmission>,
    raiko_client: RaikoClient,
    basefee_sharing_pctg: u8,
    ethereum_l1: Arc<EthereumL1<ExecutionLayer>>,
    proof_request_bypass: bool,
}

impl AsyncSubmitter {
    pub fn new(
        raiko_client: RaikoClient,
        basefee_sharing_pctg: u8,
        ethereum_l1: Arc<EthereumL1<ExecutionLayer>>,
        proof_request_bypass: bool,
    ) -> Self {
        Self {
            in_flight: None,
            raiko_client,
            basefee_sharing_pctg,
            ethereum_l1,
            proof_request_bypass,
        }
    }

    pub fn is_busy(&self) -> bool {
        self.in_flight.is_some()
    }

    /// Non-blocking check for completed submission. Returns None if idle or still in progress.
    pub fn try_recv_result(&mut self) -> Option<Result<SubmissionResult, Error>> {
        let in_flight = self.in_flight.as_mut()?;
        match in_flight.result_rx.try_recv() {
            Ok(result) => {
                self.in_flight = None;
                Some(result)
            }
            Err(oneshot::error::TryRecvError::Empty) => None,
            Err(oneshot::error::TryRecvError::Closed) => {
                self.in_flight = None;
                Some(Err(anyhow::anyhow!(
                    "Submission task panicked or was dropped"
                )))
            }
        }
    }

    /// Submit a proposal asynchronously. Spawns a background task that fetches the ZK proof
    /// from Raiko and then sends the L1 transaction. Results are retrieved via `try_recv_result`.
    pub fn submit(
        &mut self,
        proposal: Proposal,
        status_store: Option<UserOpStatusStore>,
    ) -> Result<(), Error> {
        if self.is_busy() {
            return Err(anyhow::anyhow!(
                "Cannot submit while another submission is in flight"
            ));
        }

        let (result_tx, result_rx) = oneshot::channel();
        let raiko_client = self.raiko_client.clone();
        let basefee_sharing_pctg = self.basefee_sharing_pctg;
        let ethereum_l1 = self.ethereum_l1.clone();
        let proof_request_bypass = self.proof_request_bypass;

        // Collect user-op IDs before moving `proposal` so the catch-all below can
        // mark them as Rejected if `submission_task` returns an error before the
        // status is updated (e.g. blob encoding / sidecar building failures).
        let all_user_op_ids: Vec<u64> = proposal
            .user_ops
            .iter()
            .map(|op| op.id)
            .chain(proposal.l2_user_op_ids.iter().copied())
            .collect();
        let fallback_store = status_store.clone();

        let handle = tokio::spawn(async move {
            let result = submission_task(
                proposal,
                &raiko_client,
                basefee_sharing_pctg,
                ethereum_l1,
                status_store,
                proof_request_bypass,
            )
            .await;

            // Catch-all: if submission_task errored, ensure every user op is marked
            // Rejected.  The task itself handles Raiko and L1-send errors, but
            // pre-proof failures (manifest encoding, sidecar building) bail via `?`
            // before any status update — leaving ops stuck at Pending forever.
            if let Err(ref e) = result
                && let Some(ref store) = fallback_store
            {
                let reason = format!("Submission failed: {}", e);
                for id in &all_user_op_ids {
                    store.set(
                        *id,
                        &UserOpStatus::Rejected {
                            reason: reason.clone(),
                        },
                    );
                }
            }

            let _ = result_tx.send(result);
        });

        self.in_flight = Some(InFlightSubmission { result_rx, handle });
        Ok(())
    }

    pub fn abort(&mut self) {
        if let Some(in_flight) = self.in_flight.take() {
            in_flight.handle.abort();
        }
    }
}

async fn submission_task(
    mut proposal: Proposal,
    raiko_client: &RaikoClient,
    basefee_sharing_pctg: u8,
    ethereum_l1: Arc<EthereumL1<ExecutionLayer>>,
    status_store: Option<UserOpStatusStore>,
    proof_request_bypass: bool,
) -> Result<SubmissionResult, Error> {
    // Step 1: Fetch ZK proof from Raiko (or bypass)
    if proposal.zk_proof.is_none() {
        let l2_block_numbers: Vec<u64> =
            (proposal.checkpoint.blockNumber.to::<u64>() - u64::try_from(proposal.l2_blocks.len())?
                + 1..=proposal.checkpoint.blockNumber.to::<u64>())
                .collect();

        // Build the blob sidecar (same as proposal_tx_builder) to get blob hashes and raw data
        let mut block_manifests = Vec::with_capacity(proposal.l2_blocks.len());
        for l2_block in &proposal.l2_blocks {
            block_manifests.push(BlockManifest {
                timestamp: l2_block.timestamp_sec,
                coinbase: l2_block.coinbase,
                anchor_block_number: l2_block.anchor_block_number,
                gas_limit: l2_block.gas_limit_without_anchor,
                transactions: l2_block
                    .prebuilt_tx_list
                    .get_tx_list()
                    .iter()
                    .map(|tx| tx.clone().into())
                    .collect(),
            });
        }
        let manifest = DerivationSourceManifest {
            blocks: block_manifests,
        };
        let manifest_data = manifest.encode_and_compress()?;

        // Privacy: re-frame [Shasta frame(64B) || scheme(1B) || scheme_body] using
        // the cipher. AES-256-GCM uses a fresh random nonce per call, so this MUST
        // run exactly once for a given proposal — otherwise the L1 sidecar (built
        // from Proposal in proposal_tx_builder) and the Raiko request blobs would
        // have different nonces, different ciphertexts, and different blob hashes.
        // We persist the result on `proposal.blob_payload` so the L1 sidecar uses
        // the same bytes Raiko proved against.
        let cipher = ethereum_l1.execution_layer.proposal_cipher();
        let blob_payload = crate::privacy::build_blob_payload(&manifest_data, &cipher)?;
        proposal.blob_payload = Some(blob_payload.clone());

        let sidecar_builder: SidecarBuilder<BlobCoder> = SidecarBuilder::from_slice(&blob_payload);
        let sidecar: alloy::eips::eip7594::BlobTransactionSidecarEip7594 =
            sidecar_builder.build_7594()?;

        // Extract versioned blob hashes
        let blob_hashes: Vec<String> = sidecar
            .versioned_hashes()
            .map(|h| format!("0x{}", hex::encode(h)))
            .collect();

        // Extract raw blob data (each blob is 131072 bytes, hex-encoded with 0x prefix)
        let blobs: Vec<String> = sidecar
            .blobs
            .iter()
            .map(|blob| format!("0x{}", hex::encode::<&[u8]>(blob.as_ref())))
            .collect();

        // Build sources array with a single DerivationSource entry
        let sources = vec![RaikoDerivationSource {
            is_forced_inclusion: false,
            blob_slice: RaikoBlobSlice {
                blob_hashes,
                offset: 0,
                timestamp: 0,
            },
        }];

        let request = RaikoProofRequest {
            l2_block_numbers,
            proof_type: raiko_client.proof_type.to_string(),
            max_anchor_block_number: proposal.max_anchor_block_number,
            last_finalized_block_hash: format!(
                "0x{}",
                hex::encode(proposal.last_finalized_block_hash)
            ),
            basefee_sharing_pctg,
            network: None,
            l1_network: None,
            prover: None,
            signal_slots: proposal
                .signal_slots
                .iter()
                .map(|s| format!("0x{}", hex::encode(s)))
                .collect(),
            sources,
            blobs,
            checkpoint: Some(RaikoCheckpoint {
                block_number: proposal.checkpoint.blockNumber.to::<u64>(),
                block_hash: format!("0x{}", hex::encode(proposal.checkpoint.blockHash)),
                state_root: format!("0x{}", hex::encode(proposal.checkpoint.stateRoot)),
            }),
            blob_proof_type: "proof_of_equivalence".to_string(),
        };

        if proof_request_bypass {
            let json = serde_json::to_string_pretty(&request)?;
            let raiko_url = format!("{}/v3/proof/batch/realtime", raiko_client.base_url);

            std::fs::write("/tmp/raiko_request.json", &json)?;

            let api_key_header = raiko_client
                .api_key
                .as_ref()
                .map(|k| format!("  -H 'X-API-KEY: {}' \\\n", k))
                .unwrap_or_default();
            let curl_script = format!(
                "#!/bin/bash\n\
                 # Generated by Catalyst — send this to your Raiko instance\n\
                 # Usage: RAIKO_URL=http://your-raiko:8080 bash /tmp/raiko_curl.sh\n\n\
                 RAIKO_URL=\"${{RAIKO_URL:-{raiko_url}}}\"\n\n\
                 curl -X POST \"$RAIKO_URL\" \\\n\
                 {api_key_header}\
                 \x20 -H 'Content-Type: application/json' \\\n\
                 \x20 -d @/tmp/raiko_request.json\n"
            );
            std::fs::write("/tmp/raiko_curl.sh", &curl_script)?;

            info!(
                "PROOF_REQUEST_BYPASS: Raiko request dumped.\n\
                 Request JSON: /tmp/raiko_request.json\n\
                 Curl script:  /tmp/raiko_curl.sh\n\
                 Raiko URL:    {}\n\
                 Skipping Raiko call and L1 submission.",
                raiko_url
            );

            return Ok(SubmissionResult {
                new_last_finalized_block_hash: proposal.checkpoint.blockHash,
                new_last_finalized_block_number: proposal.checkpoint.blockNumber.to::<u64>(),
            });
        }

        // Set user op status to ProvingBlock before requesting proof from Raiko
        if let Some(ref store) = status_store {
            for op in &proposal.user_ops {
                store.set(
                    op.id,
                    &UserOpStatus::ProvingBlock {
                        block_id: proposal.checkpoint.blockNumber.to::<u64>(),
                    },
                );
            }
            // Also track L2 direct UserOps
            for id in &proposal.l2_user_op_ids {
                store.set(
                    *id,
                    &UserOpStatus::ProvingBlock {
                        block_id: proposal.checkpoint.blockNumber.to::<u64>(),
                    },
                );
            }
            // L2→L1→L2 mempool-picked txs tracked by L2 tx hash
            for tx_hash in &proposal.l2_mempool_tx_hashes {
                store.set_by_hash(
                    *tx_hash,
                    &UserOpStatus::ProvingBlock {
                        block_id: proposal.checkpoint.blockNumber.to::<u64>(),
                    },
                );
            }
        }

        let proof = match raiko_client.get_proof(&request).await {
            Ok(proof) => proof,
            Err(e) => {
                if let Some(ref store) = status_store {
                    let reason = format!("Proof generation failed: {}", e);
                    for op in &proposal.user_ops {
                        store.set(
                            op.id,
                            &UserOpStatus::Rejected {
                                reason: reason.clone(),
                            },
                        );
                    }
                    for id in &proposal.l2_user_op_ids {
                        store.set(
                            *id,
                            &UserOpStatus::Rejected {
                                reason: reason.clone(),
                            },
                        );
                    }
                    for tx_hash in &proposal.l2_mempool_tx_hashes {
                        store.set_by_hash(
                            *tx_hash,
                            &UserOpStatus::Rejected {
                                reason: reason.clone(),
                            },
                        );
                    }
                }
                return Err(e);
            }
        };
        proposal.zk_proof = Some(proof);
    }

    // Step 2: Send L1 transaction
    let mut user_op_ids: Vec<u64> = proposal.user_ops.iter().map(|op| op.id).collect();
    user_op_ids.extend(&proposal.l2_user_op_ids);

    let l2_mempool_tx_hashes: Vec<B256> = proposal.l2_mempool_tx_hashes.clone();

    let handles = match ethereum_l1
        .execution_layer
        .send_batch_to_l1(proposal.clone())
        .await
    {
        Ok(handles) => handles,
        Err(err) => {
            if let Some(ref store) = status_store {
                let reason = format!("L1 multicall failed: {}", err);
                for op in &proposal.user_ops {
                    store.set(
                        op.id,
                        &UserOpStatus::Rejected {
                            reason: reason.clone(),
                        },
                    );
                }
                for id in &proposal.l2_user_op_ids {
                    store.set(
                        *id,
                        &UserOpStatus::Rejected {
                            reason: reason.clone(),
                        },
                    );
                }
                for tx_hash in &l2_mempool_tx_hashes {
                    store.set_by_hash(
                        *tx_hash,
                        &UserOpStatus::Rejected {
                            reason: reason.clone(),
                        },
                    );
                }
            }
            return Err(err);
        }
    };

    // Step 3: After successful submission, the new lastFinalizedBlockHash is the checkpoint's blockHash
    let new_last_finalized_block_hash = proposal.checkpoint.blockHash;
    let new_last_finalized_block_number = proposal.checkpoint.blockNumber.to::<u64>();

    // Step 4: Spawn user-op status tracker
    if let Some(store) = status_store
        && (!user_op_ids.is_empty() || !l2_mempool_tx_hashes.is_empty())
    {
        tokio::spawn(async move {
            track_l1_transaction(&store, &user_op_ids, &l2_mempool_tx_hashes, handles).await;

            // Clean up status entries after 60s (client should have polled by then)
            let cleanup_store = store.clone();
            let cleanup_ids = user_op_ids.clone();
            let cleanup_hashes = l2_mempool_tx_hashes.clone();
            tokio::spawn(async move {
                tokio::time::sleep(tokio::time::Duration::from_secs(60)).await;
                for id in &cleanup_ids {
                    cleanup_store.remove(*id);
                }
                for tx_hash in &cleanup_hashes {
                    cleanup_store.remove_by_hash(*tx_hash);
                }
            });
        });
    }

    Ok(SubmissionResult {
        new_last_finalized_block_hash,
        new_last_finalized_block_number,
    })
}

/// Writes the state of the L1 transaction to the status of the user ops and L2 transactions in it.
/// Without a receipt the status stays `Processing`, because the chain may still mine the
/// transaction.
async fn track_l1_transaction(
    store: &UserOpStatusStore,
    user_op_ids: &[u64],
    l2_tx_hashes: &[B256],
    handles: TxMonitorHandles,
) {
    let set_all = |status: UserOpStatus| {
        for id in user_op_ids {
            store.set(*id, &status);
        }
        for l2_tx_hash in l2_tx_hashes {
            store.set_by_hash(*l2_tx_hash, &status);
        }
    };
    let reject_all = |reason: &str| {
        set_all(UserOpStatus::Rejected {
            reason: reason.to_string(),
        });
    };

    let Ok(tx_hash) = handles.tx_hash_receiver.await else {
        reject_all("Transaction failed to send");
        return;
    };
    set_all(UserOpStatus::Processing { tx_hash });
    match handles.tx_result_receiver.await {
        Ok(TxResult::Confirmed) => set_all(UserOpStatus::Executed),
        Ok(TxResult::Reverted) => reject_all("L1 multicall reverted"),
        Ok(TxResult::NotConfirmed) | Err(_) => {
            warn!("No receipt for L1 transaction {tx_hash}, its user ops stay in processing");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::track_l1_transaction;
    use crate::node::proposal_manager::bridge_handler::UserOpStatusStore;
    use alloy::primitives::B256;
    use common::shared::transaction_monitor::{TxMonitorHandles, TxResult};
    use serde_json::{Value, json};
    use tokio::sync::oneshot;

    const USER_OP: u64 = 1;
    const L2_TX: B256 = B256::repeat_byte(2);
    const L1_TX: B256 = B256::repeat_byte(3);

    /// The statuses that clients read after the monitor reports `tx_hash` and `result`. The
    /// monitor drops a sender instead of reporting `None`.
    async fn statuses(
        store: &UserOpStatusStore,
        tx_hash: Option<B256>,
        result: Option<TxResult>,
    ) -> [Value; 2] {
        let (hash_sender, tx_hash_receiver) = oneshot::channel();
        let (result_sender, tx_result_receiver) = oneshot::channel();
        tx_hash.map(|tx_hash| hash_sender.send(tx_hash).unwrap());
        result.map(|result| result_sender.send(result).unwrap());
        let handles = TxMonitorHandles {
            tx_hash_receiver,
            tx_result_receiver,
        };
        track_l1_transaction(store, &[USER_OP], &[L2_TX], handles).await;
        [store.get(USER_OP), store.get_by_hash(L2_TX)]
            .map(|status| serde_json::to_value(status).unwrap())
    }

    #[tokio::test]
    async fn rejects_user_ops_only_if_the_l1_transaction_was_not_sent_or_reverted() {
        let path = std::env::temp_dir().join(format!("user-op-status-{}", std::process::id()));
        let store = UserOpStatusStore::open(path.to_str().unwrap()).unwrap();
        let rejected = |reason: &str| json!({"status": "Rejected", "reason": reason});
        let executed = json!({"status": "Executed"});
        let processing = json!({"status": "Processing", "tx_hash": L1_TX});
        let cases = [
            (Some(L1_TX), Some(TxResult::Confirmed), executed),
            (
                Some(L1_TX),
                Some(TxResult::Reverted),
                rejected("L1 multicall reverted"),
            ),
            (
                Some(L1_TX),
                Some(TxResult::NotConfirmed),
                processing.clone(),
            ),
            (Some(L1_TX), None, processing),
            (
                None,
                Some(TxResult::NotConfirmed),
                rejected("Transaction failed to send"),
            ),
        ];
        for (tx_hash, result, expected) in cases {
            let statuses = statuses(&store, tx_hash, result).await;
            assert_eq!(
                statuses,
                [expected.clone(), expected],
                "{tx_hash:?} {result:?}"
            );
        }
        drop(store);
        std::fs::remove_dir_all(path).unwrap();
    }
}
