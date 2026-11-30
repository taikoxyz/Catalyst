use super::proposal_manager::ProposalManager;
use crate::{
    l2::taiko::Taiko,
    metrics::Metrics,
    node::{LastSafeL2BlockFinder, proposal_manager::proposal::Proposals},
};
use alloy::primitives::B256;
use anyhow::Error;
use common::utils::cancellation_token::CancellationToken;
use std::{cmp::Ordering, future::Future, sync::Arc};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

pub enum VerificationResult {
    SuccessNoProposals,
    SuccessWithProposals(Proposals),
    ReanchorNeeded(u64, String),
    SlotNotValid,
    VerificationInProgress,
}

#[derive(Clone)]
struct PreconfirmationRootBlock {
    number: u64,
    hash: B256,
}

pub struct Verifier {
    verification_timestamp: u64,
    verifier_thread: Option<VerifierThread>,
    verification: Option<VerificationTask<Proposals>>,
    last_safe_l2_block_finder: Arc<LastSafeL2BlockFinder>,
}

/// A spawned verification. Its output is kept here once the task finishes, so handling it can
/// fail and be retried on a later heartbeat without awaiting the finished `JoinHandle` again,
/// which panics.
struct VerificationTask<T> {
    handle: Option<JoinHandle<Result<T, Error>>>,
    output: Option<Result<T, Error>>,
}

impl<T: Send + 'static> VerificationTask<T> {
    fn spawn(verification: impl Future<Output = Result<T, Error>> + Send + 'static) -> Self {
        Self {
            handle: Some(tokio::spawn(verification)),
            output: None,
        }
    }

    /// Returns the output once the task has finished, or `None` while it is still running. A
    /// task that panicked or was cancelled counts as a failed verification.
    async fn take_output(&mut self) -> Option<Result<T, Error>> {
        if let Some(handle) = self.handle.take_if(|handle| handle.is_finished()) {
            self.output = Some(
                handle
                    .await
                    .unwrap_or_else(|err| Err(anyhow::anyhow!("Verifier thread failed: {err}"))),
            );
        }
        self.output.take()
    }

    /// Keeps an output whose handling failed, so the next `take_output` returns it again.
    fn restore_output(&mut self, output: Result<T, Error>) {
        self.output = Some(output);
    }
}

struct VerifierThread {
    taiko: Arc<Taiko>,
    preconfirmation_root: PreconfirmationRootBlock,
    proposal_manager: ProposalManager,
    cancel_token: CancellationToken,
}

impl Verifier {
    pub async fn new_with_taiko_height(
        l2_height: u64,
        taiko: Arc<Taiko>,
        proposal_manager: ProposalManager,
        verification_timestamp: u64,
        cancel_token: CancellationToken,
        last_safe_l2_block_finder: Arc<LastSafeL2BlockFinder>,
    ) -> Result<Self, Error> {
        let hash = taiko.get_l2_block_hash(l2_height).await?;
        debug!(
            "Verifier created with l2_height: {}, hash: {}, verification_timestamp: {}",
            l2_height, hash, verification_timestamp
        );
        let preconfirmation_root = PreconfirmationRootBlock {
            number: l2_height,
            hash,
        };
        Ok(Self {
            verifier_thread: Some(VerifierThread {
                taiko,
                preconfirmation_root: preconfirmation_root.clone(),
                proposal_manager,
                cancel_token,
            }),
            verification_timestamp,
            verification: None,
            last_safe_l2_block_finder,
        })
    }

    async fn start_verification_thread(&mut self, taiko_inbox_height: u64, metrics: Arc<Metrics>) {
        if let Some(mut verifier_thread) = self.verifier_thread.take() {
            self.verification = Some(VerificationTask::spawn(async move {
                info!("🔍 Started block verification thread");

                verifier_thread
                    .verify_submitted_blocks(taiko_inbox_height, metrics)
                    .await
            }));
        } else {
            warn!("Verifier thread already started");
        }
    }

    /// Returns true if the operation succeeds
    pub async fn verify(&mut self, metrics: Arc<Metrics>) -> Result<VerificationResult, Error> {
        let Some(verification) = self.verification.as_mut() else {
            return self.start_verification(metrics).await;
        };
        let Some(output) = verification.take_output().await else {
            return Ok(VerificationResult::VerificationInProgress);
        };
        debug!("Verifier thread handle has finished");

        match output {
            Ok(proposals) => {
                debug!("Proposals to send from verifier: {}", proposals.len());
                if proposals.is_empty() {
                    return Ok(VerificationResult::SuccessNoProposals);
                }
                Ok(VerificationResult::SuccessWithProposals(proposals))
            }
            Err(err) => match self.last_safe_l2_block_finder.get().await {
                Ok(taiko_inbox_height) => Ok(VerificationResult::ReanchorNeeded(
                    taiko_inbox_height,
                    format!("Verifier return an error: {err}"),
                )),
                Err(lookup_err) => {
                    verification.restore_output(Err(err));
                    Err(lookup_err)
                }
            },
        }
    }

    async fn start_verification(
        &mut self,
        metrics: Arc<Metrics>,
    ) -> Result<VerificationResult, Error> {
        let taiko_inbox_height = self
            .last_safe_l2_block_finder
            .get_when_timestamp_reached(self.verification_timestamp)
            .await?;

        let Some(taiko_inbox_height) = taiko_inbox_height else {
            info!(
                "Taiko inbox height is not yet reached for verification timestamp {}, skipping",
                self.verification_timestamp
            );
            return Ok(VerificationResult::SlotNotValid);
        };

        self.start_verification_thread(taiko_inbox_height, metrics)
            .await;

        Ok(VerificationResult::VerificationInProgress)
    }
}

impl VerifierThread {
    async fn verify_submitted_blocks(
        &mut self,
        taiko_inbox_height: u64,
        metrics: Arc<Metrics>,
    ) -> Result<Proposals, Error> {
        // Compare block hashes to confirm that the block is still the same.
        // If not, return an error that will trigger a reorg.
        let current_hash = self
            .taiko
            .get_l2_block_hash(self.preconfirmation_root.number)
            .await?;
        if self.preconfirmation_root.hash != current_hash {
            return Err(anyhow::anyhow!(
                "❌ Block {} hash mismatch: current: {}, expected: {}",
                self.preconfirmation_root.number,
                current_hash,
                self.preconfirmation_root.hash
            ));
        }

        match self.preconfirmation_root.number.cmp(&taiko_inbox_height) {
            Ordering::Greater => {
                // preconfirmation_root.number > taiko_inbox_height
                // make proposals from blocks unprocessed by previous preconfer
                info!(
                    "Taiko geth has {} blocks more than Taiko Inbox. Preparing proposal for submission.",
                    self.preconfirmation_root.number - taiko_inbox_height
                );

                self.handle_unprocessed_blocks(
                    taiko_inbox_height,
                    self.preconfirmation_root.number,
                )
                .await?;
            }
            Ordering::Less => {
                // preconfirmation_root.number < taiko_inbox_height
                // extra block proposal was made by previous preconfer
                // return an error that will trigger a reorg.
                return Err(anyhow::anyhow!(
                    "❌ Unexpected block proposal was made by previous preconfer: preconfirming on {} but taiko_inbox_height is {}",
                    self.preconfirmation_root.number,
                    taiko_inbox_height
                ));
            }
            Ordering::Equal => {
                // preconfirmation_root.number == taiko_inbox_height
                // all good
            }
        }
        info!(
            "🔍 Verified block successfully: preconfirmation_root {}, hash: {} ",
            self.preconfirmation_root.number, self.preconfirmation_root.hash
        );

        metrics.inc_by_batch_recovered(self.proposal_manager.get_number_of_proposals());

        self.proposal_manager.try_finalize_current_proposal()?;
        Ok(self.proposal_manager.take_proposals_to_send())
    }

    async fn handle_unprocessed_blocks(
        &mut self,
        taiko_inbox_height: u64,
        l2_height: u64,
    ) -> Result<(), Error> {
        let start = std::time::Instant::now();

        let first_block = taiko_inbox_height + 1;
        let (anchor_offset, timestamp_offset) = self
            .proposal_manager
            .get_l1_anchor_block_and_timestamp_offset_for_l2_block(first_block)
            .await?;

        if !self
            .proposal_manager
            .is_offsets_valid(anchor_offset, timestamp_offset)
        {
            return Err(anyhow::anyhow!(
                "Offset exceeded during recovery at block {}: anchor_offset={}, timestamp_offset={}",
                first_block,
                anchor_offset,
                timestamp_offset,
            ));
        }

        // Sync FI with L1 chain
        self.proposal_manager.reset_builder().await?;
        let mut parent_info = None;

        for current_height in first_block..=l2_height {
            if self.cancel_token.is_cancelled() {
                return Err(anyhow::anyhow!("Verification cancelled"));
            }

            parent_info = Some(
                self.proposal_manager
                    .recover_from_l2_block(current_height, parent_info)
                    .await?,
            );
        }

        let elapsed = start.elapsed().as_millis();
        info!("Recovered in {} milliseconds", elapsed);

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::VerificationTask;

    async fn wait_for_output<T: Send + 'static>(
        task: &mut VerificationTask<T>,
    ) -> Result<T, anyhow::Error> {
        loop {
            if let Some(output) = task.take_output().await {
                return output;
            }
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test]
    async fn returns_none_until_the_task_finishes_then_its_output() {
        let (release, released) = tokio::sync::oneshot::channel::<()>();
        let mut task = VerificationTask::spawn(async move {
            released.await.unwrap();
            Ok(7)
        });

        assert!(task.take_output().await.is_none());
        release.send(()).unwrap();

        assert_eq!(wait_for_output(&mut task).await.unwrap(), 7);
    }

    #[tokio::test]
    async fn a_restored_output_is_returned_again_on_the_next_call() {
        // The verifier restores a failed verification when the safe height lookup that follows
        // it fails, so the next heartbeat retries the lookup.
        let mut task =
            VerificationTask::<u32>::spawn(async { Err(anyhow::anyhow!("hash mismatch")) });
        let output = wait_for_output(&mut task).await;
        task.restore_output(output);

        let again = task.take_output().await.expect("restored output");

        assert_eq!(again.unwrap_err().to_string(), "hash mismatch");
    }

    #[tokio::test]
    async fn a_panicked_task_counts_as_a_failed_verification() {
        let mut task = VerificationTask::<u32>::spawn(async { panic!("verifier panicked") });

        assert!(wait_for_output(&mut task).await.is_err());
    }
}
