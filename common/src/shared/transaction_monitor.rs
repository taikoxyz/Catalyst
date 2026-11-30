use crate::l1::{config::EthereumL1Config, tools, transaction_error::TransactionError};
use crate::{metrics::Metrics, shared::alloy_tools, signer::Signer};
use alloy::{
    consensus::TxType,
    network::{Network, ReceiptResponse, TransactionBuilder, TransactionBuilder4844},
    primitives::{B256, FixedBytes},
    providers::{
        DynProvider, PendingTransactionBuilder, PendingTransactionError, Provider, RootProvider,
        WatchTxError,
    },
    rpc::types::TransactionRequest,
    transports::TransportErrorKind,
};
use alloy_json_rpc::RpcError;
use anyhow::Error;
use std::future::Future;
use std::{sync::Arc, time::Duration};
use tokio::sync::Mutex;
use tokio::sync::mpsc::Sender;
use tokio::task::JoinHandle;
use tracing::{debug, error, info, warn};

/// Trait for types that can asynchronously build a `TransactionRequest`.
/// Implement this on protocol-specific builders (e.g. `ProposalTxBuilder`)
/// to pass them into `monitor_new_transaction_with_builder`.
pub trait TransactionRequestBuilder: Send + 'static {
    fn build(self) -> impl Future<Output = Result<TransactionRequest, TransactionError>> + Send;
}

// Transaction status enum
#[derive(Debug, Clone, PartialEq)]
pub enum TxStatus {
    Confirmed,
    Failed(String), // Error message
    Pending,
}

/// Receivers returned by `monitor_new_transaction` so the caller can track progress
/// without coupling the monitor's API to sender types.
pub struct TxMonitorHandles {
    pub tx_hash_receiver: tokio::sync::oneshot::Receiver<B256>,
    pub tx_result_receiver: tokio::sync::oneshot::Receiver<bool>,
}

#[derive(Debug, Clone)]
pub struct TransactionMonitorConfig {
    min_priority_fee_per_gas_wei: u128,
    tx_fees_increase_percentage: u128,
    max_attempts_to_send_tx: u64,
    max_attempts_to_wait_tx: u64,
    delay_between_tx_attempts: Duration,
    execution_rpc_urls: Vec<String>,
    signer: Arc<Signer>,
}

pub struct TransactionMonitorThread {
    provider: DynProvider,
    config: TransactionMonitorConfig,
    nonce: u64,
    error_notification_channel: Sender<TransactionError>,
    metrics: Arc<Metrics>,
    chain_id: u64,
    sent_tx_hashes: Vec<FixedBytes<32>>,
    tx_hash_notifier: Option<tokio::sync::oneshot::Sender<B256>>,
    tx_result_notifier: tokio::sync::oneshot::Sender<bool>,
}

//#[derive(Debug)]
pub struct TransactionMonitor {
    provider: DynProvider,
    config: TransactionMonitorConfig,
    join_handle: Mutex<Option<JoinHandle<()>>>,
    error_notification_channel: Sender<TransactionError>,
    metrics: Arc<Metrics>,
    chain_id: u64,
}

impl TransactionMonitor {
    #[allow(clippy::too_many_arguments)]
    pub async fn new(
        provider: DynProvider,
        config: &EthereumL1Config,
        error_notification_channel: Sender<TransactionError>,
        metrics: Arc<Metrics>,
        chain_id: u64,
    ) -> Result<Self, Error> {
        Ok(Self {
            provider,
            config: TransactionMonitorConfig {
                min_priority_fee_per_gas_wei: u128::from(config.min_priority_fee_per_gas_wei),
                tx_fees_increase_percentage: u128::from(config.tx_fees_increase_percentage),
                max_attempts_to_send_tx: config.max_attempts_to_send_tx,
                max_attempts_to_wait_tx: config.max_attempts_to_wait_tx,
                delay_between_tx_attempts: Duration::from_secs(
                    config.delay_between_tx_attempts_sec,
                ),
                execution_rpc_urls: config.execution_rpc_urls.clone(),
                signer: config.signer.clone(),
            },
            join_handle: Mutex::new(None),
            error_notification_channel,
            metrics,
            chain_id,
        })
    }
}

impl TransactionMonitor {
    /// Monitor a transaction until it is confirmed or fails.
    /// Spawns a new tokio task to monitor the transaction.
    /// Returns handles to receive the tx hash and final result.
    pub async fn monitor_new_transaction(
        &self,
        tx: TransactionRequest,
        nonce: u64,
    ) -> Result<TxMonitorHandles, Error> {
        let mut guard = self.join_handle.lock().await;
        if let Some(join_handle) = guard.as_ref()
            && !join_handle.is_finished()
        {
            return Err(Error::msg(
                "Cannot monitor new transaction, previous transaction is in progress",
            ));
        }

        let (tx_hash_sender, tx_hash_receiver) = tokio::sync::oneshot::channel();
        let (tx_result_sender, tx_result_receiver) = tokio::sync::oneshot::channel();
        let handles = TxMonitorHandles {
            tx_hash_receiver,
            tx_result_receiver,
        };

        let monitor_thread = TransactionMonitorThread::new(
            self.provider.clone(),
            self.config.clone(),
            nonce,
            self.error_notification_channel.clone(),
            self.metrics.clone(),
            self.chain_id,
            tx_hash_sender,
            tx_result_sender,
        );
        let join_handle = monitor_thread.spawn_monitoring_task(tx);
        *guard = Some(join_handle);
        Ok(handles)
    }

    /// Monitor a transaction built by a deferred builder.
    /// The builder future is awaited inside the spawned task, so this method returns immediately.
    /// If the builder fails, the error is sent via the error notification channel.
    pub async fn monitor_new_transaction_with_builder(
        &self,
        tx_builder: impl TransactionRequestBuilder,
        nonce: u64,
    ) -> Result<TxMonitorHandles, Error> {
        let mut guard = self.join_handle.lock().await;
        if let Some(join_handle) = guard.as_ref()
            && !join_handle.is_finished()
        {
            return Err(Error::msg(
                "Cannot monitor new transaction, previous transaction is in progress",
            ));
        }

        let (tx_hash_sender, tx_hash_receiver) = tokio::sync::oneshot::channel();
        let (tx_result_sender, tx_result_receiver) = tokio::sync::oneshot::channel();
        let handles = TxMonitorHandles {
            tx_hash_receiver,
            tx_result_receiver,
        };

        let monitor_thread = TransactionMonitorThread::new(
            self.provider.clone(),
            self.config.clone(),
            nonce,
            self.error_notification_channel.clone(),
            self.metrics.clone(),
            self.chain_id,
            tx_hash_sender,
            tx_result_sender,
        );
        let join_handle = monitor_thread.spawn_monitoring_task_with_builder(tx_builder);
        *guard = Some(join_handle);
        Ok(handles)
    }

    pub async fn is_transaction_in_progress(&self) -> Result<bool, Error> {
        let guard = self.join_handle.lock().await;
        if let Some(join_handle) = guard.as_ref() {
            return Ok(!join_handle.is_finished());
        }
        Ok(false)
    }
}

impl TransactionMonitorThread {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        provider: DynProvider,
        config: TransactionMonitorConfig,
        nonce: u64,
        error_notification_channel: Sender<TransactionError>,
        metrics: Arc<Metrics>,
        chain_id: u64,
        tx_hash_notifier: tokio::sync::oneshot::Sender<B256>,
        tx_result_notifier: tokio::sync::oneshot::Sender<bool>,
    ) -> Self {
        Self {
            provider,
            config,
            nonce,
            error_notification_channel,
            metrics,
            chain_id,
            sent_tx_hashes: Vec::new(),
            tx_hash_notifier: Some(tx_hash_notifier),
            tx_result_notifier,
        }
    }
    pub fn spawn_monitoring_task(self, tx: TransactionRequest) -> JoinHandle<()> {
        tokio::spawn(async move {
            self.monitor_transaction(tx).await;
        })
    }

    fn notify_result(self, success: bool) {
        if let Err(err) = self.tx_result_notifier.send(success) {
            debug!("Transaction result ({err}) signal dropped (receiver not listening)");
        }
    }

    pub fn spawn_monitoring_task_with_builder(
        self,
        tx_builder: impl TransactionRequestBuilder,
    ) -> JoinHandle<()> {
        tokio::spawn(async move {
            match tx_builder.build().await {
                Ok(tx) => {
                    self.monitor_transaction(tx).await;
                }
                Err(err) => {
                    error!("Transaction builder failed: {}", err);
                    self.send_error_signal(err).await;
                    // notifiers are dropped here, receivers will see channel closed
                }
            }
        })
    }

    async fn monitor_transaction(mut self, mut tx: TransactionRequest) {
        tx.set_nonce(self.nonce);
        if !matches!(tx.buildable_type(), Some(TxType::Eip1559 | TxType::Eip4844)) {
            self.send_error_signal(TransactionError::UnsupportedTransactionType)
                .await;
            self.notify_result(false);
            return;
        }
        tx.set_chain_id(self.chain_id);

        debug!(
            "Monitoring tx with nonce: {}  max_fee_per_gas: {:?}, max_priority_fee_per_gas: {:?}, max_fee_per_blob_gas: {:?}",
            self.nonce, tx.max_fee_per_gas, tx.max_priority_fee_per_gas, tx.max_fee_per_blob_gas
        );

        // Initial gas tuning
        let mut max_priority_fee_per_gas = tx
            .max_priority_fee_per_gas
            .expect("assert: tx max_priority_fee_per_gas is set");
        let mut max_fee_per_gas = tx
            .max_fee_per_gas
            .expect("assert: tx max_fee_per_gas is set");
        let mut max_fee_per_blob_gas = tx.max_fee_per_blob_gas;

        // increase priority fee by percentage, rest double
        max_fee_per_gas *= 2;
        max_priority_fee_per_gas +=
            max_priority_fee_per_gas * self.config.tx_fees_increase_percentage / 100;
        let min_priority_fee_per_gas = self.config.min_priority_fee_per_gas_wei;
        if let Some(max_fee_per_blob_gas) = &mut max_fee_per_blob_gas {
            *max_fee_per_blob_gas *= 2;
        }

        if max_priority_fee_per_gas < min_priority_fee_per_gas {
            let diff = min_priority_fee_per_gas - max_priority_fee_per_gas;
            max_fee_per_gas += diff;
            max_priority_fee_per_gas += diff;
        }

        let mut root_provider: Option<RootProvider<alloy::network::Ethereum>> = None;
        let mut l1_block_at_send = 0;

        self.metrics.inc_batch_proposed();
        // Sending attempts loop
        for sending_attempt in 0..self.config.max_attempts_to_send_tx {
            let mut tx_clone = tx.clone();
            self.set_tx_parameters(
                &mut tx_clone,
                max_fee_per_gas,
                max_priority_fee_per_gas,
                max_fee_per_blob_gas,
            );

            l1_block_at_send = match self.provider.get_block_number().await {
                Ok(block_number) => block_number,
                Err(e) => {
                    error!("Failed to get L1 block number: {}", e);
                    self.send_error_signal(TransactionError::GetBlockNumberFailed)
                        .await;
                    self.notify_result(false);
                    return;
                }
            };

            if sending_attempt > 0 {
                match self.sent_transactions_status(sending_attempt).await {
                    TxStatus::Confirmed => {
                        self.notify_result(true);
                        return;
                    }
                    TxStatus::Failed(err) => {
                        self.send_failure_signal(&err).await;
                        self.notify_result(false);
                        return;
                    }
                    TxStatus::Pending => {}
                }
            }

            let pending_tx =
                if let Some(pending_tx) = self.send_transaction(tx_clone, sending_attempt).await {
                    pending_tx
                } else {
                    self.notify_result(false);
                    return;
                };

            let tx_hash = *pending_tx.tx_hash();
            self.sent_tx_hashes.push(tx_hash);

            // Notify the first tx hash to the caller (fires once, on first send attempt)
            if let Some(notifier) = self.tx_hash_notifier.take() {
                let _ = notifier.send(tx_hash);
            }

            if root_provider.is_none() {
                root_provider = Some(pending_tx.provider().clone());
            }

            info!(
                "{} tx nonce: {}, attempt: {}, l1_block: {}, hash: {},  max_fee_per_gas: {}, max_priority_fee_per_gas: {}, max_fee_per_blob_gas: {:?}",
                if sending_attempt == 0 {
                    "🟢 Send"
                } else {
                    "🟡 Replace"
                },
                self.nonce,
                sending_attempt,
                l1_block_at_send,
                tx_hash,
                max_fee_per_gas,
                max_priority_fee_per_gas,
                max_fee_per_blob_gas
            );

            if let Some(confirmed) = self
                .is_transaction_handled_by_builder(
                    pending_tx.provider().clone(),
                    tx_hash,
                    l1_block_at_send,
                    sending_attempt,
                )
                .await
            {
                self.notify_result(confirmed);
                return;
            }

            // increase fees for next attempt
            // replacement requires 100% more for penalty
            max_fee_per_gas += max_fee_per_gas;
            max_priority_fee_per_gas += max_priority_fee_per_gas;
            if let Some(max_fee_per_blob_gas) = &mut max_fee_per_blob_gas {
                *max_fee_per_blob_gas += *max_fee_per_blob_gas;
            }
        }

        //Wait for transaction result
        let mut wait_attempt = 0;
        let mut result: Option<bool> = None;
        if let Some(root_provider) = root_provider {
            // We can use unwrap since tx_hashes is updated before root_provider
            let tx_hash = self
                .sent_tx_hashes
                .last()
                .expect("assert: tx_hashes is updated before root_provider");
            while wait_attempt < self.config.max_attempts_to_wait_tx {
                if let Some(confirmed) = self
                    .is_transaction_handled_by_builder(
                        root_provider.clone(),
                        *tx_hash,
                        l1_block_at_send,
                        self.config.max_attempts_to_send_tx,
                    )
                    .await
                {
                    result = Some(confirmed);
                    break;
                }
                match self
                    .sent_transactions_status(wait_attempt + self.config.max_attempts_to_send_tx)
                    .await
                {
                    TxStatus::Confirmed => {
                        result = Some(true);
                        break;
                    }
                    TxStatus::Failed(err) => {
                        self.send_failure_signal(&err).await;
                        result = Some(false);
                        break;
                    }
                    TxStatus::Pending => {}
                }
                warn!("🟣 Transaction watcher timed out without a result. Waiting...");
                wait_attempt += 1;
            }
        }

        match result {
            Some(confirmed) => self.notify_result(confirmed),
            None => {
                if wait_attempt >= self.config.max_attempts_to_wait_tx {
                    error!(
                        "⛔ Transaction {} with nonce {} not confirmed",
                        self.sent_tx_hashes
                            .last()
                            .map_or_else(|| "unknown".to_string(), |h| h.to_string()),
                        self.nonce,
                    );
                    self.send_error_signal(TransactionError::NotConfirmed).await;
                }
                self.notify_result(false);
            }
        }
    }

    /// Returns Some(true) if confirmed, Some(false) if failed, None if still pending.
    async fn is_transaction_handled_by_builder(
        &self,
        root_provider: RootProvider<alloy::network::Ethereum>,
        tx_hash: B256,
        l1_block_at_send: u64,
        sending_attempt: u64,
    ) -> Option<bool> {
        loop {
            let check_tx = PendingTransactionBuilder::new(root_provider.clone(), tx_hash);
            let tx_status = self.wait_for_tx_receipt(check_tx, sending_attempt).await;
            match tx_status {
                TxStatus::Confirmed => return Some(true),
                TxStatus::Failed(err_str) => {
                    self.send_failure_signal(&err_str).await;
                    return Some(false);
                }
                TxStatus::Pending => {} // Continue with retry attempts
            }
            // Check if L1 block number has changed since sending the tx
            // If not, check tx again and wait more
            let current_l1_height = match self.provider.get_block_number().await {
                Ok(block_number) => block_number,
                Err(e) => {
                    error!("Failed to get L1 block number: {}", e);
                    self.send_error_signal(TransactionError::GetBlockNumberFailed)
                        .await;
                    return Some(false);
                }
            };
            if current_l1_height != l1_block_at_send {
                break;
            }
            debug!(
                "🟤 Missing block wait more for tx with nonce {}. Current L1 height: {}, L1 height at send: {}",
                self.nonce, current_l1_height, l1_block_at_send
            );
        }

        None
    }

    async fn send_transaction(
        &self,
        tx: TransactionRequest,
        sending_attempt: u64,
    ) -> Option<PendingTransactionBuilder<alloy::network::Ethereum>> {
        match self.provider.send_transaction(tx.clone()).await {
            Ok(pending_tx) => {
                self.propagate_transaction_to_other_backup_nodes(tx).await;
                Some(pending_tx)
            }
            Err(e) => {
                self.handle_rpc_error(e, sending_attempt).await;
                None
            }
        }
    }

    /// Recreates each backup node every time to avoid connection issues
    async fn propagate_transaction_to_other_backup_nodes(&self, tx: TransactionRequest) {
        // Skip the first RPC URL since it is the main one
        for url in self.config.execution_rpc_urls.iter().skip(1) {
            let provider = alloy_tools::construct_alloy_provider(&self.config.signer, url).await;
            match provider {
                Ok(provider) => {
                    let tx = provider.send_transaction(tx.clone()).await;
                    if let Err(e) = tx {
                        if e.to_string().contains("AlreadyKnown")
                            || e.to_string().to_lowercase().contains("already known")
                        {
                            debug!("Transaction already known to backup node {}", url);
                        } else {
                            warn!("Failed to send transaction to backup node {}: {}", url, e);
                        }
                    } else {
                        info!("Transaction sent to backup node {}", url);
                    }
                }
                Err(e) => {
                    warn!(
                        "Failed to construct alloy provider for backup node {}: {}",
                        url, e
                    );
                }
            }
        }
    }

    async fn handle_rpc_error(&self, e: RpcError<TransportErrorKind>, sending_attempt: u64) {
        if let RpcError::ErrorResp(err) = &e {
            if err.message.contains("nonce too low") {
                // Another attempt with this nonce was included; report how it ended.
                match self.sent_transactions_status(sending_attempt).await {
                    TxStatus::Confirmed => {}
                    TxStatus::Failed(err) => self.send_failure_signal(&err).await,
                    TxStatus::Pending => {
                        self.send_error_signal(TransactionError::TransactionReverted)
                            .await
                    }
                }
                return;
            } else if let Some(error) = tools::convert_error_payload(&err.message) {
                error!("Failed to send transaction: {}", error);
                self.send_error_signal(error).await;
                return;
            }
        }

        // TODO if it is not revert then rebuild rpc client and retry on rpc error
        error!("Failed to send transaction: {}", e);
        self.send_error_signal(TransactionError::TransactionReverted)
            .await;
    }

    async fn send_error_signal(&self, error: TransactionError) {
        if let Err(e) = self.error_notification_channel.send(error).await {
            error!("Failed to send transaction error signal: {}", e);
        }
    }

    /// Reports a failed transaction on the error channel, as a specific error when its
    /// message matches one.
    async fn send_failure_signal(&self, err_str: &str) {
        let error =
            tools::convert_error_payload(err_str).unwrap_or(TransactionError::TransactionReverted);
        self.send_error_signal(error).await;
    }

    /// Returns how the sent attempts ended, from the receipt of whichever one was included.
    /// The attempts share a nonce, so at most one of them can be included.
    async fn sent_transactions_status(&self, sending_attempt: u64) -> TxStatus {
        for tx_hash in self.sent_tx_hashes.iter() {
            if let Ok(Some(receipt)) = self.provider.get_transaction_receipt(*tx_hash).await {
                return self
                    .status_from_receipt(*tx_hash, &receipt, sending_attempt)
                    .await;
            }
        }

        let warning = format!(
            "Transaction not found, checked hashes: {:?}",
            self.sent_tx_hashes
        );
        warn!("{}", warning);
        TxStatus::Pending
    }

    async fn status_from_receipt(
        &self,
        tx_hash: B256,
        receipt: &impl ReceiptResponse,
        sending_attempt: u64,
    ) -> TxStatus {
        if receipt.status() {
            let block_number = if let Some(block_number) = receipt.block_number() {
                block_number
            } else {
                warn!("Block number not found for transaction {}", tx_hash);
                0
            };

            info!(
                "✅ Transaction {} confirmed in block {}",
                tx_hash, block_number
            );
            self.metrics.observe_batch_propose_tries(sending_attempt);
            self.metrics.inc_batch_confirmed();
            TxStatus::Confirmed
        } else if let Some(block_number) = receipt.block_number() {
            let revert_reason = crate::shared::alloy_tools::check_for_revert_reason(
                &self.provider,
                tx_hash,
                block_number,
            )
            .await;
            error!("Transaction {} reverted: {}", tx_hash, revert_reason);
            TxStatus::Failed(revert_reason)
        } else {
            let error_msg = format!("Transaction {tx_hash} failed, but block number not found");
            error!("{}", error_msg);
            TxStatus::Failed(error_msg)
        }
    }

    async fn wait_for_tx_receipt<N: Network>(
        &self,
        pending_tx: PendingTransactionBuilder<N>,
        sending_attempt: u64,
    ) -> TxStatus {
        let tx_hash = *pending_tx.tx_hash();
        let receipt = pending_tx
            .with_timeout(Some(self.config.delay_between_tx_attempts))
            .get_receipt()
            .await;

        match receipt {
            Ok(receipt) => {
                self.status_from_receipt(tx_hash, &receipt, sending_attempt)
                    .await
            }
            Err(e) => match e {
                PendingTransactionError::TxWatcher(WatchTxError::Timeout) => {
                    debug!("Transaction watcher timeout");
                    TxStatus::Pending
                }
                _ => {
                    let status = self.sent_transactions_status(sending_attempt).await;
                    if status != TxStatus::Pending {
                        debug!("Transaction included even though got response from the RPC: {e}");
                        return status;
                    }
                    error!("Error checking transaction {}: {:?}", tx_hash, e);
                    TxStatus::Pending
                }
            },
        }
    }

    fn set_tx_parameters(
        &self,
        tx: &mut TransactionRequest,
        max_fee_per_gas: u128,
        max_priority_fee_per_gas: u128,
        max_fee_per_blob_gas: Option<u128>,
    ) {
        tx.set_max_priority_fee_per_gas(max_priority_fee_per_gas);
        tx.set_max_fee_per_gas(max_fee_per_gas);
        if let Some(max_fee_per_blob_gas) = max_fee_per_blob_gas {
            tx.set_max_fee_per_blob_gas(max_fee_per_blob_gas);
        }
        tx.set_nonce(self.nonce);

        debug!(
            "Tx params, max_fee_per_gas: {:?}, max_priority_fee_per_gas: {:?}, max_fee_per_blob_gas: {:?}, gas limit: {:?}, nonce: {:?}",
            tx.max_fee_per_gas,
            tx.max_priority_fee_per_gas,
            tx.max_fee_per_blob_gas,
            tx.gas,
            tx.nonce,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shared::l2_tx_lists::decompose_pending_lists_json_from_geth;
    use alloy::primitives::Address;
    use alloy::providers::ProviderBuilder;
    use alloy::rpc::types::Transaction;
    use alloy_json_rpc::ErrorPayload;
    use serde_json::{Value, json};
    use tokio::sync::{mpsc, oneshot};

    /// A signed EIP-1559 transaction in the format of geth's tx pool API.
    const PENDING_TX_LISTS_JSON: &str = r#"[{"BytesLength":220,"EstimatedGasUsed":0,"TxList":[{"accessList":[],"chainId":"0x28c59","gas":"0x33450","gasPrice":null,"hash":"0xf629a812d6aa6e9980dc4345f9cb922d3ebab9fb4cd37d2f5e5f39084c0edf3f","input":"0x","maxFeePerGas":"0x6fc23ac00","maxPriorityFeePerGas":"0x77359400","nonce":"0x2","r":"0xad528609b97f7ba8b8775aaf97d2229907ad2eac1b95f76fb567a3ae3bde46b9","s":"0x56e6fbe4b033c9c5d2098d21dfb0115a7ce7d5be760f947da30fee18c255546d","to":"0x5291a539174785fadc93effe9c9ceb7a54719ae4","type":"0x2","v":"0x1","value":"0x1550f7dca70000","yParity":"0x1"},{"accessList":[],"chainId":"0x28c59","gas":"0x33450","gasPrice":null,"hash":"0xca77045ed7340eaa0cc465f100c0470e162af9106acf56285729529ddee0e743","input":"0x","maxFeePerGas":"0x6fc23ac00","maxPriorityFeePerGas":"0x77359400","nonce":"0x3","r":"0xc79c04f7aa8d01eaa607ed9b69446fa8b3c3b9c0774d87ce7ed331df34bf8cc7","s":"0x19ba8dc8d6c6c3c3f69e54ea6fa61ec898deb1ec2ad412353756ea300aa1bc5a","to":"0x5291a539174785fadc93effe9c9ceb7a54719ae4","type":"0x2","v":"0x1","value":"0x1550f7dca70000","yParity":"0x1"}]}]"#;

    /// The sent transaction, as the node reports it once mined in block 0x10.
    fn mined_transaction() -> Transaction {
        let value = serde_json::from_str(PENDING_TX_LISTS_JSON).unwrap();
        let mut tx =
            decompose_pending_lists_json_from_geth(value).unwrap()[0].get_tx_list()[0].clone();
        tx.block_hash = Some(B256::repeat_byte(0x11));
        tx.block_number = Some(0x10);
        tx.transaction_index = Some(0);
        tx.effective_gas_price = Some(1);
        tx
    }

    fn receipt(tx: &Transaction, status: &str) -> Value {
        json!({
            "transactionHash": tx.inner.tx_hash(),
            "transactionIndex": "0x0",
            "blockHash": tx.block_hash,
            "blockNumber": "0x10",
            "from": tx.inner.signer(),
            "to": "0x5291a539174785fadc93effe9c9ceb7a54719ae4",
            "cumulativeGasUsed": "0x5208",
            "gasUsed": "0x5208",
            "effectiveGasPrice": "0x1",
            "contractAddress": null,
            "logs": [],
            "logsBloom": format!("0x{}", "00".repeat(256)),
            "type": "0x2",
            "status": status,
        })
    }

    /// A JSON-RPC node that knows one transaction, mined in block 0x10. `receipt_status` is the
    /// receipt's status, or `None` when the node has no receipt for it yet.
    async fn fake_node(receipt_status: Option<&'static str>) -> mockito::ServerGuard {
        let mut server = mockito::Server::new_async().await;
        server
            .mock("POST", "/")
            .with_body_from_request(move |request| {
                let request: Value = serde_json::from_slice(request.body().unwrap()).unwrap();
                let tx = mined_transaction();
                let response = match request["method"].as_str().unwrap() {
                    "eth_getTransactionByHash" => json!({ "result": tx }),
                    "eth_getTransactionReceipt" => {
                        json!({ "result": receipt_status.map(|status| receipt(&tx, status)) })
                    }
                    "eth_call" => json!({
                        "error": { "code": 3, "message": "execution reverted", "data": "0x" }
                    }),
                    method => json!({
                        "error": { "code": -32601, "message": format!("method {method} not found") }
                    }),
                };
                let mut response = response;
                response["jsonrpc"] = json!("2.0");
                response["id"] = request["id"].clone();
                response.to_string().into_bytes()
            })
            .create_async()
            .await;
        server
    }

    /// A monitor that has sent the fake node's transaction once, and the receiver of its error
    /// channel.
    async fn monitor_after_one_attempt(
        receipt_status: Option<&'static str>,
    ) -> (
        TransactionMonitorThread,
        mpsc::Receiver<TransactionError>,
        mockito::ServerGuard,
    ) {
        let server = fake_node(receipt_status).await;
        let provider = ProviderBuilder::new()
            .disable_recommended_fillers()
            .connect_http(server.url().parse().unwrap())
            .erased();
        let config = TransactionMonitorConfig {
            min_priority_fee_per_gas_wei: 0,
            tx_fees_increase_percentage: 0,
            max_attempts_to_send_tx: 4,
            max_attempts_to_wait_tx: 5,
            delay_between_tx_attempts: Duration::from_secs(1),
            execution_rpc_urls: vec![],
            signer: Arc::new(Signer::PrivateKey(String::new(), Address::ZERO)),
        };
        let (error_sender, error_receiver) = mpsc::channel(4);
        let (tx_hash_notifier, _) = oneshot::channel();
        let (tx_result_notifier, _) = oneshot::channel();
        let mut monitor = TransactionMonitorThread::new(
            provider,
            config,
            0,
            error_sender,
            Arc::new(Metrics::new()),
            1,
            tx_hash_notifier,
            tx_result_notifier,
        );
        monitor
            .sent_tx_hashes
            .push(*mined_transaction().inner.tx_hash());
        (monitor, error_receiver, server)
    }

    fn nonce_too_low() -> RpcError<TransportErrorKind> {
        RpcError::ErrorResp(ErrorPayload {
            code: -32000,
            message: "nonce too low".into(),
            data: None,
        })
    }

    #[tokio::test]
    async fn nonce_too_low_after_a_reverted_attempt_reports_the_revert() {
        let (monitor, mut errors, _node) = monitor_after_one_attempt(Some("0x0")).await;

        monitor.handle_rpc_error(nonce_too_low(), 1).await;

        assert!(
            matches!(errors.try_recv(), Ok(TransactionError::TransactionReverted)),
            "a mined but reverted attempt must be reported as reverted"
        );
    }

    #[tokio::test]
    async fn sent_transactions_status_follows_the_included_attempts_receipt() {
        for (receipt_status, expected) in [
            (Some("0x1"), "confirmed"),
            (Some("0x0"), "failed"),
            (None, "pending"),
        ] {
            let (monitor, _errors, _node) = monitor_after_one_attempt(receipt_status).await;

            let status = monitor.sent_transactions_status(1).await;

            let got = match status {
                TxStatus::Confirmed => "confirmed",
                TxStatus::Failed(_) => "failed",
                TxStatus::Pending => "pending",
            };
            assert_eq!(got, expected, "receipt status {receipt_status:?}");
        }
    }

    #[tokio::test]
    async fn nonce_too_low_after_a_successful_attempt_reports_no_error() {
        let (monitor, mut errors, _node) = monitor_after_one_attempt(Some("0x1")).await;

        monitor.handle_rpc_error(nonce_too_low(), 1).await;

        assert!(errors.try_recv().is_err());
    }
}
