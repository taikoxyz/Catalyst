mod config_trait;
pub use config_trait::ConfigTrait;

use crate::shared::alloy_tools::{RpcTransport, parse_rpc_transport};
use crate::signer::web3signer::SignerTls;
use alloy::primitives::Address;
use anyhow::Error;
use std::str::FromStr;
use std::time::Duration;
use tracing::{info, warn};

/// Maximum payload size that fits in a single blob with Kona encoding.
const BLOB_MAX_DATA_SIZE: usize = (4 * 31 + 3) * 1024 - 4;

#[derive(Debug, Clone)]
pub struct Config {
    // Signer
    pub preconfer_address: Option<Address>,
    pub web3signer_l1_url: Option<String>,
    pub web3signer_l2_url: Option<String>,
    pub web3signer_tls: Option<SignerTls>,
    pub catalyst_node_ecdsa_private_key: Option<String>,
    // L1
    pub l1_rpc_urls: Vec<String>,
    pub l1_beacon_url: String,
    pub l1_beacon_timeout: Duration,
    pub blob_indexer_url: Option<String>,
    pub l1_slot_duration_sec: u64,
    pub l1_slots_per_epoch: u64,
    pub preconf_heartbeat_ms: u64,
    // L2
    pub l2_rpc_url: String,
    pub l2_ws_rpc_url: String,
    pub l2_auth_rpc_url: String,
    pub l2_driver_url: String,
    /// jwt secret file path for L2 EL and L2 driver
    pub jwt_secret_file_path: String,
    pub rpc_l2_execution_layer_timeout: Duration,
    pub rpc_driver_preconf_timeout: Duration,
    pub rpc_driver_status_timeout: Duration,
    pub rpc_driver_retry_timeout: Duration,
    // L2 contracts
    pub anchor_address: Address,
    pub bridge_l2_address: Address,
    // Batch building parameters
    pub max_bytes_size_of_batch: u64,
    pub max_blocks_per_batch: u16,
    pub max_time_shift_between_blocks_sec: u64,
    pub max_anchor_height_offset_reduction: u64,
    pub max_forced_inclusions_per_proposal: u16,
    /// Minimum offset between calculated anchor block ID and latest L1 height
    pub min_anchor_offset: u64,
    // Transaction parameters
    pub min_priority_fee_per_gas_wei: u64,
    pub tx_fees_increase_percentage: u64,
    pub max_attempts_to_send_tx: u64,
    pub max_attempts_to_wait_tx: u64,
    pub delay_between_tx_attempts_sec: u64,
    pub extra_gas_percentage: u64,
    // Thresholds for balances
    pub funds_monitor_interval_sec: u64,
    pub threshold_eth: u128,
    // Bridging
    pub disable_bridging: bool,
    pub amount_to_bridge_from_l2_to_l1: u128,
    pub bridge_relayer_fee: u64,
    pub bridge_transaction_fee: u64,
    // Block production and throttling
    pub max_bytes_per_tx_list: u64,
    pub min_bytes_per_tx_list: u64,
    pub throttling_factor: u64,
    pub preconf_min_txs: u64,
    pub preconf_max_skipped_l2_slots: u64,
    pub proposal_max_time_sec: u64,
    // fork info
    pub fork_switch_transition_period_sec: u64,
    pub shasta_timestamp_sec: u64,
    pub permissionless_timestamp_sec: u64,
    pub realtime_timestamp_sec: u64,
    // Whitelist monitor
    pub whitelist_monitor_interval_sec: u64,
    // Watchdog
    pub watchdog_max_counter: u64,
    // Internal server
    pub internal_server_ip: [u8; 4],
    pub internal_server_port: u16,
}

/// Creates a formatted error message for address parsing failures.
pub fn address_parse_error(
    env_var: &str,
    error: impl std::fmt::Display,
    value: &str,
) -> anyhow::Error {
    anyhow::anyhow!(
        "Failed to parse {}: {}. Address must be exactly 42 characters (0x followed by 40 hex characters). Got: '{}' (length: {})",
        env_var,
        error,
        value,
        value.len()
    )
}

fn get_env_with_deprecation(new_key: &str, deprecated_key: &str) -> Option<String> {
    let new_val = std::env::var(new_key).ok();
    let deprecated_val = std::env::var(deprecated_key).ok();

    match (new_val, deprecated_val) {
        (Some(new), Some(_)) => {
            warn!(
                "Both {} and deprecated {} are set; using {}",
                new_key, deprecated_key, new_key
            );
            Some(new)
        }
        (Some(new), None) => Some(new),
        (None, Some(old)) => {
            warn!(
                "{} is deprecated and will be removed in a future release; use {} instead",
                deprecated_key, new_key
            );
            Some(old)
        }
        (None, None) => None,
    }
}

const CATALYST_NODE_ECDSA_PRIVATE_KEY: &str = "CATALYST_NODE_ECDSA_PRIVATE_KEY";
const PRECONFER_ADDRESS: &str = "PRECONFER_ADDRESS";
const WEB3SIGNER_L1_URL: &str = "WEB3SIGNER_L1_URL";
const WEB3SIGNER_L2_URL: &str = "WEB3SIGNER_L2_URL";
const WEB3SIGNER_TLS_CA_FILE_PATH: &str = "WEB3SIGNER_TLS_CA_FILE_PATH";
const WEB3SIGNER_TLS_CERT_FILE_PATH: &str = "WEB3SIGNER_TLS_CERT_FILE_PATH";
const WEB3SIGNER_TLS_KEY_FILE_PATH: &str = "WEB3SIGNER_TLS_KEY_FILE_PATH";

/// The TLS files for both Web3Signer URLs: all three paths, or none.
fn web3signer_tls(
    ca_file: Option<String>,
    cert_file: Option<String>,
    key_file: Option<String>,
) -> Result<Option<SignerTls>, Error> {
    match (ca_file, cert_file, key_file) {
        (Some(ca_file), Some(cert_file), Some(key_file)) => Ok(Some(SignerTls {
            ca_file: ca_file.into(),
            cert_file: cert_file.into(),
            key_file: key_file.into(),
        })),
        (None, None, None) => Ok(None),
        _ => Err(anyhow::anyhow!(
            "Set all or none of {WEB3SIGNER_TLS_CA_FILE_PATH}, {WEB3SIGNER_TLS_CERT_FILE_PATH} and {WEB3SIGNER_TLS_KEY_FILE_PATH}"
        )),
    }
}

/// Exactly one signer must be configured: the local private key, or the Web3Signer URLs for L1
/// and L2 together with the preconfer address and the TLS files.
fn check_signer_settings(
    catalyst_node_ecdsa_private_key: Option<&str>,
    preconfer_address: Option<Address>,
    web3signer_l1_url: Option<&str>,
    web3signer_l2_url: Option<&str>,
    web3signer_tls: Option<&SignerTls>,
) -> Result<(), Error> {
    let remote_settings = [
        preconfer_address.is_some(),
        web3signer_l1_url.is_some(),
        web3signer_l2_url.is_some(),
        web3signer_tls.is_some(),
    ];
    if catalyst_node_ecdsa_private_key.is_none() {
        if remote_settings.contains(&false) {
            return Err(anyhow::anyhow!(
                "When {CATALYST_NODE_ECDSA_PRIVATE_KEY} is not set, {WEB3SIGNER_L1_URL}, {WEB3SIGNER_L2_URL}, {PRECONFER_ADDRESS} and the {WEB3SIGNER_TLS_CA_FILE_PATH}, {WEB3SIGNER_TLS_CERT_FILE_PATH} and {WEB3SIGNER_TLS_KEY_FILE_PATH} files must be set"
            ));
        }
    } else if remote_settings.contains(&true) {
        return Err(anyhow::anyhow!(
            "When {CATALYST_NODE_ECDSA_PRIVATE_KEY} is set, {WEB3SIGNER_L1_URL}, {WEB3SIGNER_L2_URL}, {PRECONFER_ADDRESS} and the {WEB3SIGNER_TLS_CA_FILE_PATH}, {WEB3SIGNER_TLS_CERT_FILE_PATH} and {WEB3SIGNER_TLS_KEY_FILE_PATH} files must not be set"
        ));
    }
    Ok(())
}

fn resolve_l2_ws_rpc_url(
    l2_rpc_url: &str,
    configured_l2_ws_rpc_url: Option<String>,
) -> Result<String, Error> {
    let l2_rpc_transport = parse_rpc_transport("L2_RPC_URL", l2_rpc_url)?;

    let configured_l2_ws_rpc_url = configured_l2_ws_rpc_url.filter(|url| !url.trim().is_empty());
    if let Some(url) = configured_l2_ws_rpc_url {
        let parsed = reqwest::Url::parse(&url)
            .map_err(|error| anyhow::anyhow!("L2_WS_RPC_URL must be a valid URL: {error}"))?;
        match parsed.scheme() {
            "ws" | "wss" => return Ok(parsed.to_string()),
            scheme => {
                return Err(anyhow::anyhow!(
                    "L2_WS_RPC_URL must use the ws or wss scheme, got '{scheme}'"
                ));
            }
        }
    }

    if let RpcTransport::WebSocket(parsed) = l2_rpc_transport {
        return Ok(parsed.to_string());
    }

    Err(anyhow::anyhow!(
        "L2_WS_RPC_URL must be set to a ws:// or wss:// URL when L2_RPC_URL does not use WebSocket"
    ))
}

impl Config {
    pub fn read_env_variables() -> Result<Self, Error> {
        // Load environment variables from .env file
        dotenvy::dotenv().ok();

        let default_empty_address = "0x0000000000000000000000000000000000000000".to_string();

        let catalyst_node_ecdsa_private_key = std::env::var(CATALYST_NODE_ECDSA_PRIVATE_KEY).ok();
        let preconfer_address = std::env::var(PRECONFER_ADDRESS)
            .ok()
            .map(|s| {
                Address::from_str(&s).map_err(|e| address_parse_error(PRECONFER_ADDRESS, e, &s))
            })
            .transpose()?;
        let web3signer_l1_url = std::env::var(WEB3SIGNER_L1_URL).ok();
        let web3signer_l2_url = std::env::var(WEB3SIGNER_L2_URL).ok();
        let web3signer_tls = web3signer_tls(
            std::env::var(WEB3SIGNER_TLS_CA_FILE_PATH).ok(),
            std::env::var(WEB3SIGNER_TLS_CERT_FILE_PATH).ok(),
            std::env::var(WEB3SIGNER_TLS_KEY_FILE_PATH).ok(),
        )?;
        check_signer_settings(
            catalyst_node_ecdsa_private_key.as_deref(),
            preconfer_address,
            web3signer_l1_url.as_deref(),
            web3signer_l2_url.as_deref(),
            web3signer_tls.as_ref(),
        )?;

        let l1_beacon_url = {
            let mut url = std::env::var("L1_BEACON_URL").unwrap_or_else(|_| {
                warn!("No L1 beacon URL found in L1_BEACON_URL env var, using default",);
                "http://127.0.0.1:4000".to_string()
            });
            if !url.ends_with('/') {
                url.push('/');
            }
            url
        };

        let l1_beacon_timeout = std::env::var("L1_BEACON_TIMEOUT_MS")
            .unwrap_or("1000".to_string())
            .parse::<u64>()
            .map_err(|e| anyhow::anyhow!("L1_BEACON_TIMEOUT_MS must be a number: {}", e))
            .map(Duration::from_millis)?;

        let extra_gas_percentage = std::env::var("EXTRA_GAS_PERCENTAGE")
            .unwrap_or("100".to_string())
            .parse::<u64>()
            .map_err(|e| anyhow::anyhow!("EXTRA_GAS_PERCENTAGE must be a number: {}", e))?;

        let l1_slot_duration_sec = std::env::var("L1_SLOT_DURATION_SEC")
            .unwrap_or("12".to_string())
            .parse::<u64>()
            .map_err(|e| anyhow::anyhow!("L1_SLOT_DURATION_SEC must be a number: {}", e))
            .and_then(|val| {
                if val == 0 {
                    Err(anyhow::anyhow!(
                        "L1_SLOT_DURATION_SEC must be a positive number"
                    ))
                } else {
                    Ok(val)
                }
            })?;

        let l1_slots_per_epoch = std::env::var("L1_SLOTS_PER_EPOCH")
            .unwrap_or("32".to_string())
            .parse::<u64>()
            .map_err(|e| anyhow::anyhow!("L1_SLOTS_PER_EPOCH must be a number: {}", e))
            .and_then(|val| {
                if val == 0 {
                    Err(anyhow::anyhow!(
                        "L1_SLOTS_PER_EPOCH must be a positive number"
                    ))
                } else {
                    Ok(val)
                }
            })?;

        let preconf_heartbeat_ms = std::env::var("PRECONF_HEARTBEAT_MS")
            .unwrap_or("2000".to_string())
            .parse::<u64>()
            .map_err(|e| anyhow::anyhow!("PRECONF_HEARTBEAT_MS must be a number: {}", e))
            .and_then(|val| {
                if val == 0 {
                    Err(anyhow::anyhow!(
                        "PRECONF_HEARTBEAT_MS must be a positive number"
                    ))
                } else {
                    Ok(val)
                }
            })?;

        let jwt_secret_file_path = std::env::var("JWT_SECRET_FILE_PATH").unwrap_or_else(|_| {
            warn!(
                "No JWT secret file path found in {} env var, using default",
                "JWT_SECRET_FILE_PATH"
            );
            "/tmp/jwtsecret".to_string()
        });

        let rpc_driver_preconf_timeout = std::env::var("RPC_DRIVER_PRECONF_TIMEOUT_MS")
            .unwrap_or("60000".to_string())
            .parse::<u64>()
            .map_err(|e| {
                anyhow::anyhow!("RPC_DRIVER_PRECONF_TIMEOUT_MS must be a number: {}", e)
            })?;
        let rpc_driver_preconf_timeout = Duration::from_millis(rpc_driver_preconf_timeout);

        let rpc_driver_status_timeout = std::env::var("RPC_DRIVER_STATUS_TIMEOUT_MS")
            .unwrap_or("1000".to_string())
            .parse::<u64>()
            .map_err(|e| anyhow::anyhow!("RPC_DRIVER_STATUS_TIMEOUT_MS must be a number: {}", e))?;
        let rpc_driver_status_timeout = Duration::from_millis(rpc_driver_status_timeout);

        let rpc_driver_retry_timeout = std::env::var("RPC_DRIVER_RETRY_TIMEOUT_MS")
            .unwrap_or("1000".to_string())
            .parse::<u64>()
            .map_err(|e| anyhow::anyhow!("RPC_DRIVER_RETRY_TIMEOUT_MS must be a number: {}", e))?;
        let rpc_driver_retry_timeout = Duration::from_millis(rpc_driver_retry_timeout);

        let rpc_l2_execution_layer_timeout = std::env::var("RPC_L2_EXECUTION_LAYER_TIMEOUT_MS")
            .unwrap_or("1000".to_string())
            .parse::<u64>()
            .map_err(|e| {
                anyhow::anyhow!("RPC_L2_EXECUTION_LAYER_TIMEOUT_MS must be a number: {}", e)
            })?;
        let rpc_l2_execution_layer_timeout = Duration::from_millis(rpc_l2_execution_layer_timeout);

        const ANCHOR_ADDRESS: &str = "ANCHOR_ADDRESS";
        let anchor_address_str =
            if let Some(val) = get_env_with_deprecation(ANCHOR_ADDRESS, "TAIKO_ANCHOR_ADDRESS") {
                val
            } else {
                "0x1670010000000000000000000000000000010001".to_string()
            };
        let anchor_address = Address::from_str(&anchor_address_str)
            .map_err(|e| address_parse_error(ANCHOR_ADDRESS, e, &anchor_address_str))?;

        const BRIDGE_L2_ADDRESS: &str = "BRIDGE_L2_ADDRESS";
        let bridge_l2_address_str = if let Some(val) =
            get_env_with_deprecation(BRIDGE_L2_ADDRESS, "TAIKO_BRIDGE_L2_ADDRESS")
        {
            val
        } else {
            warn!(
                "No Bridge contract address found in {} env var, using default",
                BRIDGE_L2_ADDRESS
            );
            default_empty_address.clone()
        };

        let bridge_l2_address = Address::from_str(&bridge_l2_address_str)
            .map_err(|e| address_parse_error(BRIDGE_L2_ADDRESS, e, &bridge_l2_address_str))?;

        let blobs_per_batch = std::env::var("BLOBS_PER_BATCH")
            .unwrap_or("5".to_string())
            .parse::<u64>()
            .map_err(|e| anyhow::anyhow!("BLOBS_PER_BATCH must be a number: {}", e))?;

        let max_bytes_size_of_batch = u64::try_from(BLOB_MAX_DATA_SIZE)
            .map_err(|_| anyhow::anyhow!("BLOB_MAX_DATA_SIZE must be a u64 number"))?
            .checked_mul(blobs_per_batch)
            .ok_or_else(|| anyhow::anyhow!("Overflow while computing BLOBS_PER_BATCH * BLOB_MAX_DATA_SIZE. Try to reduce BLOBS_PER_BATCH"))?;

        let max_blocks_per_batch = std::env::var("MAX_BLOCKS_PER_BATCH")
            .unwrap_or("0".to_string())
            .parse::<u16>()
            .map_err(|e| anyhow::anyhow!("MAX_BLOCKS_PER_BATCH must be a number: {}", e))?;

        let max_time_shift_between_blocks_sec = std::env::var("MAX_TIME_SHIFT_BETWEEN_BLOCKS_SEC")
            .unwrap_or("255".to_string())
            .parse::<u64>()
            .map_err(|e| {
                anyhow::anyhow!("MAX_TIME_SHIFT_BETWEEN_BLOCKS_SEC must be a number: {}", e)
            })?;

        // It is the slot window in which we want to call the proposeBatch transaction
        // and avoid exceeding the MAX_ANCHOR_HEIGHT_OFFSET.
        let max_anchor_height_offset_reduction =
            std::env::var("MAX_ANCHOR_HEIGHT_OFFSET_REDUCTION_VALUE")
                .unwrap_or("10".to_string())
                .parse::<u64>()
                .map_err(|e| {
                    anyhow::anyhow!(
                        "MAX_ANCHOR_HEIGHT_OFFSET_REDUCTION_VALUE must be a number: {}",
                        e
                    )
                })?;
        if max_anchor_height_offset_reduction < 5 {
            warn!(
                "MAX_ANCHOR_HEIGHT_OFFSET_REDUCTION_VALUE is less than 5: you have a small number of slots to call the proposeBatch transaction"
            );
        }

        const MAX_FORCED_INCLUSIONS_PER_PROPOSAL: &str = "MAX_FORCED_INCLUSIONS_PER_PROPOSAL";
        let max_forced_inclusions_per_proposal = std::env::var(MAX_FORCED_INCLUSIONS_PER_PROPOSAL)
            .map_err(|e| anyhow::anyhow!("{MAX_FORCED_INCLUSIONS_PER_PROPOSAL} must be set: {e}"))?
            .parse::<u16>()
            .map_err(|e| {
                anyhow::anyhow!("{MAX_FORCED_INCLUSIONS_PER_PROPOSAL} must be a number: {e}")
            })?;

        let min_anchor_offset = std::env::var("MIN_ANCHOR_OFFSET")
            .unwrap_or("2".to_string())
            .parse::<u64>()
            .map_err(|e| anyhow::anyhow!("MIN_ANCHOR_OFFSET must be a number: {}", e))
            .and_then(|val| {
                if val < 1 {
                    Err(anyhow::anyhow!(
                        "MIN_ANCHOR_OFFSET must be at least 1, but got {}.",
                        val
                    ))
                } else {
                    Ok(val)
                }
            })?;

        let min_priority_fee_per_gas_wei = std::env::var("MIN_PRIORITY_FEE_PER_GAS_WEI")
            .unwrap_or("1000000000".to_string()) // 1 Gwei
            .parse::<u64>()
            .map_err(|e| anyhow::anyhow!("MIN_PRIORITY_FEE_PER_GAS_WEI must be a number: {}", e))
            .and_then(|val| {
                if val < 1000000000 {
                    Err(anyhow::anyhow!("MIN_PRIORITY_FEE_PER_GAS_WEI is less than 1 Gwei! It must be at least 1,000,000,000 wei."))
                } else {
                    Ok(val)
                }
            })?;

        let tx_fees_increase_percentage = std::env::var("TX_FEES_INCREASE_PERCENTAGE")
            .unwrap_or("0".to_string())
            .parse::<u64>()
            .map_err(|e| anyhow::anyhow!("TX_FEES_INCREASE_PERCENTAGE must be a number: {}", e))?;

        let max_attempts_to_send_tx = std::env::var("MAX_ATTEMPTS_TO_SEND_TX")
            .unwrap_or("4".to_string())
            .parse::<u64>()
            .map_err(|e| anyhow::anyhow!("MAX_ATTEMPTS_TO_SEND_TX must be a number: {}", e))?;

        let max_attempts_to_wait_tx = std::env::var("MAX_ATTEMPTS_TO_WAIT_TX")
            .unwrap_or("5".to_string())
            .parse::<u64>()
            .map_err(|e| anyhow::anyhow!("MAX_ATTEMPTS_TO_WAIT_TX must be a number: {}", e))?;

        let delay_between_tx_attempts_sec = std::env::var("DELAY_BETWEEN_TX_ATTEMPTS_SEC")
            .unwrap_or("63".to_string())
            .parse::<u64>()
            .map_err(|e| {
                anyhow::anyhow!("DELAY_BETWEEN_TX_ATTEMPTS_SEC must be a number: {}", e)
            })?;

        let funds_monitor_interval_sec = std::env::var("FUNDS_MONITOR_INTERVAL_SEC")
            .unwrap_or("60".to_string())
            .parse::<u64>()
            .map_err(|e| anyhow::anyhow!("FUNDS_MONITOR_INTERVAL_SEC must be a number: {}", e))?;

        // 0.5 ETH
        let threshold_eth =
            std::env::var("THRESHOLD_ETH").unwrap_or("500000000000000000".to_string());
        let threshold_eth = threshold_eth
            .parse::<u128>()
            .map_err(|e| anyhow::anyhow!("THRESHOLD_ETH must be a number: {}", e))?;

        // 1 ETH
        let amount_to_bridge_from_l2_to_l1 = std::env::var("AMOUNT_TO_BRIDGE_FROM_L2_TO_L1")
            .unwrap_or("1000000000000000000".to_string())
            .parse::<u128>()
            .map_err(|e| {
                anyhow::anyhow!("AMOUNT_TO_BRIDGE_FROM_L2_TO_L1 must be a number: {}", e)
            })?;

        let disable_bridging = std::env::var("DISABLE_BRIDGING")
            .unwrap_or("true".to_string())
            .parse::<bool>()
            .map_err(|e| anyhow::anyhow!("DISABLE_BRIDGING must be a boolean: {}", e))?;

        let max_bytes_per_tx_list = std::env::var("MAX_BYTES_PER_TX_LIST")
            .unwrap_or(BLOB_MAX_DATA_SIZE.to_string())
            .parse::<u64>()
            .map_err(|e| anyhow::anyhow!("MAX_BYTES_PER_TX_LIST must be a number: {}", e))?;

        // The throttling factor is used to reduce the max bytes per tx list exponentially.
        let throttling_factor = std::env::var("THROTTLING_FACTOR")
            .unwrap_or("2".to_string())
            .parse::<u64>()
            .map_err(|e| anyhow::anyhow!("THROTTLING_FACTOR must be a number: {}", e))?;

        let min_bytes_per_tx_list = std::env::var("MIN_BYTES_PER_TX_LIST")
            .unwrap_or("8192".to_string()) // 8KB
            .parse::<u64>()
            .map_err(|e| anyhow::anyhow!("MIN_BYTES_PER_TX_LIST must be a number: {}", e))?;

        let preconf_min_txs = std::env::var("PRECONF_MIN_TXS")
            .unwrap_or("3".to_string())
            .parse::<u64>()
            .map_err(|e| anyhow::anyhow!("PRECONF_MIN_TXS must be a number: {}", e))?;

        let preconf_max_skipped_l2_slots = std::env::var("PRECONF_MAX_SKIPPED_L2_SLOTS")
            .unwrap_or("2".to_string())
            .parse::<u64>()
            .map_err(|e| anyhow::anyhow!("PRECONF_MAX_SKIPPED_L2_SLOTS must be a number: {}", e))?;

        let proposal_max_time_sec = std::env::var("PROPOSAL_MAX_TIME_SEC")
            .unwrap_or("384".to_string())
            .parse::<u64>()
            .map_err(|e| anyhow::anyhow!("PROPOSAL_MAX_TIME_SEC must be a number: {}", e))?;

        // 0.003 eth
        let bridge_relayer_fee = std::env::var("BRIDGE_RELAYER_FEE")
            .unwrap_or("3047459064000000".to_string())
            .parse::<u64>()
            .map_err(|e| anyhow::anyhow!("BRIDGE_RELAYER_FEE must be a number: {}", e))?;

        // 0.001 eth
        let bridge_transaction_fee = std::env::var("BRIDGE_TRANSACTION_FEE")
            .unwrap_or("1000000000000000".to_string())
            .parse::<u64>()
            .map_err(|e| anyhow::anyhow!("BRIDGE_TRANSACTION_FEE must be a number: {}", e))?;

        // Fork info
        let fork_switch_transition_period_sec =
            match std::env::var("FORK_SWITCH_TRANSITION_PERIOD_SEC") {
                Err(_) => 60,
                Ok(time) => time.parse::<u64>().map_err(|e| {
                    anyhow::anyhow!("FORK_SWITCH_TRANSITION_PERIOD_SEC must be a number: {}", e)
                })?,
            };
        let shasta_timestamp_sec = std::env::var("SHASTA_TIMESTAMP_SEC")
            .unwrap_or("0".to_string())
            .parse::<u64>()
            .map_err(|e| anyhow::anyhow!("SHASTA_TIMESTAMP_SEC must be a number: {}", e))?;
        let permissionless_timestamp_sec = std::env::var("PERMISSIONLESS_TIMESTAMP_SEC")
            .unwrap_or("99999999999".to_string())
            .parse::<u64>()
            .map_err(|e| anyhow::anyhow!("PERMISSIONLESS_TIMESTAMP_SEC must be a number: {}", e))?;
        let realtime_timestamp_sec = std::env::var("REALTIME_TIMESTAMP_SEC")
            .unwrap_or("99999999999".to_string())
            .parse::<u64>()
            .map_err(|e| anyhow::anyhow!("REALTIME_TIMESTAMP_SEC must be a number: {}", e))?;

        let whitelist_monitor_interval_sec = std::env::var("WHITELIST_MONITOR_INTERVAL_SEC")
            .unwrap_or("60".to_string())
            .parse::<u64>()
            .map_err(|e| {
                anyhow::anyhow!("WHITELIST_MONITOR_INTERVAL_SEC must be a number: {}", e)
            })?;

        let watchdog_max_counter = std::env::var("WATCHDOG_MAX_COUNTER")
            .unwrap_or("96".to_string())
            .parse::<u64>()
            .map_err(|e| anyhow::anyhow!("WATCHDOG_MAX_COUNTER must be a number: {}", e))?;

        let internal_server_ip = std::env::var("INTERNAL_SERVER_IP")
            .unwrap_or_else(|_| "0.0.0.0".to_string())
            .parse::<std::net::Ipv4Addr>()
            .map_err(|e| anyhow::anyhow!("INTERNAL_SERVER_IP must be a valid IPv4 address: {}", e))
            .map(|ip| ip.octets())?;

        let internal_server_port = std::env::var("INTERNAL_SERVER_PORT")
            .unwrap_or("9898".to_string())
            .parse::<u16>()
            .map_err(|e| anyhow::anyhow!("INTERNAL_SERVER_PORT must be a number: {}", e))?;

        let l2_rpc_url = get_env_with_deprecation("L2_RPC_URL", "TAIKO_GETH_RPC_URL")
            .unwrap_or_else(|| {
                warn!("No L2 RPC URL found in L2_RPC_URL env var, using default");
                "ws://127.0.0.1:1234".to_string()
            });

        let l2_ws_rpc_url =
            resolve_l2_ws_rpc_url(&l2_rpc_url, std::env::var("L2_WS_RPC_URL").ok())?;

        let l2_auth_rpc_url =
            get_env_with_deprecation("L2_AUTH_RPC_URL", "TAIKO_GETH_AUTH_RPC_URL").unwrap_or_else(
                || {
                    warn!("No L2 auth RPC URL found in L2_AUTH_RPC_URL env var, using default");
                    "http://127.0.0.1:1235".to_string()
                },
            );

        let l2_driver_url = get_env_with_deprecation("L2_DRIVER_URL", "TAIKO_DRIVER_URL")
            .unwrap_or_else(|| {
                warn!("No L2 driver URL found in L2_DRIVER_URL env var, using default");
                "http://127.0.0.1:1236".to_string()
            });

        let config = Self {
            preconfer_address,
            l2_rpc_url,
            l2_ws_rpc_url,
            l2_auth_rpc_url,
            l2_driver_url,
            catalyst_node_ecdsa_private_key,
            l1_rpc_urls: std::env::var("L1_RPC_URLS")
                .unwrap_or("wss://127.0.0.1".to_string())
                .split(",")
                .map(|s| s.to_string())
                .collect(),
            l1_beacon_url,
            l1_beacon_timeout,
            blob_indexer_url: std::env::var("BLOB_INDEXER_URL").ok(),
            web3signer_l1_url,
            web3signer_l2_url,
            web3signer_tls,
            l1_slot_duration_sec,
            l1_slots_per_epoch,
            preconf_heartbeat_ms,
            // contract_addresses,
            jwt_secret_file_path,
            rpc_l2_execution_layer_timeout,
            rpc_driver_preconf_timeout,
            rpc_driver_status_timeout,
            rpc_driver_retry_timeout,
            anchor_address,
            bridge_l2_address,
            max_bytes_size_of_batch,
            max_blocks_per_batch,
            max_time_shift_between_blocks_sec,
            max_anchor_height_offset_reduction,
            max_forced_inclusions_per_proposal,
            min_anchor_offset,
            min_priority_fee_per_gas_wei,
            tx_fees_increase_percentage,
            max_attempts_to_send_tx,
            max_attempts_to_wait_tx,
            delay_between_tx_attempts_sec,
            funds_monitor_interval_sec,
            threshold_eth,
            amount_to_bridge_from_l2_to_l1,
            disable_bridging,
            max_bytes_per_tx_list,
            throttling_factor,
            min_bytes_per_tx_list,
            extra_gas_percentage,
            preconf_min_txs,
            preconf_max_skipped_l2_slots,
            proposal_max_time_sec,
            bridge_relayer_fee,
            bridge_transaction_fee,
            fork_switch_transition_period_sec,
            shasta_timestamp_sec,
            permissionless_timestamp_sec,
            realtime_timestamp_sec,
            whitelist_monitor_interval_sec,
            watchdog_max_counter,
            internal_server_ip,
            internal_server_port,
        };

        info!(
            r#"
Configuration:{}
L2 RPC URL: {},
L2 WebSocket RPC URL: {},
L2 auth RPC URL: {},
L2 driver URL: {},
L1 RPC URL: {},
Consensus layer URL: {},
Consensus layer timeout: {}ms,
Blob Indexer URL: {},
Web3signer L1 URL: {},
Web3signer L2 URL: {},
Web3signer TLS files: {},
L1 slot duration: {}s
L1 slots per epoch: {}
L2 slot duration (heart beat): {}
jwt secret file path: {}
rpc L2 EL timeout: {}ms
rpc driver preconf timeout: {}ms
rpc driver status timeout: {}ms
rpc driver retry timeout: {}ms
anchor address: {}
bridge L2 address: {}
max bytes per tx list from L2 driver: {}
throttling factor: {}
min pending tx list size: {} bytes
max bytes size of batch: {}
max blocks per batch value: {}
max time shift between blocks: {}s
max anchor height offset reduction value: {}
max forced inclusions per proposal: {}
min anchor offset: {}
min priority fee per gas: {}wei
tx fees increase percentage: {}
max attempts to send tx: {}
max attempts to wait tx: {}
delay between tx attempts: {}s
funds_monitor_interval_sec: {}s
threshold_eth: {}
amount to bridge from l2 to l1: {}
disable bridging: {}
min number of transaction to create a L2 block: {}
max number of skipped L2 slots while creating a L2 block: {}
max time before submit: {}s
bridge relayer fee: {}wei
bridge transaction fee: {}wei
fork switch transition time: {}s
shasta timestamp: {}s
permissionless timestamp: {}s
realtime timestamp: {}s
whitelist monitor interval: {}s
watchdog max counter: {}
internal server IP: {}
internal server port: {}
"#,
            if let Some(preconfer_address) = &config.preconfer_address {
                format!("\npreconfer address: {preconfer_address}")
            } else {
                "".to_string()
            },
            config.l2_rpc_url,
            config.l2_ws_rpc_url,
            config.l2_auth_rpc_url,
            config.l2_driver_url,
            match config.l1_rpc_urls.split_first() {
                Some((first, rest)) => {
                    let mut urls = vec![format!("{} (main)", first)];
                    urls.extend(rest.iter().cloned());
                    urls.join(", ")
                }
                None => String::new(),
            },
            config.l1_beacon_url,
            config.l1_beacon_timeout.as_millis(),
            config.blob_indexer_url.as_deref().unwrap_or("not set"),
            config.web3signer_l1_url.as_deref().unwrap_or("not set"),
            config.web3signer_l2_url.as_deref().unwrap_or("not set"),
            config
                .web3signer_tls
                .as_ref()
                .map_or("not set".to_string(), |tls| format!(
                    "CA {}, cert {}, key {}",
                    tls.ca_file.display(),
                    tls.cert_file.display(),
                    tls.key_file.display()
                )),
            config.l1_slot_duration_sec,
            config.l1_slots_per_epoch,
            config.preconf_heartbeat_ms,
            config.jwt_secret_file_path,
            config.rpc_l2_execution_layer_timeout.as_millis(),
            config.rpc_driver_preconf_timeout.as_millis(),
            config.rpc_driver_status_timeout.as_millis(),
            config.rpc_driver_retry_timeout.as_millis(),
            config.anchor_address,
            config.bridge_l2_address,
            config.max_bytes_per_tx_list,
            config.throttling_factor,
            config.min_bytes_per_tx_list,
            config.max_bytes_size_of_batch,
            config.max_blocks_per_batch,
            config.max_time_shift_between_blocks_sec,
            config.max_anchor_height_offset_reduction,
            config.max_forced_inclusions_per_proposal,
            config.min_anchor_offset,
            config.min_priority_fee_per_gas_wei,
            config.tx_fees_increase_percentage,
            config.max_attempts_to_send_tx,
            config.max_attempts_to_wait_tx,
            config.delay_between_tx_attempts_sec,
            funds_monitor_interval_sec,
            threshold_eth,
            config.amount_to_bridge_from_l2_to_l1,
            config.disable_bridging,
            config.preconf_min_txs,
            config.preconf_max_skipped_l2_slots,
            config.proposal_max_time_sec,
            config.bridge_relayer_fee,
            config.bridge_transaction_fee,
            config.fork_switch_transition_period_sec,
            config.shasta_timestamp_sec,
            config.permissionless_timestamp_sec,
            config.realtime_timestamp_sec,
            config.whitelist_monitor_interval_sec,
            config.watchdog_max_counter,
            std::net::Ipv4Addr::from(config.internal_server_ip),
            config.internal_server_port,
        );

        Ok(config)
    }
}

#[cfg(test)]
mod tests {
    use super::{check_signer_settings, resolve_l2_ws_rpc_url, web3signer_tls};
    use crate::signer::web3signer::SignerTls;
    use alloy::primitives::Address;

    const KEY: Option<&str> = Some("0x01");
    const ADDRESS: Option<Address> = Some(Address::repeat_byte(1));
    const L1_URL: Option<&str> = Some("https://l1-signer.example");
    const L2_URL: Option<&str> = Some("https://l2-signer.example");

    fn tls() -> SignerTls {
        SignerTls {
            ca_file: "ca.pem".into(),
            cert_file: "client.pem".into(),
            key_file: "client.key".into(),
        }
    }

    #[test]
    fn signer_settings_accept_local_key_alone() {
        assert!(check_signer_settings(KEY, None, None, None, None).is_ok());
    }

    #[test]
    fn signer_settings_accept_complete_remote_signer_alone() {
        assert!(check_signer_settings(None, ADDRESS, L1_URL, L2_URL, Some(&tls())).is_ok());
    }

    #[test]
    fn signer_settings_accept_remote_signer_without_tls_files() {
        assert!(check_signer_settings(None, ADDRESS, L1_URL, L2_URL, None).is_ok());
    }

    #[test]
    fn signer_settings_reject_local_key_and_remote_signer() {
        let tls = tls();
        assert!(check_signer_settings(KEY, ADDRESS, L1_URL, L2_URL, Some(&tls)).is_err());
        assert!(check_signer_settings(KEY, None, L1_URL, None, None).is_err());
        assert!(check_signer_settings(KEY, None, None, None, Some(&tls)).is_err());
    }

    #[test]
    fn signer_settings_reject_no_signer() {
        assert!(check_signer_settings(None, None, None, None, None).is_err());
    }

    #[test]
    fn signer_settings_reject_partial_remote_signer() {
        let tls = tls();
        assert!(check_signer_settings(None, ADDRESS, L1_URL, None, None).is_err());
        assert!(check_signer_settings(None, ADDRESS, L1_URL, None, Some(&tls)).is_err());
        assert!(check_signer_settings(None, None, L1_URL, L2_URL, Some(&tls)).is_err());
    }

    #[test]
    fn web3signer_tls_takes_all_three_files_or_none() {
        let path = || Some("file.pem".to_string());
        assert!(web3signer_tls(path(), path(), path()).unwrap().is_some());
        assert!(web3signer_tls(None, None, None).unwrap().is_none());
        assert!(web3signer_tls(path(), path(), None).is_err());
        assert!(web3signer_tls(None, path(), None).is_err());
    }

    #[test]
    fn explicit_l2_ws_rpc_url_is_used_with_http_rpc() {
        let resolved = resolve_l2_ws_rpc_url(
            "http://127.0.0.1:8545",
            Some("ws://127.0.0.1:8546".to_string()),
        )
        .unwrap();

        assert_eq!(resolved, "ws://127.0.0.1:8546/");
    }

    #[test]
    fn explicit_l2_ws_rpc_url_trims_surrounding_whitespace() {
        let resolved = resolve_l2_ws_rpc_url(
            "http://127.0.0.1:8545",
            Some("  wss://l2.example  ".to_string()),
        )
        .unwrap();

        assert_eq!(resolved, "wss://l2.example/");
    }

    #[test]
    fn explicit_l2_ws_rpc_url_uses_canonical_serialization() {
        let resolved = resolve_l2_ws_rpc_url(
            "http://127.0.0.1:8545",
            Some("wss://l2.example/pa th".to_string()),
        )
        .unwrap();

        assert_eq!(resolved, "wss://l2.example/pa%20th");
    }

    #[test]
    fn legacy_websocket_l2_rpc_url_is_reused() {
        let resolved = resolve_l2_ws_rpc_url("wss://l2.example", None).unwrap();

        assert_eq!(resolved, "wss://l2.example/");
    }

    #[test]
    fn legacy_websocket_l2_rpc_url_trims_surrounding_whitespace() {
        let resolved = resolve_l2_ws_rpc_url("  wss://l2.example  ", None).unwrap();

        assert_eq!(resolved, "wss://l2.example/");
    }

    #[test]
    fn legacy_websocket_l2_rpc_url_uses_canonical_serialization() {
        let resolved = resolve_l2_ws_rpc_url("wss://l2.example/pa th", None).unwrap();

        assert_eq!(resolved, "wss://l2.example/pa%20th");
    }

    #[test]
    fn empty_l2_ws_rpc_url_reuses_legacy_websocket_l2_rpc_url() {
        let resolved = resolve_l2_ws_rpc_url("wss://l2.example", Some(String::new())).unwrap();

        assert_eq!(resolved, "wss://l2.example/");
    }

    #[test]
    fn whitespace_only_l2_ws_rpc_url_reuses_legacy_websocket_l2_rpc_url() {
        let resolved =
            resolve_l2_ws_rpc_url("wss://l2.example", Some("  \t  ".to_string())).unwrap();

        assert_eq!(resolved, "wss://l2.example/");
    }

    #[test]
    fn http_l2_rpc_url_requires_explicit_websocket_url() {
        let error = resolve_l2_ws_rpc_url("https://l2.example", None)
            .unwrap_err()
            .to_string();

        assert!(error.contains("L2_WS_RPC_URL must be set"));
    }

    #[test]
    fn malformed_l2_rpc_url_is_rejected_with_explicit_websocket_url() {
        let error = resolve_l2_ws_rpc_url("not a valid URL", Some("wss://l2.example".to_string()))
            .unwrap_err()
            .to_string();

        assert!(error.contains("L2_RPC_URL must be a valid URL"));
    }

    #[test]
    fn empty_l2_rpc_url_has_a_specific_error() {
        let error = resolve_l2_ws_rpc_url("", Some("wss://l2.example".to_string()))
            .unwrap_err()
            .to_string();

        assert_eq!(error, "L2_RPC_URL must not be empty");
    }

    #[test]
    fn l2_rpc_url_rejects_unsupported_scheme() {
        let error = resolve_l2_ws_rpc_url("ftp://l2.example", Some("wss://l2.example".to_string()))
            .unwrap_err()
            .to_string();

        assert!(error.contains("L2_RPC_URL must use the http, https, ws or wss scheme"));
    }

    #[test]
    fn explicit_l2_ws_rpc_url_rejects_non_websocket_scheme() {
        let error = resolve_l2_ws_rpc_url(
            "http://127.0.0.1:8545",
            Some("http://127.0.0.1:8546".to_string()),
        )
        .unwrap_err()
        .to_string();

        assert!(error.contains("L2_WS_RPC_URL must use the ws or wss scheme"));
    }

    #[test]
    fn explicit_l2_ws_rpc_url_rejects_unsupported_scheme_as_websocket_only() {
        let error = resolve_l2_ws_rpc_url(
            "http://127.0.0.1:8545",
            Some("ftp://l2.example".to_string()),
        )
        .unwrap_err()
        .to_string();

        assert_eq!(
            error,
            "L2_WS_RPC_URL must use the ws or wss scheme, got 'ftp'"
        );
    }

    #[test]
    fn explicit_l2_ws_rpc_url_rejects_malformed_url() {
        let error =
            resolve_l2_ws_rpc_url("http://127.0.0.1:8545", Some("not a valid URL".to_string()))
                .unwrap_err()
                .to_string();

        assert!(error.contains("L2_WS_RPC_URL must be a valid URL"));
    }
}
