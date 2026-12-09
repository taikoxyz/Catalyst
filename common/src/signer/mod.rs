mod id_token;
pub mod web3signer;

use alloy::network::{EthereumWallet, TxSigner};
use alloy::primitives::Address;
use alloy::signers::local::PrivateKeySigner;
use anyhow::Error;
use std::str::FromStr;
use std::sync::Arc;
use tokio::time::Duration;
use web3signer::Web3Signer;

#[derive(Debug)]
pub enum Signer {
    Web3signer(Arc<Web3Signer>),
    PrivateKey(String, Address),
}

const SIGNER_TIMEOUT: Duration = Duration::from_secs(10);

pub fn create_signer(
    web3signer_url: Option<String>,
    web3signer_id_token_audience: Option<String>,
    catalyst_node_ecdsa_private_key: Option<String>,
    preconfer_address: Option<Address>,
) -> Result<Arc<Signer>, Error> {
    let signer = match (
        web3signer_url,
        catalyst_node_ecdsa_private_key,
        preconfer_address,
    ) {
        (Some(web3signer_url), None, Some(address)) => {
            Signer::Web3signer(Arc::new(Web3Signer::new(
                &web3signer_url,
                SIGNER_TIMEOUT,
                address,
                web3signer_id_token_audience,
            )?))
        }
        (None, Some(private_key), None) => {
            let address = PrivateKeySigner::from_str(&private_key)?.address();
            Signer::PrivateKey(private_key, address)
        }
        _ => {
            return Err(anyhow::anyhow!(
                "Set either a private key, or a Web3Signer URL together with the preconfer address"
            ));
        }
    };
    Ok(Arc::new(signer))
}

impl Signer {
    pub fn get_address(&self) -> Address {
        match self {
            Signer::Web3signer(web3signer) => web3signer.address(),
            Signer::PrivateKey(_, address) => *address,
        }
    }

    /// Wallet that signs transactions as [`Self::get_address`].
    pub fn wallet(&self) -> Result<EthereumWallet, Error> {
        Ok(match self {
            Signer::Web3signer(web3signer) => EthereumWallet::new(web3signer.clone()),
            Signer::PrivateKey(private_key, _) => PrivateKeySigner::from_str(private_key)?.into(),
        })
    }
}
