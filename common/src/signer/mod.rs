#[cfg(test)]
mod tls_fake;
pub mod web3signer;

use alloy::network::{EthereumWallet, TxSigner};
use alloy::primitives::Address;
use alloy::signers::local::PrivateKeySigner;
use anyhow::Error;
use std::str::FromStr;
use std::sync::Arc;
use tokio::time::Duration;
use web3signer::{SignerTls, Web3Signer};

#[derive(Debug)]
pub enum Signer {
    Web3signer(Arc<Web3Signer>),
    PrivateKey(String, Address),
}

const SIGNER_TIMEOUT: Duration = Duration::from_secs(10);

pub async fn create_signer(
    web3signer_url: Option<String>,
    web3signer_tls: Option<SignerTls>,
    catalyst_node_ecdsa_private_key: Option<String>,
    preconfer_address: Option<Address>,
) -> Result<Arc<Signer>, Error> {
    let signer = match (
        web3signer_url,
        web3signer_tls,
        catalyst_node_ecdsa_private_key,
        preconfer_address,
    ) {
        (Some(web3signer_url), Some(tls), None, Some(address)) => Signer::Web3signer(Arc::new(
            Web3Signer::new(&web3signer_url, tls, SIGNER_TIMEOUT, address).await?,
        )),
        (None, None, Some(private_key), None) => {
            let address = PrivateKeySigner::from_str(&private_key)?.address();
            Signer::PrivateKey(private_key, address)
        }
        _ => {
            return Err(anyhow::anyhow!(
                "Set either a private key, or a Web3Signer URL with its TLS files and the preconfer address"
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
