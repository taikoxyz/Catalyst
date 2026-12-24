//! In-process remote signer for tests. It imitates op-signer, which serves JSON-RPC over mutual
//! TLS, answers HTTP 401 when the client presents no certificate, has `health_status` and has no
//! `eth_accounts`, or Consensys Web3Signer over plain HTTP, whose `eth_accounts` lists the address
//! of [`TEST_KEY`].

use super::web3signer::SignerTls;
use alloy::{
    consensus::{SignableTransaction, TxEnvelope},
    eips::Encodable2718,
    primitives::{Address, Bytes, Signature},
    rpc::types::TransactionRequest,
    signers::{SignerSync, local::PrivateKeySigner},
};
use k256::ecdsa::{RecoveryId, signature::hazmat::RandomizedPrehashSigner};
use k256::elliptic_curve::rand_core::OsRng;
use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair};
use rustls::{
    RootCertStore, ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    server::WebPkiClientVerifier,
};
use serde_json::{Value, json};
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;

pub const TEST_KEY: &str = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
const OTHER_KEY: &str = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d";

pub fn test_address() -> Address {
    PrivateKeySigner::from_str(TEST_KEY).unwrap().address()
}

/// A test certificate authority.
pub struct Pki {
    cert: rcgen::Certificate,
    key: KeyPair,
}

/// A certificate issued by a [`Pki`], and its key.
pub struct Issued {
    pub cert: rcgen::Certificate,
    key: KeyPair,
}

impl Pki {
    pub fn new() -> Self {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let cert = params.self_signed(&key).unwrap();
        Self { cert, key }
    }

    /// Issues a certificate whose first subject alternative name is `name`.
    pub fn issue(&self, name: &str) -> Issued {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec![name.to_string()]).unwrap();
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        let cert = params.signed_by(&key, &self.cert, &self.key).unwrap();
        Issued { cert, key }
    }
}

/// The [`SignerTls`] files of one test, deleted on drop.
pub struct TlsDir {
    dir: PathBuf,
}

impl TlsDir {
    pub fn new(ca: &Pki, client: &Issued) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "catalyst-signer-tls-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("ca.pem"), ca.cert.pem()).unwrap();
        let tls = Self { dir };
        tls.replace_client(client);
        tls
    }

    pub fn files(&self) -> SignerTls {
        SignerTls {
            ca_file: self.dir.join("ca.pem"),
            cert_file: self.dir.join("client.pem"),
            key_file: self.dir.join("client.key"),
        }
    }

    /// Overwrites the client certificate and key files in place.
    pub fn replace_client(&self, client: &Issued) {
        let files = self.files();
        std::fs::write(files.cert_file, client.cert.pem()).unwrap();
        std::fs::write(files.key_file, client.key.serialize_pem()).unwrap();
    }
}

impl Drop for TlsDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[derive(Clone, Copy)]
pub enum Behavior {
    /// Signs the requested transaction with [`TEST_KEY`].
    Honest,
    /// Signs the requested transaction with another key.
    OtherKey,
    /// Signs the requested transaction with its nonce increased by one.
    ChangedNonce,
    /// Answers `health_status` and never answers `eth_signTransaction`.
    NeverAnswersSigning,
    /// Answers the first `eth_signTransaction` with a JSON-RPC error with this code, and the
    /// next ones like [`Behavior::Honest`].
    FailsOnce(i64),
    /// Answers the first `eth_signTransaction` like [`Behavior::Honest`], and the next ones with
    /// op-signer's policy refusal.
    RefusesAfterFirst,
    /// Signs like [`Behavior::Honest`] with a random ECDSA nonce, as a KMS key does, so every
    /// request gets a different valid signature.
    Randomized,
}

/// A request the fake signer received.
#[derive(Clone)]
pub struct Seen {
    /// Index of the connection, in accept order.
    pub connection: usize,
    pub client_cert: Option<CertificateDer<'static>>,
    pub body: Value,
}

pub struct FakeSigner {
    pub url: String,
    seen: Arc<Mutex<Vec<Seen>>>,
    server: JoinHandle<()>,
}

impl FakeSigner {
    /// A fake op-signer. Serves with a certificate for 127.0.0.1 issued by `pki`, and accepts
    /// client certificates issued by `pki`.
    pub async fn start(pki: &Pki, behavior: Behavior) -> Self {
        let server_cert = pki.issue("127.0.0.1");
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut roots = RootCertStore::empty();
        roots.add(pki.cert.der().clone()).unwrap();
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                .allow_unauthenticated()
                .build()
                .unwrap();
        let config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(
                vec![server_cert.cert.der().clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(server_cert.key.serialize_der())),
            )
            .unwrap();
        Self::serve(Some(TlsAcceptor::from(Arc::new(config))), behavior).await
    }

    /// A fake Web3Signer over plain HTTP.
    pub async fn start_web3signer(behavior: Behavior) -> Self {
        Self::serve(None, behavior).await
    }

    async fn serve(tls: Option<TlsAcceptor>, behavior: Behavior) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let scheme = if tls.is_some() { "https" } else { "http" };
        let url = format!("{scheme}://{}", listener.local_addr().unwrap());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let server = tokio::spawn(serve(listener, tls, behavior, seen.clone()));
        Self { url, seen, server }
    }

    pub fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }

    pub fn sign_requests(&self) -> usize {
        self.seen()
            .iter()
            .filter(|seen| seen.body["method"] == "eth_signTransaction")
            .count()
    }
}

impl Drop for FakeSigner {
    fn drop(&mut self) {
        self.server.abort();
    }
}

async fn serve(
    listener: TcpListener,
    tls: Option<TlsAcceptor>,
    behavior: Behavior,
    seen: Arc<Mutex<Vec<Seen>>>,
) {
    let sign_requests = Arc::new(AtomicUsize::new(0));
    for connection in 0.. {
        let (tcp, _) = listener.accept().await.unwrap();
        let tls = tls.clone();
        let requests = Requests {
            connection,
            behavior,
            seen: seen.clone(),
            sign_requests: sign_requests.clone(),
        };
        tokio::spawn(async move {
            let Some(acceptor) = tls else {
                return requests.answer(BufReader::new(tcp), Peer::Http).await;
            };
            let Ok(tls) = acceptor.accept(tcp).await else {
                return;
            };
            let client_cert = tls
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|certs| certs.first())
                .cloned();
            requests
                .answer(BufReader::new(tls), Peer::Tls(client_cert))
                .await;
        });
    }
}

/// How a client reached the fake.
enum Peer {
    /// Plain HTTP, as Web3Signer serves it.
    Http,
    /// Mutual TLS, as op-signer serves it, with the client certificate if one was presented.
    Tls(Option<CertificateDer<'static>>),
}

/// Answers the requests on one connection.
struct Requests {
    connection: usize,
    behavior: Behavior,
    seen: Arc<Mutex<Vec<Seen>>>,
    /// `eth_signTransaction` requests received on all connections.
    sign_requests: Arc<AtomicUsize>,
}

impl Requests {
    async fn answer(&self, mut stream: impl AsyncBufRead + AsyncWrite + Unpin, peer: Peer) {
        let client_cert = match &peer {
            Peer::Http => None,
            Peer::Tls(cert) => cert.clone(),
        };
        while let Some(body) = read_request(&mut stream).await {
            let body: Value = serde_json::from_slice(&body).unwrap();
            self.seen.lock().unwrap().push(Seen {
                connection: self.connection,
                client_cert: client_cert.clone(),
                body: body.clone(),
            });
            let (status, response) = if let Peer::Tls(None) = peer {
                (
                    "401 Unauthorized",
                    json!("client certificate was not provided"),
                )
            } else {
                let response = match self.result(&peer, &body).await {
                    Ok(result) => json!({"jsonrpc": "2.0", "id": body["id"], "result": result}),
                    Err(error) => json!({"jsonrpc": "2.0", "id": body["id"], "error": error}),
                };
                ("200 OK", response)
            };
            if write_response(&mut stream, status, &response)
                .await
                .is_err()
            {
                return;
            }
        }
    }

    /// The JSON-RPC result or error for an authenticated request.
    async fn result(&self, peer: &Peer, body: &Value) -> Result<Value, Value> {
        match (peer, body["method"].as_str()) {
            (Peer::Tls(_), Some("health_status")) => Ok(json!("")),
            (Peer::Http, Some("eth_accounts")) => Ok(json!([test_address()])),
            (_, Some("eth_signTransaction")) => {
                let first = self.sign_requests.fetch_add(1, Ordering::SeqCst) == 0;
                match self.behavior {
                    Behavior::NeverAnswersSigning => std::future::pending().await,
                    Behavior::FailsOnce(code) if first => Err(json!({
                        "code": code,
                        "message": "refused by the fake signer",
                    })),
                    Behavior::RefusesAfterFirst if !first => Err(json!({
                        "code": -32011,
                        "message": "to address not authorized",
                    })),
                    behavior => Ok(sign(&body["params"][0], behavior)),
                }
            }
            (_, method) => Err(json!({
                "code": -32601,
                "message": format!("method {method:?} not found"),
            })),
        }
    }
}

/// Rebuilds the transaction from the request's `TransactionArgs` and signs it, the way op-signer
/// does.
fn sign(args: &Value, behavior: Behavior) -> Value {
    let mut args: TransactionRequest = serde_json::from_value(args.clone()).unwrap();
    if let Behavior::ChangedNonce = behavior {
        args.nonce = args.nonce.map(|nonce| nonce + 1);
    }
    let key = match behavior {
        Behavior::OtherKey => OTHER_KEY,
        _ => TEST_KEY,
    };
    let key = PrivateKeySigner::from_str(key).unwrap();
    let tx = args.build_consensus_tx().unwrap();
    let hash = tx.signature_hash();
    let signature = match behavior {
        Behavior::Randomized => {
            let key = key.credential();
            let signature: k256::ecdsa::Signature = key
                .sign_prehash_with_rng(&mut OsRng, hash.as_slice())
                .unwrap();
            let signature = signature.normalize_s().unwrap_or(signature);
            let recovery_id = RecoveryId::trial_recovery_from_prehash(
                key.verifying_key(),
                hash.as_slice(),
                &signature,
            )
            .unwrap();
            Signature::from((signature, recovery_id))
        }
        _ => key.sign_hash_sync(&hash).unwrap(),
    };
    json!(Bytes::from(
        TxEnvelope::from(tx.into_signed(signature)).encoded_2718()
    ))
}

/// Reads one HTTP/1.1 request and returns its body, or `None` when the client closed the
/// connection.
async fn read_request(stream: &mut (impl AsyncBufRead + Unpin)) -> Option<Vec<u8>> {
    let mut content_length = 0;
    loop {
        let mut line = String::new();
        if stream.read_line(&mut line).await.ok()? == 0 {
            return None;
        }
        let line = line.trim_end();
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':')
            && name.eq_ignore_ascii_case("content-length")
        {
            content_length = value.trim().parse().unwrap();
        }
    }
    let mut body = vec![0; content_length];
    stream.read_exact(&mut body).await.ok()?;
    Some(body)
}

async fn write_response(
    stream: &mut (impl AsyncWrite + Unpin),
    status: &str,
    body: &Value,
) -> std::io::Result<()> {
    let body = serde_json::to_vec(body).unwrap();
    let head = format!(
        "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(&body).await?;
    stream.flush().await
}
