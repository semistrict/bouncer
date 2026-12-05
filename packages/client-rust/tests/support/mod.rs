//! Test support: a recording mock Bouncer, test keys, and a spec-faithful policy opener.
#![allow(dead_code)] // Each test binary uses a different subset.

use aes_gcm::aead::{Aead as _, KeyInit as _, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bouncer_client::SealedPolicy;
use fips203::ml_kem_768;
use fips203::traits::{Decaps as _, KeyGen as _, SerDes as _};
use fips204::ml_dsa_65;
use fips204::traits::{SerDes as _, Signer as _, Verifier as _};
use hkdf::Hkdf;
use serde::Deserialize;
use sha2::Sha256;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};

pub const ORIGIN: &str = "https://app.example.com";
pub const APP_SEED: &str = "bqs_AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA";
pub const APP_KID: &str = "pq_app";

pub fn b64(bytes: impl AsRef<[u8]>) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn unb64(value: &str) -> Vec<u8> {
    URL_SAFE_NO_PAD.decode(value).expect("base64url")
}

pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

// ---------------------------------------------------------------------------
// Shared fixture: docs/testdata/policy-seal-v1.json
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct SealFixture {
    pub bouncer_kem_seed: String,
    pub bouncer_kem_kid: String,
    pub bouncer_kem_public_key: String,
    pub origin: String,
    pub policy: serde_json::Value,
    pub plaintext: String,
    pub envelope: SealedPolicy,
}

pub fn seal_fixture() -> SealFixture {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/testdata/policy-seal-v1.json"
    );
    serde_json::from_str(&std::fs::read_to_string(path).expect("read fixture")).expect("fixture")
}

/// ML-KEM-768 key pair from a 64-byte `d || z` seed (FIPS 203 `ML-KEM.KeyGen_internal`).
pub fn kem_key_pair(seed: &[u8]) -> (ml_kem_768::EncapsKey, ml_kem_768::DecapsKey) {
    assert_eq!(seed.len(), 64, "ML-KEM-768 seed is d || z");
    ml_kem_768::KG::keygen_from_seed(
        seed[..32].try_into().unwrap(),
        seed[32..].try_into().unwrap(),
    )
}

/// Opens a sealed policy exactly as docs/app-protocol.md specifies Bouncer does:
/// `ss = Decaps(ek)`, `key = HKDF-SHA256(ss, salt = "", info = "bouncer-policy-v1:" || O, 32)`,
/// `AES-256-GCM.Open(key, iv, ct, aad = O)`.
pub fn open_policy(
    sealed: &SealedPolicy,
    origin: &str,
    dk: &ml_kem_768::DecapsKey,
) -> Result<String, String> {
    if sealed.alg != "ML-KEM-768+A256GCM" {
        return Err(format!("unexpected alg {}", sealed.alg));
    }
    let ek: [u8; ml_kem_768::CT_LEN] = unb64(&sealed.ek)
        .try_into()
        .map_err(|_| "ek must be 1088 bytes".to_string())?;
    let iv: [u8; 12] = unb64(&sealed.iv)
        .try_into()
        .map_err(|_| "iv must be 12 bytes".to_string())?;
    let ct = unb64(&sealed.ct);
    let ss = dk
        .try_decaps(&ml_kem_768::CipherText::try_from_bytes(ek)?)?
        .into_bytes();
    let mut key = [0u8; 32];
    Hkdf::<Sha256>::new(Some(b""), &ss)
        .expand(format!("bouncer-policy-v1:{origin}").as_bytes(), &mut key)
        .unwrap();
    let plaintext = Aes256Gcm::new(&key.into())
        .decrypt(
            &Nonce::from(iv),
            Payload {
                msg: &ct,
                aad: origin.as_bytes(),
            },
        )
        .map_err(|_| "does not decrypt for this origin".to_string())?;
    String::from_utf8(plaintext).map_err(|e| e.to_string())
}

// ---------------------------------------------------------------------------
// Test Bouncer keys
// ---------------------------------------------------------------------------

pub struct BouncerKeys {
    sig_sk: ml_dsa_65::PrivateKey,
    sig_pub: String,
    pub kem_pub: String,
    pub kem_dk: ml_kem_768::DecapsKey,
}

impl BouncerKeys {
    pub fn new() -> Self {
        let (pk, sig_sk) = ml_dsa_65::try_keygen().unwrap();
        let fixture = seal_fixture();
        let (ek, kem_dk) = kem_key_pair(&unb64(&fixture.bouncer_kem_seed));
        Self {
            sig_sk,
            sig_pub: b64(pk.into_bytes()),
            kem_pub: b64(ek.into_bytes()),
            kem_dk,
        }
    }

    /// JWKS with the signing key and the encryption key under `enc_kid`.
    pub fn jwks(&self, enc_kid: &str) -> serde_json::Value {
        serde_json::json!({ "keys": [
            { "kty": "AKP", "alg": "ML-DSA-65", "use": "sig", "kid": "sig_1", "pub": self.sig_pub },
            { "kty": "AKP", "alg": "ML-KEM-768", "use": "enc", "kid": enc_kid, "pub": self.kem_pub },
        ]})
    }

    pub fn id_token(&self, issuer: &str, sub: &str) -> String {
        let header = serde_json::json!({ "alg": "ML-DSA-65", "typ": "JWT", "kid": "sig_1" });
        let claims = serde_json::json!({
            "iss": issuer, "sub": sub, "aud": ORIGIN, "iat": now(), "exp": now() + 300,
        });
        let input = format!(
            "{}.{}",
            b64(serde_json::to_vec(&header).unwrap()),
            b64(serde_json::to_vec(&claims).unwrap())
        );
        let sig = self.sig_sk.try_sign(input.as_bytes(), &[]).unwrap();
        format!("{input}.{}", b64(sig))
    }
}

/// Verifies a client assertion's ML-DSA-65 signature with `public_key` (base64url) and returns
/// its header and claims.
pub fn verify_assertion(jwt: &str, public_key: &str) -> (serde_json::Value, serde_json::Value) {
    let parts: Vec<&str> = jwt.split('.').collect();
    assert_eq!(parts.len(), 3, "compact JWS");
    let pk: [u8; ml_dsa_65::PK_LEN] = unb64(public_key).try_into().unwrap();
    let pk = ml_dsa_65::PublicKey::try_from_bytes(pk).unwrap();
    let sig: [u8; ml_dsa_65::SIG_LEN] = unb64(parts[2]).try_into().unwrap();
    assert!(
        pk.verify(format!("{}.{}", parts[0], parts[1]).as_bytes(), &sig, &[]),
        "assertion signature"
    );
    (
        serde_json::from_slice(&unb64(parts[0])).unwrap(),
        serde_json::from_slice(&unb64(parts[1])).unwrap(),
    )
}

// ---------------------------------------------------------------------------
// Recording mock HTTP server
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct Request {
    pub method: String,
    pub path: String,
    /// Lowercased header names.
    pub headers: BTreeMap<String, String>,
    pub body: String,
}

impl Request {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(&name.to_ascii_lowercase())
            .map(String::as_str)
    }

    pub fn form(&self) -> BTreeMap<String, String> {
        url::form_urlencoded::parse(self.body.as_bytes())
            .into_owned()
            .collect()
    }
}

pub struct Response {
    pub status: u16,
    pub body: String,
}

impl Response {
    pub fn json(status: u16, body: serde_json::Value) -> Self {
        Self {
            status,
            body: body.to_string(),
        }
    }
}

type Handler = dyn Fn(&Request) -> Response + Send + Sync;

pub struct MockServer {
    pub url: String,
    requests: Arc<Mutex<Vec<Request>>>,
    task: tokio::task::JoinHandle<()>,
}

impl MockServer {
    pub async fn start(handler: impl Fn(&Request) -> Response + Send + Sync + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let requests = Arc::new(Mutex::new(Vec::new()));
        let handler: Arc<Handler> = Arc::new(handler);
        let recorded = requests.clone();
        let task = tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let handler = handler.clone();
                let recorded = recorded.clone();
                tokio::spawn(async move { serve(stream, handler, recorded).await });
            }
        });
        Self {
            url,
            requests,
            task,
        }
    }

    pub fn requests(&self) -> Vec<Request> {
        self.requests.lock().unwrap().clone()
    }

    pub fn requests_to(&self, path: &str) -> Vec<Request> {
        self.requests()
            .into_iter()
            .filter(|r| r.path == path)
            .collect()
    }
}

impl Drop for MockServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn serve(mut stream: TcpStream, handler: Arc<Handler>, recorded: Arc<Mutex<Vec<Request>>>) {
    let mut buf = Vec::new();
    let header_end = loop {
        let mut chunk = [0u8; 4096];
        let n = stream.read(&mut chunk).await.unwrap();
        assert!(n > 0, "connection closed before request headers ended");
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let head = String::from_utf8(buf[..header_end].to_vec()).unwrap();
    let mut lines = head.split("\r\n");
    let mut request_line = lines.next().unwrap().split(' ');
    let method = request_line.next().unwrap().to_string();
    let path = request_line.next().unwrap().to_string();
    let headers: BTreeMap<String, String> = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    let content_length: usize = headers
        .get("content-length")
        .map_or(0, |v| v.parse().unwrap());
    while buf.len() < header_end + content_length {
        let mut chunk = [0u8; 4096];
        let n = stream.read(&mut chunk).await.unwrap();
        assert!(n > 0, "connection closed before request body ended");
        buf.extend_from_slice(&chunk[..n]);
    }
    let request = Request {
        method,
        path,
        headers,
        body: String::from_utf8(buf[header_end..header_end + content_length].to_vec()).unwrap(),
    };
    recorded.lock().unwrap().push(request.clone());
    let response = handler(&request);
    let raw = format!(
        "HTTP/1.1 {} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        response.status,
        response.body.len(),
        response.body
    );
    stream.write_all(raw.as_bytes()).await.unwrap();
}
