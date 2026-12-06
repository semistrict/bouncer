//! The app policy (plaintext version 1) and its sealing to Bouncer's ML-KEM-768 key
//! (`docs/app-protocol.md`, "Policy encryption" and "Policy plaintext").

use crate::encoding::{b64url, b64url_decode, random_bytes};
use crate::error::BouncerError;
use aes_gcm::aead::{Aead as _, KeyInit as _, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use fips203::ml_kem_768;
use fips203::traits::{Encaps as _, SerDes as _};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::BTreeMap;
use std::fmt;

/// `alg` of a sealed policy.
pub const POLICY_SEAL_ALG: &str = "ML-KEM-768+A256GCM";
/// JWKS `alg` of Bouncer's policy encryption key.
pub const ML_KEM_768: &str = "ML-KEM-768";

const POLICY_VERSION: u8 = 1;
const HKDF_INFO_PREFIX: &str = "bouncer-policy-v1:";
const MAX_NAME_CHARS: usize = 80;
const MAX_ADMINS: usize = 50;
const MAX_ALLOWED_DOMAINS: usize = 50;

/// Where a waitlisted user lands.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WaitlistMode {
    /// Bouncer shows its waitlist page.
    #[default]
    Bouncer,
    /// The user returns to the app with `waitlisted: true`.
    App,
}

impl WaitlistMode {
    fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// The format of access tokens Bouncer mints for an app's RFC 8707 resources and its agents.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AccessTokenFormat {
    /// `bat_...` strings that [`crate::BouncerClient::verify_access_token`] introspects.
    #[default]
    Opaque,
    /// ML-DSA-65 `at+jwt` tokens, verified offline.
    Jwt,
}

impl AccessTokenFormat {
    fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// The policy an app tells Bouncer, serialized (with `"v": 1`) as the plaintext that
/// [`seal_policy`] encrypts. Default values are omitted from the JSON.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppPolicy {
    /// Display name on Bouncer's sign-in screens (at most 80 characters).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub waitlist: bool,
    #[serde(default, skip_serializing_if = "WaitlistMode::is_default")]
    pub waitlist_mode: WaitlistMode,
    /// Emails that get role `admin` (at most 50).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub admins: Vec<String>,
    /// Email domains that skip the waitlist (at most 50).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_domains: Vec<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub orgs: bool,
    /// Role of new members; `None` means `"member"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_role: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub multiple_roles: bool,
    /// Role slug → permissions.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub roles: BTreeMap<String, Vec<String>>,
    /// Ask the user to share a first and last name.
    #[serde(default, skip_serializing_if = "is_false")]
    pub request_name: bool,
    /// Ask the user to pick a per-app username (`preferred_username`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub request_username: bool,
    /// Minimum age in years (1–120); Bouncer asks for date of birth privately.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_age: Option<u8>,
    /// Allow public native clients (loopback redirects, device flow) for this origin.
    #[serde(default, skip_serializing_if = "is_false")]
    pub native_clients: bool,
    /// Format of access tokens minted for this origin's resources and agents.
    #[serde(default, skip_serializing_if = "AccessTokenFormat::is_default")]
    pub access_token_format: AccessTokenFormat,
}

fn is_false(b: &bool) -> bool {
    !*b
}

impl AppPolicy {
    /// Checks the limits Bouncer enforces, so a bad policy fails at startup rather than at sign-in.
    pub fn validate(&self) -> Result<(), BouncerError> {
        if let Some(name) = &self.name
            && name.trim().chars().count() > MAX_NAME_CHARS
        {
            return Err(BouncerError::invalid_config(format!(
                "name must be at most {MAX_NAME_CHARS} characters"
            )));
        }
        if self.admins.len() > MAX_ADMINS {
            return Err(BouncerError::invalid_config(format!(
                "at most {MAX_ADMINS} admins may be configured"
            )));
        }
        if self.allowed_domains.len() > MAX_ALLOWED_DOMAINS {
            return Err(BouncerError::invalid_config(format!(
                "at most {MAX_ALLOWED_DOMAINS} allowed_domains may be configured"
            )));
        }
        if let Some(age) = self.min_age
            && !(1..=120).contains(&age)
        {
            return Err(BouncerError::invalid_config(
                "min_age must be between 1 and 120",
            ));
        }
        Ok(())
    }

    /// The version 1 plaintext JSON: `{"v":1, …non-default fields}`.
    pub fn to_plaintext(&self) -> Result<String, BouncerError> {
        #[derive(Serialize)]
        struct Versioned<'a> {
            v: u8,
            #[serde(flatten)]
            policy: &'a AppPolicy,
        }
        Ok(serde_json::to_string(&Versioned {
            v: POLICY_VERSION,
            policy: self,
        })?)
    }
}

/// Bouncer's ML-KEM-768 encapsulation key (the JWKS key with `use: "enc"`).
#[derive(Clone)]
pub struct PolicyEncryptionKey {
    kid: String,
    key: ml_kem_768::EncapsKey,
}

impl PolicyEncryptionKey {
    /// `public_key` is the raw 1184-byte encapsulation key.
    pub fn new(kid: impl Into<String>, public_key: &[u8]) -> Result<Self, BouncerError> {
        let bytes: [u8; ml_kem_768::EK_LEN] = public_key.try_into().map_err(|_| {
            BouncerError::api("invalid_jwks", "ML-KEM-768 public key must be 1184 bytes")
        })?;
        let key = ml_kem_768::EncapsKey::try_from_bytes(bytes).map_err(|e| {
            BouncerError::api("invalid_jwks", format!("ML-KEM-768 public key: {e}"))
        })?;
        Ok(Self {
            kid: kid.into(),
            key,
        })
    }

    /// From the base64url `pub` of a JWKS entry.
    pub fn from_base64url(kid: impl Into<String>, public_key: &str) -> Result<Self, BouncerError> {
        let bytes = b64url_decode(public_key)
            .map_err(|_| BouncerError::api("invalid_jwks", "ML-KEM-768 pub is not base64url"))?;
        Self::new(kid, &bytes)
    }

    pub fn kid(&self) -> &str {
        &self.kid
    }
}

impl fmt::Debug for PolicyEncryptionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PolicyEncryptionKey")
            .field("kid", &self.kid)
            .finish_non_exhaustive()
    }
}

/// The `policy` member of `bouncer.json`: a policy sealed to Bouncer for one origin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedPolicy {
    pub alg: String,
    /// Kid of the Bouncer encryption key it is sealed to.
    pub kid: String,
    /// Base64url ML-KEM-768 ciphertext (1088 bytes).
    pub ek: String,
    /// Base64url AES-GCM IV (12 bytes).
    pub iv: String,
    /// Base64url AES-256-GCM ciphertext with its 16-byte tag.
    pub ct: String,
}

/// The AES-256 key for `origin` from an ML-KEM shared secret:
/// `HKDF-SHA256(ikm = ss, salt = "", info = "bouncer-policy-v1:" || origin, L = 32)`.
fn policy_key(shared_secret: &[u8], origin: &str) -> [u8; 32] {
    let mut key = [0u8; 32];
    Hkdf::<Sha256>::new(Some(&[]), shared_secret)
        .expand(format!("{HKDF_INFO_PREFIX}{origin}").as_bytes(), &mut key)
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    key
}

/// Seals `policy` for `origin` to Bouncer's encryption key. Each call uses a fresh ML-KEM
/// encapsulation and IV; the result only decrypts for `origin`.
pub fn seal_policy(
    origin: &str,
    policy: &AppPolicy,
    key: &PolicyEncryptionKey,
) -> Result<SealedPolicy, BouncerError> {
    let plaintext = policy.to_plaintext()?;
    let (shared_secret, ciphertext) = key
        .key
        .try_encaps()
        .map_err(|e| BouncerError::api("seal_failed", format!("ML-KEM-768 encaps failed: {e}")))?;
    let aes_key = policy_key(&shared_secret.into_bytes(), origin);
    let iv = random_bytes::<12>();
    let ct = Aes256Gcm::new(&aes_key.into())
        .encrypt(
            &Nonce::from(iv),
            Payload {
                msg: plaintext.as_bytes(),
                aad: origin.as_bytes(),
            },
        )
        .map_err(|_| BouncerError::api("seal_failed", "AES-256-GCM encryption failed"))?;
    Ok(SealedPolicy {
        alg: POLICY_SEAL_ALG.to_string(),
        kid: key.kid.clone(),
        ek: b64url(ciphertext.into_bytes()),
        iv: b64url(iv),
        ct: b64url(ct),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plaintext_has_version_first_and_omits_defaults() {
        assert_eq!(AppPolicy::default().to_plaintext().unwrap(), r#"{"v":1}"#);
        let policy = AppPolicy {
            name: Some("Docs".into()),
            waitlist_mode: WaitlistMode::App,
            default_role: Some("viewer".into()),
            request_name: true,
            request_username: true,
            min_age: Some(18),
            ..Default::default()
        };
        assert_eq!(
            policy.to_plaintext().unwrap(),
            r#"{"v":1,"name":"Docs","waitlist_mode":"app","default_role":"viewer","request_name":true,"request_username":true,"min_age":18}"#
        );
    }

    #[test]
    fn validate_enforces_bouncer_limits() {
        let cases = [
            (
                AppPolicy {
                    name: Some("x".repeat(81)),
                    ..Default::default()
                },
                "name must be at most 80 characters",
            ),
            (
                AppPolicy {
                    admins: vec!["a@example.com".into(); 51],
                    ..Default::default()
                },
                "at most 50 admins may be configured",
            ),
            (
                AppPolicy {
                    allowed_domains: vec!["example.com".into(); 51],
                    ..Default::default()
                },
                "at most 50 allowed_domains may be configured",
            ),
            (
                AppPolicy {
                    min_age: Some(0),
                    ..Default::default()
                },
                "min_age must be between 1 and 120",
            ),
            (
                AppPolicy {
                    min_age: Some(121),
                    ..Default::default()
                },
                "min_age must be between 1 and 120",
            ),
        ];
        for (policy, message) in cases {
            match policy.validate().unwrap_err() {
                BouncerError::Api {
                    code, description, ..
                } => {
                    assert_eq!(code, "invalid_config");
                    assert_eq!(description, message);
                }
                other => panic!("unexpected error {other:?}"),
            }
        }
        AppPolicy {
            name: Some("é".repeat(80)),
            min_age: Some(120),
            ..Default::default()
        }
        .validate()
        .unwrap();
    }

    #[test]
    fn rejects_wrong_length_encryption_key() {
        let err = PolicyEncryptionKey::new("kem_x", &[0u8; 100]).unwrap_err();
        assert_eq!(err.code(), Some("invalid_jwks"));
    }
}
