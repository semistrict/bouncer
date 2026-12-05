//! The app's ML-DSA-65 origin key and the RFC 7523 client assertion it signs
//! (`docs/app-protocol.md`, "Authenticating as the app").

use crate::encoding::{
    b64url, b64url_decode, random_b64url, random_bytes, sha256_b64url, unix_now,
};
use crate::error::BouncerError;
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen as _, SerDes as _, Signer as _};
use serde::{Deserialize, Serialize};
use std::fmt;

/// FIPS 204 signature algorithm of origin keys and Bouncer's tokens.
pub const ML_DSA_65: &str = "ML-DSA-65";
/// Prefix of an encoded 32-byte origin key seed.
pub const ORIGIN_SEED_PREFIX: &str = "bqs_";
/// `client_assertion_type` of an RFC 7523 JWT client assertion.
pub const CLIENT_ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
/// Lifetime of a client assertion (`exp = iat + 60`).
pub const CLIENT_ASSERTION_TTL_SECS: i64 = 60;

/// A web app's private origin key: its 32-byte FIPS 204 seed (`bqs_…`), a secret.
#[derive(Clone)]
pub struct OriginKeyConfig {
    /// `bqs_` + base64url of the 32-byte seed (the prefix is optional).
    pub seed: String,
    /// Key ID published in `bouncer.json`; defaults to `pq_` + the first 12 characters of the
    /// base64url SHA-256 of the public key.
    pub kid: Option<String>,
}

impl OriginKeyConfig {
    /// Generates a fresh random seed. Store [`OriginKeyConfig::seed`] as a secret.
    pub fn generate() -> Self {
        Self {
            seed: format!("{ORIGIN_SEED_PREFIX}{}", b64url(random_bytes::<32>())),
            kid: None,
        }
    }
}

impl fmt::Debug for OriginKeyConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OriginKeyConfig")
            .field("seed", &"<redacted>")
            .field("kid", &self.kid)
            .finish()
    }
}

/// One entry of `keys` in `/.well-known/bouncer.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WellKnownKey {
    pub kid: String,
    pub alg: String,
    #[serde(rename = "use")]
    pub key_use: String,
    /// Base64url of the 1952-byte ML-DSA-65 public key.
    pub public_key: String,
}

/// An origin key derived from its seed: the signing key and its publishable public half.
pub struct OriginKey {
    private_key: ml_dsa_65::PrivateKey,
    well_known_key: WellKnownKey,
}

impl OriginKey {
    pub fn derive(config: &OriginKeyConfig) -> Result<Self, BouncerError> {
        let (public_key, private_key) =
            ml_dsa_65::KG::keygen_from_seed(&decode_seed(&config.seed)?);
        let public_key = public_key.into_bytes();
        let kid = match config.kid.as_deref().map(str::trim) {
            Some(kid) if !kid.is_empty() => kid.to_string(),
            _ => format!("pq_{}", &sha256_b64url(public_key)[..12]),
        };
        Ok(Self {
            private_key,
            well_known_key: WellKnownKey {
                kid,
                alg: ML_DSA_65.to_string(),
                key_use: "sig".to_string(),
                public_key: b64url(public_key),
            },
        })
    }

    pub fn kid(&self) -> &str {
        &self.well_known_key.kid
    }

    /// The entry to publish in `bouncer.json`'s `keys`.
    pub fn well_known_key(&self) -> &WellKnownKey {
        &self.well_known_key
    }
}

impl fmt::Debug for OriginKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OriginKey")
            .field("kid", &self.kid())
            .finish_non_exhaustive()
    }
}

fn decode_seed(raw: &str) -> Result<[u8; 32], BouncerError> {
    let trimmed = raw.trim();
    let encoded = trimmed.strip_prefix(ORIGIN_SEED_PREFIX).unwrap_or(trimmed);
    let bytes = b64url_decode(encoded)
        .map_err(|_| BouncerError::invalid_config("origin key seed is not base64url"))?;
    bytes
        .try_into()
        .map_err(|_| BouncerError::invalid_config("origin key seed must be exactly 32 bytes"))
}

/// Signs the RFC 7523 client assertion proving the app is `origin`, for `POST <issuer>/oauth/token`:
/// header `{alg: "ML-DSA-65", typ: "JWT", kid}`, payload `{iss: origin, sub: origin,
/// aud: "<issuer>/oauth/token", iat, exp: iat + 60, jti}`.
pub fn sign_client_assertion(
    key: &OriginKey,
    origin: &str,
    issuer: &str,
) -> Result<String, BouncerError> {
    let iat = unix_now();
    let header = serde_json::json!({ "alg": ML_DSA_65, "typ": "JWT", "kid": key.kid() });
    let payload = serde_json::json!({
        "iss": origin,
        "sub": origin,
        "aud": format!("{}/oauth/token", issuer.trim_end_matches('/')),
        "iat": iat,
        "exp": iat + CLIENT_ASSERTION_TTL_SECS,
        "jti": random_b64url::<16>(),
    });
    let signing_input = format!(
        "{}.{}",
        b64url(serde_json::to_vec(&header)?),
        b64url(serde_json::to_vec(&payload)?)
    );
    let signature = key
        .private_key
        .try_sign(signing_input.as_bytes(), &[])
        .map_err(|e| BouncerError::api("sign_failed", format!("ML-DSA-65 signing failed: {e}")))?;
    Ok(format!("{signing_input}.{}", b64url(signature)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use fips204::traits::Verifier as _;

    const VECTOR_SEED: &str = "bqs_AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA";

    fn decode_json(segment: &str) -> serde_json::Value {
        serde_json::from_slice(&b64url_decode(segment).unwrap()).unwrap()
    }

    #[test]
    fn derives_cross_sdk_fips204_vector_and_default_kid() {
        let key = OriginKey::derive(&OriginKeyConfig {
            seed: VECTOR_SEED.into(),
            kid: None,
        })
        .unwrap();
        let public_key = b64url_decode(&key.well_known_key().public_key).unwrap();
        assert_eq!(public_key.len(), ml_dsa_65::PK_LEN);
        assert_eq!(
            sha256_b64url(&public_key),
            "6TNpf3o9ZxuMKURSRlIw1NQz0zev0luZ26iEF1VBqFU"
        );
        assert_eq!(key.kid(), "pq_6TNpf3o9ZxuM");
        assert_eq!(key.well_known_key().alg, "ML-DSA-65");
        assert_eq!(key.well_known_key().key_use, "sig");
    }

    #[test]
    fn rejects_malformed_seeds() {
        let short = OriginKey::derive(&OriginKeyConfig {
            seed: "bqs_AQID".into(),
            kid: None,
        })
        .unwrap_err();
        assert_eq!(short.code(), Some("invalid_config"));
        let garbage = OriginKey::derive(&OriginKeyConfig {
            seed: "bqs_***".into(),
            kid: None,
        })
        .unwrap_err();
        assert_eq!(garbage.code(), Some("invalid_config"));
    }

    #[test]
    fn generated_seed_round_trips() {
        let config = OriginKeyConfig::generate();
        assert!(config.seed.starts_with(ORIGIN_SEED_PREFIX));
        let a = OriginKey::derive(&config).unwrap();
        let b = OriginKey::derive(&config).unwrap();
        assert_eq!(a.well_known_key(), b.well_known_key());
        assert_eq!(
            format!("{config:?}"),
            r#"OriginKeyConfig { seed: "<redacted>", kid: None }"#
        );
    }

    #[test]
    fn client_assertion_has_rfc7523_claims_and_verifies() {
        let key = OriginKey::derive(&OriginKeyConfig {
            seed: VECTOR_SEED.into(),
            kid: Some("pq_test".into()),
        })
        .unwrap();
        let before = unix_now();
        let jwt = sign_client_assertion(&key, "https://app.example.com", "https://bouncer.test/")
            .unwrap();
        let after = unix_now();

        let parts: Vec<&str> = jwt.split('.').collect();
        assert_eq!(parts.len(), 3);
        assert_eq!(
            decode_json(parts[0]),
            serde_json::json!({ "alg": "ML-DSA-65", "typ": "JWT", "kid": "pq_test" })
        );
        let claims = decode_json(parts[1]);
        let iat = claims["iat"].as_i64().unwrap();
        assert!((before..=after).contains(&iat));
        let jti = claims["jti"].as_str().unwrap().to_string();
        assert_eq!(b64url_decode(&jti).unwrap().len(), 16);
        assert_eq!(
            claims,
            serde_json::json!({
                "iss": "https://app.example.com",
                "sub": "https://app.example.com",
                "aud": "https://bouncer.test/oauth/token",
                "iat": iat,
                "exp": iat + 60,
                "jti": jti,
            })
        );

        let public_key: [u8; ml_dsa_65::PK_LEN] = b64url_decode(&key.well_known_key().public_key)
            .unwrap()
            .try_into()
            .unwrap();
        let public_key = ml_dsa_65::PublicKey::try_from_bytes(public_key).unwrap();
        let signature: [u8; ml_dsa_65::SIG_LEN] =
            b64url_decode(parts[2]).unwrap().try_into().unwrap();
        let signing_input = format!("{}.{}", parts[0], parts[1]);
        assert!(public_key.verify(signing_input.as_bytes(), &signature, &[]));

        let again =
            sign_client_assertion(&key, "https://app.example.com", "https://bouncer.test").unwrap();
        let again_claims = decode_json(again.split('.').nth(1).unwrap());
        assert_ne!(again_claims["jti"], claims["jti"]);
        assert_eq!(again_claims["aud"], "https://bouncer.test/oauth/token");
    }
}
