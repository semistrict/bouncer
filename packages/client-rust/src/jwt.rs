//! Bouncer's JWKS and offline verification of the ML-DSA-65 tokens it issues.

use crate::encoding::{b64url_decode, unix_now};
use crate::error::BouncerError;
use crate::origin_key::ML_DSA_65;
use crate::policy::{ML_KEM_768, PolicyEncryptionKey};
use fips204::ml_dsa_65;
use fips204::traits::{SerDes as _, Verifier as _};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

const CLOCK_SKEW_SECS: i64 = 60;
pub(crate) const DEFAULT_ROLE: &str = "member";

pub(crate) fn default_role() -> String {
    DEFAULT_ROLE.to_string()
}

/// A JWKS entry. Bouncer publishes `AKP` keys: ML-DSA-65 (`use: "sig"`) to verify tokens and
/// ML-KEM-768 (`use: "enc"`) to seal app policies to.
#[derive(Debug, Clone, Default, Deserialize)]
pub(crate) struct Jwk {
    #[serde(default)]
    kty: String,
    #[serde(default)]
    alg: String,
    #[serde(default, rename = "use")]
    key_use: Option<String>,
    #[serde(default)]
    kid: Option<String>,
    #[serde(default, rename = "pub")]
    public_key: Option<String>,
}

impl Jwk {
    fn is(&self, alg: &str, key_use: &str) -> bool {
        self.kty == "AKP" && self.alg == alg && self.key_use.as_deref().is_none_or(|u| u == key_use)
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
pub(crate) struct Jwks {
    keys: Vec<Jwk>,
}

impl Jwks {
    /// The policy encryption key: the first ML-KEM-768 `enc` key.
    pub(crate) fn policy_encryption_key(&self) -> Result<PolicyEncryptionKey, BouncerError> {
        let jwk = self
            .keys
            .iter()
            .find(|k| k.key_use.as_deref() == Some("enc") && k.is(ML_KEM_768, "enc"))
            .ok_or_else(|| {
                BouncerError::api("invalid_jwks", "JWKS has no ML-KEM-768 encryption key")
            })?;
        let kid = jwk
            .kid
            .as_deref()
            .filter(|k| !k.is_empty())
            .ok_or_else(|| BouncerError::api("invalid_jwks", "ML-KEM-768 JWK has no kid"))?;
        let public_key = jwk
            .public_key
            .as_deref()
            .ok_or_else(|| BouncerError::api("invalid_jwks", "ML-KEM-768 JWK has no pub"))?;
        PolicyEncryptionKey::from_base64url(kid, public_key)
    }

    fn signing_key(&self, kid: Option<&str>) -> Result<ml_dsa_65::PublicKey, BouncerError> {
        let jwk = self
            .keys
            .iter()
            .filter(|k| k.is(ML_DSA_65, "sig"))
            .find(|k| kid.is_none() || k.kid.as_deref() == kid)
            .ok_or_else(|| BouncerError::api("unknown_kid", "Signing key not found in JWKS"))?;
        let bytes = jwk
            .public_key
            .as_deref()
            .and_then(|p| b64url_decode(p).ok())
            .ok_or_else(|| BouncerError::api("invalid_jwks", "ML-DSA-65 JWK pub is invalid"))?;
        let bytes: [u8; ml_dsa_65::PK_LEN] = bytes
            .try_into()
            .map_err(|_| BouncerError::api("invalid_jwks", "ML-DSA-65 public key length"))?;
        ml_dsa_65::PublicKey::try_from_bytes(bytes)
            .map_err(|e| BouncerError::api("invalid_jwks", format!("ML-DSA-65 public key: {e}")))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdTokenClaims {
    pub iss: String,
    pub sub: String,
    pub aud: serde_json::Value,
    pub exp: i64,
    #[serde(default)]
    pub iat: Option<i64>,
    #[serde(default)]
    pub auth_time: Option<i64>,
    #[serde(default)]
    pub nonce: Option<String>,
    /// The user's role in the app itself (`"admin"` or `"member"`), independent of `org_id`.
    /// `role` is the org role whenever `org_id` is set, so decide app-wide admin rights from this.
    #[serde(default)]
    pub app_role: Option<String>,
    #[serde(default = "default_role")]
    pub role: String,
    #[serde(default)]
    pub roles: Vec<String>,
    #[serde(default)]
    pub permissions: Vec<String>,
    #[serde(default)]
    pub waitlisted: bool,
    #[serde(default)]
    pub org_id: Option<String>,
    #[serde(default)]
    pub org_name: Option<String>,
    #[serde(default)]
    pub given_name: Option<String>,
    #[serde(default)]
    pub family_name: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub preferred_username: Option<String>,
    #[serde(default)]
    pub age_verified: Option<bool>,
    #[serde(default)]
    pub min_age_verified: Option<u8>,
    /// `"none"` for tokens from native (public client) flows.
    #[serde(default)]
    pub client_auth: Option<String>,
}

/// Verified claims of a Bouncer access token: the payload of an ML-DSA-65 `at+jwt`, or the
/// introspection result of an opaque `bat_...` token.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessTokenClaims {
    pub iss: String,
    pub sub: String,
    pub aud: serde_json::Value,
    pub client_id: String,
    #[serde(default)]
    pub scope: String,
    pub exp: i64,
    #[serde(default)]
    pub iat: Option<i64>,
    #[serde(default)]
    pub jti: Option<String>,
    #[serde(default)]
    pub actor_type: Option<String>,
    #[serde(default)]
    pub app_role: Option<String>,
    #[serde(default)]
    pub role: Option<String>,
    #[serde(default)]
    pub roles: Vec<String>,
    #[serde(default)]
    pub permissions: Vec<String>,
    #[serde(default)]
    pub waitlisted: bool,
    #[serde(default)]
    pub org_id: Option<String>,
    #[serde(default)]
    pub org_name: Option<String>,
    #[serde(default)]
    pub given_name: Option<String>,
    #[serde(default)]
    pub family_name: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub preferred_username: Option<String>,
    #[serde(default)]
    pub agent_name: Option<String>,
    #[serde(default)]
    pub agent_kind: Option<String>,
    /// `"none"` for tokens from native (public client) flows.
    #[serde(default)]
    pub client_auth: Option<String>,
}

#[derive(Debug, Default, Clone)]
pub struct VerifyIdTokenOptions {
    /// Reject the token when the user authenticated more than `max_age` seconds ago (or
    /// `auth_time` is missing). Pass the `max_age` you sent to `/oauth/authorize`.
    pub max_age: Option<u64>,
}

#[derive(Debug, Default, Clone)]
pub struct VerifyAccessTokenOptions {
    /// Accepted audiences; at least one of `audience` / `resource` is required.
    pub audience: Vec<String>,
    /// RFC 8707 resource indicator, accepted as an audience.
    pub resource: Option<String>,
    pub required_scopes: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct JwsHeader {
    #[serde(default)]
    alg: String,
    #[serde(default)]
    typ: Option<String>,
    #[serde(default)]
    kid: Option<String>,
}

fn invalid(description: impl Into<String>) -> BouncerError {
    BouncerError::api("invalid_token", description)
}

fn is_access_token_typ(typ: Option<&str>) -> bool {
    matches!(
        typ.map(str::to_ascii_lowercase).as_deref(),
        Some("at+jwt" | "application/at+jwt")
    )
}

/// Verifies an ML-DSA-65 compact JWS against `jwks`; returns its header and payload bytes.
fn verify_jws(token: &str, jwks: &Jwks) -> Result<(JwsHeader, Vec<u8>), BouncerError> {
    let mut parts = token.split('.');
    let (Some(header_b64), Some(payload_b64), Some(sig_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(invalid("Malformed JWT"));
    };
    let header: JwsHeader = b64url_decode(header_b64)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .ok_or_else(|| invalid("Invalid JWT header"))?;
    if header.alg != ML_DSA_65 {
        return Err(invalid(format!(
            "Unsupported JWT algorithm: {}",
            header.alg
        )));
    }
    let public_key = jwks.signing_key(header.kid.as_deref())?;
    let signature: [u8; ml_dsa_65::SIG_LEN] = b64url_decode(sig_b64)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| BouncerError::api("invalid_signature", "Invalid ML-DSA-65 signature"))?;
    let signing_input = &token[..header_b64.len() + 1 + payload_b64.len()];
    if !public_key.verify(signing_input.as_bytes(), &signature, &[]) {
        return Err(BouncerError::api(
            "invalid_signature",
            "JWT ML-DSA-65 signature verification failed",
        ));
    }
    let payload = b64url_decode(payload_b64).map_err(|_| invalid("Invalid JWT payload"))?;
    Ok((header, payload))
}

fn audience_matches(aud: &serde_json::Value, expected: &str) -> bool {
    match aud {
        serde_json::Value::String(s) => s == expected,
        serde_json::Value::Array(values) => values.iter().any(|v| v.as_str() == Some(expected)),
        _ => false,
    }
}

fn check_times(label: &str, exp: i64, iat: Option<i64>, now: i64) -> Result<(), BouncerError> {
    if exp + CLOCK_SKEW_SECS < now {
        return Err(BouncerError::api(
            "token_expired",
            format!("{label} has expired"),
        ));
    }
    if iat.is_some_and(|iat| iat - CLOCK_SKEW_SECS > now) {
        return Err(invalid(format!("{label} issued in the future")));
    }
    Ok(())
}

pub(crate) fn verify_id_token_with_jwks(
    token: &str,
    jwks: &Jwks,
    issuer: &str,
    audience: &str,
    options: &VerifyIdTokenOptions,
) -> Result<IdTokenClaims, BouncerError> {
    let (header, payload) = verify_jws(token, jwks)?;
    // Bouncer signs access tokens with the same keys; never accept one as an ID token.
    if is_access_token_typ(header.typ.as_deref()) {
        return Err(invalid("An access token is not an ID token"));
    }
    let claims: IdTokenClaims =
        serde_json::from_slice(&payload).map_err(|e| invalid(format!("ID token claims: {e}")))?;
    if claims.iss != issuer {
        return Err(BouncerError::api(
            "invalid_issuer",
            "ID token issuer mismatch",
        ));
    }
    if !audience_matches(&claims.aud, audience) {
        return Err(BouncerError::api(
            "invalid_audience",
            "ID token audience mismatch",
        ));
    }
    if claims.sub.is_empty() {
        return Err(invalid("ID token is missing sub"));
    }
    let now = unix_now();
    check_times("ID token", claims.exp, claims.iat, now)?;
    if let Some(max_age) = options.max_age {
        let fresh = claims
            .auth_time
            .is_some_and(|t| now - t <= max_age as i64 + CLOCK_SKEW_SECS);
        if !fresh {
            return Err(BouncerError::api(
                "auth_too_old",
                "Authentication is older than max_age",
            ));
        }
    }
    Ok(claims)
}

/// The audiences a resource server accepts: `audience` plus `resource`; at least one.
pub(crate) fn expected_audiences(
    options: &VerifyAccessTokenOptions,
) -> Result<Vec<String>, BouncerError> {
    let mut audiences = options.audience.clone();
    if let Some(resource) = options.resource.as_deref().map(str::trim)
        && !resource.is_empty()
    {
        audiences.push(resource.to_string());
    }
    if audiences.is_empty() {
        return Err(BouncerError::invalid_config(
            "verify_access_token requires audience or resource",
        ));
    }
    Ok(audiences)
}

/// The checks every access token's claims must pass, whether they came from a verified JWT
/// payload or an introspection response: `iss`, `aud`, `sub`, `client_id`, `exp`, `iat` and the
/// required scopes.
pub(crate) fn check_access_token_claims(
    claims: &AccessTokenClaims,
    issuer: &str,
    options: &VerifyAccessTokenOptions,
) -> Result<(), BouncerError> {
    let audiences = expected_audiences(options)?;
    if claims.iss != issuer {
        return Err(BouncerError::api(
            "invalid_issuer",
            "Access token issuer mismatch",
        ));
    }
    if !audiences.iter().any(|a| audience_matches(&claims.aud, a)) {
        return Err(BouncerError::api(
            "invalid_audience",
            "Access token audience mismatch",
        ));
    }
    if claims.sub.is_empty() || claims.client_id.is_empty() {
        return Err(invalid("Access token missing sub or client_id"));
    }
    check_times("Access token", claims.exp, claims.iat, unix_now())?;

    let granted: BTreeSet<&str> = claims.scope.split_whitespace().collect();
    if let Some(missing) = options
        .required_scopes
        .iter()
        .find(|s| !granted.contains(s.as_str()))
    {
        return Err(BouncerError::Api {
            code: "insufficient_scope".into(),
            description: format!("Access token missing required scope: {missing}"),
            status: Some(403),
        });
    }
    Ok(())
}

/// Verifies an ML-DSA-65 `at+jwt` access token against `jwks`.
pub(crate) fn verify_access_token_with_jwks(
    token: &str,
    jwks: &Jwks,
    issuer: &str,
    options: &VerifyAccessTokenOptions,
) -> Result<AccessTokenClaims, BouncerError> {
    expected_audiences(options)?;
    let (header, payload) = verify_jws(token, jwks)?;
    if !is_access_token_typ(header.typ.as_deref()) {
        return Err(invalid(format!(
            "Invalid access token typ {:?} (expected \"at+jwt\")",
            header.typ.unwrap_or_default()
        )));
    }
    let claims: AccessTokenClaims = serde_json::from_slice(&payload)
        .map_err(|e| invalid(format!("Access token claims: {e}")))?;
    check_access_token_claims(&claims, issuer, options)?;
    Ok(claims)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::encoding::b64url;
    use fips204::traits::Signer as _;

    const ISSUER: &str = "https://bouncer.test";
    const ORIGIN: &str = "https://app.example.com";

    struct Signer {
        sk: ml_dsa_65::PrivateKey,
        jwks: Jwks,
    }

    fn signer() -> Signer {
        let (pk, sk) = ml_dsa_65::try_keygen().unwrap();
        let jwks: Jwks = serde_json::from_value(serde_json::json!({ "keys": [
            // An encryption key listed first must never be picked to verify a signature.
            { "kty": "AKP", "alg": "ML-KEM-768", "use": "enc", "kid": "kem_1", "pub": "AAAA" },
            { "kty": "AKP", "alg": "ML-DSA-65", "use": "sig", "kid": "k1", "pub": b64url(pk.into_bytes()) },
        ]}))
        .unwrap();
        Signer { sk, jwks }
    }

    impl Signer {
        fn sign(&self, header: serde_json::Value, claims: serde_json::Value) -> String {
            let input = format!(
                "{}.{}",
                b64url(serde_json::to_vec(&header).unwrap()),
                b64url(serde_json::to_vec(&claims).unwrap())
            );
            let sig = self.sk.try_sign(input.as_bytes(), &[]).unwrap();
            format!("{input}.{}", b64url(sig))
        }

        fn id_token(&self, claims: serde_json::Value) -> String {
            self.sign(
                serde_json::json!({"alg": "ML-DSA-65", "typ": "JWT", "kid": "k1"}),
                claims,
            )
        }

        fn verify_id(
            &self,
            token: &str,
            max_age: Option<u64>,
        ) -> Result<IdTokenClaims, BouncerError> {
            verify_id_token_with_jwks(
                token,
                &self.jwks,
                ISSUER,
                ORIGIN,
                &VerifyIdTokenOptions { max_age },
            )
        }
    }

    #[test]
    fn id_token_defaults_role_and_tolerates_missing_iat() {
        let s = signer();
        let now = unix_now();
        let token = s.id_token(serde_json::json!({
            "iss": ISSUER, "sub": "usr_1", "aud": ORIGIN, "exp": now + 300,
        }));
        let claims = s.verify_id(&token, None).unwrap();
        assert_eq!(claims.sub, "usr_1");
        assert_eq!(claims.role, "member");
        assert_eq!(claims.iat, None);
        assert_eq!(claims.client_auth, None);
    }

    #[test]
    fn id_token_checks_auth_time_against_max_age() {
        let s = signer();
        let now = unix_now();
        let token_with = |auth_time: Option<i64>| {
            let mut claims = serde_json::json!({
                "iss": ISSUER, "sub": "usr_1", "aud": [ORIGIN], "exp": now + 300, "iat": now,
                "role": "admin",
            });
            if let Some(t) = auth_time {
                claims["auth_time"] = t.into();
            }
            s.id_token(claims)
        };

        let recent = s
            .verify_id(&token_with(Some(now - 100)), Some(300))
            .unwrap();
        assert_eq!(recent.role, "admin");
        assert_eq!(recent.auth_time, Some(now - 100));

        let stale = s
            .verify_id(&token_with(Some(now - 1000)), Some(300))
            .unwrap_err();
        assert_eq!(stale.code(), Some("auth_too_old"));
        let missing = s.verify_id(&token_with(None), Some(300)).unwrap_err();
        assert_eq!(missing.code(), Some("auth_too_old"));
        // Without max_age an old authentication is fine.
        s.verify_id(&token_with(Some(now - 1000)), None).unwrap();
    }

    #[test]
    fn id_token_rejections() {
        let s = signer();
        let now = unix_now();
        let base =
            serde_json::json!({ "iss": ISSUER, "sub": "usr_1", "aud": ORIGIN, "exp": now + 300 });
        let with = |key: &str, value: serde_json::Value| {
            let mut claims = base.clone();
            claims[key] = value;
            s.id_token(claims)
        };

        let cases = [
            (with("iss", "https://evil.test".into()), "invalid_issuer"),
            (
                with("aud", "https://other.example.com".into()),
                "invalid_audience",
            ),
            (with("exp", (now - 120).into()), "token_expired"),
            (with("iat", (now + 600).into()), "invalid_token"),
            (with("sub", "".into()), "invalid_token"),
        ];
        for (token, code) in cases {
            assert_eq!(s.verify_id(&token, None).unwrap_err().code(), Some(code));
        }

        let access = s.sign(
            serde_json::json!({"alg": "ML-DSA-65", "typ": "at+jwt", "kid": "k1"}),
            base.clone(),
        );
        assert_eq!(
            s.verify_id(&access, None).unwrap_err().code(),
            Some("invalid_token")
        );

        let unknown_kid = s.sign(
            serde_json::json!({"alg": "ML-DSA-65", "typ": "JWT", "kid": "kem_1"}),
            base.clone(),
        );
        assert_eq!(
            s.verify_id(&unknown_kid, None).unwrap_err().code(),
            Some("unknown_kid")
        );

        // A header without kid is verified with the ML-DSA key, not the first JWKS entry.
        let no_kid = s.sign(
            serde_json::json!({"alg": "ML-DSA-65", "typ": "JWT"}),
            base.clone(),
        );
        s.verify_id(&no_kid, None).unwrap();

        let token = s.id_token(base);
        let tampered = format!("{}x", &token[..token.len() - 1]);
        assert_eq!(
            s.verify_id(&tampered, None).unwrap_err().code(),
            Some("invalid_signature")
        );
    }

    #[test]
    fn access_token_verification() {
        let s = signer();
        let now = unix_now();
        let token = s.sign(
            serde_json::json!({"alg": "ML-DSA-65", "typ": "at+jwt", "kid": "k1"}),
            serde_json::json!({
                "iss": ISSUER, "sub": "agt_1", "aud": "https://api.example.com/mcp",
                "client_id": ORIGIN, "scope": "mcp:tools read:data", "exp": now + 300,
                "actor_type": "agent", "client_auth": "none",
            }),
        );
        let verify = |options: VerifyAccessTokenOptions| {
            verify_access_token_with_jwks(&token, &s.jwks, ISSUER, &options)
        };

        let claims = verify(VerifyAccessTokenOptions {
            resource: Some("https://api.example.com/mcp".into()),
            required_scopes: vec!["mcp:tools".into()],
            ..Default::default()
        })
        .unwrap();
        assert_eq!(claims.sub, "agt_1");
        assert_eq!(claims.actor_type.as_deref(), Some("agent"));
        assert_eq!(claims.client_auth.as_deref(), Some("none"));
        assert_eq!(claims.iat, None);

        let missing_scope = verify(VerifyAccessTokenOptions {
            audience: vec!["https://api.example.com/mcp".into()],
            required_scopes: vec!["admin".into()],
            ..Default::default()
        })
        .unwrap_err();
        assert_eq!(missing_scope.code(), Some("insufficient_scope"));
        assert_eq!(missing_scope.status(), Some(403));

        let wrong_aud = verify(VerifyAccessTokenOptions {
            audience: vec!["https://other.example.com".into()],
            ..Default::default()
        })
        .unwrap_err();
        assert_eq!(wrong_aud.code(), Some("invalid_audience"));

        let no_aud = verify(VerifyAccessTokenOptions::default()).unwrap_err();
        assert_eq!(no_aud.code(), Some("invalid_config"));

        let id_token = s.id_token(serde_json::json!({
            "iss": ISSUER, "sub": "usr_1", "aud": ORIGIN, "client_id": ORIGIN, "exp": now + 300,
        }));
        let not_access = verify_access_token_with_jwks(
            &id_token,
            &s.jwks,
            ISSUER,
            &VerifyAccessTokenOptions {
                audience: vec![ORIGIN.into()],
                ..Default::default()
            },
        )
        .unwrap_err();
        assert_eq!(not_access.code(), Some("invalid_token"));
    }

    #[test]
    fn finds_policy_encryption_key() {
        let s = signer();
        // The fixture entry's `pub` is not a valid key; it is still the one selected.
        assert_eq!(
            s.jwks.policy_encryption_key().unwrap_err().code(),
            Some("invalid_jwks")
        );
        let only_sig: Jwks = serde_json::from_value(serde_json::json!({ "keys": [
            { "kty": "AKP", "alg": "ML-DSA-65", "use": "sig", "kid": "k1", "pub": "AAAA" },
        ]}))
        .unwrap();
        match only_sig.policy_encryption_key().unwrap_err() {
            BouncerError::Api {
                code, description, ..
            } => {
                assert_eq!(code, "invalid_jwks");
                assert_eq!(description, "JWKS has no ML-KEM-768 encryption key");
            }
            other => panic!("unexpected error {other:?}"),
        }
    }
}
