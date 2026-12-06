//! Access token verification for resource servers: `at+jwt` tokens offline, opaque `bat_...`
//! tokens by RFC 7662 introspection authenticated with the app token.

use crate::client::{BouncerClient, read_text};
use crate::error::BouncerError;
use crate::jwt::{
    AccessTokenClaims, VerifyAccessTokenOptions, check_access_token_claims, expected_audiences,
    verify_access_token_with_jwks,
};

impl BouncerClient {
    /// Verifies a Bouncer access token issued for `options.resource` / `options.audience`:
    /// ML-DSA-65 `at+jwt` tokens offline against the cached JWKS, opaque `bat_...` tokens by
    /// [introspection](Self::introspect) (which needs `origin_key`). Either way it checks `iss`,
    /// `aud`, `sub`, `client_id`, `exp`, `iat` and the required scopes.
    pub async fn verify_access_token(
        &self,
        access_token: &str,
        options: &VerifyAccessTokenOptions,
    ) -> Result<AccessTokenClaims, BouncerError> {
        if is_jwt(access_token) {
            return self
                .with_jwks(|jwks| {
                    verify_access_token_with_jwks(access_token, jwks, &self.issuer, options)
                })
                .await;
        }
        for resource in expected_audiences(options)? {
            if let Some(claims) = self.introspect(access_token, &resource).await? {
                let per_resource = VerifyAccessTokenOptions {
                    audience: vec![resource],
                    resource: None,
                    ..options.clone()
                };
                check_access_token_claims(&claims, &self.issuer, &per_resource)?;
                return Ok(claims);
            }
        }
        Err(BouncerError::Api {
            code: "invalid_token".into(),
            description:
                "Access token is not active: unknown, expired, revoked, or issued for another resource"
                    .into(),
            status: Some(401),
        })
    }

    /// Asks Bouncer (`POST /oauth/introspect`, RFC 7662) whether `token` is active for
    /// `resource`, one of this app's own audiences: an RFC 8707 resource URI on its origin, or
    /// the origin itself for tokens issued to it without one. Authenticated with the
    /// [app token](Self::app_token), so web apps only. Returns the claims when active, `None`
    /// otherwise. A revoked token stops being active within about a minute.
    pub async fn introspect(
        &self,
        token: &str,
        resource: &str,
    ) -> Result<Option<AccessTokenClaims>, BouncerError> {
        let url = format!("{}/oauth/introspect", self.issuer);
        let res = self
            .send_with_app_token(|app_token| {
                let req = self
                    .http
                    .post(&url)
                    .bearer_auth(app_token)
                    .header("Accept", "application/json")
                    .form(&[("token", token), ("resource", resource)]);
                async move { Ok(req.send().await?) }
            })
            .await?;
        introspection_claims(serde_json::from_str(
            &read_text(res, "introspection_failed").await?,
        )?)
    }
}

/// Whether `token` is a JWT rather than an opaque `bat_...` token (base64url has no `.`).
fn is_jwt(token: &str) -> bool {
    token.matches('.').count() == 2
}

/// Claims of an RFC 7662 introspection response: `Some` only for a literal `"active": true`.
fn introspection_claims(
    body: serde_json::Value,
) -> Result<Option<AccessTokenClaims>, BouncerError> {
    if body.get("active") != Some(&serde_json::Value::Bool(true)) {
        return Ok(None);
    }
    Ok(Some(serde_json::from_value(body)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tells_jwts_from_opaque_tokens() {
        assert!(is_jwt("aGVhZGVy.cGF5bG9hZA.c2ln"));
        assert!(!is_jwt("bat_q2VQ8vY0m6dJrFj3s9zN1xKpLwT4uHcB7eGiOaRyS5k"));
    }

    #[test]
    fn only_a_literal_active_true_yields_claims() {
        let claims = serde_json::json!({
            "iss": "https://bouncer.test", "sub": "usr_1", "aud": "https://app.example/mcp",
            "client_id": "dcr_1", "scope": "mcp:read", "exp": 4_000_000_000_i64,
        });
        let with = |active: serde_json::Value| {
            let mut body = claims.clone();
            body["active"] = active;
            introspection_claims(body).unwrap()
        };
        assert_eq!(with(serde_json::json!(true)).unwrap().sub, "usr_1");
        assert!(with(serde_json::json!(false)).is_none());
        assert!(with(serde_json::json!("true")).is_none());
        assert!(
            introspection_claims(serde_json::json!({"active": false}))
                .unwrap()
                .is_none()
        );
    }
}
