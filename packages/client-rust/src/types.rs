//! Request options and results of the user sign-in flows.

use crate::jwt::{DEFAULT_ROLE, IdTokenClaims};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BouncerUser {
    pub sub: String,
    pub role: String,
    pub roles: Vec<String>,
    pub permissions: Vec<String>,
    pub is_admin: bool,
    #[serde(default)]
    pub waitlisted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub age_verified: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_age_verified: Option<u8>,
}

impl BouncerUser {
    /// The user described by verified ID token claims (`roles` defaults to `[role]`).
    pub fn from_claims(claims: &IdTokenClaims) -> Self {
        let role = if claims.role.is_empty() {
            DEFAULT_ROLE.to_string()
        } else {
            claims.role.clone()
        };
        let roles = if claims.roles.is_empty() {
            vec![role.clone()]
        } else {
            claims.roles.clone()
        };
        let is_admin = roles.iter().chain([&role]).any(|r| r == "admin");
        Self {
            sub: claims.sub.clone(),
            role,
            roles,
            permissions: claims.permissions.clone(),
            is_admin,
            waitlisted: claims.waitlisted,
            org_id: claims.org_id.clone(),
            org_name: claims.org_name.clone(),
            first_name: claims.given_name.clone(),
            last_name: claims.family_name.clone(),
            name: claims.name.clone(),
            username: claims.preferred_username.clone(),
            age_verified: claims.age_verified,
            min_age_verified: claims.min_age_verified,
        }
    }
}

#[derive(Debug, Clone)]
pub struct AuthResult {
    pub user: BouncerUser,
    pub claims: IdTokenClaims,
    pub id_token: String,
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub expires_in: u64,
    pub scope: String,
}

#[derive(Debug, Clone)]
pub struct AuthorizationUrlResult {
    pub url: String,
    pub state: String,
    pub code_verifier: String,
    pub code_challenge: String,
}

#[derive(Debug, Default, Clone)]
pub struct AuthUrlOptions {
    pub redirect_uri: Option<String>,
    pub offline_access: Option<bool>,
    pub state: Option<String>,
    /// `"login"` forces a fresh sign-in.
    pub prompt: Option<String>,
    pub login_hint: Option<String>,
    /// Maximum session age in seconds; pass the same value to [`ExchangeCodeOptions::max_age`].
    pub max_age: Option<u64>,
    pub organization_id: Option<String>,
}

#[derive(Debug, Default, Clone)]
pub struct ExchangeCodeOptions {
    /// Defaults to `BouncerOptions::redirect_uri`.
    pub redirect_uri: Option<String>,
    /// The `max_age` sent to `/oauth/authorize`; the ID token's `auth_time` is checked against it.
    pub max_age: Option<u64>,
}

#[derive(Debug, Default, Clone)]
pub struct LogoutUrlOptions {
    pub post_logout_redirect_uri: Option<String>,
    pub id_token_hint: Option<String>,
    pub state: Option<String>,
}

#[derive(Debug, Default, Clone)]
pub struct LogoutOptions {
    pub post_logout_redirect_uri: Option<String>,
    pub id_token_hint: Option<String>,
    pub state: Option<String>,
    pub refresh_token: Option<String>,
    pub access_token: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceAuth {
    pub device_code: String,
    pub user_code: String,
    pub verification_uri: String,
    pub verification_uri_complete: String,
    pub expires_in: u64,
    pub interval: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserInfo {
    pub sub: String,
    #[serde(default = "crate::jwt::default_role")]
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
}
