//! Request options and results of the user sign-in flows.

use crate::jwt::{DEFAULT_ROLE, IdTokenClaims};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BouncerUser {
    pub sub: String,
    pub role: String,
    pub roles: Vec<String>,
    pub permissions: Vec<String>,
    /// The user's role in the app itself (`"admin"` or `"member"`), independent of `org_id`.
    pub app_role: String,
    /// `app_role == "admin"`: an admin of the app itself, never just of an organization.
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
        let app_role = if claims.app_role.as_deref() == Some("admin") {
            "admin"
        } else {
            DEFAULT_ROLE
        }
        .to_string();
        let is_admin = app_role == "admin";
        Self {
            sub: claims.sub.clone(),
            role,
            roles,
            permissions: claims.permissions.clone(),
            app_role,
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

#[cfg(test)]
mod tests {
    use super::*;

    fn user(claims: serde_json::Value) -> BouncerUser {
        BouncerUser::from_claims(&serde_json::from_value(claims).unwrap())
    }

    #[test]
    fn is_admin_comes_only_from_app_role_never_from_an_org_role() {
        let base = serde_json::json!({"iss": "https://bouncer.test", "aud": "https://app.test", "exp": 2, "iat": 1});
        let with = |extra: serde_json::Value| {
            let mut claims = base.clone();
            claims
                .as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            user(claims)
        };

        let org_creator = with(serde_json::json!({
            "sub": "usr_creator", "app_role": "member", "role": "admin", "roles": ["admin"], "org_id": "org_1"
        }));
        assert_eq!(
            (
                org_creator.role.as_str(),
                org_creator.app_role.as_str(),
                org_creator.is_admin
            ),
            ("admin", "member", false)
        );

        let app_admin_in_org = with(serde_json::json!({
            "sub": "usr_owner", "app_role": "admin", "role": "member", "org_id": "org_1"
        }));
        assert_eq!(
            (
                app_admin_in_org.role.as_str(),
                app_admin_in_org.app_role.as_str(),
                app_admin_in_org.is_admin
            ),
            ("member", "admin", true)
        );

        let without_app_role = with(serde_json::json!({"sub": "usr_old", "role": "admin"}));
        assert_eq!(
            (
                without_app_role.app_role.as_str(),
                without_app_role.is_admin
            ),
            ("member", false)
        );
    }
}
