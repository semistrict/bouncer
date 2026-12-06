//! [`BouncerClient`]: OAuth flows, token verification, `bouncer.json` and the app token.

use crate::encoding::{random_b64url, sha256_b64url};
use crate::error::BouncerError;
use crate::jwt::{IdTokenClaims, Jwks, VerifyIdTokenOptions, verify_id_token_with_jwks};
use crate::origin_key::{CLIENT_ASSERTION_TYPE, OriginKey, OriginKeyConfig, sign_client_assertion};
use crate::policy::{AccessTokenFormat, AppPolicy, SealedPolicy, WaitlistMode, seal_policy};
use crate::types::{
    AuthResult, AuthUrlOptions, AuthorizationUrlResult, BouncerUser, DeviceAuth,
    ExchangeCodeOptions, LogoutOptions, LogoutUrlOptions, UserInfo,
};
use crate::well_known::WellKnownBouncerJson;
use reqwest::StatusCode;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;
use url::Url;

pub const DEFAULT_ISSUER: &str = "https://bouncer.semistrict.com";

/// Refresh the app token this long before it expires (at most half its lifetime).
const APP_TOKEN_REFRESH_MARGIN: Duration = Duration::from_secs(60);
const HTTP_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone)]
pub struct BouncerOptions {
    /// The app's origin and `client_id`: `https://<host>` (port 443). `http://localhost:<port>`
    /// and `http://127.0.0.1:<port>` are accepted for Bouncer's development mode.
    pub origin: String,
    pub redirect_uri: Option<String>,
    /// `Some` ⇒ a web app (confidential client) that publishes `bouncer.json` and signs client
    /// assertions. `None` ⇒ a native public client of `origin` (loopback / device login only).
    pub origin_key: Option<OriginKeyConfig>,

    /// Display name on Bouncer's sign-in screens (at most 80 characters).
    pub name: Option<String>,
    pub waitlist: bool,
    pub waitlist_mode: WaitlistMode,
    pub admins: Vec<String>,
    pub allowed_domains: Vec<String>,
    pub orgs: bool,
    pub default_role: Option<String>,
    pub multiple_roles: bool,
    pub roles: BTreeMap<String, Vec<String>>,
    /// Request the user's first and last name during sign-in (email is still never shared).
    pub request_name: bool,
    /// Request a unique per-app username during sign-in (`preferred_username`).
    pub request_username: bool,
    /// Minimum required age in years (1..=120). Triggers a private DOB check on Bouncer.
    pub min_age: Option<u8>,
    /// Allow native public clients (CLIs, desktop apps, device login) for this origin.
    pub native_clients: bool,
    /// Format of access tokens minted for this origin's RFC 8707 resources and agents (opaque by
    /// default; opaque tokens are introspected with the app token, so verifying them needs
    /// `origin_key`).
    pub access_token_format: AccessTokenFormat,

    pub offline_access: bool,
    /// Defaults to `https://bouncer.semistrict.com`.
    pub issuer: Option<String>,
    pub jwks_cache_ttl: Duration,
}

impl Default for BouncerOptions {
    fn default() -> Self {
        Self {
            origin: String::new(),
            redirect_uri: None,
            origin_key: None,
            name: None,
            waitlist: false,
            waitlist_mode: WaitlistMode::default(),
            admins: Vec::new(),
            allowed_domains: Vec::new(),
            orgs: false,
            default_role: None,
            multiple_roles: false,
            roles: BTreeMap::new(),
            request_name: false,
            request_username: false,
            min_age: None,
            native_clients: false,
            access_token_format: AccessTokenFormat::default(),
            offline_access: false,
            issuer: None,
            jwks_cache_ttl: Duration::from_secs(300),
        }
    }
}

impl BouncerOptions {
    fn app_policy(&self) -> AppPolicy {
        let non_empty = |s: &Option<String>| {
            s.as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        };
        AppPolicy {
            name: non_empty(&self.name),
            waitlist: self.waitlist,
            waitlist_mode: self.waitlist_mode,
            admins: self.admins.clone(),
            allowed_domains: self.allowed_domains.clone(),
            orgs: self.orgs,
            default_role: non_empty(&self.default_role).filter(|r| r != "member"),
            multiple_roles: self.multiple_roles,
            roles: self.roles.clone(),
            request_name: self.request_name,
            request_username: self.request_username,
            min_age: self.min_age,
            native_clients: self.native_clients,
            access_token_format: self.access_token_format,
        }
    }
}

/// Validates an app origin: exactly `https://<host>` on port 443, or a loopback `http` origin.
fn normalize_origin(raw: &str) -> Result<String, BouncerError> {
    let trimmed = raw.trim();
    let parsed = Url::parse(trimmed)
        .map_err(|_| BouncerError::invalid_config(format!("invalid origin URL: {raw:?}")))?;
    let origin = parsed.origin().ascii_serialization();
    if origin != trimmed {
        return Err(BouncerError::invalid_config(format!(
            "origin must be an exact origin without path or trailing slash (use {origin:?})"
        )));
    }
    let loopback = matches!(parsed.host_str(), Some("localhost" | "127.0.0.1"));
    match parsed.scheme() {
        "https" if parsed.port().is_none() => Ok(origin),
        "http" if loopback => Ok(origin),
        _ => Err(BouncerError::invalid_config(format!(
            "origin must be https://<host> on port 443, got {origin:?}"
        ))),
    }
}

struct CachedJwks {
    jwks: Arc<Jwks>,
    fetched_at: Instant,
}

struct CachedAppToken {
    token: String,
    refresh_at: Instant,
}

#[derive(Debug, Deserialize)]
struct TokenResponse {
    access_token: String,
    expires_in: u64,
    #[serde(default)]
    scope: String,
    id_token: String,
    #[serde(default)]
    refresh_token: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AppTokenResponse {
    access_token: String,
    token_type: String,
    expires_in: u64,
}

pub struct BouncerClient {
    pub(crate) origin: String,
    pub(crate) issuer: String,
    redirect_uri: Option<String>,
    offline_access: bool,
    policy: AppPolicy,
    origin_key: Option<OriginKey>,
    pub(crate) http: reqwest::Client,
    jwks_cache_ttl: Duration,
    jwks: Mutex<Option<CachedJwks>>,
    sealed_policy: Mutex<Option<SealedPolicy>>,
    app_token: Mutex<Option<CachedAppToken>>,
}

impl BouncerClient {
    pub fn new(options: BouncerOptions) -> Result<Self, BouncerError> {
        let origin = normalize_origin(&options.origin)?;
        let policy = options.app_policy();
        policy.validate()?;
        let origin_key = options
            .origin_key
            .as_ref()
            .map(OriginKey::derive)
            .transpose()?;
        let issuer = options
            .issuer
            .as_deref()
            .unwrap_or(DEFAULT_ISSUER)
            .trim_end_matches('/')
            .to_string();
        Ok(Self {
            origin,
            issuer,
            redirect_uri: options.redirect_uri,
            offline_access: options.offline_access,
            policy,
            origin_key,
            http: reqwest::Client::builder().timeout(HTTP_TIMEOUT).build()?,
            jwks_cache_ttl: options.jwks_cache_ttl,
            jwks: Mutex::new(None),
            sealed_policy: Mutex::new(None),
            app_token: Mutex::new(None),
        })
    }

    /// The app's origin, which is also its `client_id`.
    pub fn origin(&self) -> &str {
        &self.origin
    }

    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// The policy sealed into `bouncer.json`.
    pub fn policy(&self) -> &AppPolicy {
        &self.policy
    }

    /// True for a native public client (no origin key).
    pub fn is_native(&self) -> bool {
        self.origin_key.is_none()
    }

    fn origin_key(&self, operation: &str) -> Result<&OriginKey, BouncerError> {
        self.origin_key.as_ref().ok_or_else(|| {
            BouncerError::invalid_config(format!(
                "{operation} requires origin_key: native clients have no origin key"
            ))
        })
    }

    // -----------------------------------------------------------------------
    // /.well-known/bouncer.json
    // -----------------------------------------------------------------------

    /// Builds the document to serve at `https://<origin>/.well-known/bouncer.json` (see
    /// [`crate::WELL_KNOWN_RESPONSE_HEADERS`]): this app's public key and its policy sealed to
    /// Bouncer's current encryption key. The sealed policy is reused until the JWKS `enc` key
    /// changes. Web apps only.
    pub async fn well_known_bouncer_json(&self) -> Result<WellKnownBouncerJson, BouncerError> {
        let key = self.origin_key("well_known_bouncer_json")?;
        let encryption_key = self.jwks(false).await?.policy_encryption_key()?;
        let policy = {
            let mut cached = self.sealed_policy.lock().await;
            match cached.as_ref() {
                Some(sealed) if sealed.kid == encryption_key.kid() => sealed.clone(),
                _ => {
                    let sealed = seal_policy(&self.origin, &self.policy, &encryption_key)?;
                    *cached = Some(sealed.clone());
                    sealed
                }
            }
        };
        Ok(WellKnownBouncerJson {
            origin: self.origin.clone(),
            keys: vec![key.well_known_key().clone()],
            policy: Some(policy),
        })
    }

    // -----------------------------------------------------------------------
    // User sign-in
    // -----------------------------------------------------------------------

    pub fn authorization_url(
        &self,
        options: AuthUrlOptions,
    ) -> Result<AuthorizationUrlResult, BouncerError> {
        let redirect_uri = options
            .redirect_uri
            .or_else(|| self.redirect_uri.clone())
            .ok_or_else(|| {
                BouncerError::api(
                    "missing_redirect_uri",
                    "redirect_uri must be set in BouncerOptions or AuthUrlOptions",
                )
            })?;
        let code_verifier = random_b64url::<48>();
        let code_challenge = sha256_b64url(&code_verifier);
        let state = options.state.unwrap_or_else(random_b64url::<24>);
        let scope = if options.offline_access.unwrap_or(self.offline_access) {
            "openid offline_access"
        } else {
            "openid"
        };

        let mut url = Url::parse(&format!("{}/oauth/authorize", self.issuer))?;
        {
            let mut q = url.query_pairs_mut();
            q.append_pair("response_type", "code");
            q.append_pair("client_id", &self.origin);
            q.append_pair("redirect_uri", &redirect_uri);
            q.append_pair("scope", scope);
            q.append_pair("state", &state);
            q.append_pair("code_challenge", &code_challenge);
            q.append_pair("code_challenge_method", "S256");
            if let Some(prompt) = &options.prompt {
                q.append_pair("prompt", prompt);
            }
            if let Some(hint) = &options.login_hint {
                q.append_pair("login_hint", hint);
            }
            if let Some(max_age) = options.max_age {
                q.append_pair("max_age", &max_age.to_string());
            }
            if let Some(org_id) = &options.organization_id {
                q.append_pair("organization_id", org_id);
            }
        }
        Ok(AuthorizationUrlResult {
            url: url.into(),
            state,
            code_verifier,
            code_challenge,
        })
    }

    /// Exchanges an authorization code (PKCE; web apps also send a client assertion) and
    /// verifies the returned ID token.
    pub async fn exchange_code(
        &self,
        code: &str,
        code_verifier: &str,
        options: ExchangeCodeOptions,
    ) -> Result<AuthResult, BouncerError> {
        let redirect_uri = options
            .redirect_uri
            .or_else(|| self.redirect_uri.clone())
            .ok_or_else(|| BouncerError::api("missing_redirect_uri", "redirect_uri is required"))?;
        let mut form = vec![
            ("grant_type", "authorization_code".to_string()),
            ("code", code.to_string()),
            ("redirect_uri", redirect_uri),
            ("client_id", self.origin.clone()),
            ("code_verifier", code_verifier.to_string()),
        ];
        self.add_client_assertion(&mut form)?;
        let tokens = self.post_token(&form).await?;
        self.verify_and_build(
            tokens,
            &VerifyIdTokenOptions {
                max_age: options.max_age,
            },
        )
        .await
    }

    pub async fn refresh(&self, refresh_token: &str) -> Result<AuthResult, BouncerError> {
        self.refresh_in_org(refresh_token, None).await
    }

    /// Rotates a refresh token, optionally switching the active organization.
    pub async fn refresh_in_org(
        &self,
        refresh_token: &str,
        organization_id: Option<&str>,
    ) -> Result<AuthResult, BouncerError> {
        let mut form = vec![
            ("grant_type", "refresh_token".to_string()),
            ("refresh_token", refresh_token.to_string()),
            ("client_id", self.origin.clone()),
        ];
        if let Some(org_id) = organization_id {
            form.push(("organization_id", org_id.to_string()));
        }
        self.add_client_assertion(&mut form)?;
        let tokens = self.post_token(&form).await?;
        self.verify_and_build(tokens, &VerifyIdTokenOptions::default())
            .await
    }

    /// Starts the RFC 8628 device flow (native clients; the policy must set `native_clients`).
    pub async fn start_device_login(&self) -> Result<DeviceAuth, BouncerError> {
        let res = self
            .http
            .post(format!("{}/oauth/device_authorization", self.issuer))
            .form(&[
                ("client_id", self.origin.as_str()),
                ("scope", "openid offline_access"),
            ])
            .header("Accept", "application/json")
            .send()
            .await?;
        let mut device: DeviceAuth = read_json(res, "device_authorization_failed").await?;
        if device.interval == 0 {
            device.interval = 2;
        }
        Ok(device)
    }

    pub async fn poll_device_login(
        &self,
        device_code: &str,
        interval: Duration,
    ) -> Result<AuthResult, BouncerError> {
        let mut wait = if interval.is_zero() {
            Duration::from_secs(2)
        } else {
            interval
        };
        let form = [
            (
                "grant_type",
                "urn:ietf:params:oauth:grant-type:device_code".to_string(),
            ),
            ("device_code", device_code.to_string()),
            ("client_id", self.origin.clone()),
        ];
        loop {
            match self.post_token(&form).await {
                Ok(tokens) => {
                    return self
                        .verify_and_build(tokens, &VerifyIdTokenOptions::default())
                        .await;
                }
                Err(err) if err.code() == Some("authorization_pending") => {}
                Err(err) if err.code() == Some("slow_down") => wait += Duration::from_secs(2),
                Err(err) => return Err(err),
            }
            tokio::time::sleep(wait).await;
        }
    }

    /// Runs the full RFC 8628 device flow for headless/SSH CLIs.
    pub async fn login_device<F>(&self, on_prompt: F) -> Result<AuthResult, BouncerError>
    where
        F: FnOnce(&DeviceAuth),
    {
        let device = self.start_device_login().await?;
        on_prompt(&device);
        self.poll_device_login(&device.device_code, Duration::from_secs(device.interval))
            .await
    }

    pub async fn user_info(&self, access_token: &str) -> Result<UserInfo, BouncerError> {
        let res = self
            .http
            .get(format!("{}/oauth/userinfo", self.issuer))
            .bearer_auth(access_token)
            .header("Accept", "application/json")
            .send()
            .await?;
        read_json(res, "userinfo_failed").await
    }

    pub async fn revoke(&self, token: &str) -> Result<(), BouncerError> {
        let res = self
            .http
            .post(format!("{}/oauth/revoke", self.issuer))
            .form(&[("token", token)])
            .send()
            .await?;
        read_text(res, "revoke_failed").await.map(drop)
    }

    /// Builds an OIDC RP-Initiated Logout URL (`/oauth/logout`) that clears Bouncer's
    /// remembered browser session and optionally redirects to `post_logout_redirect_uri`.
    pub fn logout_url(&self, options: LogoutUrlOptions) -> Result<String, BouncerError> {
        let mut url = Url::parse(&format!("{}/oauth/logout", self.issuer))?;
        {
            let mut q = url.query_pairs_mut();
            q.append_pair("client_id", &self.origin);
            let optional = [
                ("post_logout_redirect_uri", options.post_logout_redirect_uri),
                ("id_token_hint", options.id_token_hint),
                ("state", options.state),
            ];
            for (name, value) in optional {
                if let Some(value) = value.filter(|v| !v.is_empty()) {
                    q.append_pair(name, &value);
                }
            }
        }
        Ok(url.into())
    }

    /// Revokes the given refresh and/or access token and returns the `/oauth/logout` URL.
    pub async fn logout(&self, options: LogoutOptions) -> Result<String, BouncerError> {
        let refresh = options.refresh_token.filter(|t| !t.is_empty());
        let access = options.access_token.filter(|t| !t.is_empty());
        if let Some(rt) = &refresh {
            self.revoke(rt).await?;
        }
        if let Some(at) = access.filter(|at| refresh.as_ref() != Some(at)) {
            self.revoke(&at).await?;
        }
        self.logout_url(LogoutUrlOptions {
            post_logout_redirect_uri: options.post_logout_redirect_uri,
            id_token_hint: options.id_token_hint,
            state: options.state,
        })
    }

    // -----------------------------------------------------------------------
    // Token verification
    // -----------------------------------------------------------------------

    /// Verifies an ID token issued to this app (signature, `iss`, `aud`, `exp`, and `auth_time`
    /// against `max_age` when given).
    pub async fn verify_id_token(
        &self,
        id_token: &str,
        options: &VerifyIdTokenOptions,
    ) -> Result<IdTokenClaims, BouncerError> {
        self.with_jwks(|jwks| {
            verify_id_token_with_jwks(id_token, jwks, &self.issuer, &self.origin, options)
        })
        .await
    }

    async fn verify_and_build(
        &self,
        tokens: TokenResponse,
        options: &VerifyIdTokenOptions,
    ) -> Result<AuthResult, BouncerError> {
        let claims = self.verify_id_token(&tokens.id_token, options).await?;
        Ok(AuthResult {
            user: BouncerUser::from_claims(&claims),
            claims,
            id_token: tokens.id_token,
            access_token: tokens.access_token,
            refresh_token: tokens.refresh_token,
            expires_in: tokens.expires_in,
            scope: tokens.scope,
        })
    }

    /// Runs `verify` against the cached JWKS, refetching it once for an unknown `kid`.
    pub(crate) async fn with_jwks<T>(
        &self,
        verify: impl Fn(&Jwks) -> Result<T, BouncerError>,
    ) -> Result<T, BouncerError> {
        match verify(&*self.jwks(false).await?) {
            Err(err) if err.code() == Some("unknown_kid") => verify(&*self.jwks(true).await?),
            result => result,
        }
    }

    async fn jwks(&self, force: bool) -> Result<Arc<Jwks>, BouncerError> {
        let mut cached = self.jwks.lock().await;
        if let Some(c) = cached.as_ref()
            && !force
            && c.fetched_at.elapsed() < self.jwks_cache_ttl
        {
            return Ok(c.jwks.clone());
        }
        let res = self
            .http
            .get(format!("{}/.well-known/jwks.json", self.issuer))
            .header("Accept", "application/json")
            .send()
            .await?;
        let jwks: Arc<Jwks> = Arc::new(read_json(res, "jwks_failed").await?);
        *cached = Some(CachedJwks {
            jwks: jwks.clone(),
            fetched_at: Instant::now(),
        });
        Ok(jwks)
    }

    // -----------------------------------------------------------------------
    // Token endpoint and the app token
    // -----------------------------------------------------------------------

    /// Web apps authenticate token requests with a client assertion; native clients do not.
    fn add_client_assertion(&self, form: &mut Vec<(&str, String)>) -> Result<(), BouncerError> {
        if let Some(key) = &self.origin_key {
            form.push(("client_assertion_type", CLIENT_ASSERTION_TYPE.to_string()));
            form.push((
                "client_assertion",
                sign_client_assertion(key, &self.origin, &self.issuer)?,
            ));
        }
        Ok(())
    }

    async fn post_token<T: DeserializeOwned>(
        &self,
        form: &[(&str, String)],
    ) -> Result<T, BouncerError> {
        let res = self
            .http
            .post(format!("{}/oauth/token", self.issuer))
            .form(form)
            .header("Accept", "application/json")
            .send()
            .await?;
        read_json(res, "token_request_failed").await
    }

    /// The app token (`client_credentials` with a client assertion) the management API takes as
    /// Bearer. Cached until shortly before it expires; concurrent callers share one request, and
    /// a failed request is not cached. Web apps only.
    pub async fn app_token(&self) -> Result<String, BouncerError> {
        self.app_token_replacing(None).await
    }

    /// Like [`Self::app_token`], but never returns `rejected` (a token the API just refused).
    pub(crate) async fn app_token_replacing(
        &self,
        rejected: Option<&str>,
    ) -> Result<String, BouncerError> {
        let key = self.origin_key("app_token")?;
        let mut cached = self.app_token.lock().await;
        if let Some(c) = cached.as_ref()
            && Instant::now() < c.refresh_at
            && rejected != Some(c.token.as_str())
        {
            return Ok(c.token.clone());
        }
        *cached = None;

        let fetched_at = Instant::now();
        let form = [
            ("grant_type", "client_credentials".to_string()),
            ("client_id", self.origin.clone()),
            ("client_assertion_type", CLIENT_ASSERTION_TYPE.to_string()),
            (
                "client_assertion",
                sign_client_assertion(key, &self.origin, &self.issuer)?,
            ),
        ];
        let res: AppTokenResponse = self.post_token(&form).await?;
        if !res.token_type.eq_ignore_ascii_case("bearer") {
            return Err(BouncerError::api(
                "invalid_token_response",
                format!("unexpected app token type {:?}", res.token_type),
            ));
        }
        let lifetime = Duration::from_secs(res.expires_in);
        *cached = Some(CachedAppToken {
            token: res.access_token.clone(),
            refresh_at: fetched_at + lifetime - APP_TOKEN_REFRESH_MARGIN.min(lifetime / 2),
        });
        Ok(res.access_token)
    }

    /// Sends a request built by `send` with the app token, and once more with a fresh one if
    /// Bouncer rejects it with 401 (revoked, or its signing key was unpublished).
    pub(crate) async fn send_with_app_token<F, Fut>(
        &self,
        send: F,
    ) -> Result<reqwest::Response, BouncerError>
    where
        F: Fn(String) -> Fut,
        Fut: Future<Output = Result<reqwest::Response, BouncerError>>,
    {
        let token = self.app_token().await?;
        let res = send(token.clone()).await?;
        if res.status() != StatusCode::UNAUTHORIZED {
            return Ok(res);
        }
        let fresh = self.app_token_replacing(Some(&token)).await?;
        send(fresh).await
    }
}

/// The body of a 2xx response, or the Bouncer error it carries.
pub(crate) async fn read_text(
    res: reqwest::Response,
    fallback_code: &str,
) -> Result<String, BouncerError> {
    let status = res.status();
    let text = res.text().await?;
    if !status.is_success() {
        return Err(BouncerError::from_response(
            status.as_u16(),
            &text,
            fallback_code,
        ));
    }
    Ok(text)
}

pub(crate) async fn read_json<T: DeserializeOwned>(
    res: reqwest::Response,
    fallback_code: &str,
) -> Result<T, BouncerError> {
    Ok(serde_json::from_str(&read_text(res, fallback_code).await?)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origin_must_be_https_port_443_or_loopback() {
        for ok in [
            "https://app.example.com",
            " https://app.example.com ",
            "http://localhost:5173",
            "http://127.0.0.1:8787",
        ] {
            assert_eq!(normalize_origin(ok).unwrap(), ok.trim());
        }
        for bad in [
            "https://app.example.com/",
            "https://app.example.com/path",
            "https://app.example.com:8443",
            "http://app.example.com",
            "ftp://app.example.com",
            "app.example.com",
        ] {
            assert_eq!(
                normalize_origin(bad).unwrap_err().code(),
                Some("invalid_config"),
                "{bad}"
            );
        }
    }

    #[test]
    fn options_become_the_app_policy() {
        let options = BouncerOptions {
            origin: "https://app.example.com".into(),
            name: Some("  Docs  ".into()),
            default_role: Some("member".into()),
            native_clients: true,
            ..Default::default()
        };
        assert_eq!(
            options.app_policy(),
            AppPolicy {
                name: Some("Docs".into()),
                native_clients: true,
                ..Default::default()
            }
        );
        let err = BouncerClient::new(BouncerOptions {
            min_age: Some(0),
            ..options
        })
        .err()
        .unwrap();
        assert_eq!(err.code(), Some("invalid_config"));
    }

    #[test]
    fn authorization_url_has_pkce_and_no_config_id() {
        let client = BouncerClient::new(BouncerOptions {
            origin: "https://app.example.com".into(),
            issuer: Some("https://bouncer.test/".into()),
            redirect_uri: Some("https://app.example.com/callback".into()),
            ..Default::default()
        })
        .unwrap();
        let auth = client
            .authorization_url(AuthUrlOptions {
                state: Some("st".into()),
                max_age: Some(600),
                ..Default::default()
            })
            .unwrap();
        let url = Url::parse(&auth.url).unwrap();
        assert_eq!(
            url.as_str().split('?').next(),
            Some("https://bouncer.test/oauth/authorize")
        );
        let query: BTreeMap<String, String> = url.query_pairs().into_owned().collect();
        let expected: BTreeMap<String, String> = [
            ("response_type", "code"),
            ("client_id", "https://app.example.com"),
            ("redirect_uri", "https://app.example.com/callback"),
            ("scope", "openid"),
            ("state", "st"),
            ("code_challenge", auth.code_challenge.as_str()),
            ("code_challenge_method", "S256"),
            ("max_age", "600"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
        assert_eq!(query, expected);
        assert_eq!(auth.code_challenge, sha256_b64url(&auth.code_verifier));
    }

    #[test]
    fn builds_logout_url_with_rp_initiated_params() {
        let client = BouncerClient::new(BouncerOptions {
            origin: "https://browsish.semistrict.com".into(),
            issuer: Some("https://bouncer.test".into()),
            ..Default::default()
        })
        .unwrap();
        let logout_url = client
            .logout_url(LogoutUrlOptions {
                post_logout_redirect_uri: Some("https://browsish.semistrict.com/signed-out".into()),
                id_token_hint: Some("id.jwt.hint".into()),
                state: Some("bye_rs".into()),
            })
            .unwrap();
        assert_eq!(
            logout_url,
            "https://bouncer.test/oauth/logout?client_id=https%3A%2F%2Fbrowsish.semistrict.com&post_logout_redirect_uri=https%3A%2F%2Fbrowsish.semistrict.com%2Fsigned-out&id_token_hint=id.jwt.hint&state=bye_rs"
        );
    }
}
