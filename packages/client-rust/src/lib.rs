use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use p256::ecdsa::signature::Verifier as _;
use p256::ecdsa::{Signature, VerifyingKey};
use p256::PublicKey;
use rand::RngCore as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use thiserror::Error;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use url::Url;

pub const DEFAULT_ISSUER: &str = "https://bouncer.semistrict.com";

#[derive(Debug, Error)]
pub enum BouncerError {
    #[error("bouncer ({code}): {description}")]
    Api {
        code: String,
        description: String,
        status: Option<u16>,
    },
    #[error("http error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("url error: {0}")]
    Url(#[from] url::ParseError),
}

impl BouncerError {
    pub fn code(&self) -> Option<&str> {
        match self {
            BouncerError::Api { code, .. } => Some(code.as_str()),
            _ => None,
        }
    }

    fn api(code: impl Into<String>, description: impl Into<String>, status: Option<u16>) -> Self {
        Self::Api {
            code: code.into(),
            description: description.into(),
            status,
        }
    }
}

#[derive(Debug, Clone)]
pub struct BouncerOptions {
    pub origin: String,
    pub redirect_uri: Option<String>,
    pub waitlist: bool,
    pub admins: Vec<String>,
    pub allowed_domains: Vec<String>,
    /// `"bouncer"` (default) shows Bouncer's waitlist page; `"app"` returns the queued user with `waitlisted: true`.
    pub waitlist_mode: Option<String>,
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
            waitlist: false,
            admins: Vec::new(),
            allowed_domains: Vec::new(),
            waitlist_mode: None,
            orgs: false,
            default_role: None,
            multiple_roles: false,
            roles: BTreeMap::new(),
            request_name: false,
            request_username: false,
            min_age: None,
            offline_access: false,
            issuer: None,
            jwks_cache_ttl: Duration::from_secs(300),
        }
    }
}

fn is_false(b: &bool) -> bool {
    !*b
}

#[derive(Debug, Clone, Default)]
pub struct PolicyOptions {
    pub origin: String,
    pub waitlist: bool,
    pub admins: Vec<String>,
    pub allowed_domains: Vec<String>,
    pub waitlist_mode: Option<String>,
    pub orgs: bool,
    pub default_role: Option<String>,
    pub multiple_roles: bool,
    pub roles: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CanonicalPolicy {
    pub v: u8,
    pub waitlist: bool,
    pub admin_hashes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_domain_hashes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waitlist_mode: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub orgs: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_role: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub multiple_roles: bool,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub roles: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PolicyCommitment {
    pub v: u8,
    pub waitlist: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_domain_hashes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waitlist_mode: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub orgs: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_role: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub multiple_roles: bool,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub roles: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Clone)]
pub struct ComputedPolicy {
    pub policy: CanonicalPolicy,
    pub canonical_json: String,
    pub commitment_json: String,
    pub encoded: String,
    pub policy_hash: String,
}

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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdTokenClaims {
    pub iss: String,
    pub sub: String,
    pub aud: serde_json::Value,
    pub exp: i64,
    pub iat: i64,
    #[serde(default)]
    pub auth_time: Option<i64>,
    #[serde(default)]
    pub nonce: Option<String>,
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
    #[serde(default)]
    pub config_id: Option<String>,
    #[serde(default)]
    pub policy_hash: String,
    #[serde(default)]
    pub admin_hash: Option<String>,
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
    pub config_id: String,
}

#[derive(Debug, Default, Clone)]
pub struct AuthUrlOptions {
    pub redirect_uri: Option<String>,
    pub offline_access: Option<bool>,
    pub state: Option<String>,
    pub prompt: Option<String>,
    pub login_hint: Option<String>,
    pub max_age: Option<u64>,
    pub organization_id: Option<String>,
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
    #[serde(default)]
    pub config_id: Option<String>,
    #[serde(default)]
    pub policy_hash: String,
    #[serde(default)]
    pub admin_hash: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoleSlugRef {
    pub slug: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Organization {
    pub object: String,
    pub id: String,
    pub name: String,
    pub slug: String,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub auto_join_domains: bool,
    #[serde(default)]
    pub metadata: BTreeMap<String, serde_json::Value>,
    #[serde(default)]
    pub created_at: i64,
    #[serde(default)]
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrgMembershipSummary {
    pub object: String,
    pub id: String,
    pub organization_id: String,
    pub status: String,
    pub role: RoleSlugRef,
    #[serde(default)]
    pub roles: Vec<RoleSlugRef>,
    #[serde(default)]
    pub permissions: Vec<String>,
    #[serde(default)]
    pub custom_attributes: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserOrgEntry {
    pub organization: Organization,
    pub membership: OrgMembershipSummary,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrgWithMembership {
    #[serde(flatten)]
    pub organization: Organization,
    #[serde(default)]
    pub membership: Option<OrgMembershipSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrgMember {
    pub object: String,
    pub id: String,
    pub organization_id: String,
    pub user_sub: Option<String>,
    pub status: String,
    pub role: RoleSlugRef,
    #[serde(default)]
    pub roles: Vec<RoleSlugRef>,
    #[serde(default)]
    pub permissions: Vec<String>,
    #[serde(default)]
    pub custom_attributes: BTreeMap<String, serde_json::Value>,
    #[serde(default)]
    pub created_at: i64,
    #[serde(default)]
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrgRole {
    pub object: String,
    pub slug: String,
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(rename = "type")]
    pub role_type: String,
    #[serde(default)]
    pub is_default: bool,
    #[serde(default)]
    pub permissions: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrgRolesList {
    pub default_role: String,
    pub multiple_roles: bool,
    pub roles: Vec<OrgRole>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrgInvitation {
    pub object: String,
    pub id: String,
    pub organization_id: String,
    pub invited_hint: String,
    pub role_slug: String,
    #[serde(default)]
    pub role_slugs: Vec<String>,
    pub state: String,
    #[serde(default)]
    pub accept_invitation_url: Option<String>,
    #[serde(default)]
    pub expires_at: i64,
    #[serde(default)]
    pub created_at: i64,
    #[serde(default)]
    pub accepted_at: Option<i64>,
}

#[derive(Debug, Default, Clone, Serialize)]
pub struct CreateOrgParams {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub slug: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domains: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auto_join_domains: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<BTreeMap<String, serde_json::Value>>,
}

#[derive(Debug, Default, Clone, Serialize)]
pub struct UpdateOrgParams {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub slug: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domains: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auto_join_domains: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<BTreeMap<String, serde_json::Value>>,
}

#[derive(Debug, Default, Clone, Serialize)]
pub struct AddOrgMemberParams {
    pub email: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role_slug: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role_slugs: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub custom_attributes: Option<BTreeMap<String, serde_json::Value>>,
}

#[derive(Debug, Default, Clone, Serialize)]
pub struct UpdateOrgMemberParams {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role_slug: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role_slugs: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub custom_attributes: Option<BTreeMap<String, serde_json::Value>>,
}

#[derive(Debug, Default, Clone, Serialize)]
pub struct UpsertOrgRoleParams {
    pub slug: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub permissions: Vec<String>,
}

#[derive(Debug, Default, Clone, Serialize)]
pub struct CreateOrgInvitationParams {
    pub email: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role_slug: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role_slugs: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_in_days: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub send_email: Option<bool>,
}

#[derive(Debug, Clone, Deserialize)]
struct JwksDoc {
    keys: Vec<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct TokenResponse {
    access_token: String,
    expires_in: u64,
    scope: String,
    id_token: String,
    #[serde(default)]
    refresh_token: Option<String>,
}

#[derive(Debug, Deserialize)]
struct OAuthErrorBody {
    #[serde(default)]
    error: String,
    #[serde(default)]
    error_description: String,
}

#[derive(Debug, Deserialize)]
struct JwtHeader {
    #[serde(default)]
    alg: String,
    #[serde(default)]
    kid: Option<String>,
}

struct CachedJwks {
    doc: JwksDoc,
    fetched_at: Instant,
}

fn sha256_b64url(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    URL_SAFE_NO_PAD.encode(hasher.finalize())
}

fn random_b64url(byte_len: usize) -> String {
    let mut bytes = vec![0u8; byte_len];
    rand::thread_rng().fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Computes the salted SHA-256 hash of an admin email scoped to `origin`.
pub fn hash_admin_email(origin: &str, email: &str) -> String {
    let normalized = email.trim().to_lowercase();
    sha256_b64url(&format!("bouncer:admin:v1:{origin}:{normalized}"))
}

/// Computes the salted SHA-256 hash of an allowed email domain scoped to `origin`.
pub fn hash_allowed_domain(origin: &str, domain: &str) -> String {
    let normalized = domain.trim().to_lowercase();
    let clean = normalized.trim_start_matches('@');
    sha256_b64url(&format!("bouncer:domain:v1:{origin}:{clean}"))
}

/// Computes canonical `bouncer_policy` and its SHA-256 `policy_hash`.
pub fn compute_policy(origin: &str, waitlist: bool, admins: &[String]) -> ComputedPolicy {
    compute_policy_with_options(&PolicyOptions {
        origin: origin.to_string(),
        waitlist,
        admins: admins.to_vec(),
        ..Default::default()
    })
}

/// Computes canonical `bouncer_policy` including orgs and RBAC roles.
pub fn compute_policy_with_options(options: &PolicyOptions) -> ComputedPolicy {
    let mut unique = BTreeSet::new();
    for admin in &options.admins {
        let trimmed = admin.trim().to_lowercase();
        if !trimmed.is_empty() {
            unique.insert(hash_admin_email(&options.origin, &trimmed));
        }
    }

    let default_role = options
        .default_role
        .as_deref()
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty() && s != "member");

    let mut roles = BTreeMap::new();
    for (raw_slug, raw_perms) in &options.roles {
        let slug = raw_slug.trim().to_lowercase();
        if slug.is_empty() {
            continue;
        }
        let mut perm_set = BTreeSet::new();
        for p in raw_perms {
            let clean = p.trim().to_lowercase();
            if !clean.is_empty() {
                perm_set.insert(clean);
            }
        }
        roles.insert(slug, perm_set.into_iter().collect());
    }

    let mut unique_domains = BTreeSet::new();
    for dom in &options.allowed_domains {
        let clean = dom.trim().to_lowercase();
        let clean = clean.trim_start_matches('@');
        if !clean.is_empty() {
            unique_domains.insert(hash_allowed_domain(&options.origin, clean));
        }
    }

    let waitlist_mode = match options.waitlist_mode.as_deref() {
        Some("app") => Some("app".to_string()),
        _ => None,
    };

    let policy = CanonicalPolicy {
        v: 1,
        waitlist: options.waitlist,
        admin_hashes: unique.into_iter().collect(),
        allowed_domain_hashes: unique_domains.into_iter().collect(),
        waitlist_mode,
        orgs: options.orgs,
        default_role,
        multiple_roles: options.multiple_roles,
        roles,
    };
    let canonical_json = serde_json::to_string(&policy).expect("canonical policy serialization");
    let commitment = PolicyCommitment {
        v: policy.v,
        waitlist: policy.waitlist,
        allowed_domain_hashes: policy.allowed_domain_hashes.clone(),
        waitlist_mode: policy.waitlist_mode.clone(),
        orgs: policy.orgs,
        default_role: policy.default_role.clone(),
        multiple_roles: policy.multiple_roles,
        roles: policy.roles.clone(),
    };
    let commitment_json =
        serde_json::to_string(&commitment).expect("policy commitment serialization");
    let encoded = URL_SAFE_NO_PAD.encode(canonical_json.as_bytes());
    let policy_hash = sha256_b64url(&commitment_json);
    ComputedPolicy {
        policy,
        canonical_json,
        commitment_json,
        encoded,
        policy_hash,
    }
}

fn normalize_origin(raw: &str) -> Result<String, BouncerError> {
    let trimmed = raw.trim();
    let parsed = Url::parse(trimmed).map_err(|_| {
        BouncerError::api(
            "invalid_config",
            format!("invalid origin URL: \"{raw}\""),
            None,
        )
    })?;
    let origin = parsed.origin().ascii_serialization();
    if origin != trimmed || origin == "null" {
        return Err(BouncerError::api(
            "invalid_config",
            format!("origin must be an exact origin without path or trailing slash (use \"{origin}\")"),
            None,
        ));
    }
    Ok(origin)
}

pub struct BouncerClient {
    origin: String,
    issuer: String,
    redirect_uri: Option<String>,
    offline_access: bool,
    waitlist: bool,
    admins: Vec<String>,
    allowed_domains: Vec<String>,
    waitlist_mode: Option<String>,
    orgs: bool,
    default_role: Option<String>,
    multiple_roles: bool,
    roles: BTreeMap<String, Vec<String>>,
    request_name: bool,
    request_username: bool,
    min_age: Option<u8>,
    policy: ComputedPolicy,
    http: reqwest::Client,
    jwks_cache_ttl: Duration,
    jwks_cache: Arc<Mutex<Option<CachedJwks>>>,
    config_id_cache: Arc<Mutex<Option<String>>>,
}

impl BouncerClient {
    pub fn new(options: BouncerOptions) -> Result<Self, BouncerError> {
        let origin = normalize_origin(&options.origin)?;
        let issuer = options
            .issuer
            .unwrap_or_else(|| DEFAULT_ISSUER.to_string())
            .trim_end_matches('/')
            .to_string();
        let policy = compute_policy_with_options(&PolicyOptions {
            origin: origin.clone(),
            waitlist: options.waitlist,
            admins: options.admins.clone(),
            allowed_domains: options.allowed_domains.clone(),
            waitlist_mode: options.waitlist_mode.clone(),
            orgs: options.orgs,
            default_role: options.default_role.clone(),
            multiple_roles: options.multiple_roles,
            roles: options.roles.clone(),
        });
        if let Some(age) = options.min_age {
            if age == 0 || age > 120 {
                return Err(BouncerError::api(
                    "invalid_config",
                    "min_age must be between 1 and 120",
                    None,
                ));
            }
        }
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()?;

        Ok(Self {
            origin,
            issuer,
            redirect_uri: options.redirect_uri,
            offline_access: options.offline_access,
            waitlist: options.waitlist,
            admins: options.admins,
            allowed_domains: options.allowed_domains,
            waitlist_mode: options.waitlist_mode,
            orgs: options.orgs,
            default_role: options.default_role,
            multiple_roles: options.multiple_roles,
            roles: options.roles,
            request_name: options.request_name,
            request_username: options.request_username,
            min_age: options.min_age,
            policy,
            http,
            jwks_cache_ttl: options.jwks_cache_ttl,
            jwks_cache: Arc::new(Mutex::new(None)),
            config_id_cache: Arc::new(Mutex::new(None)),
        })
    }

    pub fn policy(&self) -> &ComputedPolicy {
        &self.policy
    }

    /// Registers this client's configuration via `POST /oauth/config` and caches `config_id` in memory.
    pub async fn config_id(&self) -> Result<String, BouncerError> {
        {
            let guard = self.config_id_cache.lock().await;
            if let Some(id) = guard.as_ref() {
                return Ok(id.clone());
            }
        }

        let mut payload = serde_json::Map::new();
        payload.insert("origin".into(), serde_json::json!(self.origin));
        payload.insert("waitlist".into(), serde_json::json!(self.waitlist));
        if self.waitlist_mode.as_deref() == Some("app") {
            payload.insert("waitlist_mode".into(), serde_json::json!("app"));
        }
        if !self.admins.is_empty() {
            payload.insert("admins".into(), serde_json::json!(self.admins));
        }
        if !self.allowed_domains.is_empty() {
            payload.insert(
                "allowed_domains".into(),
                serde_json::json!(self.allowed_domains),
            );
        }
        if self.orgs {
            payload.insert("orgs".into(), serde_json::json!(true));
        }
        if let Some(ref def) = self.default_role {
            if !def.is_empty() && def != "member" {
                payload.insert("default_role".into(), serde_json::json!(def));
            }
        }
        if self.multiple_roles {
            payload.insert("multiple_roles".into(), serde_json::json!(true));
        }
        if !self.roles.is_empty() {
            payload.insert("roles".into(), serde_json::json!(self.roles));
        }
        if self.request_name {
            payload.insert("request_name".into(), serde_json::json!(true));
        }
        if self.request_username {
            payload.insert("request_username".into(), serde_json::json!(true));
        }
        if let Some(age) = self.min_age {
            payload.insert("min_age".into(), serde_json::json!(age));
        }

        let res = self
            .http
            .post(format!("{}/oauth/config", self.issuer))
            .json(&serde_json::Value::Object(payload))
            .header("Accept", "application/json")
            .send()
            .await?;

        let status = res.status();
        let text = res.text().await?;
        if !status.is_success() {
            let err: OAuthErrorBody = serde_json::from_str(&text).unwrap_or(OAuthErrorBody {
                error: "config_failed".into(),
                error_description: text,
            });
            return Err(BouncerError::api(
                if err.error.is_empty() {
                    "config_failed".into()
                } else {
                    err.error
                },
                err.error_description,
                Some(status.as_u16()),
            ));
        }

        #[derive(Deserialize)]
        struct ConfigResp {
            config_id: String,
        }
        let parsed: ConfigResp = serde_json::from_str(&text)?;
        let mut guard = self.config_id_cache.lock().await;
        *guard = Some(parsed.config_id.clone());
        Ok(parsed.config_id)
    }

    pub async fn authorization_url(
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
                    None,
                )
            })?;

        let config_id = self.config_id().await?;
        let code_verifier = random_b64url(48);
        let code_challenge = sha256_b64url(&code_verifier);
        let state = options.state.unwrap_or_else(|| random_b64url(24));
        let offline = options.offline_access.unwrap_or(self.offline_access);
        let scope = if offline {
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
            q.append_pair("config_id", &config_id);
            if let Some(prompt) = options.prompt {
                q.append_pair("prompt", &prompt);
            }
            if let Some(hint) = options.login_hint {
                q.append_pair("login_hint", &hint);
            }
            if let Some(max_age) = options.max_age {
                q.append_pair("max_age", &max_age.to_string());
            }
            if let Some(org_id) = options.organization_id {
                q.append_pair("organization_id", &org_id);
            }
        }

        Ok(AuthorizationUrlResult {
            url: url.to_string(),
            state,
            code_verifier,
            code_challenge,
            config_id,
        })
    }

    pub async fn exchange_code(
        &self,
        code: &str,
        code_verifier: &str,
        redirect_uri: Option<&str>,
    ) -> Result<AuthResult, BouncerError> {
        let redirect = redirect_uri
            .map(str::to_string)
            .or_else(|| self.redirect_uri.clone())
            .ok_or_else(|| {
                BouncerError::api("missing_redirect_uri", "redirect_uri is required", None)
            })?;

        let config_id = self.config_id().await?;
        let tok = self
            .post_token(&[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", &redirect),
                ("client_id", &self.origin),
                ("code_verifier", code_verifier),
            ])
            .await?;

        self.verify_and_build(tok, Some(config_id.as_str())).await
    }

    pub async fn refresh(&self, refresh_token: &str) -> Result<AuthResult, BouncerError> {
        self.refresh_in_org(refresh_token, None).await
    }

    /// Rotates a refresh token against this client's current `config_id` and optionally switches orgs.
    pub async fn refresh_in_org(
        &self,
        refresh_token: &str,
        organization_id: Option<&str>,
    ) -> Result<AuthResult, BouncerError> {
        let config_id = self.config_id().await?;
        let mut params = vec![
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
            ("client_id", self.origin.as_str()),
            ("config_id", config_id.as_str()),
        ];
        if let Some(org_id) = organization_id {
            params.push(("organization_id", org_id));
        }
        let tok = self.post_token(&params).await?;
        self.verify_and_build(tok, Some(config_id.as_str())).await
    }

    pub async fn start_device_login(&self) -> Result<DeviceAuth, BouncerError> {
        let config_id = self.config_id().await?;
        let res = self
            .http
            .post(format!("{}/oauth/device_authorization", self.issuer))
            .form(&[
                ("client_id", self.origin.as_str()),
                ("scope", "openid offline_access"),
                ("config_id", config_id.as_str()),
            ])
            .header("Accept", "application/json")
            .send()
            .await?;

        let status = res.status();
        let text = res.text().await?;
        if !status.is_success() {
            let err: OAuthErrorBody = serde_json::from_str(&text).unwrap_or(OAuthErrorBody {
                error: "device_authorization_failed".into(),
                error_description: text,
            });
            return Err(BouncerError::api(
                if err.error.is_empty() {
                    "device_authorization_failed".into()
                } else {
                    err.error
                },
                err.error_description,
                Some(status.as_u16()),
            ));
        }

        let mut dev: DeviceAuth = serde_json::from_str(&text)?;
        if dev.interval == 0 {
            dev.interval = 2;
        }
        Ok(dev)
    }

    pub async fn poll_device_login(
        &self,
        device_code: &str,
        interval: Duration,
    ) -> Result<AuthResult, BouncerError> {
        let mut sleep_dur = if interval.is_zero() {
            Duration::from_secs(2)
        } else {
            interval
        };

        loop {
            match self
                .post_token(&[
                    ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
                    ("device_code", device_code),
                    ("client_id", &self.origin),
                ])
                .await
            {
                Ok(tok) => {
                    let config_id = self.config_id().await?;
                    return self.verify_and_build(tok, Some(config_id.as_str())).await;
                }
                Err(BouncerError::Api { ref code, .. }) if code == "authorization_pending" => {
                    tokio::time::sleep(sleep_dur).await;
                }
                Err(BouncerError::Api { ref code, .. }) if code == "slow_down" => {
                    sleep_dur += Duration::from_secs(2);
                    tokio::time::sleep(sleep_dur).await;
                }
                Err(err) => return Err(err),
            }
        }
    }

    /// Runs the full RFC 8628 Device Code Flow for headless/SSH CLIs.
    pub async fn login_device<F>(&self, on_prompt: F) -> Result<AuthResult, BouncerError>
    where
        F: FnOnce(&DeviceAuth),
    {
        let dev = self.start_device_login().await?;
        on_prompt(&dev);
        self.poll_device_login(&dev.device_code, Duration::from_secs(dev.interval))
            .await
    }

    /// Runs RFC 8252 localhost loopback browser login on an ephemeral `127.0.0.1:0` listener.
    pub async fn login_cli<F>(&self, on_url: F) -> Result<AuthResult, BouncerError>
    where
        F: FnOnce(&str),
    {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let redirect_uri = format!("http://127.0.0.1:{port}/callback");

        let auth_req = self
            .authorization_url(AuthUrlOptions {
                redirect_uri: Some(redirect_uri.clone()),
                ..Default::default()
            })
            .await?;

        on_url(&auth_req.url);

        loop {
            let (mut stream, _) = listener.accept().await?;
            let mut buf = vec![0u8; 8192];
            let n = stream.read(&mut buf).await?;
            if n == 0 {
                continue;
            }
            let req_str = String::from_utf8_lossy(&buf[..n]);
            let first_line = req_str.lines().next().unwrap_or("");
            let path = first_line.split_whitespace().nth(1).unwrap_or("/");
            let parsed = Url::parse(&format!("http://127.0.0.1:{port}{path}"))?;

            if parsed.path() != "/callback" {
                let _ = stream
                    .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nNot Found")
                    .await;
                continue;
            }

            let mut code = None;
            let mut state = None;
            let mut err_code = None;
            let mut err_desc = None;
            for (k, v) in parsed.query_pairs() {
                match k.as_ref() {
                    "code" => code = Some(v.into_owned()),
                    "state" => state = Some(v.into_owned()),
                    "error" => err_code = Some(v.into_owned()),
                    "error_description" => err_desc = Some(v.into_owned()),
                    _ => {}
                }
            }

            if let Some(ec) = err_code {
                let body = format!("Sign-in failed: {ec}");
                let resp = format!(
                    "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                return Err(BouncerError::api(ec, err_desc.unwrap_or_default(), Some(400)));
            }

            if state.as_deref() != Some(auth_req.state.as_str()) {
                let _ = stream
                    .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 14\r\nConnection: close\r\n\r\nState mismatch")
                    .await;
                return Err(BouncerError::api("state_mismatch", "OAuth state mismatch", Some(400)));
            }

            let Some(auth_code) = code else {
                let _ = stream
                    .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 12\r\nConnection: close\r\n\r\nMissing code")
                    .await;
                return Err(BouncerError::api(
                    "missing_code",
                    "Missing authorization code",
                    Some(400),
                ));
            };

            let html = "<h1>Signed in</h1><p>You can close this tab and return to your terminal.</p>";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                html.len(),
                html
            );
            let _ = stream.write_all(resp.as_bytes()).await;

            return self
                .exchange_code(&auth_code, &auth_req.code_verifier, Some(&redirect_uri))
                .await;
        }
    }

    pub async fn user_info(&self, access_token: &str) -> Result<UserInfo, BouncerError> {
        let res = self
            .http
            .get(format!("{}/oauth/userinfo", self.issuer))
            .bearer_auth(access_token)
            .header("Accept", "application/json")
            .send()
            .await?;

        let status = res.status();
        if !status.is_success() {
            return Err(BouncerError::api(
                "userinfo_failed",
                "Failed to fetch userinfo",
                Some(status.as_u16()),
            ));
        }
        Ok(res.json().await?)
    }

    pub async fn revoke(&self, token: &str) -> Result<(), BouncerError> {
        let res = self
            .http
            .post(format!("{}/oauth/revoke", self.issuer))
            .form(&[("token", token)])
            .send()
            .await?;

        let status = res.status();
        if !status.is_success() {
            return Err(BouncerError::api(
                "revoke_failed",
                "Failed to revoke token",
                Some(status.as_u16()),
            ));
        }
        Ok(())
    }

    /// Builds an OIDC RP-Initiated Logout URL (`/oauth/logout`) that clears Bouncer's
    /// remembered browser session cookie and optionally redirects back to `post_logout_redirect_uri`.
    pub fn logout_url(&self, options: LogoutUrlOptions) -> Result<String, BouncerError> {
        let mut url = Url::parse(&format!("{}/oauth/logout", self.issuer))?;
        {
            let mut q = url.query_pairs_mut();
            q.append_pair("client_id", &self.origin);
            if let Some(uri) = options.post_logout_redirect_uri {
                if !uri.is_empty() {
                    q.append_pair("post_logout_redirect_uri", &uri);
                }
            }
            if let Some(hint) = options.id_token_hint {
                if !hint.is_empty() {
                    q.append_pair("id_token_hint", &hint);
                }
            }
            if let Some(state) = options.state {
                if !state.is_empty() {
                    q.append_pair("state", &state);
                }
            }
        }
        Ok(url.to_string())
    }

    /// Revokes any provided `refresh_token` and/or `access_token` via `/oauth/revoke`
    /// and returns the browser `/oauth/logout` URL to redirect the user to.
    pub async fn logout(&self, options: LogoutOptions) -> Result<String, BouncerError> {
        if let Some(ref rt) = options.refresh_token {
            if !rt.is_empty() {
                self.revoke(rt).await?;
            }
        }
        if let Some(ref at) = options.access_token {
            if !at.is_empty() && options.refresh_token.as_deref() != Some(at.as_str()) {
                self.revoke(at).await?;
            }
        }
        self.logout_url(LogoutUrlOptions {
            post_logout_redirect_uri: options.post_logout_redirect_uri,
            id_token_hint: options.id_token_hint,
            state: options.state,
        })
    }

    // -----------------------------------------------------------------------
    // Organizations, Memberships, Roles & Invitations API
    // -----------------------------------------------------------------------

    async fn api_json<Req: Serialize + ?Sized, Res: for<'de> Deserialize<'de>>(
        &self,
        access_token: &str,
        method: reqwest::Method,
        path: &str,
        body: Option<&Req>,
    ) -> Result<Res, BouncerError> {
        let mut req = self
            .http
            .request(method, format!("{}{}", self.issuer, path))
            .bearer_auth(access_token)
            .header("Accept", "application/json");
        if let Some(b) = body {
            req = req.json(b);
        }
        let res = req.send().await?;
        let status = res.status();
        let text = res.text().await?;
        if !status.is_success() {
            let err: OAuthErrorBody = serde_json::from_str(&text).unwrap_or(OAuthErrorBody {
                error: "api_error".into(),
                error_description: text,
            });
            return Err(BouncerError::api(
                if err.error.is_empty() {
                    "api_error".into()
                } else {
                    err.error
                },
                err.error_description,
                Some(status.as_u16()),
            ));
        }
        Ok(serde_json::from_str(&text)?)
    }

    pub async fn list_orgs(&self, access_token: &str) -> Result<Vec<UserOrgEntry>, BouncerError> {
        #[derive(Deserialize)]
        struct Resp {
            data: Vec<UserOrgEntry>,
        }
        let resp: Resp = self
            .api_json::<(), Resp>(access_token, reqwest::Method::GET, "/api/v1/orgs", None)
            .await?;
        Ok(resp.data)
    }

    pub async fn create_org(
        &self,
        access_token: &str,
        params: &CreateOrgParams,
    ) -> Result<OrgWithMembership, BouncerError> {
        self.api_json(
            access_token,
            reqwest::Method::POST,
            "/api/v1/orgs",
            Some(params),
        )
        .await
    }

    pub async fn get_org(
        &self,
        access_token: &str,
        org_id: &str,
    ) -> Result<OrgWithMembership, BouncerError> {
        self.api_json::<(), OrgWithMembership>(
            access_token,
            reqwest::Method::GET,
            &format!("/api/v1/orgs/{org_id}"),
            None,
        )
        .await
    }

    pub async fn update_org(
        &self,
        access_token: &str,
        org_id: &str,
        params: &UpdateOrgParams,
    ) -> Result<Organization, BouncerError> {
        self.api_json(
            access_token,
            reqwest::Method::PATCH,
            &format!("/api/v1/orgs/{org_id}"),
            Some(params),
        )
        .await
    }

    pub async fn delete_org(&self, access_token: &str, org_id: &str) -> Result<(), BouncerError> {
        let _: serde_json::Value = self
            .api_json::<(), serde_json::Value>(
                access_token,
                reqwest::Method::DELETE,
                &format!("/api/v1/orgs/{org_id}"),
                None,
            )
            .await?;
        Ok(())
    }

    pub async fn list_org_members(
        &self,
        access_token: &str,
        org_id: &str,
    ) -> Result<Vec<OrgMember>, BouncerError> {
        #[derive(Deserialize)]
        struct Resp {
            data: Vec<OrgMember>,
        }
        let resp: Resp = self
            .api_json::<(), Resp>(
                access_token,
                reqwest::Method::GET,
                &format!("/api/v1/orgs/{org_id}/members"),
                None,
            )
            .await?;
        Ok(resp.data)
    }

    pub async fn add_org_member(
        &self,
        access_token: &str,
        org_id: &str,
        params: &AddOrgMemberParams,
    ) -> Result<OrgMember, BouncerError> {
        self.api_json(
            access_token,
            reqwest::Method::POST,
            &format!("/api/v1/orgs/{org_id}/members"),
            Some(params),
        )
        .await
    }

    pub async fn update_org_member(
        &self,
        access_token: &str,
        org_id: &str,
        member_id: &str,
        params: &UpdateOrgMemberParams,
    ) -> Result<OrgMember, BouncerError> {
        self.api_json(
            access_token,
            reqwest::Method::PATCH,
            &format!("/api/v1/orgs/{org_id}/members/{member_id}"),
            Some(params),
        )
        .await
    }

    pub async fn remove_org_member(
        &self,
        access_token: &str,
        org_id: &str,
        member_id: &str,
    ) -> Result<(), BouncerError> {
        let _: serde_json::Value = self
            .api_json::<(), serde_json::Value>(
                access_token,
                reqwest::Method::DELETE,
                &format!("/api/v1/orgs/{org_id}/members/{member_id}"),
                None,
            )
            .await?;
        Ok(())
    }

    pub async fn list_org_roles(
        &self,
        access_token: &str,
        org_id: &str,
    ) -> Result<OrgRolesList, BouncerError> {
        self.api_json::<(), OrgRolesList>(
            access_token,
            reqwest::Method::GET,
            &format!("/api/v1/orgs/{org_id}/roles"),
            None,
        )
        .await
    }

    pub async fn upsert_org_role(
        &self,
        access_token: &str,
        org_id: &str,
        params: &UpsertOrgRoleParams,
    ) -> Result<OrgRole, BouncerError> {
        self.api_json(
            access_token,
            reqwest::Method::POST,
            &format!("/api/v1/orgs/{org_id}/roles"),
            Some(params),
        )
        .await
    }

    pub async fn delete_org_role(
        &self,
        access_token: &str,
        org_id: &str,
        slug: &str,
    ) -> Result<(), BouncerError> {
        let _: serde_json::Value = self
            .api_json::<(), serde_json::Value>(
                access_token,
                reqwest::Method::DELETE,
                &format!("/api/v1/orgs/{org_id}/roles/{slug}"),
                None,
            )
            .await?;
        Ok(())
    }

    pub async fn list_org_invitations(
        &self,
        access_token: &str,
        org_id: &str,
    ) -> Result<Vec<OrgInvitation>, BouncerError> {
        #[derive(Deserialize)]
        struct Resp {
            data: Vec<OrgInvitation>,
        }
        let resp: Resp = self
            .api_json::<(), Resp>(
                access_token,
                reqwest::Method::GET,
                &format!("/api/v1/orgs/{org_id}/invitations"),
                None,
            )
            .await?;
        Ok(resp.data)
    }

    pub async fn create_org_invitation(
        &self,
        access_token: &str,
        org_id: &str,
        params: &CreateOrgInvitationParams,
    ) -> Result<OrgInvitation, BouncerError> {
        self.api_json(
            access_token,
            reqwest::Method::POST,
            &format!("/api/v1/orgs/{org_id}/invitations"),
            Some(params),
        )
        .await
    }

    pub async fn revoke_org_invitation(
        &self,
        access_token: &str,
        org_id: &str,
        invitation_id: &str,
    ) -> Result<(), BouncerError> {
        let _: serde_json::Value = self
            .api_json::<(), serde_json::Value>(
                access_token,
                reqwest::Method::DELETE,
                &format!("/api/v1/orgs/{org_id}/invitations/{invitation_id}"),
                None,
            )
            .await?;
        Ok(())
    }

    pub async fn verify_id_token(&self, id_token: &str) -> Result<IdTokenClaims, BouncerError> {
        self.verify_id_token_with_config(id_token, None).await
    }

    async fn verify_id_token_with_config(
        &self,
        id_token: &str,
        expected_config_id: Option<&str>,
    ) -> Result<IdTokenClaims, BouncerError> {
        let jwks = self.get_jwks(false).await?;
        match verify_es256_jwt(id_token, &jwks, &self.issuer, &self.origin, expected_config_id) {
            Ok(claims) => Ok(claims),
            Err(BouncerError::Api { ref code, .. }) if code == "unknown_kid" => {
                let refreshed = self.get_jwks(true).await?;
                verify_es256_jwt(
                    id_token,
                    &refreshed,
                    &self.issuer,
                    &self.origin,
                    expected_config_id,
                )
            }
            Err(err) => Err(err),
        }
    }

    async fn post_token(&self, params: &[(&str, &str)]) -> Result<TokenResponse, BouncerError> {
        let res = self
            .http
            .post(format!("{}/oauth/token", self.issuer))
            .form(params)
            .header("Accept", "application/json")
            .send()
            .await?;

        let status = res.status();
        let text = res.text().await?;
        if !status.is_success() {
            let err: OAuthErrorBody = serde_json::from_str(&text).unwrap_or(OAuthErrorBody {
                error: "token_exchange_failed".into(),
                error_description: text,
            });
            return Err(BouncerError::api(
                if err.error.is_empty() {
                    "token_exchange_failed".into()
                } else {
                    err.error
                },
                err.error_description,
                Some(status.as_u16()),
            ));
        }

        Ok(serde_json::from_str(&text)?)
    }

    async fn verify_and_build(
        &self,
        tok: TokenResponse,
        expected_config_id: Option<&str>,
    ) -> Result<AuthResult, BouncerError> {
        let claims = self
            .verify_id_token_with_config(&tok.id_token, expected_config_id)
            .await?;
        let role = if claims.role.is_empty() {
            "member".to_string()
        } else {
            claims.role.clone()
        };
        let roles = if claims.roles.is_empty() {
            vec![role.clone()]
        } else {
            claims.roles.clone()
        };
        let is_admin = role == "admin" || roles.iter().any(|r| r == "admin");

        if let Some(required_age) = self.min_age {
            if claims.age_verified != Some(true)
                || claims.min_age_verified.unwrap_or(0) < required_age
            {
                return Err(BouncerError::api(
                    "age_not_verified",
                    format!(
                        "ID token did not verify required minimum age ({required_age}+)"
                    ),
                    None,
                ));
            }
        }

        Ok(AuthResult {
            user: BouncerUser {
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
            },
            claims,
            id_token: tok.id_token,
            access_token: tok.access_token,
            refresh_token: tok.refresh_token,
            expires_in: tok.expires_in,
            scope: tok.scope,
        })
    }

    async fn get_jwks(&self, force: bool) -> Result<JwksDoc, BouncerError> {
        {
            let guard = self.jwks_cache.lock().await;
            if !force {
                if let Some(cached) = guard.as_ref() {
                    if cached.fetched_at.elapsed() < self.jwks_cache_ttl {
                        return Ok(cached.doc.clone());
                    }
                }
            }
        }

        let res = self
            .http
            .get(format!("{}/.well-known/jwks.json", self.issuer))
            .header("Accept", "application/json")
            .send()
            .await?;

        let status = res.status();
        if !status.is_success() {
            return Err(BouncerError::api(
                "jwks_failed",
                "Failed to fetch JWKS",
                Some(status.as_u16()),
            ));
        }
        let doc: JwksDoc = res.json().await?;

        let mut guard = self.jwks_cache.lock().await;
        *guard = Some(CachedJwks {
            doc: doc.clone(),
            fetched_at: Instant::now(),
        });
        Ok(doc)
    }
}

fn verify_es256_jwt(
    token: &str,
    jwks: &JwksDoc,
    expected_issuer: &str,
    expected_audience: &str,
    expected_config_id: Option<&str>,
) -> Result<IdTokenClaims, BouncerError> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(BouncerError::api("invalid_token", "Malformed JWT", None));
    }

    let header_bytes = URL_SAFE_NO_PAD
        .decode(parts[0])
        .map_err(|_| BouncerError::api("invalid_token", "Invalid JWT header encoding", None))?;
    let header: JwtHeader = serde_json::from_slice(&header_bytes)?;
    if header.alg != "ES256" {
        return Err(BouncerError::api(
            "invalid_token",
            format!("Unsupported JWT algorithm: {}", header.alg),
            None,
        ));
    }

    let jwk_val = jwks
        .keys
        .iter()
        .find(|k| match (&header.kid, k.get("kid").and_then(|v| v.as_str())) {
            (Some(want), Some(have)) => want == have,
            (None, _) => true,
            _ => false,
        })
        .ok_or_else(|| BouncerError::api("unknown_kid", "Signing key not found in JWKS", None))?;

    let kty = jwk_val.get("kty").and_then(|v| v.as_str()).unwrap_or("");
    let crv = jwk_val.get("crv").and_then(|v| v.as_str()).unwrap_or("");
    if kty != "EC" || crv != "P-256" {
        return Err(BouncerError::api("invalid_token", "Unsupported JWK key type", None));
    }
    let x_b64 = jwk_val
        .get("x")
        .and_then(|v| v.as_str())
        .ok_or_else(|| BouncerError::api("invalid_token", "Missing JWK x coordinate", None))?;
    let y_b64 = jwk_val
        .get("y")
        .and_then(|v| v.as_str())
        .ok_or_else(|| BouncerError::api("invalid_token", "Missing JWK y coordinate", None))?;

    let x = URL_SAFE_NO_PAD
        .decode(x_b64)
        .map_err(|_| BouncerError::api("invalid_token", "Invalid JWK x coordinate", None))?;
    let y = URL_SAFE_NO_PAD
        .decode(y_b64)
        .map_err(|_| BouncerError::api("invalid_token", "Invalid JWK y coordinate", None))?;
    if x.len() != 32 || y.len() != 32 {
        return Err(BouncerError::api("invalid_token", "Invalid P-256 coordinate length", None));
    }
    let mut sec1 = [0u8; 65];
    sec1[0] = 0x04;
    sec1[1..33].copy_from_slice(&x);
    sec1[33..65].copy_from_slice(&y);
    let pub_key = PublicKey::from_sec1_bytes(&sec1)
        .map_err(|_| BouncerError::api("invalid_token", "Invalid P-256 public key", None))?;
    let verifying_key = VerifyingKey::from(&pub_key);

    let sig_bytes = URL_SAFE_NO_PAD
        .decode(parts[2])
        .map_err(|_| BouncerError::api("invalid_signature", "Invalid signature encoding", None))?;
    let signature = Signature::from_slice(&sig_bytes)
        .map_err(|_| BouncerError::api("invalid_signature", "Invalid ES256 signature bytes", None))?;

    let signing_input = format!("{}.{}", parts[0], parts[1]);
    verifying_key
        .verify(signing_input.as_bytes(), &signature)
        .map_err(|_| {
            BouncerError::api(
                "invalid_signature",
                "ID token signature verification failed",
                None,
            )
        })?;

    let payload_bytes = URL_SAFE_NO_PAD
        .decode(parts[1])
        .map_err(|_| BouncerError::api("invalid_token", "Invalid JWT payload encoding", None))?;
    let claims: IdTokenClaims = serde_json::from_slice(&payload_bytes)?;

    if claims.iss != expected_issuer.trim_end_matches('/') {
        return Err(BouncerError::api(
            "invalid_issuer",
            "ID token issuer mismatch",
            None,
        ));
    }

    let aud_ok = match &claims.aud {
        serde_json::Value::String(s) => s == expected_audience,
        serde_json::Value::Array(arr) => arr
            .iter()
            .any(|v| v.as_str() == Some(expected_audience)),
        _ => false,
    };
    if !aud_ok {
        return Err(BouncerError::api(
            "invalid_audience",
            "ID token audience mismatch",
            None,
        ));
    }

    if let Some(want_cfg) = expected_config_id {
        if claims.config_id.as_deref() != Some(want_cfg) {
            return Err(BouncerError::api(
                "config_mismatch",
                format!(
                    "ID token config_id mismatch: expected \"{want_cfg}\", got \"{}\"",
                    claims.config_id.as_deref().unwrap_or("")
                ),
                None,
            ));
        }
    }

    let now_sec = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    const SKEW: i64 = 60;
    if claims.exp + SKEW < now_sec {
        return Err(BouncerError::api(
            "token_expired",
            "ID token has expired",
            None,
        ));
    }
    if claims.iat - SKEW > now_sec {
        return Err(BouncerError::api(
            "invalid_token",
            "ID token issued in the future",
            None,
        ));
    }

    Ok(claims)
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::signature::Signer as _;
    use p256::ecdsa::SigningKey;
    use p256::SecretKey;

    fn sign_test_jwt(signing_key: &SigningKey, kid: &str, claims: &serde_json::Value) -> String {
        let header = serde_json::json!({"alg": "ES256", "typ": "JWT", "kid": kid});
        let h = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
        let p = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap());
        let sig: Signature = signing_key.sign(format!("{h}.{p}").as_bytes());
        format!("{h}.{p}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()))
    }

    #[test]
    fn policy_hashing_is_deterministic_and_private() {
        let p1 = compute_policy(
            "https://app.example.com",
            true,
            &["bob@example.com".into(), "Alice@Example.com ".into()],
        );
        let p2 = compute_policy(
            "https://app.example.com",
            true,
            &["alice@example.com".into(), "bob@example.com".into()],
        );
        assert_eq!(p1.policy_hash, p2.policy_hash);
        assert_eq!(p1.encoded, p2.encoded);
        assert_eq!(p1.policy.admin_hashes.len(), 2);
        assert!(!p1.canonical_json.contains("alice@example.com"));
    }

    #[test]
    fn verifies_es256_and_rejects_policy_mismatch() {
        let secret = SecretKey::random(&mut rand::thread_rng());
        let signing = SigningKey::from(&secret);
        let mut jwk: serde_json::Value =
            serde_json::from_str(&secret.public_key().to_jwk_string()).unwrap();
        jwk["kid"] = serde_json::json!("k1");
        let jwks = JwksDoc { keys: vec![jwk] };

        let origin = "http://127.0.0.1";
        let pol = compute_policy(origin, true, &["admin@example.com".into()]);
        let bad_pol = compute_policy(origin, false, &[]);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;

        let good_jwt = sign_test_jwt(
            &signing,
            "k1",
            &serde_json::json!({
                "iss": DEFAULT_ISSUER,
                "sub": "usr_rust_1",
                "aud": origin,
                "iat": now,
                "exp": now + 3600,
                "role": "admin",
                "config_id": "cfg_good",
                "policy_hash": pol.policy_hash,
            }),
        );
        let claims = verify_es256_jwt(
            &good_jwt,
            &jwks,
            DEFAULT_ISSUER,
            origin,
            Some("cfg_good"),
        )
        .expect("valid jwt should verify");
        assert_eq!(claims.sub, "usr_rust_1");
        assert_eq!(claims.role, "admin");

        // Stored tokens stay valid when verifying without strict config_id
        verify_es256_jwt(&good_jwt, &jwks, DEFAULT_ISSUER, origin, None)
            .expect("stored jwt should remain valid across config updates");

        let tampered_jwt = sign_test_jwt(
            &signing,
            "k1",
            &serde_json::json!({
                "iss": DEFAULT_ISSUER,
                "sub": "usr_rust_1",
                "aud": origin,
                "iat": now,
                "exp": now + 3600,
                "role": "member",
                "config_id": "cfg_mallory",
                "policy_hash": bad_pol.policy_hash,
            }),
        );
        let err = verify_es256_jwt(
            &tampered_jwt,
            &jwks,
            DEFAULT_ISSUER,
            origin,
            Some("cfg_good"),
        )
        .unwrap_err();
        assert_eq!(err.code(), Some("config_mismatch"));
    }

    #[test]
    fn orgs_and_rbac_policy_canonicalization_matches_cross_sdk_spec() {
        let legacy = compute_policy("https://app.example.com", false, &[]);
        assert_eq!(
            legacy.canonical_json,
            r#"{"v":1,"waitlist":false,"admin_hashes":[]}"#
        );

        let mut roles = BTreeMap::new();
        roles.insert(
            "Editor".to_string(),
            vec![
                "posts:write".into(),
                "posts:read".into(),
                "posts:read".into(),
            ],
        );
        roles.insert("viewer".to_string(), vec!["posts:read".into()]);

        let rbac = compute_policy_with_options(&PolicyOptions {
            origin: "https://app.example.com".into(),
            waitlist: false,
            admins: vec![],
            orgs: true,
            default_role: Some("Viewer".into()),
            multiple_roles: true,
            roles,
            ..Default::default()
        });
        assert_eq!(
            rbac.canonical_json,
            r#"{"v":1,"waitlist":false,"admin_hashes":[],"orgs":true,"default_role":"viewer","multiple_roles":true,"roles":{"editor":["posts:read","posts:write"],"viewer":["posts:read"]}}"#
        );

        let dom = compute_policy_with_options(&PolicyOptions {
            origin: "https://app.example.com".into(),
            waitlist: true,
            allowed_domains: vec!["@Acme.com".into(), "acme.com".into()],
            waitlist_mode: Some("app".into()),
            ..Default::default()
        });
        assert!(!dom.canonical_json.contains("acme.com"));
        assert_eq!(dom.policy.allowed_domain_hashes.len(), 1);
        assert_eq!(dom.policy.waitlist_mode.as_deref(), Some("app"));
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
                post_logout_redirect_uri: Some(
                    "https://browsish.semistrict.com/signed-out".into(),
                ),
                id_token_hint: Some("id.jwt.hint".into()),
                state: Some("bye_rs".into()),
            })
            .unwrap();

        let parsed = Url::parse(&logout_url).unwrap();
        assert_eq!(parsed.path(), "/oauth/logout");
        let pairs: BTreeMap<String, String> = parsed
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        assert_eq!(
            pairs.get("client_id").map(String::as_str),
            Some("https://browsish.semistrict.com")
        );
        assert_eq!(
            pairs.get("post_logout_redirect_uri").map(String::as_str),
            Some("https://browsish.semistrict.com/signed-out")
        );
        assert_eq!(
            pairs.get("id_token_hint").map(String::as_str),
            Some("id.jwt.hint")
        );
        assert_eq!(pairs.get("state").map(String::as_str), Some("bye_rs"));
    }
}
