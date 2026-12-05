use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen as _, SerDes as _, Signer as _, Verifier as _};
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
pub const PQ_ALG: &str = "ML-DSA-65";
pub const PQ_AUTH_SCHEME: &str = "Bouncer-PQ";
pub const PQ_SEED_PREFIX: &str = "bqs_";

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
    /// Optional Post-Quantum NIST FIPS 204 `ML-DSA-65` keypair for `Bouncer-PQ` origin auth.
    pub origin_key: Option<OriginKeyConfig>,
}

#[derive(Debug, Clone)]
pub struct OriginKeyConfig {
    pub kid: String,
    pub seed: String,
    pub include_public_key_header: bool,
    pub require_pq_app_auth: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WellKnownPqKey {
    pub kid: String,
    pub alg: String,
    #[serde(rename = "use")]
    pub key_use: String,
    pub public_key: String,
}

#[derive(Debug, Clone)]
pub struct OriginKeyPair {
    pub alg: String,
    pub kid: String,
    pub seed: String,
    pub public_key: String,
    pub public_key_sha256: String,
    pub well_known_key: WellKnownPqKey,
    pub dns_txt_record: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct OriginVerificationKeySummary {
    pub kid: String,
    pub alg: String,
    pub pk_sha256: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct OriginVerificationResult {
    pub verified: bool,
    pub origin: String,
    pub app_id: String,
    pub algorithm: String,
    pub verification_method: String,
    pub source_url: String,
    #[serde(default)]
    pub require_pq_app_auth: bool,
    #[serde(default)]
    pub verified_at: i64,
    #[serde(default)]
    pub keys: Vec<OriginVerificationKeySummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessTokenClaims {
    pub iss: String,
    pub sub: String,
    pub aud: serde_json::Value,
    pub client_id: String,
    #[serde(default)]
    pub scope: String,
    pub exp: i64,
    pub iat: i64,
    #[serde(default)]
    pub jti: Option<String>,
    #[serde(default)]
    pub actor_type: Option<String>,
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
    #[serde(default)]
    pub policy_hash: Option<String>,
    #[serde(default)]
    pub config_id: Option<String>,
    /// Present when the user is an admin in the config the token was issued under. Whoever starts
    /// a login chooses that config, so trust `role` only after `expected_config_id`, and
    /// `admin_hash` only after `expected_config_id` or `expected_admin_hashes`.
    #[serde(default)]
    pub admin_hash: Option<String>,
}

#[derive(Debug, Default, Clone)]
pub struct VerifyAccessTokenOptions {
    pub audience: Vec<String>,
    pub resource: Option<String>,
    pub required_scopes: Vec<String>,
    /// Your own `config_id`; the token's `config_id` must equal it. Use it before trusting
    /// `role` or `permissions` on user tokens.
    pub expected_config_id: Option<String>,
    /// Your admins' hashes (`hash_admin_email`); a present `admin_hash` must be one of them. A
    /// token without `admin_hash` still passes, so this does not bind `role`: to treat a user as a
    /// listed admin, also require `admin_hash` to be present.
    pub expected_admin_hashes: Option<Vec<String>>,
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
            origin_key: None,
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
    typ: Option<String>,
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
    origin_key: Option<OriginKeyConfig>,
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
            origin_key: options.origin_key,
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
        let full_url = format!("{}{}", self.issuer, path);
        let raw_body = match body {
            Some(b) => Some(serde_json::to_vec(b)?),
            None => None,
        };
        let auth_header = if !access_token.is_empty() {
            format!("Bearer {access_token}")
        } else if let Some(ref ok) = self.origin_key {
            let pq_tok = sign_app_auth_token(
                &self.origin,
                &self.issuer,
                &ok.kid,
                &ok.seed,
                method.as_str(),
                &full_url,
                raw_body.as_deref().unwrap_or(&[]),
                None,
                ok.include_public_key_header,
                60,
            )?;
            format!("{PQ_AUTH_SCHEME} {pq_tok}")
        } else {
            return Err(BouncerError::api(
                "unauthorized",
                "Provide either a Bearer access_token or configure origin_key (ML-DSA-65) on BouncerClient",
                None,
            ));
        };

        let mut req = self
            .http
            .request(method, &full_url)
            .header("Authorization", auth_header)
            .header("Accept", "application/json");
        if let Some(bytes) = raw_body {
            req = req
                .header("Content-Type", "application/json")
                .body(bytes);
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

    // -----------------------------------------------------------------------
    // Post-Quantum (NIST FIPS 204 ML-DSA-65) Origin Auth & Token Verification
    // -----------------------------------------------------------------------

    /// Builds the JSON document to serve at `https://<origin>/.well-known/bouncer.json`.
    pub fn well_known_bouncer_json(&self) -> Result<serde_json::Value, BouncerError> {
        let mut keys = Vec::new();
        if let Some(ref ok) = self.origin_key {
            let kp = derive_origin_key_pair(&ok.seed, Some(&ok.kid))?;
            keys.push(kp.well_known_key);
        }
        let mut doc = serde_json::Map::new();
        doc.insert("version".into(), serde_json::json!(1));
        doc.insert("issuer".into(), serde_json::json!(self.issuer));
        doc.insert("keys".into(), serde_json::to_value(keys)?);
        if let Some(ref ok) = self.origin_key {
            if ok.require_pq_app_auth {
                doc.insert("require_pq_app_auth".into(), serde_json::json!(true));
            }
        }
        if self.orgs {
            doc.insert("orgs".into(), serde_json::json!(true));
        }
        if let Some(ref def) = self.default_role {
            if !def.is_empty() && def != "member" {
                doc.insert("default_role".into(), serde_json::json!(def));
            }
        }
        if self.multiple_roles {
            doc.insert("multiple_roles".into(), serde_json::json!(true));
        }
        if !self.roles.is_empty() {
            doc.insert("roles".into(), serde_json::json!(self.roles));
        }
        Ok(serde_json::Value::Object(doc))
    }

    /// Cryptographically claims and verifies this origin with Bouncer using ML-DSA-65 (`Bouncer-PQ`).
    pub async fn verify_origin(&self) -> Result<OriginVerificationResult, BouncerError> {
        if self.origin_key.is_none() {
            return Err(BouncerError::api(
                "invalid_config",
                "origin_key (ML-DSA-65) must be configured on BouncerClient to call verify_origin()",
                None,
            ));
        }
        let empty = serde_json::json!({});
        self.api_json("", reqwest::Method::POST, "/api/v1/origin/verify", Some(&empty))
            .await
    }

    pub async fn verify_id_token(&self, id_token: &str) -> Result<IdTokenClaims, BouncerError> {
        self.verify_id_token_with_config(id_token, None).await
    }

    /// Verifies a Bouncer access token issued for `options.resource` / `options.audience`:
    /// ML-DSA-65 `at+jwt` tokens offline against cached JWKS, opaque `bat_...` tokens by
    /// introspection. A token an origin client obtained for its own origin must also carry this
    /// client's `config_id` (whatever `options.expected_config_id` says), since its roles come
    /// from the config named in the authorization request, which anyone can choose.
    pub async fn verify_access_token(
        &self,
        access_token: &str,
        options: &VerifyAccessTokenOptions,
    ) -> Result<AccessTokenClaims, BouncerError> {
        let claims = if is_jwt(access_token) {
            self.verify_jwt_access_token(access_token, options).await?
        } else {
            self.verify_opaque_access_token(access_token, options)
                .await?
        };
        if is_same_origin_client_token(&claims) {
            check_access_token_config_id(&claims, &self.config_id().await?)?;
        }
        Ok(claims)
    }

    /// Asks Bouncer (`POST /oauth/introspect`, RFC 7662) whether `token` is active for
    /// `resource`: your RFC 8707 resource URI, or your origin for tokens issued without one.
    /// Returns the claims when active, `None` otherwise. Works for opaque and JWT access tokens;
    /// a revoked token stops being active within about a minute.
    pub async fn introspect(
        &self,
        token: &str,
        resource: &str,
    ) -> Result<Option<AccessTokenClaims>, BouncerError> {
        let res = self
            .http
            .post(format!("{}/oauth/introspect", self.issuer))
            .form(&[("token", token), ("resource", resource)])
            .header("Accept", "application/json")
            .send()
            .await?;
        let status = res.status();
        let text = res.text().await?;
        if !status.is_success() {
            let err: OAuthErrorBody = serde_json::from_str(&text).unwrap_or(OAuthErrorBody {
                error: "introspection_failed".into(),
                error_description: text,
            });
            return Err(BouncerError::api(
                if err.error.is_empty() {
                    "introspection_failed".into()
                } else {
                    err.error
                },
                err.error_description,
                Some(status.as_u16()),
            ));
        }
        introspection_claims(serde_json::from_str(&text)?)
    }

    async fn verify_opaque_access_token(
        &self,
        access_token: &str,
        options: &VerifyAccessTokenOptions,
    ) -> Result<AccessTokenClaims, BouncerError> {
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
        Err(BouncerError::api(
            "invalid_token",
            "Access token is not active: unknown, expired, revoked, or issued for another resource",
            Some(401),
        ))
    }

    async fn verify_jwt_access_token(
        &self,
        access_token: &str,
        options: &VerifyAccessTokenOptions,
    ) -> Result<AccessTokenClaims, BouncerError> {
        let jwks = self.get_jwks(false).await?;
        match verify_mldsa65_access_token(access_token, &jwks, &self.issuer, options) {
            Ok(claims) => Ok(claims),
            Err(BouncerError::Api { ref code, .. }) if code == "unknown_kid" => {
                let refreshed = self.get_jwks(true).await?;
                verify_mldsa65_access_token(access_token, &refreshed, &self.issuer, options)
            }
            Err(err) => Err(err),
        }
    }

    async fn verify_id_token_with_config(
        &self,
        id_token: &str,
        expected_config_id: Option<&str>,
    ) -> Result<IdTokenClaims, BouncerError> {
        let jwks = self.get_jwks(false).await?;
        match verify_mldsa65_jwt(id_token, &jwks, &self.issuer, &self.origin, expected_config_id) {
            Ok(claims) => Ok(claims),
            Err(BouncerError::Api { ref code, .. }) if code == "unknown_kid" => {
                let refreshed = self.get_jwks(true).await?;
                verify_mldsa65_jwt(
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

fn sha256_bytes_b64url(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    URL_SAFE_NO_PAD.encode(hasher.finalize())
}

fn decode_pq_seed(raw: &str) -> Result<[u8; 32], BouncerError> {
    let trimmed = raw.trim();
    let b64 = trimmed.strip_prefix(PQ_SEED_PREFIX).unwrap_or(trimmed);
    let bytes = URL_SAFE_NO_PAD.decode(b64).map_err(|_| {
        BouncerError::api("invalid_config", "Invalid ML-DSA-65 seed base64url encoding", None)
    })?;
    let seed: [u8; 32] = bytes.try_into().map_err(|_| {
        BouncerError::api("invalid_config", "ML-DSA-65 seed must be exactly 32 bytes", None)
    })?;
    Ok(seed)
}

/// Generates a new Post-Quantum NIST FIPS 204 `ML-DSA-65` origin keypair.
pub fn generate_origin_key_pair(kid: Option<&str>) -> Result<OriginKeyPair, BouncerError> {
    let mut seed = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut seed);
    let seed_str = format!("{PQ_SEED_PREFIX}{}", URL_SAFE_NO_PAD.encode(seed));
    derive_origin_key_pair(&seed_str, kid)
}

/// Deterministically derives a Post-Quantum NIST FIPS 204 `ML-DSA-65` origin keypair from a 32-byte `bqs_...` seed.
pub fn derive_origin_key_pair(
    seed_str: &str,
    kid: Option<&str>,
) -> Result<OriginKeyPair, BouncerError> {
    let seed = decode_pq_seed(seed_str)?;
    let (pk, _sk) = ml_dsa_65::KG::keygen_from_seed(&seed);
    let pk_bytes = pk.into_bytes();
    let pk_b64 = URL_SAFE_NO_PAD.encode(pk_bytes);
    let pk_sha256 = sha256_bytes_b64url(&pk_bytes);
    let resolved_kid = kid
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("pq_{}", &pk_sha256[..12]));
    let normalized_seed = format!("{PQ_SEED_PREFIX}{}", URL_SAFE_NO_PAD.encode(seed));
    Ok(OriginKeyPair {
        alg: PQ_ALG.to_string(),
        kid: resolved_kid.clone(),
        seed: normalized_seed,
        public_key: pk_b64.clone(),
        public_key_sha256: pk_sha256.clone(),
        well_known_key: WellKnownPqKey {
            kid: resolved_kid.clone(),
            alg: PQ_ALG.to_string(),
            key_use: "sig".to_string(),
            public_key: pk_b64,
        },
        dns_txt_record: format!(
            "v=bouncer1; alg={PQ_ALG}; kid={resolved_kid}; pk_sha256={pk_sha256}"
        ),
    })
}

/// Signs a short-lived, single-use, request-bound NIST FIPS 204 `ML-DSA-65` assertion (`Bouncer-PQ`).
#[allow(clippy::too_many_arguments)]
pub fn sign_app_auth_token(
    origin: &str,
    issuer: &str,
    kid: &str,
    seed_str: &str,
    method: &str,
    request_url: &str,
    body: &[u8],
    act_sub: Option<&str>,
    include_public_key_header: bool,
    ttl_sec: i64,
) -> Result<String, BouncerError> {
    let seed = decode_pq_seed(seed_str)?;
    let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&seed);
    let parsed_url = Url::parse(request_url)?;
    let htu = format!(
        "{}{}",
        parsed_url.origin().ascii_serialization(),
        parsed_url.path()
    );
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let ttl = if ttl_sec <= 0 || ttl_sec > 120 {
        60
    } else {
        ttl_sec
    };

    let mut header = serde_json::Map::new();
    header.insert("alg".into(), serde_json::json!(PQ_ALG));
    header.insert("typ".into(), serde_json::json!("bouncer-app-auth+jwt"));
    header.insert("kid".into(), serde_json::json!(kid));
    if include_public_key_header {
        header.insert(
            "pk".into(),
            serde_json::json!(URL_SAFE_NO_PAD.encode(pk.into_bytes())),
        );
    }

    let mut payload = serde_json::Map::new();
    payload.insert("iss".into(), serde_json::json!(origin));
    payload.insert(
        "aud".into(),
        serde_json::json!(issuer.trim_end_matches('/')),
    );
    payload.insert("iat".into(), serde_json::json!(now));
    payload.insert("exp".into(), serde_json::json!(now + ttl));
    payload.insert("jti".into(), serde_json::json!(random_b64url(18)));
    payload.insert("htm".into(), serde_json::json!(method.to_uppercase()));
    payload.insert("htu".into(), serde_json::json!(htu));
    payload.insert("bh".into(), serde_json::json!(sha256_bytes_b64url(body)));
    if let Some(sub) = act_sub {
        if !sub.is_empty() {
            payload.insert("act_sub".into(), serde_json::json!(sub));
        }
    }

    let h_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&serde_json::Value::Object(header))?);
    let p_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&serde_json::Value::Object(payload))?);
    let signing_input = format!("{h_b64}.{p_b64}");
    let sig = sk.try_sign(signing_input.as_bytes(), &[]).map_err(|_| {
        BouncerError::api("sign_failed", "ML-DSA-65 signing failed", None)
    })?;
    Ok(format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig)))
}

fn verify_mldsa65_jws(
    token: &str,
    jwks: &JwksDoc,
) -> Result<(JwtHeader, Vec<u8>), BouncerError> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(BouncerError::api("invalid_token", "Malformed JWT", None));
    }

    let header_bytes = URL_SAFE_NO_PAD
        .decode(parts[0])
        .map_err(|_| BouncerError::api("invalid_token", "Invalid JWT header encoding", None))?;
    let header: JwtHeader = serde_json::from_slice(&header_bytes)?;
    if header.alg != PQ_ALG {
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
    let alg = jwk_val.get("alg").and_then(|v| v.as_str()).unwrap_or("");
    if kty != "AKP" || alg != PQ_ALG {
        return Err(BouncerError::api(
            "invalid_token",
            "Unsupported JWK key type (expected AKP/ML-DSA-65)",
            None,
        ));
    }
    let pub_b64 = jwk_val
        .get("pub")
        .and_then(|v| v.as_str())
        .ok_or_else(|| BouncerError::api("invalid_token", "Missing JWK pub field", None))?;

    let pub_vec = URL_SAFE_NO_PAD
        .decode(pub_b64)
        .map_err(|_| BouncerError::api("invalid_token", "Invalid JWK pub encoding", None))?;
    let pub_arr: [u8; ml_dsa_65::PK_LEN] = pub_vec.try_into().map_err(|_| {
        BouncerError::api("invalid_token", "Invalid ML-DSA-65 public key length", None)
    })?;
    let pk = ml_dsa_65::PublicKey::try_from_bytes(pub_arr).map_err(|_| {
        BouncerError::api("invalid_token", "Invalid ML-DSA-65 public key", None)
    })?;

    let sig_vec = URL_SAFE_NO_PAD
        .decode(parts[2])
        .map_err(|_| BouncerError::api("invalid_signature", "Invalid signature encoding", None))?;
    let sig_arr: [u8; ml_dsa_65::SIG_LEN] = sig_vec.try_into().map_err(|_| {
        BouncerError::api("invalid_signature", "Invalid ML-DSA-65 signature length", None)
    })?;

    let signing_input = format!("{}.{}", parts[0], parts[1]);
    if !pk.verify(signing_input.as_bytes(), &sig_arr, &[]) {
        return Err(BouncerError::api(
            "invalid_signature",
            "JWT ML-DSA-65 signature verification failed",
            None,
        ));
    }

    let payload_bytes = URL_SAFE_NO_PAD
        .decode(parts[1])
        .map_err(|_| BouncerError::api("invalid_token", "Invalid JWT payload encoding", None))?;
    Ok((header, payload_bytes))
}

fn verify_mldsa65_jwt(
    token: &str,
    jwks: &JwksDoc,
    expected_issuer: &str,
    expected_audience: &str,
    expected_config_id: Option<&str>,
) -> Result<IdTokenClaims, BouncerError> {
    let (_header, payload_bytes) = verify_mldsa65_jws(token, jwks)?;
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

fn verify_mldsa65_access_token(
    token: &str,
    jwks: &JwksDoc,
    expected_issuer: &str,
    options: &VerifyAccessTokenOptions,
) -> Result<AccessTokenClaims, BouncerError> {
    let (header, payload_bytes) = verify_mldsa65_jws(token, jwks)?;
    let typ = header.typ.as_deref().unwrap_or("").to_lowercase();
    if typ != "at+jwt" && typ != "application/at+jwt" {
        return Err(BouncerError::api(
            "invalid_token",
            format!("Invalid access token typ \"{typ}\" (expected \"at+jwt\")"),
            None,
        ));
    }
    let claims: AccessTokenClaims = serde_json::from_slice(&payload_bytes)?;
    check_access_token_claims(&claims, expected_issuer, options)?;
    Ok(claims)
}

/// `raw`'s origin as Bouncer writes it (lowercase host, no default port), if it is an http(s) URL.
fn canonical_origin(raw: &str) -> Option<String> {
    let url = Url::parse(raw).ok()?;
    if url.scheme() != "https" && url.scheme() != "http" {
        return None;
    }
    Some(url.origin().ascii_serialization())
}

/// Whether an origin client (`client_id` is an exact origin) obtained this token for an audience
/// on that same origin. Its roles then come from whatever config the authorization request
/// named, so they are trustworthy only under the app's own config.
fn is_same_origin_client_token(claims: &AccessTokenClaims) -> bool {
    let Some(client_origin) = canonical_origin(&claims.client_id) else {
        return false;
    };
    if client_origin != claims.client_id {
        return false;
    }
    let auds: Vec<&str> = match &claims.aud {
        serde_json::Value::String(s) => vec![s.as_str()],
        serde_json::Value::Array(arr) => arr.iter().filter_map(|v| v.as_str()).collect(),
        _ => Vec::new(),
    };
    auds.iter()
        .any(|aud| canonical_origin(aud).as_deref() == Some(client_origin.as_str()))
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

fn expected_audiences(options: &VerifyAccessTokenOptions) -> Result<Vec<String>, BouncerError> {
    let mut auds = options.audience.clone();
    if let Some(ref res) = options.resource {
        if !res.trim().is_empty() {
            auds.push(res.trim().to_string());
        }
    }
    if auds.is_empty() {
        return Err(BouncerError::api(
            "invalid_config",
            "verify_access_token requires audience or resource",
            None,
        ));
    }
    Ok(auds)
}

fn check_access_token_config_id(
    claims: &AccessTokenClaims,
    expected: &str,
) -> Result<(), BouncerError> {
    if claims.config_id.as_deref() != Some(expected) {
        return Err(BouncerError::api(
            "config_mismatch",
            format!(
                "Access token config_id mismatch: expected {expected:?}, got {:?}",
                claims.config_id.as_deref().unwrap_or("")
            ),
            None,
        ));
    }
    Ok(())
}

/// The checks every access token's claims must pass, whether they came from a verified JWT
/// payload or an introspection response.
fn check_access_token_claims(
    claims: &AccessTokenClaims,
    expected_issuer: &str,
    options: &VerifyAccessTokenOptions,
) -> Result<(), BouncerError> {
    if claims.iss != expected_issuer.trim_end_matches('/') {
        return Err(BouncerError::api(
            "invalid_issuer",
            "Access token issuer mismatch",
            None,
        ));
    }

    let expected_auds = expected_audiences(options)?;
    let aud_ok = expected_auds.iter().any(|want| match &claims.aud {
        serde_json::Value::String(s) => s == want,
        serde_json::Value::Array(arr) => arr.iter().any(|v| v.as_str() == Some(want.as_str())),
        _ => false,
    });
    if !aud_ok {
        return Err(BouncerError::api(
            "invalid_audience",
            "Access token audience mismatch",
            None,
        ));
    }
    if claims.sub.is_empty() || claims.client_id.is_empty() {
        return Err(BouncerError::api(
            "invalid_token",
            "Access token missing sub or client_id",
            None,
        ));
    }
    if let Some(want_cfg) = options.expected_config_id.as_deref() {
        check_access_token_config_id(claims, want_cfg)?;
    }
    if let (Some(allowed), Some(hash)) = (&options.expected_admin_hashes, &claims.admin_hash) {
        if !hash.is_empty() && !allowed.contains(hash) {
            return Err(BouncerError::api(
                "policy_mismatch",
                "Access token admin_hash is not in this client's configured admins list",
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
            "Access token has expired",
            None,
        ));
    }
    if claims.iat - SKEW > now_sec {
        return Err(BouncerError::api(
            "invalid_token",
            "Access token issued in the future",
            None,
        ));
    }

    if !options.required_scopes.is_empty() {
        let granted: BTreeSet<&str> = claims.scope.split_whitespace().collect();
        for req_scope in &options.required_scopes {
            if !granted.contains(req_scope.as_str()) {
                return Err(BouncerError::api(
                    "insufficient_scope",
                    format!("Access token missing required scope: {req_scope}"),
                    Some(403),
                ));
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sign_test_jwt(
        sk: &ml_dsa_65::PrivateKey,
        kid: &str,
        typ: &str,
        claims: &serde_json::Value,
    ) -> String {
        let header = serde_json::json!({"alg": PQ_ALG, "typ": typ, "kid": kid});
        let h = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
        let p = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap());
        let sig = sk.try_sign(format!("{h}.{p}").as_bytes(), &[]).unwrap();
        format!("{h}.{p}.{}", URL_SAFE_NO_PAD.encode(sig))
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
    fn verifies_mldsa65_and_rejects_policy_mismatch() {
        let (pk, sk) = ml_dsa_65::try_keygen().unwrap();
        let jwk = serde_json::json!({
            "kty": "AKP",
            "alg": PQ_ALG,
            "use": "sig",
            "kid": "k1",
            "pub": URL_SAFE_NO_PAD.encode(pk.into_bytes()),
        });
        let jwks = JwksDoc { keys: vec![jwk] };

        let origin = "http://127.0.0.1";
        let pol = compute_policy(origin, true, &["admin@example.com".into()]);
        let bad_pol = compute_policy(origin, false, &[]);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;

        let good_jwt = sign_test_jwt(
            &sk,
            "k1",
            "JWT",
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
        let claims = verify_mldsa65_jwt(
            &good_jwt,
            &jwks,
            DEFAULT_ISSUER,
            origin,
            Some("cfg_good"),
        )
        .expect("valid ML-DSA-65 jwt should verify");
        assert_eq!(claims.sub, "usr_rust_1");
        assert_eq!(claims.role, "admin");

        // Stored tokens stay valid when verifying without strict config_id
        verify_mldsa65_jwt(&good_jwt, &jwks, DEFAULT_ISSUER, origin, None)
            .expect("stored jwt should remain valid across config updates");

        let tampered_jwt = sign_test_jwt(
            &sk,
            "k1",
            "JWT",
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
        let err = verify_mldsa65_jwt(
            &tampered_jwt,
            &jwks,
            DEFAULT_ISSUER,
            origin,
            Some("cfg_good"),
        )
        .unwrap_err();
        assert_eq!(err.code(), Some("config_mismatch"));

        // Verify ML-DSA-65 `at+jwt` access token
        let at_jwt = sign_test_jwt(
            &sk,
            "k1",
            "at+jwt",
            &serde_json::json!({
                "iss": DEFAULT_ISSUER,
                "sub": "agt_rust_1",
                "aud": "https://api.example.com/mcp",
                "client_id": "bnc_cli_rs",
                "scope": "mcp:tools read:data",
                "iat": now,
                "exp": now + 3600,
                "actor_type": "agent",
            }),
        );
        let at_claims = verify_mldsa65_access_token(
            &at_jwt,
            &jwks,
            DEFAULT_ISSUER,
            &VerifyAccessTokenOptions {
                resource: Some("https://api.example.com/mcp".into()),
                required_scopes: vec!["mcp:tools".into()],
                ..Default::default()
            },
        )
        .expect("valid ML-DSA-65 at+jwt should verify");
        assert_eq!(at_claims.sub, "agt_rust_1");
        assert_eq!(at_claims.actor_type.as_deref(), Some("agent"));

        // A user token issued under someone else's config for this origin must not bind to ours.
        let origin = "https://api.example.com";
        let own_admin_hashes = vec![hash_admin_email(origin, "owner@acme.com")];
        let user_at = |sub: &str, config_id: &str, admin_hash: &str| {
            sign_test_jwt(
                &sk,
                "k1",
                "at+jwt",
                &serde_json::json!({
                    "iss": DEFAULT_ISSUER,
                    "sub": sub,
                    "aud": "https://api.example.com/mcp",
                    "client_id": origin,
                    "scope": "openid",
                    "iat": now,
                    "exp": now + 3600,
                    "actor_type": "user",
                    "role": "admin",
                    "policy_hash": "ph",
                    "config_id": config_id,
                    "admin_hash": admin_hash,
                }),
            )
        };
        let forged = user_at(
            "usr_mallory",
            "cfg_forged",
            &hash_admin_email(origin, "mallory@evil.test"),
        );
        let owner = user_at("usr_owner", "cfg_own", &own_admin_hashes[0]);
        let bound = |expected_config_id: Option<&str>,
                     expected_admin_hashes: Option<Vec<String>>| {
            VerifyAccessTokenOptions {
                resource: Some("https://api.example.com/mcp".into()),
                expected_config_id: expected_config_id.map(str::to_owned),
                expected_admin_hashes,
                ..Default::default()
            }
        };

        let err = verify_mldsa65_access_token(
            &forged,
            &jwks,
            DEFAULT_ISSUER,
            &bound(Some("cfg_own"), None),
        )
        .unwrap_err();
        assert_eq!(err.code(), Some("config_mismatch"));
        let err = verify_mldsa65_access_token(
            &forged,
            &jwks,
            DEFAULT_ISSUER,
            &bound(None, Some(own_admin_hashes.clone())),
        )
        .unwrap_err();
        assert_eq!(err.code(), Some("policy_mismatch"));

        let owner_claims = verify_mldsa65_access_token(
            &owner,
            &jwks,
            DEFAULT_ISSUER,
            &bound(Some("cfg_own"), Some(own_admin_hashes.clone())),
        )
        .expect("owner token bound to our config should verify");
        assert_eq!(owner_claims.config_id.as_deref(), Some("cfg_own"));
        assert_eq!(owner_claims.policy_hash.as_deref(), Some("ph"));
        assert_eq!(
            owner_claims.admin_hash.as_deref(),
            Some(own_admin_hashes[0].as_str())
        );
    }

    #[test]
    fn pq_origin_keygen_matches_cross_sdk_fips204_vector() {
        let vec_kp = derive_origin_key_pair(
            "bqs_AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA",
            Some("vec_1"),
        )
        .unwrap();
        assert_eq!(
            vec_kp.public_key_sha256,
            "6TNpf3o9ZxuMKURSRlIw1NQz0zev0luZ26iEF1VBqFU"
        );
        assert!(vec_kp
            .dns_txt_record
            .contains("v=bouncer1; alg=ML-DSA-65; kid=vec_1; pk_sha256="));

        let fresh = generate_origin_key_pair(Some("pq_rs_1")).unwrap();
        assert_eq!(fresh.alg, PQ_ALG);
        assert!(fresh.seed.starts_with(PQ_SEED_PREFIX));

        let client = BouncerClient::new(BouncerOptions {
            origin: "https://rust-app.example.com".into(),
            orgs: true,
            origin_key: Some(OriginKeyConfig {
                kid: fresh.kid.clone(),
                seed: fresh.seed.clone(),
                include_public_key_header: false,
                require_pq_app_auth: true,
            }),
            ..Default::default()
        })
        .unwrap();
        let wk = client.well_known_bouncer_json().unwrap();
        assert_eq!(wk["require_pq_app_auth"], serde_json::json!(true));
        assert_eq!(wk["orgs"], serde_json::json!(true));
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

    fn opaque_claims(overrides: serde_json::Value) -> serde_json::Value {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let mut body = serde_json::json!({
            "active": true,
            "token_type": "Bearer",
            "iss": DEFAULT_ISSUER,
            "sub": "usr_1",
            "aud": "https://app.example/mcp",
            "client_id": "https://app.example",
            "scope": "openid mcp:read",
            "iat": now,
            "exp": now + 3600,
            "config_id": "cfg_own_12345678",
        });
        for (k, v) in overrides.as_object().unwrap() {
            body[k] = v.clone();
        }
        body
    }

    fn api_code(err: BouncerError) -> String {
        match err {
            BouncerError::Api { code, .. } => code,
            other => panic!("expected an API error, got {other:?}"),
        }
    }

    #[test]
    fn introspection_results_pass_the_jwt_claim_checks() {
        assert!(is_jwt("aGVhZGVy.cGF5bG9hZA.c2ln"));
        assert!(!is_jwt("bat_q2VQ8vY0m6dJrFj3s9zN1xKpLwT4uHcB7eGiOaRyS5k"));

        let options = VerifyAccessTokenOptions {
            audience: vec!["https://app.example/mcp".into()],
            resource: None,
            required_scopes: vec!["mcp:read".into()],
            ..Default::default()
        };
        let claims = introspection_claims(opaque_claims(serde_json::json!({})))
            .unwrap()
            .expect("active");
        check_access_token_claims(&claims, DEFAULT_ISSUER, &options).unwrap();
        check_access_token_config_id(&claims, "cfg_own_12345678").unwrap();

        // Only a literal `active: true` yields claims
        assert!(
            introspection_claims(serde_json::json!({"active": false}))
                .unwrap()
                .is_none()
        );
        assert!(
            introspection_claims(opaque_claims(serde_json::json!({"active": "true"})))
                .unwrap()
                .is_none()
        );

        for (overrides, code) in [
            (
                serde_json::json!({"iss": "https://evil.test"}),
                "invalid_issuer",
            ),
            (
                serde_json::json!({"aud": "https://other.example/mcp"}),
                "invalid_audience",
            ),
            (serde_json::json!({"exp": 1000}), "token_expired"),
            (serde_json::json!({"scope": "openid"}), "insufficient_scope"),
        ] {
            let claims = introspection_claims(opaque_claims(overrides))
                .unwrap()
                .unwrap();
            let err = check_access_token_claims(&claims, DEFAULT_ISSUER, &options).unwrap_err();
            assert_eq!(api_code(err), code);
        }

        // The binding options apply to introspected claims as they do to a JWT payload
        let bound = VerifyAccessTokenOptions {
            expected_config_id: Some("cfg_other_1234".into()),
            ..options.clone()
        };
        let err = check_access_token_claims(&claims, DEFAULT_ISSUER, &bound).unwrap_err();
        assert_eq!(api_code(err), "config_mismatch");
        let admins = VerifyAccessTokenOptions {
            expected_admin_hashes: Some(vec!["not-this-admin".into()]),
            ..options.clone()
        };
        let with_admin = introspection_claims(opaque_claims(
            serde_json::json!({"admin_hash": "someone-else"}),
        ))
        .unwrap()
        .unwrap();
        let err = check_access_token_claims(&with_admin, DEFAULT_ISSUER, &admins).unwrap_err();
        assert_eq!(api_code(err), "policy_mismatch");

        // Same-origin binding follows the token's own claims
        assert!(is_same_origin_client_token(&claims));
        let agent = introspection_claims(opaque_claims(
            serde_json::json!({"client_id": "cli_agent"}),
        ))
        .unwrap()
        .unwrap();
        assert!(!is_same_origin_client_token(&agent));
        let cross = introspection_claims(opaque_claims(
            serde_json::json!({"client_id": "https://other.example"}),
        ))
        .unwrap()
        .unwrap();
        assert!(!is_same_origin_client_token(&cross));
        let upper_aud = introspection_claims(opaque_claims(
            serde_json::json!({"aud": "https://APP.example:443/mcp"}),
        ))
        .unwrap()
        .unwrap();
        assert!(is_same_origin_client_token(&upper_aud));

        let forged = introspection_claims(opaque_claims(
            serde_json::json!({"config_id": "cfg_attacker_123"}),
        ))
        .unwrap()
        .unwrap();
        assert_eq!(
            api_code(check_access_token_config_id(&forged, "cfg_own_12345678").unwrap_err()),
            "config_mismatch"
        );
    }
}
