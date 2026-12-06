//! Rust client for [Bouncer](https://bouncer.semistrict.com): passwordless OIDC sign-in,
//! CLI / device login, ML-DSA-65 token verification and the management API.
//!
//! Implements the app protocol in `docs/app-protocol.md`. An app is its origin
//! (`https://<host>`), which is also its `client_id`:
//!
//! - **Web app** (`BouncerOptions::origin_key = Some(..)`): serves
//!   [`BouncerClient::well_known_bouncer_json`] at [`WELL_KNOWN_PATH`] with
//!   [`WELL_KNOWN_RESPONSE_HEADERS`] (publishing its ML-DSA-65 public key and its policy sealed to
//!   Bouncer), authenticates token requests with an RFC 7523 client assertion, and calls the
//!   management API with an [app token](BouncerClient::app_token).
//! - **Native client** (`origin_key = None`): a CLI or desktop app acting as a public client of
//!   an https origin whose policy sets `native_clients`. It signs in with
//!   [`BouncerClient::login_cli`] (loopback) or [`BouncerClient::login_device`] using PKCE only.

mod access_token;
mod client;
mod encoding;
mod error;
mod jwt;
mod loopback;
mod management;
mod origin_key;
mod policy;
mod types;
mod well_known;

pub use client::{BouncerClient, BouncerOptions, DEFAULT_ISSUER};
pub use error::BouncerError;
pub use jwt::{AccessTokenClaims, IdTokenClaims, VerifyAccessTokenOptions, VerifyIdTokenOptions};
pub use management::{
    ACT_SUB_HEADER, AddOrgMemberParams, CreateOrgInvitationParams, CreateOrgParams, Management,
    OrgEntry, OrgInvitation, OrgMember, OrgMembershipSummary, OrgRole, OrgRolesList,
    OrgWithMembership, Organization, RoleSlugRef, UpdateOrgMemberParams, UpdateOrgParams,
    UpsertOrgRoleParams,
};
pub use origin_key::{
    CLIENT_ASSERTION_TTL_SECS, CLIENT_ASSERTION_TYPE, ML_DSA_65, ORIGIN_SEED_PREFIX, OriginKey,
    OriginKeyConfig, WellKnownKey, sign_client_assertion,
};
pub use policy::{
    AccessTokenFormat, AppPolicy, ML_KEM_768, POLICY_SEAL_ALG, PolicyEncryptionKey, SealedPolicy,
    WaitlistMode, seal_policy,
};
pub use types::{
    AuthResult, AuthUrlOptions, AuthorizationUrlResult, BouncerUser, DeviceAuth,
    ExchangeCodeOptions, LogoutOptions, LogoutUrlOptions, UserInfo,
};
pub use well_known::{WELL_KNOWN_PATH, WELL_KNOWN_RESPONSE_HEADERS, WellKnownBouncerJson};
