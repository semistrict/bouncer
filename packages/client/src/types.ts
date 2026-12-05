export const DEFAULT_BOUNCER_ISSUER = "https://bouncer.semistrict.com";

export type BouncerMetadata = Record<string, string | number | boolean | null>;

export interface PublicJwk {
  kty: "AKP";
  alg: "ML-DSA-65";
  use?: string;
  kid?: string;
  /** Base64url-encoded 1952-byte FIPS 204 ML-DSA-65 public key (IETF JOSE AKP). */
  pub: string;
}

export interface JwksDocument {
  keys: PublicJwk[];
}

export interface OidcDiscoveryDocument {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  registration_endpoint?: string;
  device_authorization_endpoint?: string;
  userinfo_endpoint: string;
  jwks_uri: string;
  revocation_endpoint: string;
  end_session_endpoint?: string;
  response_types_supported: string[];
  grant_types_supported?: string[];
  subject_types_supported: string[];
  id_token_signing_alg_values_supported: string[];
  access_token_signing_alg_values_supported?: string[];
  origin_auth_alg_values_supported?: string[];
  scopes_supported: string[];
  token_endpoint_auth_methods_supported: string[];
  code_challenge_methods_supported: string[];
  client_id_metadata_document_supported?: boolean;
  claims_supported: string[];
}

export interface BouncerIdTokenClaims {
  iss: string;
  sub: string;
  aud: string | string[];
  exp: number;
  iat: number;
  auth_time?: number;
  nonce?: string;
  /** Primary role slug (e.g. `"admin"`, `"member"`, or a custom role slug). */
  role: string;
  /** All assigned role slugs for the active context. */
  roles?: string[];
  /** Flattened, deduplicated permission slugs granted by `roles`. */
  permissions?: string[];
  /** `true` when `waitlist: true` with `waitlistMode: "app"` and the user is still queued. */
  waitlisted?: boolean;
  /** Active organization ID (when `orgs: true` and an org is selected). */
  org_id?: string;
  /** Active organization display name. */
  org_name?: string;
  /** User's first name (present only when `requestName: true`). */
  given_name?: string;
  /** User's last name (present only when `requestName: true`). */
  family_name?: string;
  /** User's full name (`given_name + " " + family_name`, present only when `requestName: true`). */
  name?: string;
  /** Per-app unique username (present only when `requestUsername: true`). */
  preferred_username?: string;
  /** `true` when `minAge` was verified via DOB check (raw date of birth is never shared). */
  age_verified?: boolean;
  /** Minimum age threshold verified by Bouncer (e.g. `18`), when `minAge` is configured. */
  min_age_verified?: number;
  policy_hash?: string;
  /** Server-stored configuration ID (`cfg_...`) from `POST /oauth/config`. */
  config_id?: string;
  /**
   * Salted hash of the user's email, present when the user is one of the `admins` in the config
   * or policy this token was issued under. That config is chosen by whoever started the login, so
   * trust it only after binding: `expectedConfigId` (your own `config_id`) or `expectedAdminHashes`.
   */
  admin_hash?: string;
  [key: string]: unknown;
}

/**
 * Verified claims of a Bouncer access token issued for an RFC 8707 `resource` or a
 * `client_credentials` grant: the payload of an ML-DSA-65 `at+jwt`, or the introspection result
 * of an opaque `bat_...` token.
 */
export interface BouncerAccessTokenClaims {
  iss: string;
  /** Pairwise user ID (`usr_...`) for users, or stable agent ID (`agt_...`) for `client_credentials`. */
  sub: string;
  /** RFC 8707 target resource URI / audience (e.g. `"https://flamingo.semistrict.com/mcp"`). */
  aud: string | string[];
  /** OAuth 2.1 `client_id` that obtained this token. */
  client_id: string;
  /** Space-separated granted scope string. */
  scope: string;
  exp: number;
  iat: number;
  jti?: string;
  /** Whether the token represents a human user or a headless `client_credentials` agent. */
  actor_type: "user" | "agent";
  /** Primary role slug. */
  role: string;
  /** All assigned role slugs. */
  roles?: string[];
  /** Flattened permission slugs resolved from roles + client permissions. */
  permissions?: string[];
  /** Active organization ID, if scoped to an organization. */
  org_id?: string;
  /** Active organization display name, if scoped to an organization. */
  org_name?: string;
  /** Display name (user full name or agent display name). */
  name?: string;
  given_name?: string;
  family_name?: string;
  /** Per-app username (for users) or agent handle. */
  preferred_username?: string;
  /** Optional agent display name (for `actor_type === "agent"`). */
  agent_name?: string;
  /** Optional agent kind / runtime (e.g. `"pi-durable"`). */
  agent_kind?: string;
  /** Public policy hash of the config or policy this user token was issued under. */
  policy_hash?: string;
  /** Server-stored configuration ID (`cfg_...`) this user token was issued under. */
  config_id?: string;
  /**
   * Salted hash of the user's email, present when the user is one of the `admins` in the config
   * or policy this token was issued under. That config is chosen by whoever started the login, so
   * trust `role` only after `expectedConfigId`, and `admin_hash` only after `expectedConfigId` or
   * `expectedAdminHashes`.
   */
  admin_hash?: string;
  waitlisted?: boolean;
  [key: string]: unknown;
}

/**
 * Binds a Bouncer token to the config it was issued under. Anyone can start a login for any
 * `client_id` with a config of their choosing, so `role`, `permissions`, and `admin_hash` mean
 * something only once the token is bound to your own config.
 */
export interface TokenBindingOptions {
  /**
   * Your own `config_id` (`BouncerClient.getConfigId()`); the token's `config_id` must equal it.
   * This is the binding to use before trusting `role` or `permissions`.
   */
  expectedConfigId?: string;
  /**
   * The token's `policy_hash` must equal it. `policy_hash` covers the public settings (waitlist,
   * orgs, roles, ...) but deliberately not `admins` or `allowedDomains`, so it does not bind
   * who is an admin or a member: use `expectedConfigId` or `expectedAdminHashes` for that.
   */
  expectedPolicyHash?: string;
  /**
   * Your admins' hashes (`hashAdminEmail(origin, email)`); a present `admin_hash` must be one of
   * them. A token without `admin_hash` still passes, so this does not bind `role`: to treat a
   * user as one of your listed admins, also require `admin_hash` to be present.
   */
  expectedAdminHashes?: string[];
}

/** Wire format of access tokens Bouncer mints for your resource server. */
export type AccessTokenFormat = "opaque" | "jwt";

/** RFC 7662 response from `POST /oauth/introspect`. Inactive tokens reveal nothing else. */
export type BouncerIntrospectionResponse =
  | ({ active: true; token_type: "Bearer" } & BouncerAccessTokenClaims)
  | { active: false };

export interface IntrospectTokenOptions {
  /** Bouncer issuer URL (defaults to `https://bouncer.semistrict.com`). */
  issuer?: string;
  /**
   * The audience the token must be issued for: your RFC 8707 resource URI (e.g.
   * `"https://myapp.com/mcp"`), or your origin for tokens issued without a resource.
   */
  resource: string;
  /** Custom `fetch` (default: the global `fetch`, resolved at call time). */
  fetch?: typeof fetch;
}

/**
 * Tokens an origin client obtained for its own origin carry roles from a requester-chosen config:
 * `BouncerClient.verifyAccessToken` always binds those to its own config_id, and the standalone
 * `verifyAccessToken` refuses them unless `expectedConfigId` is given.
 */
export interface VerifyAccessTokenOptions extends TokenBindingOptions {
  /** Expected audience (`aud`) or list of accepted audiences. */
  audience?: string | string[];
  /** Alias for `audience` (RFC 8707 resource URI, e.g. `"https://flamingo.semistrict.com/mcp"`). */
  resource?: string | string[];
  /** Optional scopes that MUST all be present in the token's `scope` claim. */
  requiredScopes?: string[];
  /** Clock skew tolerance in seconds (default `60`). */
  clockSkewSec?: number;
  /** Optional current Unix timestamp in seconds (for deterministic tests). */
  nowSec?: number;
}

export interface StandaloneVerifyAccessTokenOptions extends VerifyAccessTokenOptions {
  /** Expected Bouncer issuer URL (defaults to `https://bouncer.semistrict.com`). */
  issuer?: string;
  /** Optional pre-fetched JWKS document (skips network fetch if provided). */
  jwks?: JwksDocument;
  /** Custom `fetch` for JWKS and introspection (default: the global `fetch`, resolved at call time). */
  fetch?: typeof fetch;
  /** In-memory JWKS cache TTL in milliseconds (default 300000 = 5 minutes). */
  jwksCacheTtlMs?: number;
  /** JWKS URI (default: `<issuer>/.well-known/jwks.json`). */
  jwksUri?: string;
}

export interface BouncerPqPublicKeyEntry {
  kid: string;
  alg: "ML-DSA-65";
  use: "sig";
  public_key: string;
}

export interface BouncerOriginKeyConfig {
  /**
   * Key ID. Optional with a `seed`: defaults to `pq_` + the first 12 chars of the base64url
   * SHA-256 of the public key, as `generateOriginKeyPair` derives it. Required with `secretKey`.
   */
  kid?: string;
  /** Compact 32-byte FIPS 204 seed (`bqs_...` or Uint8Array). Preferred for env vars. */
  seed?: string | Uint8Array;
  /** Raw 4032-byte ML-DSA-65 secret key (base64url or Uint8Array). */
  secretKey?: string | Uint8Array;
  /** Set true when verifying via DNS TXT `_bouncer.<host>` (`pk_sha256` commitment) instead of `/.well-known/bouncer.json`. */
  includePublicKeyInHeader?: boolean;
}

export interface OriginVerificationResult {
  verified: true;
  algorithm: "ML-DSA-65";
  origin: string;
  app_id: string;
  kid: string;
  verification_method: "well_known" | "dns_txt" | "pinned";
  source_url: string;
  require_pq_app_auth: boolean;
  keys: Array<{ kid: string; alg: "ML-DSA-65"; pk_sha256: string }>;
  verified_at: number;
}

export interface BouncerOAuthClient {
  object: "oauth_client";
  client_id: string;
  registration_type: "static" | "dynamic";
  app_id: string | null;
  org_id: string | null;
  client_name: string;
  client_type: "public" | "confidential";
  token_endpoint_auth_method: "none" | "client_secret_basic" | "client_secret_post";
  client_secret_prefix: string | null;
  /** Present only once upon creation or secret rotation for confidential clients. */
  client_secret?: string;
  redirect_uris: string[];
  grant_types: string[];
  response_types: string[];
  scopes: string[];
  scope: string;
  allowed_resources: string[];
  role: string;
  roles: string[];
  permissions: string[];
  agent_name: string | null;
  agent_kind: string | null;
  metadata: BouncerMetadata;
  created_at: number;
  updated_at: number;
}

export interface CreateStaticClientParams {
  client_id?: string;
  client_name: string;
  client_type?: "public" | "confidential";
  token_endpoint_auth_method?: "none" | "client_secret_basic" | "client_secret_post";
  org_id?: string | null;
  redirect_uris?: string[];
  grant_types?: string[];
  scopes?: string[];
  scope?: string;
  allowed_resources?: string[];
  role?: string;
  roles?: string[];
  permissions?: string[];
  agent_name?: string | null;
  agent_kind?: string | null;
  metadata?: BouncerMetadata;
}

export interface UpdateStaticClientParams {
  client_name?: string;
  org_id?: string | null;
  redirect_uris?: string[];
  grant_types?: string[];
  scopes?: string[];
  scope?: string;
  allowed_resources?: string[];
  role?: string;
  roles?: string[];
  permissions?: string[];
  agent_name?: string | null;
  agent_kind?: string | null;
  metadata?: BouncerMetadata;
  rotate_secret?: boolean;
}

export interface BouncerUser {
  /** Deterministic, app-specific anonymous pairwise subject ID (never an email). */
  sub: string;
  /** Primary role slug for the active context (e.g. `"admin"`, `"member"`, `"editor"`). */
  role: string;
  /** All assigned role slugs for the active context. */
  roles: string[];
  /** Flattened, deduplicated permission slugs resolved from `roles`. */
  permissions: string[];
  /** Convenience boolean (`role === "admin"` or `"admin"` in `roles`). */
  isAdmin: boolean;
  /** `true` when `waitlistMode: "app"` and the user is currently queued on the waitlist. */
  waitlisted: boolean;
  /** Active organization ID when authenticated in an organization context. */
  orgId?: string;
  /** Active organization display name when authenticated in an organization context. */
  orgName?: string;
  /** First name (present only when `requestName: true`). */
  firstName?: string;
  /** Last name (present only when `requestName: true`). */
  lastName?: string;
  /** Full name (present only when `requestName: true`). */
  name?: string;
  /** Per-app unique username (present only when `requestUsername: true`). */
  username?: string;
  /** `true` when `minAge` was verified (raw date of birth is never shared). */
  ageVerified?: boolean;
  /** Minimum age threshold verified by Bouncer (e.g. `18`). */
  minAgeVerified?: number;
}

export interface TokenResponse {
  access_token: string;
  token_type: "Bearer";
  expires_in: number;
  scope: string;
  id_token: string;
  refresh_token?: string;
}

export interface BouncerAuthResult {
  /** Verified anonymous user identity (including org, roles, and permissions). */
  user: BouncerUser;
  /** Full cryptographically verified ML-DSA-65 ID token claims. */
  claims: BouncerIdTokenClaims;
  /** Verified ML-DSA-65 ID token JWT. */
  idToken: string;
  /** Opaque access token for `/oauth/userinfo`, `/api/v1/orgs/*`, or `/oauth/revoke`. */
  accessToken: string;
  /** Rotating 30-day refresh token (present when `offlineAccess: true`). */
  refreshToken?: string;
  /** Access token lifetime in seconds. */
  expiresIn: number;
  /** Granted scope string (e.g. `"openid"` or `"openid offline_access"`). */
  scope: string;
}

/**
 * RFC 8628 device authorization response. `startDeviceLogin` fills the two fields the RFC
 * makes optional: `interval` defaults to 5 seconds and `verification_uri_complete` to
 * `verification_uri` with `user_code` appended.
 */
export interface DeviceAuthorizationResponse {
  device_code: string;
  user_code: string;
  verification_uri: string;
  verification_uri_complete: string;
  expires_in: number;
  interval: number;
}

export interface UserInfoResponse {
  sub: string;
  role: string;
  roles: string[];
  permissions: string[];
  waitlisted: boolean;
  org_id?: string;
  org_name?: string;
  given_name?: string;
  family_name?: string;
  name?: string;
  preferred_username?: string;
  age_verified?: boolean;
  min_age_verified?: number;
  config_id?: string;
  policy_hash: string;
  /** Salted hash of the user's email, present when the user is one of the app's configured `admins`. */
  admin_hash?: string;
}

export interface JwksCacheEntry {
  doc: JwksDocument;
  fetchedAt: number;
}

/** A cached lookup result and when it stops being reused (ms since the epoch). */
export interface BouncerCacheEntry<T> {
  value: T;
  expiresAt: number;
}

/**
 * Lookups `BouncerClient` caches. By default every client in the isolate shares one, so clients
 * built per request (Workers, Durable Objects) reuse the `config_id`, discovery document, and
 * JWKS instead of refetching them. Entries are keyed by issuer URL, not by `fetch`: give a client
 * that reaches a different server under the same issuer URL its own `createBouncerClientCache()`.
 * Only completed lookups are cached (never a request in flight), each for a bounded time.
 */
export interface BouncerClientCache {
  /** `config_id` per issuer + `/oauth/config` payload (registration is idempotent). */
  readonly configIds: Map<string, BouncerCacheEntry<string>>;
  /** OpenID discovery document per issuer. */
  readonly discovery: Map<string, BouncerCacheEntry<OidcDiscoveryDocument>>;
  /** JWKS document per JWKS URI. */
  readonly jwks: Map<string, JwksCacheEntry>;
}

export interface BouncerClientConfig {
  /**
   * Your app or CLI origin URL (e.g. `"https://myapp.com"` or `"http://127.0.0.1"`).
   * Required (can also be passed as `clientId`).
   */
  origin?: string;
  /** Alias for `origin` (OIDC `client_id` equals your origin URL). */
  clientId?: string;
  /**
   * Default callback URL (must match `origin`, or any port on `127.0.0.1`/`localhost`
   * when `origin` is `"http://127.0.0.1"` or `"http://localhost"`).
   */
  redirectUri?: string;
  /** Require admin approval before issuing tokens (default `false`). */
  waitlist?: boolean;
  /**
   * Admin email addresses. Sent once in the HTTPS body of `POST /oauth/config` (never in a URL);
   * authorization requests carry only the resulting opaque `config_id`.
   * Admins bypass the waitlist, receive `role: "admin"`, and manage the waitlist in Bouncer.
   */
  admins?: string[];
  /**
   * Email domains (e.g. `["acme.com"]`) that automatically skip the waitlist queue as `"member"`.
   * Sent like `admins`: in the `POST /oauth/config` body, never in URLs.
   */
  allowedDomains?: string[];
  /**
   * Controls what happens when a user is waitlisted (`waitlist: true`):
   * - `"bouncer"` (default): Bouncer shows its own waitlist screen and does not issue tokens.
   * - `"app"`: User is added to the waitlist AND returned authenticated to your app with
   *   `user.waitlisted === true` so your app can render its own queued UI.
   */
  waitlistMode?: "bouncer" | "app";
  /** Enable multi-tenant Organizations, org picker on `/authorize`, and org JWT claims. */
  orgs?: boolean;
  /** Default role slug assigned to newly invited or auto-joined members (default `"member"`). */
  defaultRole?: string;
  /** Allow assigning multiple roles per organization membership (default `false`). */
  multipleRoles?: boolean;
  /**
   * Environment-level RBAC role-to-permissions map committed inside `bouncer_policy`
   * (e.g. `{ admin: ["org:manage", "posts:write"], editor: ["posts:write"], member: ["posts:read"] }`).
   */
  roles?: Record<string, string[]>;
  /**
   * Request the user's first and last name during sign-in (default `false`).
   * Email is still never shared; only `given_name`, `family_name`, and `name` are returned.
   */
  requestName?: boolean;
  /**
   * Request a unique per-app username during sign-in (default `false`).
   * Enforced uniquely per app and returned as `user.username` (`preferred_username`).
   */
  requestUsername?: boolean;
  /**
   * Minimum required age in years (integer `1`–`120`). Triggers a private date-of-birth check
   * on Bouncer and blocks underage users. Raw DOB is never shared — tokens only receive
   * `age_verified: true` and `min_age_verified`.
   */
  minAge?: number;
  /**
   * Format of the access tokens Bouncer mints for this origin as an RFC 8707 resource server
   * (MCP and `client_credentials` tokens), published as `bouncer.access_token_format` by
   * `getProtectedResourceMetadata()` and `getWellKnownBouncerJson()`. Default `"opaque"`: short
   * `bat_...` strings that `verifyAccessToken` introspects. `"jwt"` opts out to ML-DSA-65
   * `at+jwt` tokens (~4.6KB) verified offline.
   */
  accessTokenFormat?: AccessTokenFormat;
  /** Request rotating 30-day refresh tokens (`offline_access` scope) by default. */
  offlineAccess?: boolean;
  /** @internal Override issuer URL (defaults to `https://bouncer.semistrict.com`). */
  issuer?: string;
  /** Custom `fetch` (default: the global `fetch`, looked up on every call so later overrides apply). */
  fetch?: typeof fetch;
  /** Where `config_id`, discovery, and JWKS are cached (default: shared by every client in the isolate). */
  cache?: BouncerClientCache;
  /** In-memory JWKS cache TTL in milliseconds (default 300000 = 5 minutes). */
  jwksCacheTtlMs?: number;
  /**
   * Optional Post-Quantum (NIST FIPS 204 `ML-DSA-65`) origin keypair configuration.
   * When configured, management API calls (`createOrg`, `createClient`, `verifyOrigin`, etc.)
   * can be authenticated directly as the cryptographically verified app owner via
   * `Authorization: Bouncer-PQ <ml-dsa-65-jws>` by passing `null` as `accessToken`.
   */
  originKey?: BouncerOriginKeyConfig;
}

export interface CreateAuthorizationUrlOptions {
  /** Override `redirectUri` for this request. */
  redirectUri?: string;
  /** Override `offlineAccess` for this request. */
  offlineAccess?: boolean;
  /** CSRF state value echoed back to your callback (random if omitted). */
  state?: string;
  /**
   * Set `"login"` to force fresh email magic-link verification. Bouncer implements no other
   * OIDC `prompt` value, so others are not accepted here.
   */
  prompt?: "login";
  /** Pre-fill the email input on the Bouncer login screen. */
  loginHint?: string;
  /** Maximum Bouncer session age in seconds before forcing re-authentication. */
  maxAge?: number;
  /** Pre-select a specific organization ID during `/oauth/authorize` (skips org picker). */
  organizationId?: string;
}

export interface AuthorizationUrlResult {
  url: string;
  state: string;
  codeVerifier: string;
  codeChallenge: string;
  configId: string;
}

export interface ExchangeCodeParams {
  code: string;
  codeVerifier: string;
  redirectUri?: string;
  maxAge?: number;
  clockSkewSec?: number;
}

export interface RefreshTokenParams {
  refreshToken: string;
  /** Switch active organization context without re-authenticating (when `orgs: true`). */
  organizationId?: string;
  clockSkewSec?: number;
}

export interface StartDeviceLoginOptions {
  /** Override `offlineAccess` (defaults to `true` for device login). */
  offlineAccess?: boolean;
}

export interface PollDeviceLoginParams {
  deviceCode: string;
  /** Poll interval in seconds (default: the `interval` from `startDeviceLogin`, else 5). */
  intervalSec?: number;
  /** Optional AbortSignal to cancel polling. */
  signal?: AbortSignal;
  clockSkewSec?: number;
}

/** One device-code poll: still waiting (poll again after `intervalSec`), or signed in. */
export type DeviceLoginPollResult =
  | { status: "pending"; intervalSec: number }
  | { status: "approved"; result: BouncerAuthResult };

export interface ClientCredentialsTokenParams {
  /** Static OAuth client ID (`cli_...`). */
  clientId: string;
  /** Client secret (`bcs_...`). */
  clientSecret: string;
  /** RFC 8707 resource URI the token is for (default: the client's first allowed resource). */
  resource?: string;
  /** Space-separated scopes, or a list (default: all of the client's scopes). */
  scope?: string | string[];
  /** How to send the credentials (default `client_secret_basic`). */
  authMethod?: "client_secret_basic" | "client_secret_post";
}

export interface ClientCredentialsTokenResult {
  accessToken: string;
  tokenType: "Bearer";
  expiresIn: number;
  scope: string;
  /** Verified `at+jwt` claims, present when `resource` was passed (the expected audience). */
  claims?: BouncerAccessTokenClaims;
}

export interface CreateLogoutUrlOptions {
  /**
   * Optional URL on your app origin to return to after Bouncer clears its session cookie
   * (e.g. `"https://myapp.com/"` or `"https://myapp.com/signed-out"`).
   */
  postLogoutRedirectUri?: string;
  /** Optional previously issued ML-DSA-65 ID token JWT for this client (expired tokens are accepted). */
  idTokenHint?: string;
  /** Optional opaque state echoed back as `?state=...` on `postLogoutRedirectUri`. */
  state?: string;
}

export interface LogoutOptions extends CreateLogoutUrlOptions {
  /** Optional refresh token to revoke server-side via `/oauth/revoke` before redirecting. */
  refreshToken?: string;
  /** Optional access token to revoke server-side via `/oauth/revoke` before redirecting. */
  accessToken?: string;
}

export interface LogoutResult {
  /** Browser redirect URL on Bouncer (`/oauth/logout?...`) that clears Bouncer's session cookie. */
  url: string;
}

// ---------------------------------------------------------------------------
// Organizations, Memberships, Roles & Invitations API Types
// ---------------------------------------------------------------------------

export type OrgMembershipStatus = "active" | "inactive" | "pending";

export interface BouncerOrganization {
  object: "organization";
  id: string;
  name: string;
  slug: string;
  domains: string[];
  auto_join_domains: boolean;
  metadata: BouncerMetadata;
  created_at: number;
  updated_at: number;
}

export interface BouncerOrgMembershipSummary {
  object: "organization_membership";
  id: string;
  organization_id: string;
  status: OrgMembershipStatus;
  role: { slug: string };
  roles: Array<{ slug: string }>;
  permissions?: string[];
  custom_attributes?: BouncerMetadata;
}

export interface BouncerUserOrgEntry {
  organization: BouncerOrganization;
  membership: BouncerOrgMembershipSummary;
}

export interface BouncerOrgWithMembership extends BouncerOrganization {
  membership: BouncerOrgMembershipSummary | null;
}

export interface BouncerOrgMember {
  object: "organization_membership";
  id: string;
  organization_id: string;
  /** Pairwise anonymous user subject (`usr_...`), or `null` if user hasn't signed up yet. */
  user_sub: string | null;
  status: OrgMembershipStatus;
  role: { slug: string };
  roles: Array<{ slug: string }>;
  permissions: string[];
  custom_attributes: BouncerMetadata;
  created_at: number;
  updated_at: number;
}

export interface BouncerRole {
  object: "role";
  slug: string;
  name: string;
  description?: string | null;
  type: "environment" | "organization";
  is_default?: boolean;
  permissions: string[];
  created_at?: number;
  updated_at?: number;
}

export interface BouncerOrgRolesList {
  default_role: string;
  multiple_roles: boolean;
  roles: BouncerRole[];
}

export interface BouncerOrgInvitation {
  object: "invitation";
  id: string;
  organization_id: string;
  /** Privacy-preserving masked email hint (e.g. `"a***@acme.com"`). */
  invited_hint: string;
  role_slug: string;
  role_slugs: string[];
  state: "pending" | "accepted" | "revoked" | "expired";
  /** Returned only on creation so apps can share or link directly. */
  accept_invitation_url?: string;
  expires_at: number;
  created_at: number;
  accepted_at: number | null;
}

export interface CreateOrgParams {
  name: string;
  slug?: string;
  domains?: string[];
  auto_join_domains?: boolean;
  metadata?: BouncerMetadata;
  /** Optional initial org admin email when creating an org via headless `Bouncer-PQ` app auth. */
  admin_email?: string;
}

export interface UpdateOrgParams {
  name?: string;
  slug?: string;
  domains?: string[];
  auto_join_domains?: boolean;
  metadata?: BouncerMetadata;
}

export interface AddOrgMemberParams {
  email: string;
  role_slug?: string;
  role_slugs?: string[];
  status?: OrgMembershipStatus;
  custom_attributes?: BouncerMetadata;
}

export interface UpdateOrgMemberParams {
  role_slug?: string;
  role_slugs?: string[];
  status?: OrgMembershipStatus;
  custom_attributes?: BouncerMetadata;
}

export interface UpsertOrgRoleParams {
  /** Role slug (automatically prefixed with `org-` if omitted). */
  slug: string;
  name?: string;
  description?: string | null;
  permissions: string[];
}

export interface CreateOrgInvitationParams {
  email: string;
  role_slug?: string;
  role_slugs?: string[];
  expires_in_days?: number;
  /** Set `false` to skip sending the Bouncer email and deliver `accept_invitation_url` yourself. */
  send_email?: boolean;
}

export class BouncerError extends Error {
  constructor(
    public readonly code: string,
    message: string,
    public readonly status?: number,
    public readonly details?: unknown,
  ) {
    super(message);
    this.name = "BouncerError";
  }
}
