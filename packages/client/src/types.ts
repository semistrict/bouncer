import type { AvatarShape, AvatarSpec, AvatarStyle, BouncerAvatar } from "./avatar.js";

export const DEFAULT_BOUNCER_ISSUER = "https://bouncer.semistrict.com";

/** Where an app serves its identity document (docs/app-protocol.md). */
export const WELL_KNOWN_BOUNCER_PATH = "/.well-known/bouncer.json";

export type BouncerMetadata = Record<string, string | number | boolean | null>;

/**
 * A JWKS entry (IETF JOSE `AKP`). Bouncer publishes ML-DSA-65 signing keys (`use: "sig"`) and
 * one ML-KEM-768 encryption key (`use: "enc"`) that apps seal their policy to.
 */
export interface PublicJwk {
  kty: "AKP";
  alg: "ML-DSA-65" | "ML-KEM-768";
  use?: string;
  kid?: string;
  /** Base64url public key: 1952-byte FIPS 204 ML-DSA-65 or 1184-byte FIPS 203 ML-KEM-768. */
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
  temporary_account_challenge_endpoint?: string;
  temporary_account_endpoint?: string;
  userinfo_endpoint: string;
  jwks_uri: string;
  revocation_endpoint: string;
  end_session_endpoint?: string;
  response_types_supported: string[];
  grant_types_supported?: string[];
  subject_types_supported: string[];
  prompt_values_supported?: string[];
  id_token_signing_alg_values_supported: string[];
  access_token_signing_alg_values_supported?: string[];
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
  /**
   * The user's role in the app itself, independent of any organization: `"admin"` for the
   * policy's admins (and Bouncer's superadmin), else `"member"`. Use this, not `role`, to decide
   * app-wide admin rights: `role` is the org role whenever `org_id` is present.
   */
  app_role?: "admin" | "member";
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
  /** `"none"` when the token came from a native (public) client flow: loopback redirect or device login. */
  client_auth?: string;
  /** The certified device this sign-in was issued to (see `deviceCert`). */
  device_id?: string;
  /**
   * RFC 8693 actor: present only while an admin impersonates this user, or enters this
   * organization as themselves (then `act.sub === sub`). `act.sub` is the admin's pairwise sub for
   * this app. Such tokens always carry `app_role: "member"`: data-plane rights are `sub`'s, admin
   * rights only the actor's. Show a banner whenever it is present.
   */
  act?: BouncerActorClaim;
  /** `true` while this identity is an unclaimed temporary ("burner") account. */
  temporary?: boolean;
  /** Unix timestamp (seconds) when an unclaimed temporary account expires. */
  temporary_expires_at?: number;
  /** The user's avatar SVG on Bouncer (standard OIDC claim); absent for agents. */
  picture?: string;
  /** The user's avatar spec, versioned (render it with `renderAvatarSvg`); absent for agents. */
  avatar?: BouncerAvatarClaim;
  [key: string]: unknown;
}

/**
 * The `avatar` claim: a user's procedurally generated avatar in this app, unlinkable to their
 * avatar in any other app. `v` is the renderer version; this SDK draws `v: 1`.
 */
export interface BouncerAvatarClaim extends AvatarSpec {
  v: number;
  /** The avatar's main color, for tinting cursors, pins and name tags. */
  color: string;
}

/** The `act` claim of an impersonated token (RFC 8693 §4.1). */
export interface BouncerActorClaim {
  /** The admin's pairwise sub for this app. */
  sub: string;
  /** Why they may act: always `"admin"` (the app's policy admins, or Bouncer's superadmin). */
  app_role: "admin";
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
  /**
   * The user's role in the app itself, independent of any organization: `"admin"` for the
   * policy's admins (and Bouncer's superadmin), else `"member"`. Use this, not `role`, to decide
   * app-wide admin rights: `role` is the org role whenever `org_id` is present.
   */
  app_role?: "admin" | "member";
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
  /** `"none"` when the token came from a native (public) client flow: loopback redirect or device login. */
  client_auth?: string;
  waitlisted?: boolean;
  /**
   * The certified device the grant was issued to. Provenance only: a copied token carries it too,
   * so it does not prove which device is calling.
   */
  device_id?: string;
  /**
   * RFC 8693 actor: present only while an admin impersonates this user, or enters this
   * organization as themselves (then `act.sub === sub`). `act.sub` is the admin's pairwise sub for
   * this app. Such tokens always carry `app_role: "member"`: data-plane rights are `sub`'s, admin
   * rights only the actor's. Show a banner whenever it is present.
   */
  act?: BouncerActorClaim;
  /** `true` while this identity is an unclaimed temporary ("burner") account. */
  temporary?: boolean;
  /** Unix timestamp (seconds) when an unclaimed temporary account expires. */
  temporary_expires_at?: number;
  /** The user's avatar SVG on Bouncer (standard OIDC claim); absent for agents. */
  picture?: string;
  /** The user's avatar spec, versioned (render it with `renderAvatarSvg`); absent for agents. */
  avatar?: BouncerAvatarClaim;
  [key: string]: unknown;
}

/** Wire format of access tokens Bouncer mints for your resources and agents (policy `access_token_format`). */
export type AccessTokenFormat = "opaque" | "jwt";

/** Access token format for temporary accounts (policy `temporary_token_format` / request `token_format`). */
export type TemporaryTokenFormat = "default" | "short";

/** Proof-of-Work requirement for temporary account creation (policy `temporary_account_pow`). */
export type TemporaryAccountPow = "required" | "optional";

/** RFC 7662 response from `POST /oauth/introspect`. Inactive tokens reveal nothing else. */
export type BouncerIntrospectionResponse =
  | ({ active: true; token_type: "Bearer" } & BouncerAccessTokenClaims)
  | { active: false };

export interface IntrospectTokenOptions {
  /** Bouncer issuer URL (defaults to `https://bouncer.semistrict.com`). */
  issuer?: string;
  /**
   * The audience the token must be issued for: your RFC 8707 resource URI (e.g.
   * `"https://myapp.com/mcp"`), or your origin for tokens issued to you without a resource.
   * It must be on the origin of the app token.
   */
  resource: string;
  /**
   * Your app token (`bapp_...`, `BouncerClient.getAppToken()`), which authenticates the
   * introspection call as your origin.
   */
  appToken: string;
  /** Custom `fetch` (default: the global `fetch`, resolved at call time). */
  fetch?: typeof fetch;
}

export interface VerifyAccessTokenOptions {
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
  /**
   * Your app token (`bapp_...`), or a function returning a current one, to introspect opaque
   * access tokens with. Without it only JWT access tokens verify. `BouncerClient.verifyAccessToken`
   * supplies its own.
   */
  appToken?: string | (() => Promise<string>);
  /** In-memory JWKS cache TTL in milliseconds (default 300000 = 5 minutes). */
  jwksCacheTtlMs?: number;
  /** JWKS URI (default: `<issuer>/.well-known/jwks.json`). */
  jwksUri?: string;
}

/** One of the app's ML-DSA-65 public keys, as published in `/.well-known/bouncer.json`. */
export interface BouncerPqPublicKeyEntry {
  kid: string;
  alg: "ML-DSA-65";
  use: "sig";
  public_key: string;
}

/** An origin key derived from its seed: everything needed to publish and sign with it. */
export interface OriginKeyMaterial {
  kid: string;
  secretKey: Uint8Array;
  /** Ready-to-publish key entry for `/.well-known/bouncer.json`. */
  wellKnownKey: BouncerPqPublicKeyEntry;
}

/** The app's ML-DSA-65 signing key: its 32-byte FIPS 204 seed, from which the public key is derived. */
export interface BouncerOriginKeyConfig {
  /** Compact 32-byte FIPS 204 seed (`bqs_...` or Uint8Array), e.g. from an env secret. */
  seed: string | Uint8Array;
  /**
   * Key ID. Defaults to `pq_` + the first 12 chars of the base64url SHA-256 of the public key,
   * as `generateOriginKeyPair` derives it.
   */
  kid?: string;
}

/** `ML-KEM-768+A256GCM`: the policy sealed to Bouncer's JWKS encryption key (docs/app-protocol.md). */
export interface SealedPolicy {
  alg: "ML-KEM-768+A256GCM";
  /** `kid` of the Bouncer ML-KEM-768 key the policy is sealed to. */
  kid: string;
  /** Base64url ML-KEM-768 ciphertext (1088 bytes). */
  ek: string;
  /** Base64url AES-GCM nonce (12 bytes). */
  iv: string;
  /** Base64url AES-256-GCM ciphertext with its 16-byte tag. */
  ct: string;
}

/** The document an app serves at `https://<origin>/.well-known/bouncer.json`. */
export interface BouncerWellKnownDocument {
  origin: string;
  keys: BouncerPqPublicKeyEntry[];
  policy: SealedPolicy;
}

export type AppearanceStyle = "brutal" | "clean" | "flat";
export type AppearanceRadius = "none" | "sm" | "md" | "lg" | "full";
export type AppearanceColorScheme = "auto" | "light" | "dark";
export type AppearanceBackgroundStyle = "solid" | "gradient" | "mesh";

export interface AppearancePalette {
  background?: string;
  card?: string;
  primary?: string;
  accent?: string;
  border?: string;
}

export interface AppearanceFonts {
  /** Allowlisted Google Font name for headings (e.g. `"Space Grotesk"`, `"Plus Jakarta Sans"`). */
  display?: string;
  /** Allowlisted Google Font name for body text (e.g. `"Inter"`, `"DM Sans"`). */
  sans?: string;
  /** Allowlisted Google Font name for monospace text (e.g. `"JetBrains Mono"`, `"IBM Plex Mono"`). */
  mono?: string;
}

/** Policy wire representation of `appearance` in `/.well-known/bouncer.json`. */
export interface BouncerPolicyAppearance {
  style?: AppearanceStyle;
  radius?: AppearanceRadius;
  color_scheme?: AppearanceColorScheme;
  background_style?: AppearanceBackgroundStyle;
  fonts?: AppearanceFonts;
  light?: AppearancePalette;
  dark?: AppearancePalette;
  icon_url?: string;
  background_image_url?: string;
}

/** SDK configuration for customizing how this app's login and consent screens appear on Bouncer. */
export interface BouncerAppearanceConfig {
  /** Surface preset: `"brutal"` (default), `"clean"` (soft shadow), or `"flat"` (minimal border). */
  style?: AppearanceStyle;
  /** Corner radius preset: `"none"`, `"sm"`, `"md"` (default), `"lg"`, or `"full"`. */
  radius?: AppearanceRadius;
  /** Color scheme preference: `"auto"` (default, follows user toggle/system), `"light"`, or `"dark"`. */
  colorScheme?: AppearanceColorScheme;
  /** Procedural background pattern from your palette: `"solid"` (default), `"gradient"`, or `"mesh"`. */
  backgroundStyle?: AppearanceBackgroundStyle;
  /** Allowlisted Google Fonts for display, body, and monospace text. */
  fonts?: AppearanceFonts;
  /** Light-mode hex color overrides (`#rrggbb`). Foreground contrast is derived automatically. */
  light?: AppearancePalette;
  /** Dark-mode hex color overrides (`#rrggbb`). Foreground contrast is derived automatically. */
  dark?: AppearancePalette;
  /** App icon URL on your own origin (PNG/JPEG/WebP, proxied and lightly blurred by Bouncer). */
  iconUrl?: string;
  /** Ambient background image URL on your own origin (PNG/JPEG/WebP, proxied, heavily downscaled and blurred by Bouncer). */
  backgroundImageUrl?: string;
}

/** Version 1 of the policy plaintext an app seals to Bouncer. Omitted fields are off / empty. */
export interface BouncerPolicy {
  v: 1;
  name?: string;
  privacy_policy_uri?: string;
  waitlist?: boolean;
  waitlist_mode?: WaitlistMode;
  admins?: string[];
  orgs?: boolean;
  auto_domain_orgs?: boolean;
  default_role?: string;
  multiple_roles?: boolean;
  roles?: Record<string, string[]>;
  request_name?: boolean;
  request_username?: boolean;
  min_age?: number;
  native_clients?: boolean;
  device_return_uris?: string[];
  access_token_format?: AccessTokenFormat;
  trusted_clients?: string[];
  impersonation_supported?: boolean;
  temporary_accounts?: boolean;
  temporary_account_ttl_seconds?: number;
  temporary_token_format?: TemporaryTokenFormat;
  temporary_account_pow?: TemporaryAccountPow;
  appearance?: BouncerPolicyAppearance;
  avatar?: BouncerPolicyAvatar;
}

/** Policy wire representation of `avatar` in `/.well-known/bouncer.json`. */
export interface BouncerPolicyAvatar {
  style?: AvatarStyle;
  styles?: AvatarStyle[];
  palette?: string[];
  shape?: AvatarShape;
}

/** How Bouncer generates your users' avatars (`BouncerClientConfig.avatar`). */
export interface BouncerAvatarConfig {
  /** The style users get until they pick another: `"critter"` (default), `"pixel"` or `"bubbles"`. */
  style?: AvatarStyle;
  /** The styles users may pick from on Bouncer's consent screen; must include `style` (default `[style]`). */
  styles?: AvatarStyle[];
  /** 2 to 8 distinct `#rrggbb` colors (default: Bouncer's pastels). */
  palette?: string[];
  /** The plate behind the figure: `"circle"` (default), `"squircle"`, `"square"`, or `"none"` (transparent). */
  shape?: AvatarShape;
}

export type WaitlistMode = "bouncer" | "app";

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
  /** The user's app-level role (`app_role`), independent of the active organization. */
  appRole: "admin" | "member";
  /** `appRole === "admin"`: an admin of the app itself, never just of an organization. */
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
  /**
   * The admin acting as this user (the `act` claim), or `null` for the user themselves. While it
   * is set, show an unmistakable banner, enforce permissions as `sub`, and attribute audit entries
   * to `act.sub`. `act.sub === sub` means an admin entered this organization as themselves.
   */
  act: BouncerActor | null;
  /** `true` while this identity is an unclaimed temporary ("burner") account. */
  temporary?: boolean;
  /** Unix timestamp (seconds) when an unclaimed temporary account expires. */
  temporaryExpiresAt?: number;
  /**
   * The user's avatar in this app (unlinkable to their avatar elsewhere): show `url` in an `<img>`,
   * or draw it locally with `renderAvatarSvg(user.avatar)`. Plain JSON, safe to send to other
   * users. Absent for agents, and for a claim of a newer renderer version than this SDK knows.
   */
  avatar?: BouncerAvatar;
}

/** An admin acting through Bouncer (`BouncerUser.act`). */
export interface BouncerActor {
  /** The admin's pairwise sub for this app. */
  sub: string;
  appRole: "admin";
}

export interface TokenResponse {
  access_token: string;
  token_type: "Bearer";
  expires_in: number;
  scope: string;
  id_token: string;
  refresh_token?: string;
  /** A keyed device grant's certificate (docs/app-protocol.md, "Device certificates"). */
  device_cert?: string;
}

export interface BouncerAuthResult {
  /** Verified anonymous user identity (including org, roles, and permissions). */
  user: BouncerUser;
  /** Full cryptographically verified ML-DSA-65 ID token claims. */
  claims: BouncerIdTokenClaims;
  /** Verified ML-DSA-65 ID token JWT. */
  idToken: string;
  /** The user's access token, for `/oauth/userinfo` and `/oauth/revoke` (not the management API). */
  accessToken: string;
  /** Rotating 30-day refresh token (present when `offlineAccess: true`). */
  refreshToken?: string;
  /** Access token lifetime in seconds. */
  expiresIn: number;
  /** Granted scope string (e.g. `"openid"` or `"openid offline_access"`). */
  scope: string;
  /**
   * A keyed device login's certificate (`startDeviceLogin({ deviceKeys })`), verified: hand it to
   * your other devices, which check it with `verifyDeviceCert`. Renewed on every refresh.
   */
  deviceCert?: string;
  /** `deviceCert`'s verified contents. */
  device?: VerifiedDeviceCert;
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
  /** With `deviceKeys`: the keys' fingerprint, as Bouncer's approval page shows it. Show it too. */
  device_fingerprint?: string;
}

export interface UserInfoResponse {
  sub: string;
  /** The user's role in the app itself, independent of `org_id` (see `BouncerIdTokenClaims.app_role`). */
  app_role: "admin" | "member";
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
  temporary?: boolean;
  temporary_expires_at?: number;
  /** The user's avatar SVG on Bouncer (standard OIDC claim); absent for agents. */
  picture?: string;
  /** The user's avatar spec, versioned (render it with `renderAvatarSvg`); absent for agents. */
  avatar?: BouncerAvatarClaim;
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
 * built per request (Workers, Durable Objects) reuse the discovery document, JWKS, and app token
 * instead of refetching them. Entries are keyed by issuer URL, not by `fetch`: give a client
 * that reaches a different server under the same issuer URL its own `createBouncerClientCache()`.
 * Only completed lookups are cached (never a request in flight), each for a bounded time.
 */
export interface BouncerClientCache {
  /** OpenID discovery document per issuer. */
  readonly discovery: Map<string, BouncerCacheEntry<OidcDiscoveryDocument>>;
  /** JWKS document per JWKS URI. */
  readonly jwks: Map<string, JwksCacheEntry>;
  /** App token (`bapp_...`) per issuer, `client_id`, and signing key, until shortly before it expires. */
  readonly appTokens: Map<string, BouncerCacheEntry<string>>;
  /**
   * Origin keys derived from their seeds (an ML-DSA-65 keygen each), keyed by a hash of the seed
   * and the `kid`, so clients built per request derive their key once per isolate.
   */
  readonly originKeys: Map<string, OriginKeyMaterial>;
  /**
   * Sealed `/.well-known/bouncer.json` documents per issuer, origin key, Bouncer encryption key,
   * and policy, so the policy is sealed once per isolate rather than once per client.
   */
  readonly wellKnown: Map<string, BouncerWellKnownDocument>;
  /**
   * Private apps registered with Bouncer (`POST /oauth/private-app`) per issuer, `client_id`,
   * Bouncer encryption key and policy, so each isolate registers once, not once per client.
   */
  readonly privateApps: Map<string, true>;
}

/**
 * The web layer `handleRequest` and `getSession` provide, so an app hand-rolls no sign-in
 * plumbing. Every route lives under `basePath` (default `"/auth"`):
 *
 * - `GET <basePath>/login`: redirects to Bouncer. Query: `return_to` (a path on the origin, or
 *   a URL on `cookieDomain`), `organization_id`, `login_hint`, `prompt` (`login` or `select_account`).
 * - `GET <basePath>/callback`: completes sign-in, sets the session cookie, redirects to `return_to`.
 * - `GET|POST <basePath>/logout`: revokes the session's refresh token, clears the app's cookies,
 *   and redirects to `afterLogoutPath` without signing out of Bouncer itself (JSON `{ logout_url }`
 *   for a token-mode client).
 * - `GET <basePath>/session`: the signed-in user as JSON (`401` when signed out).
 * - `POST <basePath>/refresh`: rotates a token-mode session (`Authorization: Bearer <session>`).
 * - `POST <basePath>/switch-org`: re-scopes the session to `organization_id` (`orgs: true`).
 * - `POST <basePath>/device/start` and `/device/poll` (with `deviceLogin: true`): device login
 *   proxied for a browser or extension, so the device code never reaches it.
 * - `GET <basePath>/impersonate` (with `impersonationSupported`): sends an admin to Bouncer to act as
 *   one of the app's users. Query: `sub`, `organization_id`, `return_to`. Cookie sessions only.
 * - `POST <basePath>/impersonate/stop`: ends the impersonation, back to the admin's own session.
 */
export interface BouncerWebOptions {
  /** Path prefix of the routes (default `"/auth"`). */
  basePath?: string;
  /**
   * Share the session cookie with subdomains of this domain (e.g. `"myapp.com"`), and allow
   * `return_to` URLs on them. Sign-in itself always runs on `origin`.
   */
  cookieDomain?: string;
  /** How long a session lasts without use, in seconds (default 30 days, the refresh token's lifetime). */
  sessionMaxAgeSec?: number;
  /**
   * How long verified claims are trusted before the session is refreshed with Bouncer, in seconds
   * (default 300). Revocation, waitlisting, and role changes reach the app within this window.
   */
  refreshAfterSec?: number;
  /** Where to land after sign-in when no `return_to` was given (default `"/"`). */
  afterLoginPath?: string;
  /**
   * Where a failed sign-in lands, with `?bouncer_error=<code>&return_to=<url>` (default: the
   * sign-in's `return_to` itself, with `?bouncer_error=<code>`).
   */
  errorPath?: string;
  /** Where the browser lands after sign-out (default `"/"`). */
  afterLogoutPath?: string;
  /** Serve `<basePath>/device/start` and `/device/poll` (default `false`; needs `nativeClients: true`). */
  deviceLogin?: boolean;
  /**
   * Serve RFC 9728 protected resource metadata for this resource (e.g. an MCP server at
   * `https://myapp.com/mcp`) at `/.well-known/oauth-protected-resource` and
   * `/.well-known/oauth-protected-resource<path>`.
   */
  protectedResource?: { resource: string; scopesSupported?: string[]; resourceName?: string };
  /**
   * Browser sessions in a cookie (default `true`). `false` keeps only token mode: no
   * `<basePath>/login` or callback, `getSession` reads only bearer sessions, and device polls
   * must ask for `mode: "token"`. For apps whose only clients are extensions or native apps.
   */
  cookieSessions?: boolean;
  /**
   * Ask Bouncer for rotating 30-day refresh tokens (default `true`). `false` suits apps that only
   * need the identity once to start their own session: a web-layer session then ends when its ID
   * token does (an hour at most) and is never refreshed.
   */
  offlineAccess?: boolean;
  /**
   * Serve `GET <basePath>/handoff?code=<bhc_...>&return_to=<path>` to redeem single-use
   * cross-app web session handoff codes minted by a trusted primary app (one listed in
   * `trustedClients`), set the session cookie, and redirect to `return_to`. Default: `true` for
   * public apps with `cookieSessions: true`.
   */
  handoff?: boolean;
  /**
   * Other Bouncer apps' origins or resource URIs (e.g. `["https://loopin.example.com"]`) that every
   * sign-in at `<basePath>/login` and device login at `<basePath>/device/start` also asks the user
   * to approve, so `exchangeSessionForApp` can get access tokens for them from the same session.
   * Each target app must list this app's origin in its `trustedClients`. At most 10 entries on at
   * most 5 other apps, each a URL on another public app's origin (`https://` on port 443, or a
   * loopback `http://` one with a port, for a Bouncer in development), without credentials or
   * fragment, at most 2048 characters. Needs a public app and `offlineAccess` (the exchange presents the session's refresh
   * token): anything else throws `invalid_config` when the web layer is first used.
   */
  additionalResources?: string[];
  /**
   * Exact origins (e.g. `"chrome-extension://<id>"`) allowed to call the routes cross-origin
   * with a token-mode session: preflights are answered and responses carry
   * `Access-Control-Allow-Origin` for them. Never credentialed, so no cookie crosses origins.
   */
  corsOrigins?: string[];
}

// The web layer's wire format (snake_case JSON), shared by `handleRequest` and `BouncerTokenClient`.

/** `POST <basePath>/device/start`: the device code itself stays sealed in `device_token`. */
export interface DeviceStartResponse {
  user_code: string;
  verification_uri: string;
  verification_uri_complete: string;
  expires_in: number;
  interval: number;
  device_token: string;
}

/** A token-mode session: send `session` as `Authorization: Bearer`, refresh it before `refresh_at`. */
export interface TokenSessionResponse {
  user: BouncerUser;
  session: string;
  /**
   * Unix seconds after which `getSession` stops accepting it (verified claims are trusted for
   * `refreshAfterSec`): `POST <basePath>/refresh` before then.
   */
  refresh_at: number;
}

/** `POST <basePath>/device/poll`: still waiting, signed in (token mode or cookie), or failed. */
export type DevicePollResponse =
  | { status: "pending"; interval: number; slow_down: boolean }
  | ({ status: "approved" } & TokenSessionResponse)
  | { status: "approved"; user: BouncerUser }
  | { status: "error"; error: string; error_description?: string };

/** `POST <basePath>/logout` with a token-mode session. */
export interface TokenLogoutResponse {
  logged_out: true;
  /** Bouncer's `/oauth/logout` URL, to open if the client also has a Bouncer browser session. */
  logout_url: string;
}

/** `getSession`'s result: the signed-in user (or `null`) and any `Set-Cookie` values to send back. */
export interface BouncerSessionResult {
  user: BouncerUser | null;
  /**
   * Stable for the life of the session (set at sign-in, kept across refreshes and org
   * switches): key per-browser state on it. `null` when signed out.
   */
  sessionId: string | null;
  /**
   * `true` when the request carried a session that has just ended (Bouncer refused its refresh:
   * revoked, waitlisted, consent needed), as opposed to never having been signed in.
   */
  ended: boolean;
  /**
   * While an admin impersonates `user` (`user.act` is set): the admin's own session user, for the
   * banner ("You are acting as … Stop"). `null` otherwise.
   */
  actor: BouncerUser | null;
  /**
   * `true` when an impersonation ended with this request (its 60 minutes are up, or Bouncer ended
   * it). A safe request (GET, HEAD, OPTIONS) then gets the admin's own session back as `user`; any
   * other request gets `user: null`, so a write rendered for the impersonated user never runs as
   * the admin.
   */
  impersonationEnded: boolean;
  /** `true` when `expectSessionId` was given and the request's session is another one (`user` is `null`). */
  sessionMismatch: boolean;
  /**
   * `Set-Cookie` header values to append to the response: the refreshed session cookie, or one
   * that clears it when the session has ended. Empty when nothing changed.
   */
  setCookie: string[];
}

export interface GetSessionOptions {
  /**
   * `false` never calls Bouncer: claims stay trusted until their ID token expires (an hour at
   * most). For hot paths that must not wait on Bouncer. Default `true`.
   */
  refresh?: boolean;
  /**
   * Also accept a token-mode session from the `session_token` query parameter (for WebSockets,
   * which cannot set headers). Default `false`.
   */
  allowQueryToken?: boolean;
  /**
   * The `sessionId` the page that sent this request was rendered for (e.g. from a hidden form
   * field). When the request's session is another one, `user` is `null` and `sessionMismatch`
   * is `true`: starting or stopping an impersonation in another tab changes the session, and a
   * stale form must not run as whoever the browser is now. Apps with `impersonationSupported`
   * should pass it on every write.
   */
  expectSessionId?: string;
}

export interface VerifyBearerRequestOptions {
  /**
   * The protected resource the token must be for (e.g. `"https://myapp.com/mcp"`). Required for a
   * public app. A private app owns no URL: leave it out (its tokens are for its `client_id`).
   */
  resource?: string;
  requiredScopes?: string[];
}

/**
 * `verifyBearerRequest`'s result: the verified caller, or the RFC 6750 / RFC 9728 error
 * response (`401` or `403` with `WWW-Authenticate`) to return as is.
 */
export type BearerRequestResult =
  | { ok: true; user: BouncerUser; claims: BouncerAccessTokenClaims }
  | { ok: false; response: Response };

export interface BouncerClientConfig {
  /**
   * Your app's origin (e.g. `"https://myapp.com"`, `"http://localhost:8787"`,
   * `"http://10.0.0.5:8080"`): where it runs and where its redirect URIs live. An `https` origin
   * on port 443 is a public app whose `client_id` is the origin; anything else is a private app
   * (see `privateApp`).
   */
  origin: string;
  /**
   * Whether this is a private app: one on an origin Bouncer cannot reach (loopback, LAN, VPC,
   * tailnet), identified by its origin and key together (`client_id` =
   * `urn:bouncer:private:…`) instead of its origin, and shown to users as unverified. The SDK
   * registers its document with Bouncer itself; nothing has to be exposed publicly.
   *
   * Default: `false` for an `https` origin on port 443, `true` otherwise. Set `true` for an
   * internal `https` name on port 443 (a tailnet `*.ts.net` name, split DNS, `.internal`); set
   * `false` only to use the public path on loopback against a Bouncer in development mode.
   */
  privateApp?: boolean;
  /**
   * Allow a private app on a plain `http://` origin other than loopback (e.g.
   * `http://10.0.0.5:8080`). Off by default: sessions and sign-in cookies then cross the network
   * unencrypted, so anyone on it can replay them. Prefer `https` (e.g. a tailnet certificate).
   */
  insecureHttp?: boolean;
  /**
   * A private app's `client_id`, for a native client (no `originKey`). Without it the native
   * client derives it from the app's own `GET <origin>/.well-known/bouncer.json` (which it can
   * reach: it signs in to that app). With `originKey`, it must match the derived one.
   */
  clientId?: string;
  /**
   * The app's ML-DSA-65 signing key. With it the client is the web app: it serves
   * `/.well-known/bouncer.json`, authenticates every token request with a client assertion, and
   * can call the management API. Without it the client is a native (public) client of `origin`:
   * loopback redirect or device login only, with PKCE and no client assertion, which the web app
   * must allow with `nativeClients: true`.
   */
  originKey?: BouncerOriginKeyConfig;
  /** Public app key rotation: publish up to nine other public keys alongside the active key. */
  additionalOriginPublicKeys?: BouncerPqPublicKeyEntry[];
  /**
   * Default callback URL: on `origin` for the web app; `http://127.0.0.1:<port>/...` or
   * `http://localhost:<port>/...` for a native client.
   */
  redirectUri?: string;

  // The policy below is what the web app seals into `/.well-known/bouncer.json`; Bouncer reads
  // it only from there, so a native client's copy has no effect.

  /** Display name on Bouncer's sign-in screens (at most 80 characters; default: the hostname). */
  name?: string;
  /**
   * Your privacy policy (recommended), linked as "Privacy Policy" on Bouncer's sign-in and device
   * approval screens before the user approves. Any absolute `https://` URL (it may live on a docs
   * site or with a legal vendor), or one on your own origin when that is plain `http` (a private
   * or loopback app); no credentials, at most 2048 characters. A private app's link is shown as
   * provided by an unverified app.
   */
  privacyPolicyUri?: string;
  /** Require admin approval before issuing tokens (default `false`). */
  waitlist?: boolean;
  /**
   * Controls what happens when a user is waitlisted (`waitlist: true`):
   * - `"bouncer"` (default): Bouncer shows its own waitlist screen and does not issue tokens.
   * - `"app"`: User is added to the waitlist AND returned authenticated to your app with
   *   `user.waitlisted === true` so your app can render its own queued UI.
   */
  waitlistMode?: WaitlistMode;
  /**
   * Admin email addresses (at most 50). Admins bypass the waitlist, receive `role: "admin"`, and
   * manage the waitlist in Bouncer. Only Bouncer can read them: the policy is sealed to it.
   */
  admins?: string[];
  /** Enable multi-tenant Organizations, org picker on `/authorize`, and org JWT claims. */
  orgs?: boolean;
  /**
   * With `orgs: true` (default `true` then): each work email domain gets its own organization.
   * The first user from a domain (e.g. `alice@acme.com`) gets a new org and is its admin; later
   * users from the domain join it with `defaultRole`. Never for consumer mail domains (gmail.com,
   * outlook.com, ...). The org is named `"Team"` and its domain is never shown to the app
   * (`auto_domain_org: true` on the org); its admin renames it with `updateOrg`. Set `false` to opt out.
   */
  autoDomainOrgs?: boolean;
  /** Default role slug assigned to newly invited or auto-joined members (default `"member"`). */
  defaultRole?: string;
  /** Allow assigning multiple roles per organization membership (default `false`). */
  multipleRoles?: boolean;
  /**
   * Environment-level RBAC role-to-permissions map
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
  /** Allow native (public) clients of this origin: loopback redirects and device login (default `false`). */
  nativeClients?: boolean;
  /**
   * Where a device login of your native client may send the user back once they approve it on
   * Bouncer's `/device` page (at most 10; needs `nativeClients: true`). A login names one with
   * `startDeviceLogin({ returnUri })` (or `return_uri` in the body of `POST <basePath>/device/start`),
   * and the approved card shows a **Return to <name>** link to it instead of "return to your
   * terminal". Each is a custom scheme your app registers (`"myapp://signed-in"`; prefer a
   * reverse-DNS name like `"com.example.myapp:/signed-in"`) or a URL on your own origin; never a
   * scheme the browser handles itself (`javascript:`, `data:`, `mailto:`, ...) or credentials.
   */
  deviceReturnUris?: string[];
  /**
   * Format of the access tokens Bouncer mints for this origin's RFC 8707 resources (e.g. an MCP
   * server) and its agents (`client_credentials`). Default `"opaque"`: short `bat_...` strings
   * that `verifyAccessToken` introspects with this app's app token. `"jwt"` opts out to
   * ML-DSA-65 `at+jwt` tokens (~4.6KB) verified offline.
   */
  accessTokenFormat?: AccessTokenFormat;
  /**
   * Public Bouncer app origins (e.g. `["https://loopin.semistrict.com"]`, at most 20) trusted to
   * obtain delegated access tokens for this app from their own single user login (when the user
   * approves it on Bouncer's consent screen). Entries must be exact `https://` origins (no path,
   * port, credentials, or wildcards); duplicates collapse and this app's own origin is ignored.
   */
  trustedClients?: string[];
  /**
   * Let this app's `admins` (and Bouncer's superadmin) impersonate its users, and enter its
   * organizations without being members, after confirming at Bouncer (default `false`). Their
   * tokens carry `act` (`user.act`) and `app_role: "member"`. Without it impersonation is
   * impossible by every path. Users are told on Bouncer's sign-in pages, and see every
   * impersonation of their account on their Bouncer home page.
   */
  impersonationSupported?: boolean;
  /**
   * Allow AI agents and CLIs to provision short-lived temporary ("burner") accounts without a
   * browser login, and humans to claim them later at `/claim` (default `false`; requires
   * `nativeClients: true`).
   */
  temporaryAccounts?: boolean;
  /**
   * Lifetime in seconds for unclaimed temporary accounts (integer `300`–`86400`, default `3600`;
   * requires `temporaryAccounts: true`).
   */
  temporaryAccountTtlSec?: number;
  /**
   * Default access token format for temporary accounts: `"default"` (`bat_...` / policy format) or
   * `"short"` (12-character Crockford Base32 opaque tokens bounded to the temporary account TTL;
   * requires `temporaryAccounts: true`).
   */
  temporaryTokenFormat?: TemporaryTokenFormat;
  /**
   * Proof-of-Work policy for `POST /oauth/temporary`: `"required"` (default) or `"optional"` (lets
   * pure-`curl` agents create temporary accounts in one call without solving a PoW challenge, while
   * still requiring PoW on Tor exits; requires `temporaryAccounts: true`).
   */
  temporaryAccountPow?: TemporaryAccountPow;
  /**
   * Customize how your app's sign-in and consent screens look on Bouncer (colors, surface style,
   * corner radius, allowlisted Google Fonts, and blurred same-origin icon / background image).
   * Applied only to verified public apps; Bouncer automatically enforces text contrast and keeps
   * security notices unthemed.
   */
  appearance?: BouncerAppearanceConfig;
  /**
   * How Bouncer generates your users' avatars (style, palette, plate shape). Every user gets one,
   * per app and unlinkable across apps, as `user.avatar` and the `picture` / `avatar` claims.
   */
  avatar?: BouncerAvatarConfig;
  /** Request rotating 30-day refresh tokens (`offline_access` scope) by default. */
  offlineAccess?: boolean;
  /** @internal Override issuer URL (defaults to `https://bouncer.semistrict.com`). */
  issuer?: string;
  /** Custom `fetch` (default: the global `fetch`, looked up on every call so later overrides apply). */
  fetch?: typeof fetch;
  /** Where discovery, JWKS, and app tokens are cached (default: shared by every client in the isolate). */
  cache?: BouncerClientCache;
  /** In-memory JWKS cache TTL in milliseconds (default 300000 = 5 minutes). */
  jwksCacheTtlMs?: number;
  /** Options of the web layer (`handleRequest`, `getSession`); the web app only. */
  web?: BouncerWebOptions;
}

export interface CreateAuthorizationUrlOptions {
  /** Override `redirectUri` for this request. */
  redirectUri?: string;
  /** Override `offlineAccess` for this request. */
  offlineAccess?: boolean;
  /** CSRF state value echoed back to your callback (random if omitted). */
  state?: string;
  /**
   * `"login"` forces a fresh email magic-link verification. `"select_account"` lets the user
   * choose among the accounts signed in to their browser (or sign in to another), whichever
   * account your app used before: a "Switch account" button. These are the OIDC `prompt` values
   * Bouncer implements.
   */
  prompt?: "login" | "select_account";
  /** Pre-fill the email input on the Bouncer login screen. */
  loginHint?: string;
  /** Maximum Bouncer session age in seconds before forcing re-authentication. */
  maxAge?: number;
  /** Pre-select a specific organization ID during `/oauth/authorize` (skips org picker). */
  organizationId?: string;
  /**
   * Other Bouncer apps' origins or resource URIs (e.g. `["https://browsish.semistrict.com"]`)
   * that this single login should also authorize delegated access tokens for (via `exchangeForApp`).
   * Each target app must list this app's origin in its policy's `trusted_clients`. Requires
   * `offlineAccess: true`.
   */
  additionalResources?: string[];
}

export interface AuthorizationUrlResult {
  url: string;
  state: string;
  codeVerifier: string;
  codeChallenge: string;
}

export interface ExchangeCodeParams {
  code: string;
  codeVerifier: string;
  redirectUri?: string;
  maxAge?: number;
  clockSkewSec?: number;
  /** The `nonce` the authorization request sent (`createImpersonationUrl` does): the ID token must carry it. */
  nonce?: string;
}

export interface CreateImpersonationUrlOptions {
  redirectUri?: string;
  /** The user to act as (their `sub`); without it the admin picks on Bouncer's page. */
  targetSub?: string;
  /** The organization to act in, or (without `targetSub`) to enter as the admin themselves. */
  organizationId?: string;
  state?: string;
}

/** `createImpersonationUrl`'s result: keep `state`, `codeVerifier` and `nonce` for the callback. */
export interface ImpersonationUrlResult extends AuthorizationUrlResult {
  nonce: string;
}

export interface RefreshTokenParams {
  refreshToken: string;
  /** Switch active organization context without re-authenticating (when `orgs: true`). */
  organizationId?: string;
  /** Optional RFC 8707 resource URI on the app's own origin. */
  resource?: string;
  clockSkewSec?: number;
  /** A keyed device grant: the device's keys, which the renewed certificate must certify. */
  deviceKeys?: DeviceKeys;
}

/** Response from `POST /oauth/temporary/challenge`. */
export interface TemporaryChallengeResponse {
  challenge: string;
  algorithm: "sha256";
  salt: string;
  difficulty: number;
  expires_in: number;
}

/** Options for provisioning a temporary ("burner") account. */
export interface CreateTemporaryAccountOptions {
  /** Bouncer issuer URL (default `https://bouncer.semistrict.com`). */
  issuer?: string;
  /** Target app's `client_id` (public origin or `urn:bouncer:private:...`). */
  clientId?: string;
  /** Space-separated scopes (default `"openid offline_access"`). */
  scope?: string;
  /** Optional RFC 8707 resource URI on the app's own origin (public apps only). */
  resource?: string;
  /** Optional initial temporary workspace name (1–80 chars, used when `orgs: true`). */
  workspaceName?: string;
  /** Optional agent/CLI label shown on `/claim` (1–64 chars). */
  agentName?: string;
  /** Optional post-claim return link (must be in the app's `deviceReturnUris`). */
  returnUri?: string;
  /** Optional access token format override for the initial token (`"default"` or `"short"`; defaults to policy's `temporary_token_format`, which also governs subsequent refreshes). */
  tokenFormat?: TemporaryTokenFormat;
  /** Clock skew tolerance in seconds for ID token verification (default `60`). */
  clockSkewSec?: number;
  /** Optional AbortSignal to cancel challenge, PoW solving, or redemption. */
  signal?: AbortSignal;
  /** Custom `fetch` (default: global `fetch`). */
  fetch?: typeof fetch;
}

/** Options for server-side app-proxied temporary account creation (`BouncerClient.provisionTemporaryAccount`). */
export interface ProvisionTemporaryAccountOptions {
  /** End-user / agent IP address forwarded via `Bouncer-Client-IP` for per-IP rate limiting. */
  clientIp?: string;
  /** Optional RFC 8707 resource URI on the app's own origin (public apps only; omit for private apps). */
  resource?: string;
  /** Space-separated scopes (default `"openid offline_access"`; omit `openid` / `offline_access` for minimal responses). */
  scope?: string;
  /** Optional initial temporary workspace name (1–80 chars, used when `orgs: true`). */
  workspaceName?: string;
  /** Optional agent/CLI label shown on `/claim` (1–64 chars). */
  agentName?: string;
  /** Optional post-claim return link (must be in the app's `deviceReturnUris`). */
  returnUri?: string;
  /** Optional access token format override for the initial token (`"default"` or `"short"`; defaults to policy's `temporary_token_format`, which also governs subsequent refreshes). */
  tokenFormat?: TemporaryTokenFormat;
  /** Clock skew tolerance in seconds for ID token verification when `id_token` is present (default `60`). */
  clockSkewSec?: number;
  /** Optional AbortSignal to cancel the request. */
  signal?: AbortSignal;
}

/** Result of provisioning a temporary ("burner") account. */
export interface TemporaryAccountResult {
  accessToken: string;
  tokenType: "Bearer";
  expiresIn: number;
  scope: string;
  /** Present when Bouncer issued an `id_token` (omitted for unclaimed `orgs: false` personal mode). */
  idToken?: string;
  refreshToken?: string;
  /** Verified ID token claims (present when `idToken` is present). */
  claims?: BouncerIdTokenClaims;
  /** Mapped user identity (present when `idToken` is present). */
  user?: BouncerUser;
  temporary: true;
  /** Unix timestamp (seconds) when the unclaimed temporary account expires. */
  temporaryExpiresAt: number;
  /** Single-use Bouncer URL a human opens to claim the temporary workspace or account. */
  claimUrl: string;
  /** Provisioned temporary organization ID (present when the app has `orgs: true`). */
  orgId?: string;
}

/** Result of `refreshAccessToken`, supporting grants that omit `id_token` (e.g. unclaimed personal temp accounts). */
export interface RefreshAccessTokenResult {
  accessToken: string;
  tokenType: "Bearer";
  expiresIn: number;
  scope: string;
  refreshToken?: string;
  idToken?: string;
  claims?: BouncerIdTokenClaims;
  user?: BouncerUser;
}

export interface StartDeviceLoginOptions {
  /** Override `offlineAccess` (defaults to `true` for device login; keyed logins require it). */
  offlineAccess?: boolean;
  /** The device's name, shown on Bouncer's approval page (and certified, with keys). */
  deviceName?: string;
  /**
   * Where Bouncer's approved card links back to (e.g. `"myapp://signed-in"`): one of the app's
   * `deviceReturnUris`, else Bouncer refuses the login. Without it the card says to return to
   * the terminal.
   */
  returnUri?: string;
  /**
   * Sign in to this organization (`org_...`): the user must be an active member, and `/device`
   * shows no org picker. Without it, the user's only org is selected, or they pick one on `/device`.
   */
  organizationId?: string;
  /** The device's public keys, for Bouncer to certify (docs/app-protocol.md, "Device certificates"). */
  deviceKeys?: DeviceKeys;
  /** Signs the device proof with the private key of `deviceKeys.sig` (required with `deviceKeys`). */
  signDeviceProof?: DeviceProofSigner;
  /**
   * Other Bouncer apps' origins or resource URIs (e.g. `["https://browsish.semistrict.com"]`)
   * that this single device login should also authorize delegated access tokens for (via
   * `exchangeForApp`). Works alongside `deviceKeys`. Each target app must list this app's origin
   * in its policy's `trusted_clients`. Requires `offlineAccess: true`.
   */
  additionalResources?: string[];
}

export interface ExchangeForAppParams {
  /** The primary app's live refresh token from a login that requested `additionalResources`. */
  refreshToken: string;
  /** Target app origin or resource URI on that origin (e.g. `"https://browsish.semistrict.com"`). */
  resource: string;
  /** Optional organization ID in the target app (when the target app has `orgs: true`). */
  organizationId?: string;
  /** Optional space-separated scopes (or list) for the delegated access token. */
  scope?: string | string[];
  /** Optional AbortSignal to cancel the token exchange request. */
  signal?: AbortSignal;
}

/** `exchangeSessionForApp`'s parameters: `exchangeForApp`'s, with the refresh token the request's session holds. */
export type ExchangeSessionForAppParams = Omit<ExchangeForAppParams, "refreshToken">;

export interface ExchangeForAppResult {
  /** Access token for the target app (opaque `bat_...` or `at+jwt` per the target app's policy). */
  accessToken: string;
  tokenType: "Bearer";
  /** RFC 8693 `issued_token_type` (`"urn:ietf:params:oauth:token-type:access_token"`). */
  issuedTokenType: string;
  /** Lifetime in seconds. */
  expiresIn: number;
  /** Granted scope string. */
  scope: string;
}

/** Parameters for `createHandoffCode`: `exchangeForApp`'s, where `resource` is the target app origin. */
export type CreateHandoffCodeParams = ExchangeForAppParams;

/** Parameters for `createSessionHandoffCode`: `createHandoffCode`'s, using the request's session. */
export type CreateSessionHandoffCodeParams = ExchangeSessionForAppParams;

export interface CreateHandoffCodeResult {
  /** Short-lived, single-use handoff code (`bhc_...`) redeemable only by the target app's backend. */
  code: string;
  /** Lifetime in seconds (typically 60). */
  expiresIn: number;
  /** Granted scope string (includes `openid` and typically `offline_access`). */
  scope: string;
}

export interface ExchangeHandoffCodeParams {
  /** Single-use handoff code (`bhc_...`) issued for this app via cross-app token exchange. */
  code: string;
  /**
   * Optional additional resources to request on the new refresh token (Bouncer honors entries
   * pointing back to the primary app when both apps mutually trust each other).
   */
  additionalResources?: string[];
  signal?: AbortSignal;
  clockSkewSec?: number;
}

export interface PollDeviceLoginParams {
  deviceCode: string;
  /** Poll interval in seconds (default: the `interval` from `startDeviceLogin`, else 5). */
  intervalSec?: number;
  /** Optional AbortSignal to cancel polling. */
  signal?: AbortSignal;
  clockSkewSec?: number;
  /** A keyed device login: the keys it submitted, which the certificate must certify. */
  deviceKeys?: DeviceKeys;
}

/**
 * One device-code poll: still waiting (poll again after `intervalSec`; `slowDown` when Bouncer
 * asked for a longer interval, RFC 8628 §3.5), or signed in.
 */
export type DeviceLoginPollResult =
  | { status: "pending"; intervalSec: number; slowDown: boolean }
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
   * Optional URL on your app origin to return to after Bouncer forgets this app's remembered
   * account choice (e.g. `"https://myapp.com/"` or `"https://myapp.com/signed-out"`).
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
  /** Browser redirect URL on Bouncer (`/oauth/logout?...`) that forgets this app's remembered account choice (the user stays signed in to Bouncer). */
  url: string;
}

// ---------------------------------------------------------------------------
// Organizations, Memberships, Roles & Invitations API Types
// ---------------------------------------------------------------------------

/** Per-call options of the management API wrappers (organizations, members, roles, invitations, clients). */
export interface ManagementRequestOptions {
  /**
   * Pairwise `sub` of the user the app acts for, sent as `Bouncer-Act-Sub` next to the app token
   * (Bouncer then applies that user's org roles and permissions). Without it the call runs as the app.
   */
  actSub?: string;
}

export type OrgMembershipStatus = "active" | "inactive" | "pending";

export interface BouncerOrganization {
  object: "organization";
  id: string;
  name: string;
  slug: string;
  /** Email domains the app set (never an auto domain org's own domain, which apps don't see). */
  domains: string[];
  auto_join_domains: boolean;
  /**
   * Bouncer created this org for a work email domain (`autoDomainOrgs`). Its members share that
   * domain; which domain it is stays private. Until its admin renames it, it is named `"Team"`.
   */
  auto_domain_org: boolean;
  /** `true` when this is an unclaimed temporary organization. */
  temporary?: boolean;
  /** Unix timestamp (seconds) when an unclaimed temporary organization expires. */
  temporary_expires_at?: number;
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
  /**
   * The member's username for this app, as in their ID token's `preferred_username`: set only
   * when the policy has `request_username` and the member has picked one, otherwise `null`.
   */
  username: string | null;
  /**
   * The member's full name, as in their ID token's `name`: set only when the policy has
   * `request_name` and the member shared their name with this app, otherwise `null`. It is the
   * name the app's tokens last carried.
   */
  name: string | null;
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
  /**
   * Returned only on creation: whether Bouncer emailed the invitation. `false` when
   * `send_email: false`, or when sending failed; the invitation stands either way.
   */
  email_sent?: boolean;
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
  /** Optional initial org admin email. */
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

export type DeviceKeysValue =
  | string
  | number
  | boolean
  | null
  | DeviceKeysValue[]
  | { [member: string]: DeviceKeysValue };

export type DeviceSigAlg = "ML-DSA-65" | "ML-DSA-87";

/**
 * A device's public-key bundle. Bouncer reads `suite`, `key_id` and `sig` (it verifies the device
 * proof with `sig`); every other member is the app's, certified verbatim. Values are strings,
 * safe integers, booleans, null, arrays and objects, at most 8 deep and 12 KiB canonical.
 */
export interface DeviceKeys {
  /** App-defined label, 1–64 printable ASCII characters. */
  suite: string;
  /** App-defined key identifier, 1–128 printable ASCII characters. */
  key_id: string;
  /** The device's signing public key (unpadded base64url, 1952 or 2592 bytes). */
  sig: { alg: DeviceSigAlg; pub: string };
  [member: string]: DeviceKeysValue;
}

/** Signs the proof's signing input with the private key of `deviceKeys.sig`. */
export type DeviceProofSigner = (data: Uint8Array) => Uint8Array | Promise<Uint8Array>;

/** A device certificate whose signature and claims checked out. */
export interface VerifiedDeviceCert {
  /** The user's pairwise `sub` for the app. */
  sub: string;
  /** The app's `client_id`. */
  clientId: string;
  /** `dev_…`: the same for the same user, app and keys; different per user and per app. */
  deviceId: string;
  /** The name the device gave itself, or null. */
  deviceName: string | null;
  deviceKeys: DeviceKeys;
  /** `deviceKeysFingerprint(deviceKeys)`, as the approval page showed it. */
  fingerprint: string;
  /** The app is a private app (`clientId` is a `urn:bouncer:private:…`). */
  privateApp: boolean;
  iat: number;
  exp: number;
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
