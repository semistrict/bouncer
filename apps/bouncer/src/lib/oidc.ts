import type { AccessTokenClaims, AppRecord, OAuthClientRecord, UserProfileRecord } from "@/do";
import { accessTokenFormatFor } from "./access-token-core";
import { issueAccessToken, revokeAccessToken } from "./access-tokens";
import { meetsMinAge } from "./age";
import { AppManifestError, loadAppManifest, loadOptionalAppManifest } from "./app-manifest";
import { type AppPolicy, DEFAULT_APP_POLICY } from "./app-policy";
import { issueAppToken } from "./app-token";
import { isAppTokenShaped } from "./app-token-core";
import {
  type ManifestRequirement,
  UNBOUND_CLIENTS_ORIGIN,
  appDisplayName,
  evaluateAccess,
  getAppForOrigin,
  getAppPolicy,
  isCanonicalApp,
} from "./apps";
import { authenticateOriginClient } from "./client-assertion";
import {
  BOUNCER_SIGNING_ALG,
  computePairwiseSub,
  randomBytes,
  randomId,
  randomToken,
  sha256Base64Url,
  signJwt,
  verifyPkceS256,
} from "./crypto";
import {
  getAppStub,
  getIssuer,
  getMembershipStub,
  getOrgStub,
  getRegistryStub,
  getUserStub,
  isDevMode,
} from "./db";
import { getSigningKey } from "./issuer-keys";
import {
  type ExtractedClientAuth,
  OAuthClientError,
  authenticateRegisteredClient,
  fetchClientMetadataDocument,
  isCimdClientId,
  isValidOAuthRedirectUri,
  normalizeResourceUri,
  parseScopeList,
  redirectUriMatchesRegistered,
  resourceMatchesAllowed,
} from "./oauth-clients";
import { grantManifestRequirement, mayIssueIdToken, resolveRequestedOrg } from "./grant-rules";
import { OAuthError } from "./oauth-error";
import { resolveOrgClaimsForToken } from "./orgs";
import { resolvePermissionsForRoles } from "./policy";
import { isRoutedToken, mintUserToken, userOfToken } from "./routed-token";

export { OAuthError, resolveRequestedOrg };

export const AUTH_CODE_TTL_MS = 120 * 1000; // 2 minutes
export const ACCESS_TOKEN_TTL_SEC = 3600; // 1 hour
export const ID_TOKEN_TTL_SEC = 3600; // 1 hour
export const REFRESH_TOKEN_TTL_MS = 30 * 24 * 60 * 60 * 1000; // 30 days
export const DEVICE_CODE_TTL_MS = 10 * 60 * 1000; // 10 minutes
export const DEVICE_POLL_INTERVAL_SEC = 2;
export const ORG_ID_PATTERN = /^org_[a-zA-Z0-9_-]{8,64}$/;

/** An `organization_id` request parameter: absent, or a well-formed Bouncer org id. */
function parseOrganizationIdParam(raw: string | null | undefined): string | null {
  const orgId = raw?.trim() || null;
  if (orgId && !ORG_ID_PATTERN.test(orgId)) {
    throw new OAuthError(
      "invalid_request",
      "Invalid organization_id format (expected a Bouncer org_... ID)",
    );
  }
  return orgId;
}

export type OAuthClientKind = "origin" | "cimd" | "dynamic" | "static";

/** A client resolved for an authorization request, bound to the app (and policy) it signs into. */
export interface ResolvedClient {
  clientId: string;
  clientKind: OAuthClientKind;
  /** The origin shown on the consent screen (the client's own origin, or its app's). */
  origin: string;
  hostname: string;
  displayName: string;
  /** The app the user signs into: the resource's app for RFC 8707 flows, else the client's. */
  app: AppRecord;
  policy: AppPolicy;
  /** A public native client of an origin app (loopback redirect, no client authentication). */
  publicClient: boolean;
  resource: string | null;
  resourceOrigin: string | null;
  grantTypes: string[];
  allowedScopes: string[];
  pinnedOrgId: string | null;
  registeredClient?: OAuthClientRecord | null;
}

export interface OidcAuthorizeRequest {
  clientId: string;
  redirectUri: string;
  responseType: string;
  scope: string;
  state: string | null;
  nonce: string | null;
  codeChallenge: string | null;
  codeChallengeMethod: string | null;
  prompt: string | null;
  loginHint: string | null;
  maxAge: number | null;
  organizationId?: string | null;
  resource?: string | null;
}

export interface TokenResponsePayload {
  access_token: string;
  token_type: "Bearer";
  expires_in: number;
  scope: string;
  id_token?: string;
  refresh_token?: string;
}

export function isLocalhostOrigin(hostname: string): boolean {
  return hostname === "localhost" || hostname === "127.0.0.1" || hostname === "[::1]";
}

/**
 * Parses an origin `client_id`: an exact `https://` origin, or (development only) an exact
 * loopback `http://` origin with a port.
 */
export function parseOriginClientId(clientId: string): { origin: string; hostname: string } | null {
  try {
    const trimmed = clientId.trim();
    const url = new URL(trimmed);
    if (url.origin !== trimmed) return null;
    if (url.protocol === "https:") return { origin: url.origin, hostname: url.hostname };
    if (isDevMode() && url.protocol === "http:" && isLocalhostOrigin(url.hostname) && url.port) {
      return { origin: url.origin, hostname: url.hostname };
    }
    return null;
  } catch {
    return null;
  }
}

export function isValidRedirectUri(uri: string): boolean {
  try {
    const url = new URL(uri);
    if (url.hash) return false;
    if (url.protocol === "https:") return true;
    if (url.protocol === "http:" && isLocalhostOrigin(url.hostname)) return true;
    return false;
  } catch {
    return false;
  }
}

/**
 * Whether `redirectUri` sends an origin client's code to a native (CLI/desktop) client: a
 * loopback `http://` URI (any port, RFC 8252) on a different origin than the client.
 */
export function isNativeRedirect(clientOrigin: string, redirectUri: string): boolean {
  try {
    const url = new URL(redirectUri);
    return (
      url.protocol === "http:" && isLocalhostOrigin(url.hostname) && url.origin !== clientOrigin
    );
  } catch {
    return false;
  }
}

export function normalizeScopes(
  requestedScope: string | null | undefined,
  options?: {
    preserveExact?: boolean;
    allowedScopes?: string[];
    defaultScope?: string;
  },
): string {
  const defaultScope = options?.defaultScope ?? "openid";
  if (!requestedScope || !requestedScope.trim()) {
    return defaultScope;
  }

  let parsed: string[];
  try {
    parsed = parseScopeList(requestedScope);
  } catch (err) {
    if (err instanceof OAuthClientError) {
      throw new OAuthError(err.errorCode, err.errorDescription, err.status);
    }
    throw err;
  }

  if (parsed.length === 0) {
    return defaultScope;
  }

  if (options?.allowedScopes && options.allowedScopes.length > 0) {
    const allowSet = new Set(["openid", "offline_access", ...options.allowedScopes]);
    for (const s of parsed) {
      if (!allowSet.has(s)) {
        throw new OAuthError(
          "invalid_scope",
          `Requested scope "${s}" is not permitted for this client`,
        );
      }
    }
  }

  if (options?.preserveExact) {
    return parsed.join(" ");
  }

  const out = new Set<string>(["openid"]);
  for (const s of parsed) {
    out.add(s);
  }
  return Array.from(out).join(" ");
}

function toOAuthClientError(err: unknown): never {
  if (err instanceof OAuthClientError) {
    throw new OAuthError(err.errorCode, err.errorDescription, err.status);
  }
  throw err;
}

function manifestOAuthError(err: unknown, errorCode: "invalid_client" | "invalid_target"): never {
  if (err instanceof AppManifestError) {
    throw new OAuthError(errorCode, err.message, errorCode === "invalid_client" ? 401 : 400);
  }
  throw err;
}

/**
 * The app and policy for an origin whose bouncer.json is required (an origin client or an
 * RFC 8707 resource). The app is provisioned only after the manifest proved usable, so requests
 * naming arbitrary origins never create apps.
 */
async function loadOriginApp(
  origin: string,
  errorCode: "invalid_client" | "invalid_target",
): Promise<{ app: AppRecord; policy: AppPolicy }> {
  let policy: AppPolicy;
  try {
    policy = (await loadAppManifest(origin)).policy;
  } catch (err) {
    manifestOAuthError(err, errorCode);
  }
  return { app: await getAppForOrigin(origin), policy };
}

/** The client's own origin: an origin client_id, or a CIMD client's URL origin; else null. */
function clientOwnOrigin(clientId: string): string | null {
  const originInfo = parseOriginClientId(clientId);
  if (originInfo) return originInfo.origin;
  return isCimdClientId(clientId) ? new URL(clientId).origin : null;
}

/** The policy of the app a grant is bound to; its bouncer.json must still be usable. */
export async function requireAppPolicy(
  app: AppRecord,
  requirement: ManifestRequirement = "required",
): Promise<AppPolicy> {
  try {
    return await getAppPolicy(app, requirement);
  } catch (err) {
    manifestOAuthError(err, "invalid_client");
  }
}

/**
 * The app `appId`, still its origin's canonical app. Anything bound to a legacy per-policy app of
 * an origin is refused with `stale`: it would carry that app's roles and memberships.
 */
async function requireCanonicalApp(
  appId: string,
  errors: { missing: OAuthError; stale: OAuthError },
): Promise<AppRecord> {
  const app = await getAppStub(appId).getConfig();
  if (!app) throw errors.missing;
  if (!(await isCanonicalApp(app))) throw errors.stale;
  return app;
}

/** The app a grant (code, refresh token or device code) is bound to. */
function requireGrantApp(appId: string): Promise<AppRecord> {
  return requireCanonicalApp(appId, {
    missing: new OAuthError("invalid_grant", "App no longer exists"),
    stale: new OAuthError(
      "invalid_grant",
      "This sign-in predates the app's /.well-known/bouncer.json — sign in again",
    ),
  });
}

/** The app a registered (static) client is bound to. */
function requireClientApp(appId: string): Promise<AppRecord> {
  return requireCanonicalApp(appId, {
    missing: new OAuthError("invalid_client", "Associated app no longer exists", 401),
    stale: new OAuthError(
      "invalid_client",
      "This client was registered before the app's /.well-known/bouncer.json — register it again",
      401,
    ),
  });
}

/**
 * Public native clients (loopback redirects, device login) act for the origin named by their
 * client_id, so that origin's own policy must enable them, at every redemption and refresh,
 * regardless of which resource the token is for.
 */
async function requireNativeClientsEnabled(clientOrigin: string): Promise<void> {
  let enabled: boolean;
  try {
    enabled = (await loadAppManifest(clientOrigin)).policy.nativeClients;
  } catch (err) {
    manifestOAuthError(err, "invalid_client");
  }
  if (!enabled) {
    throw new OAuthError(
      "unauthorized_client",
      `Native clients are not enabled for ${clientOrigin} (set native_clients: true in its policy)`,
    );
  }
}

function parseResourceParam(rawResource: string | null | undefined): {
  resource: string | null;
  resourceOrigin: string | null;
} {
  if (!rawResource || !rawResource.trim()) return { resource: null, resourceOrigin: null };
  const resource = normalizeResourceUri(rawResource);
  if (!resource) {
    throw new OAuthError(
      "invalid_target",
      "Invalid RFC 8707 resource parameter (must be an https:// or loopback http:// URI without fragment)",
    );
  }
  return { resource, resourceOrigin: new URL(resource).origin };
}

export async function resolveOidcClient(
  clientId: string,
  redirectUri: string,
  rawResource?: string | null,
): Promise<ResolvedClient> {
  if (!clientId || !clientId.trim()) {
    throw new OAuthError("invalid_request", "Missing client_id");
  }
  const trimmedClientId = clientId.trim();
  const { resource, resourceOrigin } = parseResourceParam(rawResource);

  // 1. Origin client: the app publishes /.well-known/bouncer.json.
  const originInfo = parseOriginClientId(trimmedClientId);
  if (originInfo) {
    if (!redirectUri || !isValidRedirectUri(redirectUri)) {
      throw new OAuthError("invalid_request", "Invalid or missing redirect_uri");
    }
    const own = await loadOriginApp(originInfo.origin, "invalid_client");
    const publicClient = isNativeRedirect(originInfo.origin, redirectUri);
    if (publicClient) {
      if (!own.policy.nativeClients) {
        throw new OAuthError(
          "invalid_request",
          `Loopback redirect_uris are not enabled for ${originInfo.origin} (set native_clients: true in its policy)`,
        );
      }
    } else if (new URL(redirectUri).origin !== originInfo.origin) {
      throw new OAuthError(
        "invalid_request",
        "redirect_uri must have the exact same origin as client_id.",
      );
    }

    const target =
      resourceOrigin && resourceOrigin !== originInfo.origin
        ? await loadOriginApp(resourceOrigin, "invalid_target")
        : own;
    return {
      clientId: originInfo.origin,
      clientKind: "origin",
      origin: originInfo.origin,
      hostname: originInfo.hostname,
      displayName: appDisplayName(own.app, own.policy),
      app: target.app,
      policy: target.policy,
      publicClient,
      resource,
      resourceOrigin,
      grantTypes: ["authorization_code", "refresh_token"],
      allowedScopes: [],
      pinnedOrgId: null,
    };
  }

  // 2. Client ID Metadata Document (CIMD — https:// URL with non-root path)
  if (isCimdClientId(trimmedClientId)) {
    let cimd;
    try {
      cimd = await fetchClientMetadataDocument(trimmedClientId);
    } catch (err) {
      if (err instanceof OAuthClientError) {
        throw new OAuthError(err.errorCode, err.errorDescription, err.status);
      }
      throw new OAuthError(
        "invalid_client",
        err instanceof Error ? err.message : "Failed to validate client metadata document",
      );
    }

    if (!cimd.grantTypes.includes("authorization_code")) {
      throw new OAuthError(
        "unauthorized_client",
        "Client metadata document does not allow authorization_code grant",
      );
    }
    if (!redirectUri || !isValidOAuthRedirectUri(redirectUri)) {
      throw new OAuthError("invalid_request", "Invalid or missing redirect_uri");
    }
    if (!redirectUriMatchesRegistered(redirectUri, cimd.redirectUris)) {
      throw new OAuthError(
        "invalid_request",
        "redirect_uri is not in the client metadata document redirect_uris allowlist",
      );
    }

    // With a resource, the resource's app (and its published policy) is the target. Without
    // one, the client signs users into its own origin's app, under its policy if it has one.
    const cimdOrigin = new URL(trimmedClientId).origin;
    let target: { app: AppRecord; policy: AppPolicy };
    if (resourceOrigin) {
      target = await loadOriginApp(resourceOrigin, "invalid_target");
    } else {
      let manifest;
      try {
        manifest = await loadOptionalAppManifest(cimdOrigin);
      } catch (err) {
        manifestOAuthError(err, "invalid_client");
      }
      // The metadata document is verified, so provisioning its origin's app is safe.
      target = {
        app: await getAppForOrigin(cimdOrigin),
        policy: manifest?.policy ?? DEFAULT_APP_POLICY,
      };
    }

    return {
      clientId: trimmedClientId,
      clientKind: "cimd",
      origin: cimdOrigin,
      hostname: new URL(trimmedClientId).hostname,
      displayName: cimd.clientName,
      app: target.app,
      policy: target.policy,
      publicClient: false,
      resource,
      resourceOrigin,
      grantTypes: cimd.grantTypes,
      allowedScopes: cimd.scopes,
      pinnedOrgId: null,
    };
  }

  // 3. Registered OAuth Client (RFC 7591 Dynamic Client or Pre-Registered Static Client)
  const registered = await getRegistryStub().getOAuthClient(trimmedClientId);
  if (!registered || registered.revokedAt !== null) {
    throw new OAuthError(
      "invalid_client",
      "Unknown client_id. Pass an origin URL, a Client ID Metadata Document URL, or a registered client_id.",
    );
  }
  if (!registered.grantTypes.includes("authorization_code")) {
    throw new OAuthError(
      "unauthorized_client",
      "This OAuth client is not authorized for authorization_code grant",
    );
  }
  if (!redirectUri || !isValidOAuthRedirectUri(redirectUri)) {
    throw new OAuthError("invalid_request", "Invalid or missing redirect_uri");
  }
  if (!redirectUriMatchesRegistered(redirectUri, registered.redirectUris)) {
    throw new OAuthError(
      "invalid_request",
      "redirect_uri does not match any registered redirect_uris for this client",
    );
  }
  if (resource && !resourceMatchesAllowed(resource, registered.allowedResources)) {
    throw new OAuthError(
      "invalid_target",
      "Requested resource is not permitted for this OAuth client",
    );
  }

  let target: { app: AppRecord; policy: AppPolicy };
  if (resourceOrigin) {
    target = await loadOriginApp(resourceOrigin, "invalid_target");
  } else if (registered.appId) {
    const app = await requireClientApp(registered.appId);
    target = { app, policy: await requireAppPolicy(app) };
  } else {
    // Dynamic client without an RFC 8707 resource: a neutral, open placeholder app.
    const app = await getAppForOrigin(UNBOUND_CLIENTS_ORIGIN);
    target = { app, policy: DEFAULT_APP_POLICY };
  }

  const parsedRedir = new URL(redirectUri);
  const displayHost =
    parsedRedir.protocol === "https:" || parsedRedir.protocol === "http:"
      ? parsedRedir.hostname
      : parsedRedir.protocol.replace(/:$/, "");

  return {
    clientId: registered.clientId,
    clientKind: registered.registrationType === "static" ? "static" : "dynamic",
    origin: target.app.origin,
    hostname: displayHost,
    displayName: registered.clientName,
    app: target.app,
    policy: target.policy,
    publicClient: false,
    resource,
    resourceOrigin,
    grantTypes: registered.grantTypes,
    allowedScopes: registered.scopes,
    pinnedOrgId: registered.orgId,
    registeredClient: registered,
  };
}

export function validateAuthorizeRequest(
  params: OidcAuthorizeRequest,
  client?: ResolvedClient,
): {
  effectiveScope: string;
} {
  if (params.responseType !== "code") {
    throw new OAuthError("unsupported_response_type", "Only response_type=code is supported");
  }
  if (!params.codeChallenge || params.codeChallengeMethod !== "S256") {
    throw new OAuthError(
      "invalid_request",
      "PKCE code_challenge with code_challenge_method=S256 is required",
    );
  }
  parseOrganizationIdParam(params.organizationId);
  const preserveExact = Boolean(
    params.resource || (client && client.clientKind !== "origin"),
  );
  const defaultScope =
    client && client.allowedScopes.length > 0 && preserveExact
      ? client.allowedScopes.join(" ")
      : "openid";
  return {
    effectiveScope: normalizeScopes(params.scope, {
      preserveExact,
      allowedScopes: client?.allowedScopes,
      defaultScope,
    }),
  };
}

export async function issueAuthorizationCode(params: {
  client: ResolvedClient;
  user: { id: string };
  orgId?: string | null;
  redirectUri: string;
  scope: string;
  nonce: string | null;
  /** The PKCE S256 challenge (validateAuthorizeRequest requires S256). */
  codeChallenge: string;
  authTimeSec: number;
  /** The user agreed to share their name (`consentedName` in lib/consent.ts). */
  shareName: boolean;
}): Promise<string> {
  // Stored in the user's UserDO, which the code names (sealed), so redemption needs no index.
  const rawCode = await mintUserToken("code", params.user.id);
  await getUserStub(params.user.id).createAuthCode({
    codeHash: await sha256Base64Url(rawCode),
    clientId: params.client.clientId,
    appId: params.client.app.id,
    orgId: params.orgId ?? null,
    resource: params.client.resource,
    redirectUri: params.redirectUri,
    scope: params.scope,
    nonce: params.nonce,
    codeChallenge: params.codeChallenge,
    authTime: params.authTimeSec,
    shareName: params.shareName,
    expiresAt: Date.now() + AUTH_CODE_TTL_MS,
  });
  return rawCode;
}

export function buildRedirectUrl(
  redirectUri: string,
  params: Record<string, string | null | undefined>,
): string {
  const url = new URL(redirectUri);
  for (const [k, v] of Object.entries(params)) {
    if (v !== null && v !== undefined && v !== "") {
      url.searchParams.set(k, v);
    }
  }
  return url.toString();
}

/** The full name to share as claims, or null. */
function fullName(profile: UserProfileRecord): string | null {
  if (profile.firstName && profile.lastName) return `${profile.firstName} ${profile.lastName}`;
  return profile.name && !profile.name.includes("@") ? profile.name : null;
}

async function mintTokens(params: {
  request: Request;
  clientId: string;
  app: AppRecord;
  policy: AppPolicy;
  orgId?: string | null;
  resource?: string | null;
  grantType: "authorization_code" | "refresh_token" | "device_code";
  /** The family of the refresh token being rotated; a new grant starts its own family. */
  refreshFamilyId?: string;
  allowRefreshToken?: boolean;
  issueRefreshForResource?: boolean;
  /** Issued to a public native client of an origin app (`client_auth: "none"`). */
  publicClient: boolean;
  /**
   * The user agreed, when this grant was authorized, to share their name with the app. Names are
   * disclosed only with that consent and only while the policy still requests them.
   */
  shareName: boolean;
  user: UserProfileRecord;
  scope: string;
  /** When the user originally authenticated; carried across refreshes. */
  authTime: number;
  nonce?: string | null;
}): Promise<TokenResponsePayload> {
  const { app, policy, user } = params;
  const now = Date.now();
  const issuer = getIssuer(params.request);
  const iat = Math.floor(now / 1000);

  // Enforce the age requirement on every issuance (never exposes the raw date of birth).
  if (policy.minAge) {
    if (!user.dateOfBirth) {
      throw new OAuthError(
        "interaction_required",
        `Date of birth verification (${policy.minAge}+) is required — please sign in again`,
        403,
      );
    }
    if (!meetsMinAge(user.dateOfBirth, policy.minAge)) {
      throw new OAuthError(
        "access_denied",
        `You must be at least ${policy.minAge} years old to access this app`,
        403,
      );
    }
  }
  if (policy.requestName && (!params.shareName || !user.firstName?.trim() || !user.lastName?.trim())) {
    throw new OAuthError(
      "interaction_required",
      "User consent is required to share first and last name — please sign in again",
      403,
    );
  }

  const normalizedResource = params.resource ? normalizeResourceUri(params.resource) : null;
  const resourceOrigin = normalizedResource ? new URL(normalizedResource).origin : null;

  let username: string | null = null;
  if (policy.requestUsername || normalizedResource) {
    const mem = await getMembershipStub(app.id, user.email).get();
    username = mem?.username?.trim() || null;
    if (policy.requestUsername && !username) {
      throw new OAuthError(
        "interaction_required",
        "Username selection is required — please sign in again",
        403,
      );
    }
  }

  const access = await evaluateAccess(app, policy, user);
  if (access.status === "denied") {
    throw new OAuthError("access_denied", "Access has been denied", 403);
  }
  if (!access.allowed && !access.passthroughWaitlisted) {
    throw new OAuthError("access_denied", "User is on the waitlist pending admin approval", 403);
  }
  const isWaitlisted = access.passthroughWaitlisted;
  // App-level role, independent of any org: lets apps tell their own admins apart from
  // admins of an org a user created (whose `role` is the org role).
  const appRole: AppRole = isWaitlisted ? "member" : access.role;

  // Pairwise subject: scoped to the RFC 8707 resource origin when present (so MCP tokens and
  // web logins for the same resource server share the same `usr_...` sub), else the app origin.
  const signingKey = await getSigningKey();
  const sub = await computePairwiseSub(
    signingKey.pairwiseSecret,
    resourceOrigin ?? app.origin,
    user.id,
  );

  let role: string;
  let roles: string[];
  let permissions: string[];
  let orgId: string | null = null;
  let orgName: string | null = null;
  if (isWaitlisted) {
    role = "member";
    roles = ["member"];
    permissions = [];
  } else if (params.orgId) {
    const orgClaims = await resolveOrgClaimsForToken(app, policy, user.email, params.orgId);
    if (!orgClaims) {
      throw new OAuthError(
        "access_denied",
        "User does not have an active membership in the requested organization",
        403,
      );
    }
    orgId = orgClaims.orgId;
    orgName = orgClaims.orgName;
    role = orgClaims.role;
    roles = orgClaims.roles;
    permissions = orgClaims.permissions;
  } else {
    role = access.role;
    roles = [access.role];
    permissions = resolvePermissionsForRoles(roles, policy.roles);
  }

  const scopes = new Set(params.scope.split(/\s+/).filter(Boolean));
  // Checked above: requestName implies consent and both names.
  const sharedName = policy.requestName && params.shareName ? fullName(user) : null;

  let idToken: string | undefined;
  if (scopes.has("openid") && mayIssueIdToken(clientOwnOrigin(params.clientId), normalizedResource)) {
    const claims: Record<string, unknown> = {
      iss: issuer,
      sub,
      aud: params.clientId,
      iat,
      exp: iat + ID_TOKEN_TTL_SEC,
      auth_time: params.authTime,
      app_role: appRole,
      role,
      roles,
      permissions,
    };
    if (params.publicClient) claims.client_auth = "none";
    if (isWaitlisted) claims.waitlisted = true;
    if (orgId) {
      claims.org_id = orgId;
      claims.org_name = orgName;
    }
    if (sharedName && user.firstName && user.lastName) {
      claims.given_name = user.firstName;
      claims.family_name = user.lastName;
      claims.name = sharedName;
    }
    if (policy.requestUsername && username) claims.preferred_username = username;
    if (policy.minAge) {
      claims.age_verified = true;
      claims.min_age_verified = policy.minAge;
    }
    if (params.nonce) claims.nonce = params.nonce;
    idToken = await signJwt(claims, signingKey.privateJwk, "JWT");
  }

  // Fixed at mint time, like a JWT: names only with the consent this grant carried.
  const accessClaims: AccessTokenClaims = {
    iss: issuer,
    sub,
    aud: normalizedResource ?? params.clientId,
    client_id: params.clientId,
    ...(params.publicClient ? { client_auth: "none" as const } : {}),
    scope: params.scope,
    iat,
    exp: iat + ACCESS_TOKEN_TTL_SEC,
    jti: randomId("at_", 12),
    actor_type: "user",
    app_role: appRole,
    role,
    roles,
    permissions,
    ...(isWaitlisted ? { waitlisted: true } : {}),
    ...(orgId && orgName !== null ? { org_id: orgId, org_name: orgName } : {}),
    ...(sharedName && user.firstName && user.lastName
      ? { given_name: user.firstName, family_name: user.lastName, name: sharedName }
      : {}),
    ...(username ? { preferred_username: username } : {}),
  };

  const shouldIssueRefresh =
    (params.allowRefreshToken ?? true) &&
    (scopes.has("offline_access") || Boolean(normalizedResource && params.issueRefreshForResource));
  let refresh: { raw: string; hash: string; expiresAt: number } | undefined;
  if (shouldIssueRefresh) {
    const raw = await mintUserToken("refresh", user.id);
    refresh = { raw, hash: await sha256Base64Url(raw), expiresAt: now + REFRESH_TOKEN_TTL_MS };
    // First, and alone: the one write that can be refused, when a sign-out or reuse detection
    // revoked the family while this rotation was minting.
    const created = await getUserStub(user.id).createRefreshToken({
      tokenHash: refresh.hash,
      clientId: params.clientId,
      appId: app.id,
      orgId,
      resource: normalizedResource,
      publicClient: params.publicClient,
      nameConsent: params.shareName,
      authTime: params.authTime,
      familyId: params.refreshFamilyId ?? refresh.hash,
      scope: params.scope,
      expiresAt: refresh.expiresAt,
      createdAt: now,
    });
    if (!created) {
      throw new OAuthError("invalid_grant", "Refresh token is invalid or expired");
    }
  }

  const accessToken = issueAccessToken({
    claims: accessClaims,
    format: accessTokenFormatFor(policy, normalizedResource),
    app,
    signingJwk: signingKey.privateJwk,
    grant: {
      clientId: params.clientId,
      orgId,
      resource: normalizedResource,
      grantType: params.grantType,
      shareName: Boolean(sharedName),
      userId: user.id,
      scope: params.scope,
    },
  });
  await Promise.all([
    accessToken,
    // Lets the management API resolve this sub for `Bouncer-Act-Sub`.
    getAppStub(app.id).recordSubjects([{ sub, userId: user.id }]),
  ]);

  return {
    access_token: await accessToken,
    token_type: "Bearer",
    expires_in: ACCESS_TOKEN_TTL_SEC,
    scope: params.scope,
    ...(idToken ? { id_token: idToken } : {}),
    ...(refresh ? { refresh_token: refresh.raw } : {}),
  };
}

/**
 * Authenticates the client presenting a grant issued to `grantClientId`:
 * registered clients by secret, origin apps by client assertion (unless the grant went to a
 * public native client that sent none), CIMD clients by re-validating their metadata document.
 * Returns whether the origin app proved itself with a client assertion.
 */
async function authenticateGrantClient(params: {
  request: Request;
  grantClientId: string;
  clientAuth: ExtractedClientAuth;
  /** The grant may be redeemed by a public native client of an origin app. */
  publicClient: boolean;
  registered: OAuthClientRecord | null;
}): Promise<{ assertedOrigin: boolean }> {
  if (params.clientAuth.clientId && params.clientAuth.clientId !== params.grantClientId) {
    throw new OAuthError("invalid_grant", "client_id does not match the grant");
  }
  if (params.registered) {
    try {
      await authenticateRegisteredClient(params.registered, params.clientAuth);
    } catch (err) {
      toOAuthClientError(err);
    }
    return { assertedOrigin: false };
  }
  const originInfo = parseOriginClientId(params.grantClientId);
  if (originInfo) {
    if (params.publicClient && params.clientAuth.authMethod === "none") {
      return { assertedOrigin: false };
    }
    if (params.clientAuth.authMethod !== "private_key_jwt" && params.clientAuth.authMethod !== "none") {
      throw new OAuthError(
        "invalid_client",
        "Origin clients authenticate with private_key_jwt, not a client secret",
        401,
      );
    }
    await authenticateOriginClient({
      origin: originInfo.origin,
      clientAssertion: params.clientAuth.clientAssertion,
      issuer: getIssuer(params.request),
    });
    return { assertedOrigin: true };
  }
  if (isCimdClientId(params.grantClientId)) {
    // Re-verify the CIMD client (cached) on token exchange per the MCP spec.
    try {
      await fetchClientMetadataDocument(params.grantClientId);
    } catch (err) {
      if (err instanceof OAuthClientError) {
        throw new OAuthError(err.errorCode, err.errorDescription, err.status);
      }
      throw new OAuthError("invalid_client", "Failed to validate client metadata document", 401);
    }
    return { assertedOrigin: false };
  }
  throw new OAuthError("invalid_client", "Unknown client", 401);
}

function resolveRequestedResource(params: {
  requested: string | null | undefined;
  granted: string | null;
  appOrigin: string;
}): string | null {
  if (!params.requested || !params.requested.trim()) return params.granted;
  const normalized = normalizeResourceUri(params.requested);
  if (!normalized) {
    throw new OAuthError("invalid_target", "Invalid resource URI");
  }
  if (params.granted) {
    if (params.granted !== normalized) {
      throw new OAuthError(
        "invalid_target",
        "Requested resource does not match the one granted",
      );
    }
    return normalized;
  }
  if (new URL(normalized).origin !== params.appOrigin) {
    throw new OAuthError(
      "invalid_target",
      "resource parameter must be requested during authorization",
    );
  }
  return normalized;
}

export async function exchangeAuthorizationCode(params: {
  request: Request;
  code: string;
  redirectUri: string;
  codeVerifier: string | null;
  resource?: string | null;
  clientAuth: ExtractedClientAuth;
}): Promise<TokenResponsePayload> {
  const now = Date.now();
  const userId = await userOfToken("code", params.code);
  if (!userId) {
    throw new OAuthError("invalid_grant", "Authorization code is invalid");
  }
  const userStub = getUserStub(userId);
  const codeHash = await sha256Base64Url(params.code);

  const codeRow = await userStub.getAuthCode(codeHash);
  if (!codeRow) {
    throw new OAuthError("invalid_grant", "Authorization code is invalid");
  }
  if (codeRow.consumedAt !== null) {
    throw new OAuthError("invalid_grant", "Authorization code has already been used");
  }
  if (codeRow.expiresAt <= now) {
    throw new OAuthError("invalid_grant", "Authorization code has expired");
  }
  if (params.redirectUri !== codeRow.redirectUri) {
    throw new OAuthError("invalid_grant", "redirect_uri does not match authorization code");
  }

  const originInfo = parseOriginClientId(codeRow.clientId);
  const nativeRedirect = Boolean(
    originInfo && isNativeRedirect(originInfo.origin, codeRow.redirectUri),
  );
  const registered = originInfo ? null : await getRegistryStub().getOAuthClient(codeRow.clientId);
  const { assertedOrigin } = await authenticateGrantClient({
    request: params.request,
    grantClientId: codeRow.clientId,
    clientAuth: params.clientAuth,
    publicClient: nativeRedirect,
    registered,
  });
  // Public means "the exchange did not authenticate the client": a web app that signed its
  // exchange stays confidential even with a loopback redirect.
  const publicClient = nativeRedirect && !assertedOrigin;
  if (publicClient && originInfo) {
    await requireNativeClientsEnabled(originInfo.origin);
  }

  if (!params.codeVerifier) {
    throw new OAuthError("invalid_grant", "PKCE code_verifier is required");
  }
  if (!(await verifyPkceS256(params.codeVerifier, codeRow.codeChallenge))) {
    throw new OAuthError("invalid_grant", "Invalid PKCE code_verifier");
  }

  const app = await requireGrantApp(codeRow.appId);
  const resource = resolveRequestedResource({
    requested: params.resource,
    granted: codeRow.resource ?? null,
    appOrigin: app.origin,
  });
  // Resolve the policy the same way authorization did, before using up the code.
  const policy = await requireAppPolicy(
    app,
    grantManifestRequirement(codeRow.clientId, app.origin, resource),
  );

  if (!(await userStub.consumeAuthCode(codeHash))) {
    throw new OAuthError("invalid_grant", "Authorization code has already been used");
  }

  const user = await userStub.getProfile();
  if (!user) {
    throw new OAuthError("invalid_grant", "User not found");
  }

  return mintTokens({
    request: params.request,
    clientId: codeRow.clientId,
    app,
    policy,
    orgId: codeRow.orgId,
    resource,
    grantType: "authorization_code",
    allowRefreshToken: registered ? registered.grantTypes.includes("refresh_token") : true,
    issueRefreshForResource: registered
      ? registered.grantTypes.includes("refresh_token")
      : isCimdClientId(codeRow.clientId),
    publicClient,
    shareName: codeRow.shareName,
    user,
    scope: codeRow.scope,
    authTime: codeRow.authTime,
    nonce: codeRow.nonce,
  });
}

export async function exchangeRefreshToken(params: {
  request: Request;
  refreshToken: string;
  organizationId?: string | null;
  resource?: string | null;
  clientAuth: ExtractedClientAuth;
}): Promise<TokenResponsePayload> {
  const requestedOrg = parseOrganizationIdParam(params.organizationId);
  const tokenHash = await sha256Base64Url(params.refreshToken);

  const userId = await refreshTokenOwner(params.refreshToken, tokenHash);
  if (!userId) {
    throw new OAuthError("invalid_grant", "Refresh token is invalid or expired");
  }
  const userStub = getUserStub(userId);

  // Authenticate the client BEFORE consuming the refresh token, so a failed attempt
  // cannot burn a legitimate client's token.
  const record = await userStub.getRefreshToken(tokenHash);
  if (!record) {
    throw new OAuthError("invalid_grant", "Refresh token is invalid or expired");
  }
  const recordOrigin = parseOriginClientId(record.clientId);
  // Issued before apps published bouncer.json: nothing records whether an origin app's token
  // went to its web backend or to a native client. Only a refresh proving the app (a client
  // assertion) may continue it; a native client, which cannot hold the key, signs in again.
  const legacy = record.authTime === null;
  if (legacy && recordOrigin && params.clientAuth.authMethod !== "private_key_jwt") {
    throw new OAuthError(
      "invalid_grant",
      "This sign-in predates the app's /.well-known/bouncer.json — sign in again",
    );
  }
  // A legacy token's original authentication time is unknown: report 0 so any max_age check
  // demands a fresh sign-in instead of treating the session as recent.
  const authTime = record.authTime ?? 0;
  const registered = recordOrigin ? null : await getRegistryStub().getOAuthClient(record.clientId);
  if (registered && !registered.grantTypes.includes("refresh_token")) {
    throw new OAuthError("unauthorized_client", "Client is not authorized for refresh_token grant");
  }
  await authenticateGrantClient({
    request: params.request,
    grantClientId: record.clientId,
    clientAuth: params.clientAuth,
    publicClient: record.publicClient,
    registered,
  });

  if (record.publicClient && recordOrigin) {
    await requireNativeClientsEnabled(recordOrigin.origin);
  }
  // Org-bound clients stay in their org, whatever the refresh asks for.
  const requestedOrgId = resolveRequestedOrg(requestedOrg, registered?.orgId);

  const [user, app] = await Promise.all([userStub.getProfile(), requireGrantApp(record.appId)]);
  if (!user) {
    throw new OAuthError("invalid_grant", "Account no longer exists");
  }
  const resource = resolveRequestedResource({
    requested: params.resource,
    granted: record.resource ?? null,
    appOrigin: app.origin,
  });
  const policy = await requireAppPolicy(
    app,
    grantManifestRequirement(record.clientId, app.origin, resource),
  );
  // A failed org switch must not consume the token: otherwise the client's next refresh, past
  // the rotation overlap, would look like reuse and revoke the whole session.
  if (
    requestedOrgId &&
    !(await resolveOrgClaimsForToken(app, policy, user.email, requestedOrgId))
  ) {
    throw new OAuthError(
      "access_denied",
      "User does not have an active membership in the requested organization",
      403,
    );
  }

  // Rotation, with a short overlap for concurrent refreshes (lib/refresh-rotation.ts).
  const consumed = await userStub.consumeRefreshToken(tokenHash, record.clientId);
  if (!consumed.ok) {
    throw new OAuthError(consumed.error, consumed.description);
  }

  // WorkOS-style org switching & context memory: an explicit organization_id switches the
  // active org; omitting it keeps the last one.
  return mintTokens({
    request: params.request,
    clientId: record.clientId,
    app,
    policy,
    orgId: requestedOrgId ?? record.orgId,
    resource,
    grantType: "refresh_token",
    allowRefreshToken: true,
    issueRefreshForResource: registered
      ? registered.grantTypes.includes("refresh_token")
      : isCimdClientId(record.clientId),
    publicClient: record.publicClient,
    shareName: record.nameConsent,
    user,
    scope: record.scope,
    authTime,
    refreshFamilyId: record.familyId,
  });
}

// --- OAuth 2.1 Client Credentials Grant ---

function slugifyAgentHandle(name: string): string {
  const slug = name
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 64);
  return slug || "agent";
}

/**
 * `client_credentials`: an origin app authenticating with its client assertion gets an app
 * token for the management API; a static agent client authenticating with its secret gets an
 * agent access token (opaque, or `at+jwt` when the app's policy asks for JWTs).
 */
export async function exchangeClientCredentials(params: {
  request: Request;
  clientAuth: ExtractedClientAuth;
  scope?: string | null;
  resource?: string | null;
}): Promise<TokenResponsePayload | Awaited<ReturnType<typeof issueAppToken>>> {
  if (!params.clientAuth.clientId) {
    throw new OAuthError("invalid_client", "Missing client_id for client_credentials grant", 401);
  }

  const originInfo = parseOriginClientId(params.clientAuth.clientId);
  if (originInfo) {
    if (params.resource && params.resource.trim()) {
      throw new OAuthError(
        "invalid_target",
        "App tokens are for Bouncer's management API and take no resource parameter",
      );
    }
    const authenticated = await authenticateOriginClient({
      origin: originInfo.origin,
      clientAssertion: params.clientAuth.clientAssertion,
      issuer: getIssuer(params.request),
    });
    return issueAppToken({ app: authenticated.app, kid: authenticated.kid });
  }

  const registry = getRegistryStub();
  const client = await registry.getOAuthClient(params.clientAuth.clientId);
  if (!client) {
    throw new OAuthError("invalid_client", "Unknown OAuth client", 401);
  }
  try {
    await authenticateRegisteredClient(client, params.clientAuth);
  } catch (err) {
    toOAuthClientError(err);
  }

  if (client.registrationType !== "static" || !client.grantTypes.includes("client_credentials")) {
    throw new OAuthError(
      "unauthorized_client",
      "This client is not authorized to use the client_credentials grant",
      400,
    );
  }
  if (!client.appId) {
    throw new OAuthError("invalid_client", "Static client is not associated with an app", 401);
  }

  // The origin's canonical app only: permissions and app_role come from it.
  const app = await requireClientApp(client.appId);
  const [signingKey, policy] = await Promise.all([getSigningKey(), requireAppPolicy(app)]);

  let audience: string;
  if (params.resource && params.resource.trim()) {
    const normalized = normalizeResourceUri(params.resource);
    if (!normalized) {
      throw new OAuthError("invalid_target", "Invalid RFC 8707 resource URI");
    }
    if (client.allowedResources.length > 0 && !resourceMatchesAllowed(normalized, client.allowedResources)) {
      throw new OAuthError(
        "invalid_target",
        "Requested resource is not in this client's allowed_resources",
      );
    }
    audience = normalized;
  } else {
    audience = client.allowedResources[0] ?? app.origin;
  }
  // An app's agents only ever get tokens for the app's own origin: it cannot speak for another
  // service's permissions (allowed_resources registered earlier may predate this rule).
  if (new URL(audience).origin !== app.origin) {
    throw new OAuthError(
      "invalid_target",
      `Agent tokens are only issued for resources on ${app.origin}`,
    );
  }

  let grantedScopes: string[];
  if (params.scope && params.scope.trim()) {
    try {
      grantedScopes = parseScopeList(params.scope);
    } catch (err) {
      toOAuthClientError(err);
    }
    if (client.scopes.length > 0) {
      const allowedSet = new Set(client.scopes);
      for (const s of grantedScopes) {
        if (!allowedSet.has(s)) {
          throw new OAuthError(
            "invalid_scope",
            `Requested scope "${s}" is not permitted for this client`,
          );
        }
      }
    }
  } else {
    grantedScopes = [...client.scopes];
  }
  const grantedScopeString = grantedScopes.join(" ");

  let resolvedOrgId: string | null = null;
  let resolvedOrgName: string | null = null;
  let orgCustomRoles: Record<string, string[]> = {};
  if (client.orgId) {
    const orgStub = getOrgStub(client.orgId);
    const [org, customRoles] = await Promise.all([
      orgStub.getConfig(),
      orgStub.getCustomRolesMap(),
    ]);
    if (!org || org.appId !== app.id) {
      throw new OAuthError(
        "access_denied",
        "Organization associated with this client no longer exists",
        403,
      );
    }
    resolvedOrgId = org.id;
    resolvedOrgName = org.name;
    orgCustomRoles = customRoles;
  }

  const effectiveRoles = client.roles.length > 0 ? [...client.roles] : [client.role || "member"];
  const effectiveRole = effectiveRoles[0] || "member";
  const effectivePermissions = Array.from(
    new Set([
      ...resolvePermissionsForRoles(effectiveRoles, policy.roles, orgCustomRoles),
      ...client.permissions,
    ]),
  ).sort();

  const issuer = getIssuer(params.request);
  const iat = Math.floor(Date.now() / 1000);
  const agentSub = client.clientId.startsWith("agt_") ? client.clientId : `agt_${client.clientId}`;
  const preferredUsername =
    typeof client.metadata.preferred_username === "string" &&
    client.metadata.preferred_username.trim()
      ? client.metadata.preferred_username.trim()
      : client.agentName
        ? slugifyAgentHandle(client.agentName)
        : client.clientId;

  const accessClaims: AccessTokenClaims = {
    iss: issuer,
    sub: agentSub,
    aud: audience,
    client_id: client.clientId,
    scope: grantedScopeString,
    iat,
    exp: iat + ACCESS_TOKEN_TTL_SEC,
    jti: randomId("at_", 12),
    actor_type: "agent",
    // An org-scoped agent never administers the app itself.
    app_role: !resolvedOrgId && effectiveRoles.includes("admin") ? "admin" : "member",
    role: effectiveRole,
    roles: effectiveRoles,
    permissions: effectivePermissions,
    name: client.agentName || client.clientName,
    preferred_username: preferredUsername,
    ...(resolvedOrgId && resolvedOrgName !== null
      ? { org_id: resolvedOrgId, org_name: resolvedOrgName }
      : {}),
    ...(client.agentName ? { agent_name: client.agentName } : {}),
    ...(client.agentKind ? { agent_kind: client.agentKind } : {}),
  };

  const accessToken = await issueAccessToken({
    claims: accessClaims,
    format: accessTokenFormatFor(policy, audience),
    app,
    signingJwk: signingKey.privateJwk,
    grant: {
      clientId: client.clientId,
      orgId: resolvedOrgId,
      resource: audience,
      grantType: "client_credentials",
      shareName: false,
      userId: agentSub,
      scope: grantedScopeString,
    },
  });

  return {
    access_token: accessToken,
    token_type: "Bearer",
    expires_in: ACCESS_TOKEN_TTL_SEC,
    scope: grantedScopeString,
  };
}

// --- RFC 8628 Device Authorization Grant (for CLIs & headless devices) ---

const USER_CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; // unambiguous characters

function generateUserCode(): string {
  const bytes = randomBytes(8);
  let raw = "";
  for (let i = 0; i < 8; i++) {
    raw += USER_CODE_ALPHABET[bytes[i] % USER_CODE_ALPHABET.length];
  }
  return `${raw.slice(0, 4)}-${raw.slice(4)}`;
}

export function normalizeUserCode(input: string): string {
  const cleaned = input.toUpperCase().replace(/[^A-Z0-9]/g, "");
  if (cleaned.length !== 8) return input.trim().toUpperCase();
  return `${cleaned.slice(0, 4)}-${cleaned.slice(4)}`;
}

const DEVICE_CODE_GRANT = "urn:ietf:params:oauth:grant-type:device_code";

/** A registered client still allowed to use the device grant. */
async function requireDeviceClient(clientId: string): Promise<OAuthClientRecord> {
  const registered = await getRegistryStub().getOAuthClient(clientId);
  if (!registered || registered.revokedAt !== null || !registered.grantTypes.includes(DEVICE_CODE_GRANT)) {
    throw new OAuthError(
      "invalid_client",
      "client_id must be an origin with native clients enabled or a registered client authorized for device_code.",
    );
  }
  return registered;
}

export async function startDeviceAuthorization(params: {
  request: Request;
  clientId: string;
  scope?: string | null;
  resource?: string | null;
  organizationId?: string | null;
}): Promise<{
  device_code: string;
  user_code: string;
  verification_uri: string;
  verification_uri_complete: string;
  expires_in: number;
  interval: number;
}> {
  const { resource, resourceOrigin } = parseResourceParam(params.resource);
  const requestedOrgId = parseOrganizationIdParam(params.organizationId);

  let app: AppRecord;
  let clientId: string;
  let orgId: string | null;
  const originInfo = parseOriginClientId(params.clientId);
  if (originInfo) {
    // Device login is a public native client of the origin app; the app must opt in.
    const own = await loadOriginApp(originInfo.origin, "invalid_client");
    if (!own.policy.nativeClients) {
      throw new OAuthError(
        "unauthorized_client",
        `Device login is not enabled for ${originInfo.origin} (set native_clients: true in its policy)`,
      );
    }
    clientId = originInfo.origin;
    orgId = requestedOrgId;
    app =
      resourceOrigin && resourceOrigin !== originInfo.origin
        ? (await loadOriginApp(resourceOrigin, "invalid_target")).app
        : own.app;
  } else {
    const registered = await requireDeviceClient(params.clientId.trim());
    if (resource && !resourceMatchesAllowed(resource, registered.allowedResources)) {
      throw new OAuthError("invalid_target", "Requested resource is not permitted for this client");
    }
    clientId = registered.clientId;
    // An org-bound client signs users in to its organization only.
    orgId = resolveRequestedOrg(requestedOrgId, registered.orgId);
    if (resourceOrigin) {
      app = (await loadOriginApp(resourceOrigin, "invalid_target")).app;
    } else if (registered.appId) {
      app = await requireClientApp(registered.appId);
      await requireAppPolicy(app);
    } else {
      throw new OAuthError("invalid_client", "This client is not associated with an app");
    }
  }

  const scope = normalizeScopes(params.scope || "openid offline_access", {
    preserveExact: Boolean(resource),
  });
  const rawDeviceCode = randomToken(32);
  const userCode = generateUserCode();
  const now = Date.now();

  await getRegistryStub().createDeviceCode({
    deviceCodeHash: await sha256Base64Url(rawDeviceCode),
    userCode,
    clientId,
    appId: app.id,
    orgId,
    resource,
    scope,
    status: "pending",
    userId: null,
    authTime: null,
    shareName: false,
    expiresAt: now + DEVICE_CODE_TTL_MS,
    createdAt: now,
  });

  const verificationUri = `${getIssuer(params.request)}/device`;
  return {
    device_code: rawDeviceCode,
    user_code: userCode,
    verification_uri: verificationUri,
    verification_uri_complete: `${verificationUri}?code=${encodeURIComponent(userCode)}`,
    expires_in: Math.floor(DEVICE_CODE_TTL_MS / 1000),
    interval: DEVICE_POLL_INTERVAL_SEC,
  };
}

export async function exchangeDeviceCode(params: {
  request: Request;
  deviceCode: string;
  clientId: string | null;
}): Promise<TokenResponsePayload> {
  const registry = getRegistryStub();
  const now = Date.now();
  const hash = await sha256Base64Url(params.deviceCode);

  const row = await registry.getDeviceCodeByHash(hash);
  if (!row) {
    throw new OAuthError("invalid_grant", "Unknown device_code");
  }
  if (params.clientId && params.clientId !== row.clientId) {
    throw new OAuthError("invalid_grant", "client_id does not match device_code");
  }
  if (row.expiresAt <= now) {
    throw new OAuthError("expired_token", "The device code has expired");
  }
  if (row.status === "pending") {
    throw new OAuthError("authorization_pending", "User has not completed authorization yet");
  }
  if (row.status === "waitlisted") {
    throw new OAuthError("waitlist_pending", "User is on the waitlist pending admin approval");
  }
  if (row.status === "denied") {
    throw new OAuthError("access_denied", "Authorization was denied");
  }
  if (row.status !== "approved" || !row.userId) {
    throw new OAuthError("invalid_grant", "Device code has already been used");
  }

  // The client's registration as it stands now: it may have been revoked, lost the device
  // grant, or been bound to an organization since the code was issued.
  const deviceOrigin = parseOriginClientId(row.clientId);
  const orgId = deviceOrigin
    ? row.orgId
    : resolveRequestedOrg(row.orgId, (await requireDeviceClient(row.clientId)).orgId);

  const consumed = await registry.updateDeviceCodeStatus({
    deviceCodeHash: hash,
    fromStatus: "approved",
    toStatus: "consumed",
  });
  if (!consumed) {
    throw new OAuthError("invalid_grant", "Device code has already been used");
  }

  if (deviceOrigin) {
    await requireNativeClientsEnabled(deviceOrigin.origin);
  }
  const [user, app] = await Promise.all([
    getUserStub(row.userId).getProfile(),
    requireGrantApp(row.appId),
  ]);
  if (!user) {
    throw new OAuthError("invalid_grant", "Account no longer exists");
  }

  // mintTokens checks the user's active membership in `orgId`.
  return mintTokens({
    request: params.request,
    clientId: row.clientId,
    app,
    policy: await requireAppPolicy(app),
    orgId,
    resource: row.resource ?? null,
    grantType: "device_code",
    publicClient: deviceOrigin !== null,
    shareName: row.shareName,
    user,
    scope: row.scope,
    authTime: row.authTime ?? Math.floor(now / 1000),
  });
}

export type AppRole = "admin" | "member";

export interface UserInfoClaims {
  sub: string;
  app_role: AppRole;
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
}

export async function resolveUserInfoFromAccessToken(
  rawAccessToken: string,
): Promise<UserInfoClaims | null> {
  // An app token authenticates the app, not a user.
  if (isAppTokenShaped(rawAccessToken)) return null;
  const row = await getRegistryStub().getValidAccessToken(await sha256Base64Url(rawAccessToken));
  // Agent (client_credentials) tokens have no user; their claims come from introspection.
  if (!row || row.grantType === "client_credentials") return null;

  const [user, app, signingKey] = await Promise.all([
    getUserStub(row.userId).getProfile(),
    getAppStub(row.appId).getConfig(),
    getSigningKey(),
  ]);
  if (!user || !app) return null;
  let policy: AppPolicy;
  try {
    // Resolved as redemption resolved it, from the grant's client and resource.
    policy = await getAppPolicy(
      app,
      grantManifestRequirement(row.clientId, app.origin, row.resource ?? null),
    );
  } catch (err) {
    if (err instanceof AppManifestError) return null;
    throw err;
  }

  if (policy.minAge && !meetsMinAge(user.dateOfBirth, policy.minAge)) {
    return null;
  }
  const access = await evaluateAccess(app, policy, user);
  if (!access.allowed && !access.passthroughWaitlisted) return null;

  const extraClaims: Partial<UserInfoClaims> = {};
  // Names only with the consent this token's grant carried, and only while still requested.
  if (row.shareName && policy.requestName && user.firstName && user.lastName) {
    extraClaims.given_name = user.firstName;
    extraClaims.family_name = user.lastName;
    extraClaims.name = `${user.firstName} ${user.lastName}`;
  }
  if (policy.requestUsername) {
    const mem = await getMembershipStub(row.appId, user.email).get();
    if (mem?.username) extraClaims.preferred_username = mem.username;
  }
  if (policy.minAge) {
    extraClaims.age_verified = true;
    extraClaims.min_age_verified = policy.minAge;
  }

  const subjectScope = row.resource ? new URL(row.resource).origin : app.origin;
  const sub = await computePairwiseSub(signingKey.pairwiseSecret, subjectScope, row.userId);

  if (access.passthroughWaitlisted) {
    return {
      sub,
      app_role: "member",
      role: "member",
      roles: ["member"],
      permissions: [],
      waitlisted: true,
      ...extraClaims,
    };
  }
  if (row.orgId) {
    const orgClaims = await resolveOrgClaimsForToken(app, policy, user.email, row.orgId);
    if (!orgClaims) return null;
    return {
      sub,
      org_id: orgClaims.orgId,
      org_name: orgClaims.orgName,
      app_role: access.role,
      role: orgClaims.role,
      roles: orgClaims.roles,
      permissions: orgClaims.permissions,
      waitlisted: false,
      ...extraClaims,
    };
  }
  const roles = [access.role];
  return {
    sub,
    app_role: access.role,
    role: access.role,
    roles,
    permissions: resolvePermissionsForRoles(roles, policy.roles),
    waitlisted: false,
    ...extraClaims,
  };
}

/**
 * The user whose UserDO holds a refresh token: named (sealed) by the token itself, or, for a
 * token minted before that, looked up in the registry's legacy index. Delete the fallback, with
 * RegistryDO `lookupRefreshTokenUser` and `refresh_token_index`, 30 days (REFRESH_TOKEN_TTL_MS)
 * after routed refresh tokens shipped.
 */
async function refreshTokenOwner(rawToken: string, tokenHash: string): Promise<string | null> {
  if (isRoutedToken("refresh", rawToken)) return userOfToken("refresh", rawToken);
  return getRegistryStub().lookupRefreshTokenUser(tokenHash);
}

/** RFC 7009 revocation of an access or refresh token (a refresh token's whole family). */
export async function revokeToken(rawToken: string): Promise<void> {
  const tokenHash = await sha256Base64Url(rawToken);
  const refreshOwner = await refreshTokenOwner(rawToken, tokenHash);
  await Promise.all([
    refreshOwner ? getUserStub(refreshOwner).revokeRefreshToken(tokenHash) : null,
    // A routed refresh token is never an access token.
    isRoutedToken("refresh", rawToken) ? null : revokeAccessToken(tokenHash),
  ]);
}

export function buildDiscoveryDocument(issuer: string): Record<string, unknown> {
  return {
    issuer,
    authorization_endpoint: `${issuer}/oauth/authorize`,
    token_endpoint: `${issuer}/oauth/token`,
    registration_endpoint: `${issuer}/oauth/register`,
    device_authorization_endpoint: `${issuer}/oauth/device_authorization`,
    userinfo_endpoint: `${issuer}/oauth/userinfo`,
    jwks_uri: `${issuer}/.well-known/jwks.json`,
    revocation_endpoint: `${issuer}/oauth/revoke`,
    introspection_endpoint: `${issuer}/oauth/introspect`,
    // RFC 8414 allows access token types here: the caller presents its app token.
    introspection_endpoint_auth_methods_supported: ["Bearer"],
    end_session_endpoint: `${issuer}/oauth/logout`,
    response_types_supported: ["code"],
    grant_types_supported: [
      "authorization_code",
      "refresh_token",
      "client_credentials",
      "urn:ietf:params:oauth:grant-type:device_code",
    ],
    subject_types_supported: ["pairwise"],
    id_token_signing_alg_values_supported: [BOUNCER_SIGNING_ALG],
    access_token_signing_alg_values_supported: [BOUNCER_SIGNING_ALG],
    scopes_supported: ["openid", "offline_access"],
    token_endpoint_auth_methods_supported: [
      "private_key_jwt",
      "none",
      "client_secret_basic",
      "client_secret_post",
    ],
    token_endpoint_auth_signing_alg_values_supported: [BOUNCER_SIGNING_ALG],
    code_challenge_methods_supported: ["S256"],
    client_id_metadata_document_supported: true,
    claims_supported: [
      "sub",
      "iss",
      "aud",
      "exp",
      "iat",
      "jti",
      "client_id",
      "client_auth",
      "scope",
      "actor_type",
      "auth_time",
      "nonce",
      "app_role",
      "role",
      "roles",
      "permissions",
      "waitlisted",
      "org_id",
      "org_name",
      "given_name",
      "family_name",
      "name",
      "preferred_username",
      "agent_name",
      "agent_kind",
      "age_verified",
      "min_age_verified",
    ],
  };
}

export const CORS_HEADERS: Record<string, string> = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, PATCH, DELETE, OPTIONS",
  "Access-Control-Allow-Headers": "Authorization, Content-Type, Bouncer-Act-Sub",
};

export function jsonResponse(
  data: unknown,
  init: { status?: number; headers?: Record<string, string> } = {},
): Response {
  return new Response(JSON.stringify(data), {
    status: init.status ?? 200,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...init.headers,
    },
  });
}
