import type {
  AccessTokenClaims,
  AppRecord,
  DeviceBinding,
  OAuthClientRecord,
  UserProfileRecord,
} from "@/do";
import {
  INTROSPECTION_CACHE_TTL_SEC,
  accessTokenFormatFor,
  accessTokenKvKey,
  hashAccessToken,
  isShortAccessToken,
  parseAccessTokenCacheEntry,
} from "./access-token-core";
import { issueAccessToken, revokeAccessToken } from "./access-tokens";
import { meetsMinAge } from "./age";
import {
  AppManifestError,
  loadAppManifest,
  loadOptionalAppManifest,
  manifestOAuthError,
} from "./app-manifest";
import { type AppPolicy, AppPolicyError, DEFAULT_APP_POLICY, parseDeviceReturnUri } from "./app-policy";
import { issueAppToken } from "./app-token";
import { isAppTokenShaped } from "./app-token-core";
import {
  type ManifestRequirement,
  UNBOUND_CLIENTS_ORIGIN,
  appDisplayName,
  ensureAppPairwiseSub,
  evaluateAccess,
  getAppForClient,
  getAppForOrigin,
  getAppPolicy,
  isCanonicalApp,
  isPrivateApp,
} from "./apps";
import { recordAuditLog } from "./audit";
import {
  type AvatarClaim,
  NO_AVATAR_CHOICE,
  avatarClaim,
  avatarClaims,
  grantAvatarSubject,
} from "./avatar";
import { authenticateAppClient } from "./client-assertion";
import {
  BOUNCER_SIGNING_ALG,
  computeDeviceId,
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
  getEnv,
  getIssuer,
  getMembershipStub,
  getOrgStub,
  getRegistryStub,
  getUserStub,
  isDevMode,
} from "./db";
import { mintDeviceCert } from "./device-cert";
import {
  DeviceKeysError,
  type ParsedDeviceKeys,
  parseDeviceKeysParam,
  parseDeviceName,
  verifyDeviceProof,
} from "./device-keys-core";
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
import { type ResolvedOrgClaims, listUserOrgsInApp, resolveOrgClaimsForToken } from "./orgs";
import { resolvePermissionsForRoles } from "./policy";
import { isPrivateClientId } from "./private-app-core";
import { RATE_LIMITS, enforceIpRateLimit } from "./rate-limit";
import { decideRefreshRotation } from "./refresh-rotation";
import { isRoutedToken, mintUserToken, userOfToken } from "./routed-token";
import {
  ImpersonationRefused,
  type LiveImpersonation,
  activateImpersonation,
  endImpersonation,
  requireLiveImpersonation,
  settleRefusedImpersonation,
} from "./impersonation";
import { impersonatedTokenExp } from "./impersonation-core";
import { mintTemporaryGrantTokens, resolveLiveTemporaryAccount } from "./temporary-accounts";

export { OAuthError, resolveRequestedOrg };

export const AUTH_CODE_TTL_MS = 120 * 1000; // 2 minutes
export const HANDOFF_CODE_TTL_MS = 60 * 1000; // 1 minute
export const ACCESS_TOKEN_TTL_SEC = 3600; // 1 hour
export const ID_TOKEN_TTL_SEC = 3600; // 1 hour
export const REFRESH_TOKEN_TTL_MS = 30 * 24 * 60 * 60 * 1000; // 30 days
export const DEVICE_CODE_TTL_MS = 10 * 60 * 1000; // 10 minutes
export const DEVICE_POLL_INTERVAL_SEC = 2;
export const ORG_ID_PATTERN = /^org_[a-zA-Z0-9_-]{8,64}$/;
export const TOKEN_EXCHANGE_GRANT = "urn:ietf:params:oauth:grant-type:token-exchange";
export const REFRESH_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:refresh_token";
export const ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token";
export const HANDOFF_CODE_TOKEN_TYPE = "urn:bouncer:token-type:handoff_code";
export const HANDOFF_CODE_GRANT = "urn:bouncer:grant-type:handoff_code";
const MAX_ADDITIONAL_RESOURCES = 10;
const MAX_DELEGATED_TARGET_APPS = 5;

export interface ResolvedDelegatedTarget {
  app: AppRecord;
  policy: AppPolicy;
  resources: string[];
}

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

/**
 * `origin`: a public app (its `client_id` is its verified origin); `private`: a private app (its
 * `client_id` is the URN derived from its origin and key; unverified).
 */
export type OAuthClientKind = "origin" | "private" | "cimd" | "dynamic" | "static";

/** A client resolved for an authorization request, bound to the app (and policy) it signs into. */
export interface ResolvedClient {
  clientId: string;
  clientKind: OAuthClientKind;
  /** The origin shown on the consent screen (the client's own origin, or its app's). */
  origin: string;
  /** Bouncer could not verify that the client runs at `origin` (a private app). */
  unverified: boolean;
  hostname: string;
  /** The name to show: a private app's carries "(unverified app at <origin>)". */
  displayName: string;
  /** The name the client gives itself, unlabelled. */
  claimedName: string;
  /** The app the user signs into: the resource's app for RFC 8707 flows, else the client's. */
  app: AppRecord;
  policy: AppPolicy;
  /** A public native client of an origin app (loopback redirect, no client authentication). */
  publicClient: boolean;
  resource: string | null;
  resourceOrigin: string | null;
  /** Additional target app resources consented for cross-app token exchange. */
  additionalResources: string[];
  /** Verified target apps for `additionalResources` (each trusts `clientId`). */
  delegatedTargets: ResolvedDelegatedTarget[];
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
  additionalResources?: string | string[] | null;
}

export interface TokenExchangeResponsePayload {
  access_token: string;
  issued_token_type: typeof ACCESS_TOKEN_TYPE | typeof HANDOFF_CODE_TOKEN_TYPE;
  token_type: "Bearer" | "N_A";
  expires_in: number;
  scope: string;
}

export interface TokenResponsePayload {
  access_token: string;
  token_type: "Bearer";
  expires_in: number;
  scope: string;
  id_token?: string;
  refresh_token?: string;
  /** Docs/app-protocol.md, "Device certificates": the device's keys, certified for this user. */
  device_cert?: string;
}

export function isLocalhostOrigin(hostname: string): boolean {
  return hostname === "localhost" || hostname === "127.0.0.1" || hostname === "[::1]";
}

/**
 * Parses a public app's `client_id`: an exact `https://` origin, or (development only) an exact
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

/**
 * Whether `clientId` names an app that authenticates with its own key: a public app (its origin)
 * or a private app (its URN). Both sign client assertions, and both may have native clients.
 */
export function isAppClientId(clientId: string): boolean {
  return parseOriginClientId(clientId) !== null || isPrivateClientId(clientId);
}

/** Where the app `clientId` runs: a public app's own origin, or a private app's registered one. */
async function appClientOrigin(clientId: string): Promise<string> {
  const originInfo = parseOriginClientId(clientId);
  if (originInfo) return originInfo.origin;
  try {
    return (await loadAppManifest(clientId)).origin;
  } catch (err) {
    manifestOAuthError(err, "invalid_client");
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
 * A redirect URI an app client may use: an https or loopback http URI (RFC 8252), or any URI on
 * the app's own origin, which for a private app may be plain http on its network.
 */
function isValidAppRedirectUri(uri: string, appOrigin: string): boolean {
  if (isValidRedirectUri(uri)) return true;
  try {
    const url = new URL(uri);
    return !url.hash && !url.username && !url.password && url.origin === appOrigin;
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

/**
 * The app and policy of the app `clientId` (a public origin or a private URN), whose document is
 * required. The app is provisioned only after its document proved usable, so requests naming
 * arbitrary origins never create apps.
 */
async function loadClientApp(
  clientId: string,
  errorCode: "invalid_client" | "invalid_target",
): Promise<{ app: AppRecord; policy: AppPolicy }> {
  let manifest: Awaited<ReturnType<typeof loadAppManifest>>;
  try {
    manifest = await loadAppManifest(clientId);
  } catch (err) {
    manifestOAuthError(err, errorCode);
  }
  return { app: await getAppForClient(manifest), policy: manifest.policy };
}

/**
 * The app of an RFC 8707 resource origin: always a *public* app, whose bouncer.json Bouncer
 * fetched from that origin. A private app is never the target of a URL resource, so a URL audience
 * is only ever minted for the verified tenant of its origin.
 */
function loadResourceApp(resourceOrigin: string): Promise<{ app: AppRecord; policy: AppPolicy }> {
  return loadClientApp(resourceOrigin, "invalid_target");
}

/**
 * The client's own *verified* origin: a public app's client_id, or a CIMD client's URL origin;
 * else null (a private app owns no URL anyone could check).
 */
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

/** Whether `registered` is a static client of `app` (so its resource-less tokens are for `app`). */
function isStaticClientOf(registered: OAuthClientRecord | null, app: AppRecord): boolean {
  return registered?.registrationType === "static" && registered.appId === app.id;
}

/**
 * The app a registered client belongs to, with its policy, or null for a dynamic client. It
 * stands behind every grant the client asks for, so it must still be usable (a disabled private
 * app's clients stop with it); and a private app owns no URL, so its clients take no `resource`.
 */
async function loadRegisteredParent(
  registered: OAuthClientRecord,
  resource: string | null,
): Promise<{ app: AppRecord; policy: AppPolicy } | null> {
  if (!registered.appId) return null;
  const app = await requireClientApp(registered.appId);
  const policy = await requireAppPolicy(app);
  if (resource && isPrivateApp(app)) {
    throw new OAuthError(
      "invalid_target",
      `Clients of a private app take no resource: their tokens' only audience is ${app.clientId}`,
    );
  }
  return { app, policy };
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
 * Public native clients (loopback redirects, device login) act for the app named by their
 * client_id, so that app's own policy must enable them, at every redemption and refresh,
 * regardless of which resource the token is for.
 */
async function requireNativeClientsEnabled(clientId: string): Promise<void> {
  let enabled: boolean;
  try {
    enabled = (await loadAppManifest(clientId)).policy.nativeClients;
  } catch (err) {
    manifestOAuthError(err, "invalid_client");
  }
  if (!enabled) {
    throw new OAuthError(
      "unauthorized_client",
      `Native clients are not enabled for ${clientId} (set native_clients: true in its policy)`,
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

/**
 * Parses `additional_resources` (space-separated string or string array) into deduplicated
 * normalized RFC 8707 URIs.
 */
export function parseAdditionalResourcesParam(
  raw: string | string[] | null | undefined,
): string[] {
  if (!raw) return [];
  const rawTokens = Array.isArray(raw)
    ? raw.flatMap((entry) => entry.split(/\s+/))
    : raw.split(/\s+/);
  const tokens = rawTokens.map((t) => t.trim()).filter(Boolean);
  if (tokens.length === 0) return [];
  if (tokens.length > MAX_ADDITIONAL_RESOURCES) {
    throw new OAuthError(
      "invalid_target",
      `At most ${MAX_ADDITIONAL_RESOURCES} additional_resources may be requested`,
    );
  }
  const normalized: string[] = [];
  for (const token of tokens) {
    const uri = normalizeResourceUri(token);
    if (!uri) {
      throw new OAuthError(
        "invalid_target",
        "Invalid additional_resources URI (must be an https:// or loopback http:// URI without fragment)",
      );
    }
    normalized.push(uri);
  }
  return [...new Set(normalized)];
}

/**
 * Validates and resolves every target app named in `additionalResources`:
 * - only a public app (`https://` origin, or dev loopback) may request them;
 * - cannot be combined with a cross-origin primary `resource`;
 * - each target must be a distinct public app origin (at most 5), never the requesting app itself;
 * - each target's current `/.well-known/bouncer.json` policy must list `clientId` in `trusted_clients`.
 */
export async function resolveDelegatedTargets(params: {
  clientId: string;
  primaryResourceOrigin: string | null;
  additionalResources: string[];
}): Promise<ResolvedDelegatedTarget[]> {
  if (params.additionalResources.length === 0) return [];
  if (!parseOriginClientId(params.clientId)) {
    throw new OAuthError(
      "invalid_request",
      "additional_resources is only supported for public apps",
    );
  }
  if (params.primaryResourceOrigin && params.primaryResourceOrigin !== params.clientId) {
    throw new OAuthError(
      "invalid_request",
      "additional_resources cannot be combined with a cross-origin resource",
    );
  }
  const byOrigin = new Map<string, string[]>();
  for (const uri of params.additionalResources) {
    const origin = new URL(uri).origin;
    if (origin === params.clientId) {
      throw new OAuthError(
        "invalid_target",
        "additional_resources must target another app's origin",
      );
    }
    if (!parseOriginClientId(origin)) {
      throw new OAuthError(
        "invalid_target",
        "Each additional_resources target must be on a public app origin",
      );
    }
    const list = byOrigin.get(origin) ?? [];
    list.push(uri);
    byOrigin.set(origin, list);
  }
  if (byOrigin.size > MAX_DELEGATED_TARGET_APPS) {
    throw new OAuthError(
      "invalid_target",
      `At most ${MAX_DELEGATED_TARGET_APPS} distinct target apps may be requested in additional_resources`,
    );
  }
  return Promise.all(
    Array.from(byOrigin.entries()).map(async ([targetOrigin, resources]) => {
      const { app, policy } = await loadResourceApp(targetOrigin);
      if (!policy.trustedClients.includes(params.clientId)) {
        throw new OAuthError(
          "invalid_target",
          `Target app ${targetOrigin} does not allow delegated tokens for ${params.clientId}`,
        );
      }
      return { app, policy, resources };
    }),
  );
}

export async function resolveOidcClient(
  clientId: string,
  redirectUri: string,
  rawResource?: string | null,
  rawAdditionalResources?: string | string[] | null,
): Promise<ResolvedClient> {
  if (!clientId || !clientId.trim()) {
    throw new OAuthError("invalid_request", "Missing client_id");
  }
  const trimmedClientId = clientId.trim();
  const { resource, resourceOrigin } = parseResourceParam(rawResource);
  const additionalResources = parseAdditionalResourcesParam(rawAdditionalResources);

  // 1. An app client: a public app (its origin publishes /.well-known/bouncer.json) or a private
  //    app (its registered document).
  if (isAppClientId(trimmedClientId)) {
    const own = await loadClientApp(trimmedClientId, "invalid_client");
    const origin = own.app.origin;
    const unverified = isPrivateApp(own.app);
    if (!redirectUri || !isValidAppRedirectUri(redirectUri, origin)) {
      throw new OAuthError("invalid_request", "Invalid or missing redirect_uri");
    }
    const publicClient = isNativeRedirect(origin, redirectUri);
    if (publicClient) {
      if (!own.policy.nativeClients) {
        throw new OAuthError(
          "invalid_request",
          `Loopback redirect_uris are not enabled for ${trimmedClientId} (set native_clients: true in its policy)`,
        );
      }
    } else if (new URL(redirectUri).origin !== origin) {
      throw new OAuthError(
        "invalid_request",
        unverified
          ? `redirect_uri must be on the app's registered origin (${origin}).`
          : "redirect_uri must have the exact same origin as client_id.",
      );
    }

    const delegatedTargets = await resolveDelegatedTargets({
      clientId: trimmedClientId,
      primaryResourceOrigin: resourceOrigin,
      additionalResources,
    });

    // A private app owns no URL, so any resource is a public app's, even on its claimed origin.
    const target =
      resourceOrigin && (unverified || resourceOrigin !== origin)
        ? await loadResourceApp(resourceOrigin)
        : own;
    return {
      clientId: trimmedClientId,
      clientKind: unverified ? "private" : "origin",
      origin,
      unverified,
      hostname: new URL(origin).hostname,
      displayName: appDisplayName(own.app, own.policy),
      claimedName: own.policy.name ?? own.app.name,
      app: target.app,
      policy: target.policy,
      publicClient,
      resource,
      resourceOrigin,
      additionalResources,
      delegatedTargets,
      grantTypes: ["authorization_code", "refresh_token"],
      allowedScopes: [],
      pinnedOrgId: null,
    };
  }

  if (additionalResources.length > 0) {
    throw new OAuthError(
      "invalid_request",
      "additional_resources is only supported for public apps",
    );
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
      target = await loadResourceApp(resourceOrigin);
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
      unverified: false,
      hostname: new URL(trimmedClientId).hostname,
      displayName: cimd.clientName,
      claimedName: cimd.clientName,
      app: target.app,
      policy: target.policy,
      publicClient: false,
      resource,
      resourceOrigin,
      additionalResources: [],
      delegatedTargets: [],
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
  const parent = await loadRegisteredParent(registered, resource);

  let target: { app: AppRecord; policy: AppPolicy };
  if (resourceOrigin) {
    target = await loadResourceApp(resourceOrigin);
  } else if (parent) {
    target = parent;
  } else {
    // Dynamic client without an RFC 8707 resource: a neutral, open placeholder app.
    const app = await getAppForOrigin(UNBOUND_CLIENTS_ORIGIN);
    target = { app, policy: DEFAULT_APP_POLICY };
  }
  // A static client of a private app speaks for that unverified app, and is named as its client.
  const unverified = parent !== null && isPrivateApp(parent.app);

  const parsedRedir = new URL(redirectUri);
  const displayHost =
    parsedRedir.protocol === "https:" || parsedRedir.protocol === "http:"
      ? parsedRedir.hostname
      : parsedRedir.protocol.replace(/:$/, "");

  return {
    clientId: registered.clientId,
    clientKind: registered.registrationType === "static" ? "static" : "dynamic",
    origin: unverified && parent ? parent.app.origin : target.app.origin,
    unverified,
    hostname: displayHost,
    displayName:
      unverified && parent
        ? `${registered.clientName} (client of ${appDisplayName(parent.app, parent.policy)})`
        : registered.clientName,
    claimedName: registered.clientName,
    app: target.app,
    policy: target.policy,
    publicClient: false,
    resource,
    resourceOrigin,
    additionalResources: [],
    delegatedTargets: [],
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
  const effectiveScope = normalizeScopes(params.scope, {
    preserveExact,
    allowedScopes: client?.allowedScopes,
    defaultScope,
  });
  const hasAdditionalResources =
    (client?.additionalResources.length ?? 0) > 0 ||
    parseAdditionalResourcesParam(params.additionalResources).length > 0;
  if (hasAdditionalResources && !effectiveScope.split(/\s+/).includes("offline_access")) {
    throw new OAuthError(
      "invalid_scope",
      "additional_resources requires the offline_access scope",
    );
  }
  return { effectiveScope };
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
  /** The admin impersonation this code starts (lib/impersonation.ts); `user` is its subject. */
  impersonationId?: string | null;
}): Promise<string> {
  // Stored in the user's UserDO, which the code names (sealed), so redemption needs no index.
  const rawCode = await mintUserToken("code", params.user.id);
  await getUserStub(params.user.id).createAuthCode({
    codeHash: await sha256Base64Url(rawCode),
    clientId: params.client.clientId,
    appId: params.client.app.id,
    orgId: params.orgId ?? null,
    resource: params.client.resource,
    additionalResources: params.impersonationId ? [] : params.client.additionalResources,
    redirectUri: params.redirectUri,
    scope: params.scope,
    nonce: params.nonce,
    codeChallenge: params.codeChallenge,
    authTime: params.authTimeSec,
    shareName: params.shareName,
    impersonationId: params.impersonationId ?? null,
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

/** The user's only active org in the app, or null when they have none or several. */
async function soleActiveOrg(
  app: AppRecord,
  policy: AppPolicy,
  user: UserProfileRecord,
): Promise<string | null> {
  const active = await listUserOrgsInApp(app, policy, user.id, true);
  return active.length === 1 ? active[0].org.id : null;
}

async function mintTokens(params: {
  request: Request;
  clientId: string;
  app: AppRecord;
  policy: AppPolicy;
  orgId?: string | null;
  resource?: string | null;
  /** Additional target app resources consented during login (carried across refresh rotations). */
  additionalResources?: string[];
  grantType: "authorization_code" | "refresh_token" | "device_code" | "token_exchange" | "handoff_code";
  /** The family of the refresh token being rotated; a new grant starts its own family. */
  refreshFamilyId?: string;
  allowRefreshToken?: boolean;
  issueRefreshForResource?: boolean;
  /** Issued to a public native client of an origin app (`client_auth: "none"`). */
  publicClient: boolean;
  /**
   * The client is a static client of the grant's app: without a resource, its access tokens are
   * for that app (its `client_id`), which can then introspect them.
   */
  staticClientOfApp?: boolean;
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
  /**
   * The device whose keys the grant certifies: its tokens carry `device_id`, and the response a
   * `device_cert`. Only on grants with a refresh family (keyed grants require `offline_access`).
   */
  device?: DeviceBinding | null;
  /** A new keyed grant: when its device code was created (a later device removal refuses it). */
  deviceEnrolledAt?: number;
  /**
   * With no `orgId`: put the tokens in the user's only active org of the app, if they have exactly
   * one (a refresh of a session that signed in before they joined it). Read only.
   */
  selectSoleOrg?: boolean;
  /**
   * The live admin impersonation this grant belongs to (lib/impersonation.ts), checked by the
   * caller: its claims replace the subject's own, `act` included, and its end bounds every token.
   */
  impersonation?: LiveImpersonation;
}): Promise<TokenResponsePayload> {
  if (params.impersonation) return mintImpersonatedTokens({ ...params, impersonation: params.impersonation });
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

  // Pairwise subject, scoped to the app the grant is bound to (its `client_id`). With an RFC 8707
  // resource that app is the resource's, so MCP tokens and web logins for the same resource
  // server share the same `usr_...` sub.
  const signingKey = await getSigningKey();
  const sub = await ensureAppPairwiseSub(app, user.id, signingKey.pairwiseSecret);
  const avatar = avatarClaims(
    issuer,
    await avatarClaim({
      config: policy.avatar,
      subject: grantAvatarSubject(sub, params.clientId, app.clientId === UNBOUND_CLIENTS_ORIGIN),
      choice: access.avatarChoice,
      pairwiseSecret: signingKey.pairwiseSecret,
    }),
  );

  let role: string;
  let roles: string[];
  let permissions: string[];
  let orgId: string | null = null;
  let orgName: string | null = null;
  let orgClaims: ResolvedOrgClaims | null = null;
  if (!isWaitlisted && params.orgId) {
    orgClaims = await resolveOrgClaimsForToken(app, policy, user.email, params.orgId);
    if (!orgClaims) {
      throw new OAuthError(
        "access_denied",
        "User does not have an active membership in the requested organization",
        403,
      );
    }
  } else if (!isWaitlisted && params.selectSoleOrg) {
    // A selection, never a requirement: losing the org meanwhile leaves the tokens org-less.
    const soleOrgId = await soleActiveOrg(app, policy, user);
    orgClaims = soleOrgId ? await resolveOrgClaimsForToken(app, policy, user.email, soleOrgId) : null;
  }
  if (isWaitlisted) {
    role = "member";
    roles = ["member"];
    permissions = [];
  } else if (orgClaims) {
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
  // Checked above: requestName implies consent and both names. Every token of this mint carries
  // exactly these, and org member listings show the same name (`recordSubjects`).
  const nameClaims =
    policy.requestName && params.shareName && user.firstName && user.lastName
      ? {
          given_name: user.firstName,
          family_name: user.lastName,
          name: `${user.firstName} ${user.lastName}`,
        }
      : null;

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
    if (params.device) claims.device_id = params.device.deviceId;
    if (isWaitlisted) claims.waitlisted = true;
    if (orgId) {
      claims.org_id = orgId;
      claims.org_name = orgName;
    }
    if (nameClaims) Object.assign(claims, nameClaims);
    if (policy.requestUsername && username) claims.preferred_username = username;
    Object.assign(claims, avatar);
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
    aud: normalizedResource ?? (params.staticClientOfApp ? app.clientId : params.clientId),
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
    ...nameClaims,
    ...(username ? { preferred_username: username } : {}),
    ...(params.device ? { device_id: params.device.deviceId } : {}),
    ...avatar,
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
    const created = await getUserStub(user.id).createRefreshToken(
      {
        tokenHash: refresh.hash,
        clientId: params.clientId,
        appId: app.id,
        orgId,
        resource: normalizedResource,
        additionalResources: params.additionalResources ?? [],
        publicClient: params.publicClient,
        nameConsent: params.shareName,
        authTime: params.authTime,
        familyId: params.refreshFamilyId ?? refresh.hash,
        scope: params.scope,
        expiresAt: refresh.expiresAt,
        createdAt: now,
        device: params.device ?? null,
        impersonationId: null,
        temporaryAccountId: null,
      },
      { deviceEnrolledAt: params.deviceEnrolledAt },
    );
    if (!created) {
      // A new family is refused only when the user removed its device after approving it.
      throw new OAuthError(
        "invalid_grant",
        params.grantType === "device_code"
          ? "This device was removed after its sign-in was approved — start the login again"
          : "Refresh token is invalid or expired",
      );
    }
  }
  if (params.device && !refresh) {
    // Every certificate belongs to a refresh family, so the user can see and remove its device.
    throw new OAuthError("invalid_grant", "A device certificate requires offline_access");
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
      shareName: Boolean(nameClaims),
      userId: user.id,
      scope: params.scope,
      temporaryAccountId: null,
    },
  });
  const [resolvedAccessToken] = await Promise.all([
    accessToken,
    // Lets the management API resolve this sub for `Bouncer-Act-Sub`, org member listings show the
    // name these tokens share, and records that the user signed in themselves (an impersonation
    // target must have). Their name decision was recorded when they approved.
    getAppStub(app.id).recordSubjects([
      {
        sub,
        userId: user.id,
        ...(nameClaims
          ? {
              sharedName: {
                email: user.email,
                membershipId: access.membershipId,
                name: nameClaims.name,
              },
            }
          : {}),
        signedIn: true,
      },
    ]),
  ]);

  const deviceCert = params.device
    ? await mintDeviceCert({
        issuer,
        sub,
        clientId: params.clientId,
        device: params.device,
        iat,
        signingJwk: signingKey.privateJwk,
      })
    : undefined;

  await recordAuditLog({
    action: "oauth.token_issued",
    category: "oauth",
    app: { id: app.id, name: appDisplayName(app, policy), origin: app.origin },
    actor: { type: "user", id: user.id, email: user.email, label: user.email },
    target: { type: "client", id: params.clientId, label: params.clientId },
    orgId,
    request: params.request,
    metadata: {
      grantType: params.grantType,
      scope: params.scope,
      resource: normalizedResource,
      role,
      appRole,
      waitlisted: isWaitlisted ? true : undefined,
    },
  });

  return {
    access_token: resolvedAccessToken,
    token_type: "Bearer",
    expires_in: ACCESS_TOKEN_TTL_SEC,
    scope: params.scope,
    ...(idToken ? { id_token: idToken } : {}),
    ...(refresh ? { refresh_token: refresh.raw } : {}),
    ...(deviceCert ? { device_cert: deviceCert } : {}),
  };
}

/**
 * `mintTokens` for an admin impersonation: the subject's claims as the live impersonation computed
 * them (`act`, `app_role: "member"`), tokens of at most 10 minutes, and a refresh family that
 * expires with the impersonation. Never a resource, a device, or the subject's own grant record.
 */
async function mintImpersonatedTokens(
  params: Parameters<typeof mintTokens>[0] & { impersonation: LiveImpersonation },
): Promise<TokenResponsePayload> {
  const { app, policy, impersonation } = params;
  const { record, claims } = impersonation;
  if (params.resource || params.device || params.publicClient) {
    throw new OAuthError("invalid_grant", "An impersonation has no resource, device or public client");
  }
  const now = Date.now();
  const issuer = getIssuer(params.request);
  const iat = Math.floor(now / 1000);
  const exp = impersonatedTokenExp(iat, record.expiresAt);
  if (exp <= iat) throw new OAuthError("invalid_grant", "This impersonation has ended");
  const signingKey = await getSigningKey();
  const scopes = new Set(params.scope.split(/\s+/).filter(Boolean));

  let idToken: string | undefined;
  if (scopes.has("openid")) {
    idToken = await signJwt(
      {
        iss: issuer,
        sub: impersonation.sub,
        aud: params.clientId,
        iat,
        exp,
        auth_time: params.authTime,
        ...claims,
        ...avatarClaims(issuer, claims.avatar),
        ...(params.nonce ? { nonce: params.nonce } : {}),
      },
      signingKey.privateJwk,
      "JWT",
    );
  }

  const accessClaims: AccessTokenClaims = {
    iss: issuer,
    sub: impersonation.sub,
    aud: params.clientId,
    client_id: params.clientId,
    scope: params.scope,
    iat,
    exp,
    jti: randomId("at_", 12),
    actor_type: "user",
    ...accessTokenClaimsOf(claims),
    ...avatarClaims(issuer, claims.avatar),
  };

  let refresh: { raw: string; hash: string } | undefined;
  if (scopes.has("offline_access")) {
    const raw = await mintUserToken("refresh", impersonation.subject.id);
    refresh = { raw, hash: await sha256Base64Url(raw) };
    const familyId = params.refreshFamilyId ?? refresh.hash;
    const created = await getUserStub(impersonation.subject.id).createRefreshToken({
      tokenHash: refresh.hash,
      clientId: params.clientId,
      appId: app.id,
      orgId: record.orgId,
      resource: null,
      publicClient: false,
      nameConsent: false,
      authTime: params.authTime,
      familyId,
      scope: params.scope,
      // Never past the impersonation: the family cannot outlive it.
      expiresAt: record.expiresAt,
      createdAt: now,
      device: null,
      impersonationId: record.id,
      temporaryAccountId: null,
    });
    if (!created) throw new OAuthError("invalid_grant", "Refresh token is invalid or expired");
    if (!params.refreshFamilyId) {
      // The code exchange: this family is the impersonation's, and it replaces the actor's others.
      try {
        await activateImpersonation({ app, live: impersonation, familyId, request: params.request });
      } catch (err) {
        if (err instanceof ImpersonationRefused) {
          throw new OAuthError("invalid_grant", "This impersonation has ended");
        }
        throw err;
      }
    }
  }

  const accessToken = await issueAccessToken({
    claims: accessClaims,
    format: accessTokenFormatFor(policy, null),
    app,
    signingJwk: signingKey.privateJwk,
    grant: {
      clientId: params.clientId,
      orgId: record.orgId,
      resource: null,
      grantType: params.grantType,
      shareName: false,
      userId: impersonation.subject.id,
      scope: params.scope,
      impersonationId: record.id,
      temporaryAccountId: null,
    },
  });

  return {
    access_token: accessToken,
    token_type: "Bearer",
    expires_in: exp - iat,
    scope: params.scope,
    ...(idToken ? { id_token: idToken } : {}),
    ...(refresh ? { refresh_token: refresh.raw } : {}),
  };
}

/** An impersonation's claims as an access token carries them: no age claims (the ID token has them). */
function accessTokenClaimsOf(claims: LiveImpersonation["claims"]) {
  const { age_verified: _age, min_age_verified: _minAge, ...rest } = claims;
  return rest;
}

/** The live impersonation a grant belongs to, or `invalid_grant` (it ended, or may not go on). */
async function requireLiveGrantImpersonation(params: {
  request: Request;
  app: AppRecord;
  policy: AppPolicy;
  impersonationId: string;
  familyId?: string;
}): Promise<LiveImpersonation> {
  try {
    return await requireLiveImpersonation(params);
  } catch (err) {
    if (err instanceof ImpersonationRefused) {
      throw new OAuthError("invalid_grant", "This impersonation has ended");
    }
    throw err;
  }
}

/**
 * Authenticates the client presenting a grant issued to `grantClientId`:
 * registered clients by secret, apps (public or private) by client assertion (unless the grant went
 * to a public native client that sent none), CIMD clients by re-validating their metadata document.
 * Returns whether the app proved itself with a client assertion.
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
  if (isAppClientId(params.grantClientId)) {
    if (params.publicClient && params.clientAuth.authMethod === "none") {
      return { assertedOrigin: false };
    }
    if (params.clientAuth.authMethod !== "private_key_jwt" && params.clientAuth.authMethod !== "none") {
      throw new OAuthError(
        "invalid_client",
        "Apps authenticate with private_key_jwt, not a client secret",
        401,
      );
    }
    await authenticateAppClient({
      clientId: params.grantClientId,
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

/**
 * The resource a token request may mint: the one granted, or (for a grant without one) a resource
 * on the grant's own app, which must then be a public app whose verified origin it is. A private
 * app owns no URL, so its grants never gain a URL audience after authorization. Either way it must
 * be in a registered client's current `allowed_resources`, as authorization required, so neither a
 * later grant step nor an old grant reaches past the client's limits.
 */
function resolveRequestedResource(params: {
  requested: string | null | undefined;
  granted: string | null;
  app: AppRecord;
  /** A registered client's `allowed_resources` (empty: unrestricted, as for app clients). */
  allowedResources: string[];
}): string | null {
  const resource = requestedOrGrantedResource(params);
  if (resource && !resourceMatchesAllowed(resource, params.allowedResources)) {
    throw new OAuthError("invalid_target", "Requested resource is not permitted for this OAuth client");
  }
  return resource;
}

function requestedOrGrantedResource(params: {
  requested: string | null | undefined;
  granted: string | null;
  app: AppRecord;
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
  if (isPrivateApp(params.app) || new URL(normalized).origin !== params.app.clientId) {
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

  const appClient = isAppClientId(codeRow.clientId);
  const nativeRedirect =
    appClient && isNativeRedirect(await appClientOrigin(codeRow.clientId), codeRow.redirectUri);
  const registered = appClient ? null : await getRegistryStub().getOAuthClient(codeRow.clientId);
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
  if (publicClient) {
    await requireNativeClientsEnabled(codeRow.clientId);
  }

  if (!params.codeVerifier) {
    throw new OAuthError("invalid_grant", "PKCE code_verifier is required");
  }
  if (!(await verifyPkceS256(params.codeVerifier, codeRow.codeChallenge))) {
    throw new OAuthError("invalid_grant", "Invalid PKCE code_verifier");
  }

  const app = await requireGrantApp(codeRow.appId);
  if (codeRow.impersonationId) {
    // Only the app itself, proving its key, ever redeems an impersonation, and only for itself.
    if (!appClient || !assertedOrigin) {
      throw new OAuthError("invalid_grant", "An impersonation is redeemed by its app, with its client assertion");
    }
    if (params.resource?.trim()) {
      throw new OAuthError("invalid_target", "An impersonation's only audience is its app's client_id");
    }
  }
  const resource = resolveRequestedResource({
    requested: params.resource,
    granted: codeRow.resource ?? null,
    app,
    allowedResources: registered?.allowedResources ?? [],
  });
  // Resolve the policy the same way authorization did, before using up the code.
  const policy = await requireAppPolicy(
    app,
    grantManifestRequirement(codeRow.clientId, app.clientId, resource),
  );
  const impersonation = codeRow.impersonationId
    ? await requireLiveGrantImpersonation({
        request: params.request,
        app,
        policy,
        impersonationId: codeRow.impersonationId,
      })
    : undefined;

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
    additionalResources: codeRow.additionalResources ?? [],
    grantType: "authorization_code",
    staticClientOfApp: isStaticClientOf(registered, app),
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
    impersonation,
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
    // A refused impersonation family still finishes its end (an audit event that failed earlier).
    const impersonation = await userStub.refreshTokenImpersonation(tokenHash);
    if (impersonation) await settleRefusedImpersonation(impersonation.appId, impersonation.impersonationId);
    throw new OAuthError("invalid_grant", "Refresh token is invalid or expired");
  }
  const appClient = isAppClientId(record.clientId);
  // Issued before apps published bouncer.json: nothing records whether an origin app's token
  // went to its web backend or to a native client. Only a refresh proving the app (a client
  // assertion) may continue it; a native client, which cannot hold the key, signs in again.
  const legacy = record.authTime === null;
  if (legacy && appClient && params.clientAuth.authMethod !== "private_key_jwt") {
    throw new OAuthError(
      "invalid_grant",
      "This sign-in predates the app's /.well-known/bouncer.json — sign in again",
    );
  }
  // A legacy token's original authentication time is unknown: report 0 so any max_age check
  // demands a fresh sign-in instead of treating the session as recent.
  const authTime = record.authTime ?? 0;
  const registered = appClient ? null : await getRegistryStub().getOAuthClient(record.clientId);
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

  if (record.publicClient && appClient) {
    await requireNativeClientsEnabled(record.clientId);
  }
  if (record.impersonationId) {
    // An impersonation stays in its org and its app's own audience: stop and start another.
    if (requestedOrg) {
      throw new OAuthError("invalid_request", "An impersonation cannot switch organization: stop it and start another");
    }
    if (params.resource?.trim()) {
      throw new OAuthError("invalid_target", "An impersonation's only audience is its app's client_id");
    }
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
    app,
    allowedResources: registered?.allowedResources ?? [],
  });
  const policy = await requireAppPolicy(
    app,
    grantManifestRequirement(record.clientId, app.clientId, resource),
  );

  // Temporary account refresh: enforce live temporary/claimed state and org isolation before
  // consuming the refresh token.
  if (record.temporaryAccountId) {
    const live = await resolveLiveTemporaryAccount({
      app,
      policy,
      temporaryAccountId: record.temporaryAccountId,
    });
    if (!live.ok) {
      if (live.reason === "expired" || live.reason === "revoked") {
        await userStub.revokeRefreshFamilyById(record.familyId).catch(() => {});
      }
      throw new OAuthError("invalid_grant", "Temporary account is expired or no longer active");
    }
    if (live.account.mode === "org") {
      if (requestedOrgId && requestedOrgId !== live.account.orgId) {
        throw new OAuthError(
          "access_denied",
          "Temporary account tokens are scoped to their original organization",
          403,
        );
      }
    } else if (requestedOrgId) {
      throw new OAuthError(
        "access_denied",
        "Temporary account cannot switch organizations",
        403,
      );
    }

    const consumed = await userStub.consumeRefreshToken(tokenHash, record.clientId);
    if (!consumed.ok) {
      if (consumed.description.includes("already used")) {
        await recordAuditLog({
          action: "oauth.refresh_reuse_detected",
          category: "oauth",
          app: { id: app.id, name: appDisplayName(app, policy), origin: app.origin },
          actor: { type: "user", id: user.id, email: user.email, label: user.email },
          target: { type: "client", id: record.clientId, label: record.clientId },
          orgId: record.orgId,
          request: params.request,
          metadata: { familyId: record.familyId },
        });
      }
      throw new OAuthError(consumed.error, consumed.description);
    }

    const minted = await mintTemporaryGrantTokens({
      request: params.request,
      app,
      policy,
      account: live.account,
      temporary: live.temporary,
      temporaryExpiresAtSec: live.temporaryExpiresAtSec,
      orgClaims: live.orgClaims,
      resource,
      scope: record.scope,
      authTime,
      grantType: "refresh_token",
      issueRefreshToken: true,
      refreshFamilyId: record.familyId,
    });
    const { familyId: _familyId, ...payload } = minted;
    return payload;
  }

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

  const impersonation = record.impersonationId
    ? await requireLiveGrantImpersonation({
        request: params.request,
        app,
        policy,
        impersonationId: record.impersonationId,
        familyId: record.familyId,
      })
    : undefined;

  // Rotation, with a short overlap for concurrent refreshes (lib/refresh-rotation.ts).
  const consumed = await userStub.consumeRefreshToken(tokenHash, record.clientId);
  if (!consumed.ok) {
    if (consumed.description.includes("already used")) {
      await recordAuditLog({
        action: "oauth.refresh_reuse_detected",
        category: "oauth",
        app: { id: app.id, name: appDisplayName(app, policy), origin: app.origin },
        actor: { type: "user", id: user.id, email: user.email, label: user.email },
        target: { type: "client", id: record.clientId, label: record.clientId },
        orgId: record.orgId,
        request: params.request,
        metadata: { familyId: record.familyId },
      });
    }
    if (consumed.revokedImpersonationId) {
      // Reuse revoked the family, and with it the impersonation.
      await endImpersonation({
        app,
        impersonationId: consumed.revokedImpersonationId,
        reason: "revoked",
        endedByUserId: null,
        request: params.request,
      });
    }
    throw new OAuthError(consumed.error, consumed.description);
  }

  // WorkOS-style org switching & context memory: an explicit organization_id switches the
  // active org; omitting it keeps the last one. A session that has none yet moves into the user's
  // only org (they may have joined one since they signed in).
  const orgId = requestedOrgId ?? record.orgId;
  return mintTokens({
    request: params.request,
    clientId: record.clientId,
    app,
    policy,
    orgId,
    selectSoleOrg: !orgId && policy.orgs,
    resource,
    additionalResources: record.additionalResources ?? [],
    grantType: "refresh_token",
    staticClientOfApp: isStaticClientOf(registered, app),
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
    device: record.device,
    impersonation,
  });
}

/**
 * RFC 8693 Token Exchange (`grant_type=urn:ietf:params:oauth:grant-type:token-exchange`):
 * exchanges a public app's live refresh token (from a login that consented to
 * `additional_resources`) for an access token for a target public app whose current policy lists
 * this client in `trusted_clients`.
 *
 * Does not rotate the primary refresh token and issues no new refresh token, so revoking the
 * primary device or refresh family immediately stops any further delegated token minting.
 */
export async function exchangeToken(params: {
  request: Request;
  subjectToken: string;
  subjectTokenType: string;
  requestedTokenType?: string | null;
  resource: string;
  organizationId?: string | null;
  scope?: string | null;
  clientAuth: ExtractedClientAuth;
}): Promise<TokenExchangeResponsePayload> {
  if (params.subjectTokenType !== REFRESH_TOKEN_TYPE) {
    throw new OAuthError(
      "invalid_request",
      `Unsupported subject_token_type (expected ${REFRESH_TOKEN_TYPE})`,
    );
  }
  const requestedTokenType = params.requestedTokenType?.trim() || ACCESS_TOKEN_TYPE;
  if (
    requestedTokenType !== ACCESS_TOKEN_TYPE &&
    requestedTokenType !== HANDOFF_CODE_TOKEN_TYPE
  ) {
    throw new OAuthError(
      "invalid_request",
      `Unsupported requested_token_type (expected ${ACCESS_TOKEN_TYPE} or ${HANDOFF_CODE_TOKEN_TYPE})`,
    );
  }
  const normalizedResource = normalizeResourceUri(params.resource);
  if (!normalizedResource) {
    throw new OAuthError(
      "invalid_target",
      "Invalid or missing RFC 8707 resource parameter (must be an https:// or loopback http:// URI without fragment)",
    );
  }
  const targetOrigin = new URL(normalizedResource).origin;
  if (!parseOriginClientId(targetOrigin)) {
    throw new OAuthError(
      "invalid_target",
      "Target resource must be on a public app origin",
    );
  }
  const requestedOrgId = parseOrganizationIdParam(params.organizationId);

  const tokenHash = await sha256Base64Url(params.subjectToken);
  const userId = await refreshTokenOwner(params.subjectToken, tokenHash);
  if (!userId) {
    throw new OAuthError("invalid_grant", "Refresh token is invalid or expired");
  }
  const userStub = getUserStub(userId);
  const record = await userStub.getRefreshToken(tokenHash);
  if (!record) {
    throw new OAuthError("invalid_grant", "Refresh token is invalid or expired");
  }

  const appClient = isAppClientId(record.clientId);
  const legacy = record.authTime === null;
  if (legacy && appClient && params.clientAuth.authMethod !== "private_key_jwt") {
    throw new OAuthError(
      "invalid_grant",
      "This sign-in predates the app's /.well-known/bouncer.json — sign in again",
    );
  }
  const authTime = record.authTime ?? 0;
  const registered = appClient ? null : await getRegistryStub().getOAuthClient(record.clientId);
  await authenticateGrantClient({
    request: params.request,
    grantClientId: record.clientId,
    clientAuth: params.clientAuth,
    publicClient: record.publicClient,
    registered,
  });

  if (!parseOriginClientId(record.clientId)) {
    throw new OAuthError(
      "unauthorized_client",
      "Token exchange is only supported for public apps",
    );
  }
  if (record.publicClient) {
    await requireNativeClientsEnabled(record.clientId);
  }
  if (record.impersonationId) {
    throw new OAuthError("invalid_grant", "Impersonated grants cannot be exchanged for another app");
  }
  if (record.temporaryAccountId) {
    throw new OAuthError("invalid_grant", "Temporary account grants cannot be exchanged for another app");
  }

  const [user, primaryApp] = await Promise.all([userStub.getProfile(), requireGrantApp(record.appId)]);
  if (!user) {
    throw new OAuthError("invalid_grant", "Account no longer exists");
  }
  const primaryPolicy = await requireAppPolicy(primaryApp);

  // Reject stale rotated tokens (replay past the 30s overlap window revokes the family).
  const rotation = decideRefreshRotation(record.rotatedAt, Date.now());
  if (rotation === "reused") {
    await userStub.revokeRefreshFamilyById(record.familyId);
    await recordAuditLog({
      action: "oauth.refresh_reuse_detected",
      category: "oauth",
      app: { id: primaryApp.id, name: appDisplayName(primaryApp, primaryPolicy), origin: primaryApp.origin },
      actor: { type: "user", id: user.id, email: user.email, label: user.email },
      target: { type: "client", id: record.clientId, label: record.clientId },
      orgId: record.orgId,
      request: params.request,
      metadata: { familyId: record.familyId, grantType: TOKEN_EXCHANGE_GRANT },
    });
    throw new OAuthError(
      "invalid_grant",
      "Refresh token was already used; the session was revoked — sign in again",
    );
  }

  if (targetOrigin === record.clientId) {
    throw new OAuthError(
      "invalid_target",
      "Use grant_type=refresh_token for resources on your own origin",
    );
  }
  const approvedResources = record.additionalResources ?? [];
  if (approvedResources.length === 0 || !resourceMatchesAllowed(normalizedResource, approvedResources)) {
    throw new OAuthError(
      "invalid_target",
      `Resource ${normalizedResource} was not authorized during sign-in`,
    );
  }

  const { app: targetApp, policy: targetPolicy } = await loadResourceApp(targetOrigin);
  if (!targetPolicy.trustedClients.includes(record.clientId)) {
    throw new OAuthError(
      "invalid_target",
      `Target app ${targetOrigin} does not allow delegated tokens for ${record.clientId}`,
    );
  }

  if (requestedTokenType === HANDOFF_CODE_TOKEN_TYPE) {
    if (normalizedResource !== targetOrigin || !resourceMatchesAllowed(targetOrigin, approvedResources)) {
      throw new OAuthError(
        "invalid_target",
        "Web session handoff requires resource to be the authorized target app origin",
      );
    }

    // Validate live target policy gates up front so errors surface before opening a browser tab.
    if (targetPolicy.minAge) {
      if (!user.dateOfBirth) {
        throw new OAuthError(
          "interaction_required",
          `Date of birth verification (${targetPolicy.minAge}+) is required — please sign in again`,
          403,
        );
      }
      if (!meetsMinAge(user.dateOfBirth, targetPolicy.minAge)) {
        throw new OAuthError(
          "access_denied",
          `You must be at least ${targetPolicy.minAge} years old to access this app`,
          403,
        );
      }
    }
    if (
      targetPolicy.requestName &&
      (!record.nameConsent || !user.firstName?.trim() || !user.lastName?.trim())
    ) {
      throw new OAuthError(
        "interaction_required",
        "User consent is required to share first and last name — please sign in again",
        403,
      );
    }
    if (targetPolicy.requestUsername) {
      const mem = await getMembershipStub(targetApp.id, user.email).get();
      if (!mem?.username?.trim()) {
        throw new OAuthError(
          "interaction_required",
          "Username selection is required — please sign in again",
          403,
        );
      }
    }
    const access = await evaluateAccess(targetApp, targetPolicy, user);
    if (access.status === "denied") {
      throw new OAuthError("access_denied", "Access has been denied", 403);
    }
    if (!access.allowed && !access.passthroughWaitlisted) {
      throw new OAuthError("access_denied", "User is on the waitlist pending admin approval", 403);
    }
    if (!access.passthroughWaitlisted && requestedOrgId) {
      const orgClaims = await resolveOrgClaimsForToken(targetApp, targetPolicy, user.email, requestedOrgId);
      if (!orgClaims) {
        throw new OAuthError(
          "access_denied",
          "User does not have an active membership in the requested organization",
          403,
        );
      }
    }

    let handoffScope: string;
    if (params.scope && params.scope.trim()) {
      let parsed: string[];
      try {
        parsed = parseScopeList(params.scope);
      } catch (err) {
        toOAuthClientError(err);
      }
      const set = new Set(parsed);
      set.add("openid");
      handoffScope = [...set].join(" ");
    } else {
      handoffScope = "openid offline_access";
    }

    const code = await mintUserToken("handoff", user.id);
    const codeHash = await sha256Base64Url(code);
    await userStub.createHandoffCode({
      codeHash,
      primaryClientId: record.clientId,
      targetClientId: targetOrigin,
      targetAppId: targetApp.id,
      orgId: requestedOrgId,
      scope: handoffScope,
      authTime,
      shareName: record.nameConsent,
      expiresAt: Date.now() + HANDOFF_CODE_TTL_MS,
    });

    await recordAuditLog({
      action: "oauth.handoff_code_issued",
      category: "oauth",
      app: { id: targetApp.id, name: appDisplayName(targetApp, targetPolicy), origin: targetApp.origin },
      actor: { type: "user", id: user.id, email: user.email, label: user.email },
      target: { type: "client", id: record.clientId, label: record.clientId },
      orgId: requestedOrgId,
      request: params.request,
      metadata: { scope: handoffScope, grantType: TOKEN_EXCHANGE_GRANT },
    });

    return {
      access_token: code,
      issued_token_type: HANDOFF_CODE_TOKEN_TYPE,
      token_type: "N_A",
      expires_in: Math.floor(HANDOFF_CODE_TTL_MS / 1000),
      scope: handoffScope,
    };
  }

  let effectiveScope: string;
  if (params.scope && params.scope.trim()) {
    let parsed: string[];
    try {
      parsed = parseScopeList(params.scope);
    } catch (err) {
      toOAuthClientError(err);
    }
    effectiveScope = parsed.filter((s) => s !== "offline_access").join(" ") || "openid";
  } else {
    effectiveScope =
      record.scope
        .split(/\s+/)
        .filter((s) => s && s !== "offline_access")
        .join(" ") || "openid";
  }

  const minted = await mintTokens({
    request: params.request,
    clientId: record.clientId,
    app: targetApp,
    policy: targetPolicy,
    orgId: requestedOrgId,
    selectSoleOrg: !requestedOrgId && targetPolicy.orgs,
    resource: normalizedResource,
    grantType: "token_exchange",
    allowRefreshToken: false,
    publicClient: record.publicClient,
    shareName: record.nameConsent,
    user,
    scope: effectiveScope,
    authTime,
    device: null,
  });

  return {
    access_token: minted.access_token,
    issued_token_type: ACCESS_TOKEN_TYPE,
    token_type: "Bearer",
    expires_in: minted.expires_in,
    scope: minted.scope,
  };
}

/**
 * Redeems a short-lived, single-use cross-app web session handoff code (`bhc_...`) for full
 * target-app OIDC tokens (`access_token`, `id_token`, `refresh_token`). Only the target public
 * app's confidential backend (authenticated with `private_key_jwt`) may redeem it.
 */
export async function exchangeHandoffCode(params: {
  request: Request;
  code: string;
  additionalResources?: string | string[] | null;
  clientAuth: ExtractedClientAuth;
}): Promise<TokenResponsePayload> {
  const now = Date.now();
  const userId = await userOfToken("handoff", params.code);
  if (!userId) {
    throw new OAuthError("invalid_grant", "Handoff code is invalid");
  }
  const userStub = getUserStub(userId);
  const codeHash = await sha256Base64Url(params.code);
  const handoff = await userStub.getHandoffCode(codeHash);
  if (!handoff) {
    throw new OAuthError("invalid_grant", "Handoff code is invalid");
  }
  if (handoff.consumedAt !== null) {
    throw new OAuthError("invalid_grant", "Handoff code has already been used");
  }
  if (handoff.expiresAt <= now) {
    throw new OAuthError("invalid_grant", "Handoff code has expired");
  }

  if (params.clientAuth.clientId && params.clientAuth.clientId !== handoff.targetClientId) {
    throw new OAuthError("invalid_grant", "client_id does not match the handoff code");
  }
  if (!parseOriginClientId(handoff.targetClientId)) {
    throw new OAuthError("invalid_client", "Handoff redemption is only supported for public apps", 401);
  }
  if (params.clientAuth.authMethod !== "private_key_jwt") {
    throw new OAuthError(
      "invalid_client",
      "Handoff code redemption requires private_key_jwt client authentication",
      401,
    );
  }
  await authenticateAppClient({
    clientId: handoff.targetClientId,
    clientAssertion: params.clientAuth.clientAssertion,
    issuer: getIssuer(params.request),
  });

  const [user, targetApp] = await Promise.all([
    userStub.getProfile(),
    requireGrantApp(handoff.targetAppId),
  ]);
  if (!user) {
    throw new OAuthError("invalid_grant", "Account no longer exists");
  }
  const targetPolicy = await requireAppPolicy(targetApp);
  if (!targetPolicy.trustedClients.includes(handoff.primaryClientId)) {
    throw new OAuthError(
      "invalid_target",
      `Target app ${handoff.targetClientId} no longer trusts ${handoff.primaryClientId}`,
    );
  }

  // Mutual delegation: when the target app also requests `additional_resources` back to the
  // primary app the user just came from (and the primary app trusts the target), carry those
  // resources onto the new refresh token without granting unconsented third apps.
  let grantedAdditionalResources: string[] | undefined;
  const requestedAdditional = parseAdditionalResourcesParam(params.additionalResources);
  if (requestedAdditional.length > 0 && handoff.scope.split(/\s+/).includes("offline_access")) {
    const backToPrimary = requestedAdditional.filter(
      (entry: string) => new URL(entry).origin === handoff.primaryClientId,
    );
    if (backToPrimary.length > 0) {
      const { policy: primaryPolicy } = await loadResourceApp(handoff.primaryClientId);
      if (primaryPolicy.trustedClients.includes(handoff.targetClientId)) {
        grantedAdditionalResources = backToPrimary;
      }
    }
  }

  const consumed = await userStub.consumeHandoffCode(codeHash);
  if (!consumed) {
    throw new OAuthError("invalid_grant", "Handoff code has already been used");
  }

  const tokens = await mintTokens({
    request: params.request,
    clientId: handoff.targetClientId,
    app: targetApp,
    policy: targetPolicy,
    orgId: handoff.orgId,
    selectSoleOrg: !handoff.orgId && targetPolicy.orgs,
    resource: null,
    additionalResources: grantedAdditionalResources,
    grantType: "handoff_code",
    allowRefreshToken: true,
    publicClient: false,
    shareName: handoff.shareName,
    user,
    scope: handoff.scope,
    authTime: handoff.authTime,
    device: null,
  });

  await recordAuditLog({
    action: "oauth.handoff_code_redeemed",
    category: "oauth",
    app: { id: targetApp.id, name: appDisplayName(targetApp, targetPolicy), origin: targetApp.origin },
    actor: { type: "user", id: user.id, email: user.email, label: user.email },
    target: { type: "client", id: handoff.primaryClientId, label: handoff.primaryClientId },
    orgId: handoff.orgId,
    request: params.request,
    metadata: {
      scope: handoff.scope,
      grantType: HANDOFF_CODE_GRANT,
      ...(grantedAdditionalResources ? { delegatedBackTo: handoff.primaryClientId } : {}),
    },
  });

  return tokens;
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
 * `client_credentials`: an app (public or private) authenticating with its client assertion gets
 * an app token for the management API; a static agent client authenticating with its secret gets
 * an agent access token (opaque, or `at+jwt` when the app's policy asks for JWTs).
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

  if (isAppClientId(params.clientAuth.clientId)) {
    if (params.resource && params.resource.trim()) {
      throw new OAuthError(
        "invalid_target",
        "App tokens are for Bouncer's management API and take no resource parameter",
      );
    }
    const authenticated = await authenticateAppClient({
      clientId: params.clientAuth.clientId,
      clientAssertion: params.clientAuth.clientAssertion,
      issuer: getIssuer(params.request),
    });
    const issued = await issueAppToken({ app: authenticated.app, kid: authenticated.kid });
    await recordAuditLog({
      action: "oauth.app_token_issued",
      category: "oauth",
      app: { id: authenticated.app.id, name: authenticated.app.name, origin: authenticated.app.origin },
      actor: { type: "app", id: authenticated.app.id, label: authenticated.app.origin },
      target: { type: "app", id: authenticated.app.id, label: authenticated.app.origin },
      request: params.request,
      metadata: { grantType: "client_credentials", kid: authenticated.kid },
    });
    return issued;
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
  if (isPrivateApp(app)) {
    // A private app owns no URL: its agents' only audience is the app itself.
    if (params.resource?.trim() || client.allowedResources.length > 0) {
      throw new OAuthError(
        "invalid_target",
        `Agents of a private app have one audience, its client_id (${app.clientId}), and take no resource`,
      );
    }
    audience = app.clientId;
  } else if (params.resource && params.resource.trim()) {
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
  if (!isPrivateApp(app) && new URL(audience).origin !== app.clientId) {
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
      temporaryAccountId: null,
    },
  });

  await recordAuditLog({
    action: "oauth.token_issued",
    category: "oauth",
    app: { id: app.id, name: appDisplayName(app, policy), origin: app.origin },
    actor: {
      type: "agent",
      id: client.clientId,
      label: client.agentName || client.clientName,
    },
    target: { type: "client", id: client.clientId, label: client.clientName },
    orgId: resolvedOrgId,
    request: params.request,
    metadata: {
      grantType: "client_credentials",
      scope: grantedScopeString,
      resource: audience,
      role: effectiveRole,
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

/** A `DeviceKeysError` is the client's: `400 invalid_request`. */
async function asInvalidRequest<T>(run: () => T | Promise<T>): Promise<T> {
  try {
    return await run();
  } catch (err) {
    if (err instanceof DeviceKeysError) throw new OAuthError("invalid_request", err.message);
    throw err;
  }
}

/**
 * Where approving a device login of the app's native client sends the user back
 * (docs/app-protocol.md, "Back to the app"): `raw` normalized, when it is exactly one of the
 * `device_return_uris` the app's own policy declares. Bouncer links to nothing else, so a login
 * cannot point the approved card anywhere the app did not choose.
 */
function deviceReturnUriOf(raw: string, own: { app: AppRecord; policy: AppPolicy }): string {
  let normalized: string | null;
  try {
    normalized = parseDeviceReturnUri(raw, own.app.origin, "return_uri");
  } catch (err) {
    if (!(err instanceof AppPolicyError)) throw err;
    normalized = null;
  }
  if (normalized === null || !own.policy.deviceReturnUris.includes(normalized)) {
    throw new OAuthError(
      "invalid_request",
      "return_uri must be one of the device_return_uris in the app's policy",
    );
  }
  return normalized;
}

/**
 * What a device asks to have certified (docs/app-protocol.md, "Device certificates"): only a
 * native client of an app, signing in to that app itself, with `openid offline_access` (so every
 * certificate comes with an ID token and a refresh family), holding the keys' signing key.
 */
async function parseDeviceEnrollment(params: {
  request: Request;
  clientId: string;
  appClient: boolean;
  resource: string | null;
  /** The scope as requested (before normalization adds openid). */
  requestedScope: string;
  deviceKeys: string | null;
  deviceProof: string | null;
}): Promise<{ keys: ParsedDeviceKeys; proofJti: string } | null> {
  if (params.deviceKeys === null) {
    if (params.deviceProof !== null) {
      throw new OAuthError("invalid_request", "device_proof is only sent with device_keys");
    }
    return null;
  }
  if (!params.appClient) {
    throw new OAuthError(
      "invalid_request",
      "device_keys is only for native clients of an app (client_id an app with native_clients)",
    );
  }
  if (params.resource) {
    throw new OAuthError("invalid_request", "device_keys cannot be combined with resource");
  }
  const scopes = new Set(params.requestedScope.split(/\s+/));
  if (!scopes.has("openid") || !scopes.has("offline_access")) {
    throw new OAuthError("invalid_scope", "device_keys requires the scope openid offline_access");
  }
  if (params.deviceProof === null) {
    throw new OAuthError("invalid_request", "device_proof is required with device_keys");
  }
  const proof = params.deviceProof;
  return asInvalidRequest(async () => {
    const keys = await parseDeviceKeysParam(params.deviceKeys);
    const { jti } = verifyDeviceProof({
      proof,
      keys,
      clientId: params.clientId,
      audience: `${getIssuer(params.request)}/oauth/device_authorization`,
      nowSec: Math.floor(Date.now() / 1000),
    });
    return { keys, proofJti: jti };
  });
}

export async function startDeviceAuthorization(params: {
  request: Request;
  /** The client and how it authenticated (RFC 8628 §3.1: as at the token endpoint). */
  clientAuth: ExtractedClientAuth;
  scope?: string | null;
  resource?: string | null;
  /** Additional target app resources to authorize for cross-app token exchange. */
  additionalResources?: string | string[] | null;
  organizationId?: string | null;
  /** The device's own name, shown on the approval page (and certified, with keys). */
  deviceName?: string | null;
  /** JSON text of the device's public keys, to certify. */
  deviceKeys?: string | null;
  /** The device's proof that it holds `deviceKeys.sig`'s private key. */
  deviceProof?: string | null;
  /** Where the approved card sends the user back: one of the app's `device_return_uris`. */
  returnUri?: string | null;
}): Promise<{
  device_code: string;
  user_code: string;
  verification_uri: string;
  verification_uri_complete: string;
  expires_in: number;
  interval: number;
  device_fingerprint?: string;
}> {
  const { resource, resourceOrigin } = parseResourceParam(params.resource);
  const additionalResources = parseAdditionalResourcesParam(params.additionalResources);
  const requestedOrgId = parseOrganizationIdParam(params.organizationId);
  const deviceName =
    params.deviceName === null || params.deviceName === undefined
      ? null
      : await asInvalidRequest(() => parseDeviceName(params.deviceName));

  let app: AppRecord;
  let clientId: string;
  let orgId: string | null;
  let returnUri: string | null = null;
  /** A registered client's `scopes` (empty: unrestricted, as for an app's native clients). */
  let allowedScopes: string[] = [];
  if (!params.clientAuth.clientId) {
    throw new OAuthError("invalid_request", "Missing client_id");
  }
  const requestedClientId = params.clientAuth.clientId;
  if (isAppClientId(requestedClientId)) {
    // Device login is a public native client of the app; the app must opt in.
    const own = await loadClientApp(requestedClientId, "invalid_client");
    if (!own.policy.nativeClients) {
      throw new OAuthError(
        "unauthorized_client",
        `Device login is not enabled for ${requestedClientId} (set native_clients: true in its policy)`,
      );
    }
    clientId = requestedClientId;
    orgId = requestedOrgId;
    if (params.returnUri !== null && params.returnUri !== undefined) {
      returnUri = deviceReturnUriOf(params.returnUri, own);
    }
    // A private app owns no URL, so any resource is a public app's, even on its claimed origin.
    app =
      resourceOrigin && (isPrivateApp(own.app) || resourceOrigin !== own.app.origin)
        ? (await loadResourceApp(resourceOrigin)).app
        : own.app;
  } else {
    if (params.returnUri !== null && params.returnUri !== undefined) {
      // The return targets are the app's, declared in its policy, not a registered client's.
      throw new OAuthError("invalid_request", "return_uri is only for native clients of an app");
    }
    const registered = await requireDeviceClient(requestedClientId);
    try {
      await authenticateRegisteredClient(registered, params.clientAuth);
    } catch (err) {
      toOAuthClientError(err);
    }
    if (resource && !resourceMatchesAllowed(resource, registered.allowedResources)) {
      throw new OAuthError("invalid_target", "Requested resource is not permitted for this client");
    }
    clientId = registered.clientId;
    allowedScopes = registered.scopes;
    // An org-bound client signs users in to its organization only.
    orgId = resolveRequestedOrg(requestedOrgId, registered.orgId);
    const parent = await loadRegisteredParent(registered, resource);
    if (resourceOrigin) {
      app = (await loadResourceApp(resourceOrigin)).app;
    } else if (parent) {
      app = parent.app;
    } else {
      throw new OAuthError("invalid_client", "This client is not associated with an app");
    }
  }

  const scope = normalizeScopes(params.scope || "openid offline_access", {
    preserveExact: Boolean(resource),
    allowedScopes,
  });
  if (additionalResources.length > 0) {
    if (!scope.split(/\s+/).includes("offline_access")) {
      throw new OAuthError(
        "invalid_scope",
        "additional_resources requires the offline_access scope",
      );
    }
    await resolveDelegatedTargets({
      clientId,
      primaryResourceOrigin: resourceOrigin,
      additionalResources,
    });
  }
  const enrollment = await parseDeviceEnrollment({
    request: params.request,
    clientId,
    appClient: isAppClientId(requestedClientId),
    resource,
    requestedScope: params.scope || "openid offline_access",
    deviceKeys: params.deviceKeys ?? null,
    deviceProof: params.deviceProof ?? null,
  });
  const rawDeviceCode = randomToken(32);
  const userCode = generateUserCode();
  const now = Date.now();

  const created = await getRegistryStub().createDeviceCode({
    deviceCodeHash: await sha256Base64Url(rawDeviceCode),
    userCode,
    clientId,
    appId: app.id,
    orgId,
    resource,
    additionalResources,
    scope,
    status: "pending",
    userId: null,
    authTime: null,
    shareName: false,
    deviceName,
    deviceKeys: enrollment?.keys.canonical ?? null,
    deviceProofJti: enrollment?.proofJti ?? null,
    returnUri,
    expiresAt: now + DEVICE_CODE_TTL_MS,
    createdAt: now,
  });
  if (!created) {
    throw new OAuthError("invalid_request", "device_proof was already used: sign a new one");
  }

  const verificationUri = `${getIssuer(params.request)}/device`;
  return {
    device_code: rawDeviceCode,
    user_code: userCode,
    verification_uri: verificationUri,
    verification_uri_complete: `${verificationUri}?code=${encodeURIComponent(userCode)}`,
    expires_in: Math.floor(DEVICE_CODE_TTL_MS / 1000),
    interval: DEVICE_POLL_INTERVAL_SEC,
    ...(enrollment ? { device_fingerprint: enrollment.keys.fingerprint } : {}),
  };
}

export async function exchangeDeviceCode(params: {
  request: Request;
  deviceCode: string;
  clientAuth: ExtractedClientAuth;
}): Promise<TokenResponsePayload> {
  const registry = getRegistryStub();
  const now = Date.now();
  const hash = await sha256Base64Url(params.deviceCode);

  const row = await registry.getDeviceCodeByHash(hash);
  if (!row) {
    throw new OAuthError("invalid_grant", "Unknown device_code");
  }
  // RFC 8628 §3.4: a public client names itself; an authenticated one does so by authenticating.
  if (!params.clientAuth.clientId) {
    throw new OAuthError("invalid_request", "Missing client_id");
  }
  if (params.clientAuth.clientId !== row.clientId) {
    throw new OAuthError("invalid_grant", "client_id does not match device_code");
  }
  // A registered client authenticates as its registration requires (a confidential one with its
  // secret) before learning anything about the code. An app's native client is public.
  const appClient = isAppClientId(row.clientId);
  const registered = appClient ? null : await requireDeviceClient(row.clientId);
  if (registered) {
    try {
      await authenticateRegisteredClient(registered, params.clientAuth);
    } catch (err) {
      toOAuthClientError(err);
    }
  }
  if (row.expiresAt <= now) {
    throw new OAuthError("expired_token", "The device code has expired");
  }
  // "approving": the user approved and Bouncer is granting what the approval brings.
  if (row.status === "pending" || row.status === "approving") {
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

  // The client's registration as it stands now (`registered`, above): it may have been revoked,
  // lost the device grant, or been bound to an organization since the code was issued.
  const orgId = registered ? resolveRequestedOrg(row.orgId, registered.orgId) : row.orgId;

  // Everything that can fail and be fixed (an app that must register again, a policy that must
  // load) is checked before the approval is used up, so a retry can still redeem it.
  if (appClient) {
    await requireNativeClientsEnabled(row.clientId);
  }
  const app = await requireGrantApp(row.appId);
  const policy = await requireAppPolicy(app);

  const consumed = await registry.updateDeviceCodeStatus({
    deviceCodeHash: hash,
    fromStatus: "approved",
    toStatus: "consumed",
  });
  if (!consumed) {
    throw new OAuthError("invalid_grant", "Device code has already been used");
  }

  const user = await getUserStub(row.userId).getProfile();
  if (!user) {
    throw new OAuthError("invalid_grant", "Account no longer exists");
  }
  const device = row.deviceKeys
    ? {
        deviceId: await computeDeviceId(
          (await getSigningKey()).pairwiseSecret,
          app.clientId,
          user.id,
          await sha256Base64Url(row.deviceKeys),
        ),
        deviceName: row.deviceName,
        deviceKeys: row.deviceKeys,
      }
    : null;

  // mintTokens checks the user's active membership in `orgId`.
  return mintTokens({
    request: params.request,
    clientId: row.clientId,
    app,
    policy,
    orgId,
    resource: row.resource ?? null,
    additionalResources: row.additionalResources ?? [],
    grantType: "device_code",
    publicClient: appClient,
    staticClientOfApp: isStaticClientOf(registered, app),
    shareName: row.shareName,
    user,
    scope: row.scope,
    authTime: row.authTime ?? Math.floor(now / 1000),
    device,
    deviceEnrolledAt: row.createdAt,
  });
}

export type AppRole = "admin" | "member";

export interface UserInfoClaims {
  sub: string;
  app_role: AppRole;
  /** The admin acting through an impersonation (lib/impersonation.ts). */
  act?: { sub: string; app_role: "admin" };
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
  /** The user's avatar (lib/avatar.ts). */
  picture: string;
  avatar: AvatarClaim;
}

export async function resolveUserInfoFromAccessToken(
  rawAccessToken: string,
  request?: Request,
): Promise<UserInfoClaims | null> {
  // An app token authenticates the app, not a user.
  if (isAppTokenShaped(rawAccessToken)) return null;
  const short = isShortAccessToken(rawAccessToken);
  const tokenHash = await hashAccessToken(rawAccessToken);

  // Only short 60-bit tokens need a tight per-IP unknown-lookup gate on /oauth/userinfo;
  // standard 256-bit `bat_` tokens and ML-DSA-65 JWTs rely on RL_OAUTH_USERINFO_IP so busy app
  // backends on shared egress IPs are never locked out by routine KV propagation misses.
  if (short) {
    const kv = getEnv().CONFIG_KV ?? null;
    if (kv) {
      const cached = parseAccessTokenCacheEntry(
        await kv.get(accessTokenKvKey(tokenHash), {
          type: "json",
          cacheTtl: INTROSPECTION_CACHE_TTL_SEC,
        }),
      );
      if (cached?.active === false) {
        return null;
      }
      if (!cached && request) {
        await enforceIpRateLimit(request, RATE_LIMITS.shortTokenMissIp);
      }
    }
  }

  const row = await getRegistryStub().getValidAccessToken(tokenHash);
  // Agent (client_credentials) tokens have no user; their claims come from introspection.
  if (!row || row.grantType === "client_credentials") {
    if (short && request && !getEnv().CONFIG_KV) {
      await enforceIpRateLimit(request, RATE_LIMITS.shortTokenMissIp);
    }
    return null;
  }

  const [user, app, signingKey] = await Promise.all([
    getUserStub(row.userId).getProfile(),
    getAppStub(row.appId).getConfig(),
    getSigningKey(),
  ]);
  const issuer = getIssuer(request);
  if (!user || !app) return null;
  let policy: AppPolicy;
  try {
    // Resolved as redemption resolved it, from the grant's client and resource.
    policy = await getAppPolicy(
      app,
      grantManifestRequirement(row.clientId, app.clientId, row.resource ?? null),
    );
  } catch (err) {
    if (err instanceof AppManifestError) return null;
    throw err;
  }
  if (row.grantType === "token_exchange" && !policy.trustedClients.includes(row.clientId)) {
    return null;
  }
  if (row.impersonationId) {
    // The claims a live impersonation carries now, `act` included; none once it has ended.
    try {
      const live = await requireLiveImpersonation({ app, policy, impersonationId: row.impersonationId });
      const { act, avatar, ...claims } = live.claims;
      return { sub: live.sub, waitlisted: false, ...claims, ...avatarClaims(issuer, avatar), act };
    } catch (err) {
      if (err instanceof ImpersonationRefused) return null;
      throw err;
    }
  }
  if (row.temporaryAccountId) {
    const live = await resolveLiveTemporaryAccount({
      app,
      policy,
      temporaryAccountId: row.temporaryAccountId,
    });
    if (!live.ok) return null;
    const sub = await computePairwiseSub(
      signingKey.pairwiseSecret,
      app.clientId,
      live.account.tempUserId,
    );
    const avatar = avatarClaims(
      issuer,
      await avatarClaim({
        config: policy.avatar,
        subject: sub,
        choice: NO_AVATAR_CHOICE,
        pairwiseSecret: signingKey.pairwiseSecret,
      }),
    );
    const roles = live.orgClaims ? [...live.orgClaims.roles] : ["member"];
    const permissions = live.orgClaims
      ? [...live.orgClaims.permissions]
      : resolvePermissionsForRoles(["member"], policy.roles);
    return {
      sub,
      app_role: "member",
      role: live.orgClaims ? live.orgClaims.role : "member",
      roles,
      permissions,
      waitlisted: false,
      ...(live.orgClaims
        ? { org_id: live.orgClaims.orgId, org_name: live.orgClaims.orgName }
        : {}),
      ...(live.temporary && live.temporaryExpiresAtSec !== undefined
        ? { temporary: true, temporary_expires_at: live.temporaryExpiresAtSec }
        : {}),
      ...avatar,
    };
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

  // Scoped to the grant's app, as at mint time (`mintTokens`).
  const sub = await ensureAppPairwiseSub(app, row.userId, signingKey.pairwiseSecret);
  const avatar = avatarClaims(
    issuer,
    await avatarClaim({
      config: policy.avatar,
      subject: grantAvatarSubject(sub, row.clientId, app.clientId === UNBOUND_CLIENTS_ORIGIN),
      choice: access.avatarChoice,
      pairwiseSecret: signingKey.pairwiseSecret,
    }),
  );

  if (access.passthroughWaitlisted) {
    return {
      sub,
      app_role: "member",
      role: "member",
      roles: ["member"],
      permissions: [],
      waitlisted: true,
      ...extraClaims,
      ...avatar,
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
      ...avatar,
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
    ...avatar,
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
  if (isShortAccessToken(rawToken)) {
    await revokeAccessToken(await hashAccessToken(rawToken));
    return;
  }
  const tokenHash = await sha256Base64Url(rawToken);
  const refreshOwner = await refreshTokenOwner(rawToken, tokenHash);
  const [family] = await Promise.all([
    refreshOwner ? getUserStub(refreshOwner).revokeRefreshToken(tokenHash) : null,
    // A routed refresh token is never an access token.
    isRoutedToken("refresh", rawToken) ? null : revokeAccessToken(tokenHash),
  ]);
  if (family?.impersonationId) {
    // Revoking an impersonation's family stops it (the SDK's stop and sign-out), by its actor.
    const app = await getAppStub(family.appId).getConfig();
    const record = app ? await getAppStub(app.id).getImpersonation(family.impersonationId) : null;
    if (app && record) {
      await endImpersonation({
        app,
        impersonationId: record.id,
        reason: "stopped",
        endedByUserId: record.actorUserId,
      });
    }
  }
}

export function buildDiscoveryDocument(issuer: string): Record<string, unknown> {
  return {
    issuer,
    authorization_endpoint: `${issuer}/oauth/authorize`,
    token_endpoint: `${issuer}/oauth/token`,
    registration_endpoint: `${issuer}/oauth/register`,
    device_authorization_endpoint: `${issuer}/oauth/device_authorization`,
    temporary_account_challenge_endpoint: `${issuer}/oauth/temporary/challenge`,
    temporary_account_endpoint: `${issuer}/oauth/temporary`,
    userinfo_endpoint: `${issuer}/oauth/userinfo`,
    jwks_uri: `${issuer}/.well-known/jwks.json`,
    revocation_endpoint: `${issuer}/oauth/revoke`,
    introspection_endpoint: `${issuer}/oauth/introspect`,
    // RFC 8414 allows access token types here: the caller presents its app token.
    introspection_endpoint_auth_methods_supported: ["Bearer"],
    end_session_endpoint: `${issuer}/oauth/logout`,
    // Where an app sends an admin to confirm an impersonation (docs/app-protocol.md).
    impersonation_endpoint: `${issuer}/impersonate`,
    response_types_supported: ["code"],
    grant_types_supported: [
      "authorization_code",
      "refresh_token",
      "client_credentials",
      "urn:ietf:params:oauth:grant-type:device_code",
      TOKEN_EXCHANGE_GRANT,
      HANDOFF_CODE_GRANT,
    ],
    subject_types_supported: ["pairwise"],
    // `select_account`: choose among the accounts signed in to the browser (accounts-core.ts).
    prompt_values_supported: ["login", "select_account"],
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
      "device_id",
      "act",
      "temporary",
      "temporary_expires_at",
      "picture",
      "avatar",
    ],
  };
}

/**
 * Every OAuth, discovery and API response. Never `Access-Control-Allow-Credentials`: these
 * endpoints authenticate only by what a request carries and never read cookies.
 */
export const CORS_HEADERS: Record<string, string> = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, PATCH, DELETE, OPTIONS",
  "Access-Control-Allow-Headers": "Authorization, Content-Type, Bouncer-Act-Sub, Bouncer-Client-IP",
  "Access-Control-Expose-Headers": "Retry-After, WWW-Authenticate",
  "Access-Control-Max-Age": "7200",
};

export function jsonResponse(
  data: unknown,
  init: { status?: number; headers?: HeadersInit } = {},
): Response {
  const headers = new Headers(init.headers);
  if (!headers.has("Content-Type")) headers.set("Content-Type", "application/json; charset=utf-8");
  if (!headers.has("Cache-Control")) headers.set("Cache-Control", "no-store");
  return new Response(JSON.stringify(data), { status: init.status ?? 200, headers });
}
