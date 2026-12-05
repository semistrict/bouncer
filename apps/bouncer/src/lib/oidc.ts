import type {
  AccessDecision,
  AppConfigRecord,
  AppRecord,
  StoredAppConfigPayload,
  UserProfileRecord,
} from "@/do";
import { meetsMinAge } from "./age";
import { type AuthUser } from "./auth";
import { getAppConfigByIdCached } from "./config-store";
import {
  computePairwiseSub,
  randomBytes,
  randomToken,
  sha256Base64Url,
  signEs256Jwt,
  verifyPkceS256,
} from "./crypto";
import {
  ensureOriginConfigApp,
  ensureOriginPolicyApp,
  ensureSigningKey,
  getAppStub,
  getIssuer,
  getMembershipStub,
  getRegistryStub,
  getUserStub,
  isSuperadminEmail,
} from "./db";
import {
  type ComputedPolicy,
  computePolicy,
  emailMatchesAdminHashes,
  hashAdminEmail,
  hashAllowedDomain,
  parseAndVerifyEncodedPolicy,
  resolvePermissionsForRoles,
} from "./policy";
import { resolveOrgClaimsForToken } from "./orgs";

export const AUTH_CODE_TTL_MS = 120 * 1000; // 2 minutes
export const ACCESS_TOKEN_TTL_SEC = 3600; // 1 hour
export const ID_TOKEN_TTL_SEC = 3600; // 1 hour
export const REFRESH_TOKEN_TTL_MS = 30 * 24 * 60 * 60 * 1000; // 30 days
export const DEVICE_CODE_TTL_MS = 10 * 60 * 1000; // 10 minutes
export const DEVICE_POLL_INTERVAL_SEC = 2;
export const ORG_ID_PATTERN = /^org_[a-zA-Z0-9_-]{8,64}$/;

export type OriginApp = AppRecord;

export interface ResolvedOriginClient {
  clientId: string;
  origin: string;
  hostname: string;
  displayName: string;
  policy: ComputedPolicy;
  configId: string | null;
  config: StoredAppConfigPayload | null;
  app: OriginApp;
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
  bouncerPolicy: string | null;
  configId?: string | null;
  organizationId?: string | null;
}

export interface TokenResponsePayload {
  access_token: string;
  token_type: "Bearer";
  expires_in: number;
  scope: string;
  id_token: string;
  refresh_token?: string;
}

export class OAuthError extends Error {
  constructor(
    public readonly errorCode: string,
    public readonly errorDescription: string,
    public readonly status = 400,
  ) {
    super(errorDescription);
    this.name = "OAuthError";
  }
}

export function isLocalhostOrigin(hostname: string): boolean {
  return hostname === "localhost" || hostname === "127.0.0.1" || hostname === "[::1]";
}

export function parseOriginClientId(
  clientId: string,
): { origin: string; hostname: string; isLoopbackNoPort: boolean } | null {
  try {
    const trimmed = clientId.trim();
    const url = new URL(trimmed);
    if (url.origin !== trimmed) return null;
    if (
      url.protocol !== "https:" &&
      !(url.protocol === "http:" && isLocalhostOrigin(url.hostname))
    ) {
      return null;
    }
    const isLoopbackNoPort =
      url.protocol === "http:" && isLocalhostOrigin(url.hostname) && url.port === "";
    return { origin: url.origin, hostname: url.hostname, isLoopbackNoPort };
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

export function normalizeScopes(requestedScope: string | null | undefined): string {
  const parts = (requestedScope || "openid").split(/\s+/).filter(Boolean);
  const out = new Set<string>(["openid"]);
  if (parts.includes("offline_access")) {
    out.add("offline_access");
  }
  return Array.from(out).join(" ");
}

export async function storedConfigToComputedPolicy(
  origin: string,
  cfg: StoredAppConfigPayload,
): Promise<ComputedPolicy> {
  const [adminHashes, allowedDomainHashes] = await Promise.all([
    Promise.all(cfg.admins.map((e) => hashAdminEmail(origin, e))),
    Promise.all(cfg.allowedDomains.map((d) => hashAllowedDomain(origin, d))),
  ]);
  return computePolicy({
    waitlist: cfg.waitlist,
    adminHashes,
    allowedDomainHashes,
    waitlistMode: cfg.waitlistMode,
    orgs: cfg.orgs,
    defaultRole: cfg.defaultRole,
    multipleRoles: cfg.multipleRoles,
    roles: cfg.roles,
  });
}

export async function syncAppActiveConfig(
  app: OriginApp,
  cfgRec: AppConfigRecord,
): Promise<void> {
  const [adminHashes, allowedDomainHashes] = await Promise.all([
    Promise.all(cfgRec.config.admins.map((e) => hashAdminEmail(cfgRec.origin, e))),
    Promise.all(cfgRec.config.allowedDomains.map((d) => hashAllowedDomain(cfgRec.origin, d))),
  ]);
  await getAppStub(app.id).syncActiveConfig({
    activeConfigId: cfgRec.id,
    adminHashes: Array.from(new Set(adminHashes)).sort(),
    policyConfig: {
      allowedDomainHashes: Array.from(new Set(allowedDomainHashes)).sort(),
      waitlistMode: cfgRec.config.waitlistMode,
      orgs: cfgRec.config.orgs,
      defaultRole: cfgRec.config.defaultRole,
      multipleRoles: cfgRec.config.multipleRoles,
      roles: cfgRec.config.roles,
    },
    accessMode: cfgRec.config.waitlist ? "waitlist" : "open",
  });
}

export interface ConfigAccessDecision {
  allowed: boolean;
  status: "approved" | "waitlisted" | "denied";
  role: "admin" | "member";
  isConfigAdmin: boolean;
  passthroughWaitlisted: boolean;
}

export async function evaluateUserAgainstStoredConfig(
  app: OriginApp,
  cfg: StoredAppConfigPayload,
  email: string,
): Promise<ConfigAccessDecision> {
  const normalized = email.trim().toLowerCase();
  const mem = await getMembershipStub(app.id, normalized).get();
  if (mem?.status === "denied") {
    return {
      allowed: false,
      status: "denied",
      role: "member",
      isConfigAdmin: false,
      passthroughWaitlisted: false,
    };
  }

  const isConfigAdmin = isSuperadminEmail(normalized) || cfg.admins.includes(normalized);
  if (isConfigAdmin) {
    return {
      allowed: true,
      status: "approved",
      role: "admin",
      isConfigAdmin: true,
      passthroughWaitlisted: false,
    };
  }

  const at = normalized.lastIndexOf("@");
  const domain = at > 0 ? normalized.slice(at + 1) : "";
  const isDomainAllowed = Boolean(domain && cfg.allowedDomains.includes(domain));
  const explicitRole: "admin" | "member" =
    mem?.status === "approved" && mem.role === "admin" ? "admin" : "member";

  if (!cfg.waitlist || mem?.status === "approved" || isDomainAllowed) {
    return {
      allowed: true,
      status: "approved",
      role: explicitRole,
      isConfigAdmin: false,
      passthroughWaitlisted: false,
    };
  }

  return {
    allowed: false,
    status: "waitlisted",
    role: "member",
    isConfigAdmin: false,
    passthroughWaitlisted: cfg.waitlistMode === "app",
  };
}

export async function resolveOidcClient(
  clientId: string,
  redirectUri: string,
  encodedPolicy: string | null,
  configId?: string | null,
): Promise<ResolvedOriginClient> {
  if (!clientId) {
    throw new OAuthError("invalid_request", "Missing client_id");
  }
  const originInfo = parseOriginClientId(clientId);
  if (!originInfo) {
    throw new OAuthError(
      "invalid_client",
      "client_id must be a valid origin URL (e.g. https://myapp.com or http://127.0.0.1).",
    );
  }
  if (!redirectUri || !isValidRedirectUri(redirectUri)) {
    throw new OAuthError("invalid_request", "Invalid or missing redirect_uri");
  }

  const parsedRedirect = new URL(redirectUri);
  // RFC 8252: for loopback clients (`http://127.0.0.1` or `http://localhost` with no port),
  // allow any ephemeral port on the exact same loopback hostname.
  const redirectMatches = originInfo.isLoopbackNoPort
    ? parsedRedirect.protocol === "http:" && parsedRedirect.hostname === originInfo.hostname
    : parsedRedirect.origin === originInfo.origin;

  if (!redirectMatches) {
    throw new OAuthError(
      "invalid_request",
      "redirect_uri must have the exact same origin as client_id.",
    );
  }

  if (configId) {
    const cfgRec = await getAppConfigByIdCached(configId);
    if (!cfgRec || cfgRec.origin !== originInfo.origin) {
      throw new OAuthError(
        "invalid_request",
        "Unknown or mismatched config_id for this client_id",
      );
    }
    const [policy, app] = await Promise.all([
      storedConfigToComputedPolicy(originInfo.origin, cfgRec.config),
      ensureOriginConfigApp(cfgRec),
    ]);
    return {
      clientId: originInfo.origin,
      origin: originInfo.origin,
      hostname: originInfo.hostname,
      displayName: app.name || originInfo.hostname,
      policy,
      configId: cfgRec.id,
      config: cfgRec.config,
      app,
    };
  }

  let policy: ComputedPolicy;
  try {
    policy = await parseAndVerifyEncodedPolicy(encodedPolicy);
  } catch (err) {
    throw new OAuthError(
      "invalid_request",
      err instanceof Error ? err.message : "Invalid bouncer_policy",
    );
  }

  const app = await ensureOriginPolicyApp(originInfo.origin, policy);

  return {
    clientId: originInfo.origin,
    origin: originInfo.origin,
    hostname: originInfo.hostname,
    displayName: app.name || originInfo.hostname,
    policy,
    configId: null,
    config: null,
    app,
  };
}

export function validateAuthorizeRequest(params: OidcAuthorizeRequest): {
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
  if (params.organizationId && !ORG_ID_PATTERN.test(params.organizationId.trim())) {
    throw new OAuthError(
      "invalid_request",
      "Invalid organization_id format (expected a Bouncer org_... ID)",
    );
  }
  return { effectiveScope: normalizeScopes(params.scope) };
}

export type AppAccessDecision = AccessDecision;

export async function isUserPolicyAdmin(app: OriginApp, user: AuthUser): Promise<boolean> {
  if (user.isSuperadmin) return true;
  if (app.adminHashes.length > 0) {
    if (await emailMatchesAdminHashes(app.origin, user.email, app.adminHashes)) {
      return true;
    }
  }
  return false;
}

export async function evaluateAppAccess(
  app: OriginApp,
  user: AuthUser,
): Promise<AppAccessDecision> {
  return getAppStub(app.id).evaluateAccess({
    userId: user.id,
    email: user.email,
    isSuperadmin: user.isSuperadmin,
  });
}

export async function issueAuthorizationCode(params: {
  client: ResolvedOriginClient;
  user: AuthUser;
  orgId?: string | null;
  configId?: string | null;
  adminHash?: string | null;
  redirectUri: string;
  scope: string;
  nonce: string | null;
  codeChallenge: string;
  codeChallengeMethod: string;
  authTimeSec: number;
  rememberMe: boolean;
}): Promise<string> {
  const rawCode = randomToken(32);
  const codeHash = await sha256Base64Url(rawCode);
  const expiresAt = Date.now() + AUTH_CODE_TTL_MS;

  await getRegistryStub().createAuthCode({
    codeHash,
    clientId: params.client.clientId,
    appId: params.client.app.id,
    orgId: params.orgId ?? null,
    policyHash: params.client.policy.policyHash,
    configId: params.configId ?? params.client.configId ?? null,
    adminHash: params.adminHash ?? null,
    userId: params.user.id,
    redirectUri: params.redirectUri,
    scope: params.scope,
    nonce: params.nonce,
    codeChallenge: params.codeChallenge,
    codeChallengeMethod: params.codeChallengeMethod,
    authTime: params.authTimeSec,
    rememberMe: params.rememberMe,
    expiresAt,
    consumedAt: null,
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

async function resolveRoleForUser(
  appId: string | null,
  email: string,
): Promise<"admin" | "member"> {
  const superadmin = isSuperadminEmail(email);
  if (superadmin) return "admin";
  if (!appId) return "member";
  return getAppStub(appId).getRoleForUser(email, false);
}

async function mintTokens(params: {
  request: Request;
  clientId: string;
  appId: string;
  orgId?: string | null;
  policyHash: string;
  configId?: string | null;
  storedConfig?: StoredAppConfigPayload | null;
  adminHash?: string | null;
  userId: string;
  userEmail: string;
  userProfile?: UserProfileRecord | null;
  scope: string;
  authTime: number;
  nonce?: string | null;
  waitlisted?: boolean;
}): Promise<TokenResponsePayload> {
  const now = Date.now();
  const registry = getRegistryStub();
  const [signingKey, app, fetchedConfig, loadedUserProfile] = await Promise.all([
    ensureSigningKey(),
    getAppStub(params.appId).getConfig(),
    params.storedConfig
      ? Promise.resolve(null)
      : params.configId
        ? getAppConfigByIdCached(params.configId)
        : Promise.resolve(null),
    params.userProfile !== undefined
      ? Promise.resolve(params.userProfile)
      : getUserStub(params.userId).getProfile(),
  ]);
  const activeCfg = params.storedConfig ?? fetchedConfig?.config ?? null;
  const userProfile = loadedUserProfile;
  const issuer = getIssuer(params.request);
  const iat = Math.floor(now / 1000);
  const exp = iat + ID_TOKEN_TTL_SEC;

  const claimedAdminHash = params.adminHash ?? null;

  // Enforce age requirement on every token issuance (never exposes raw DOB)
  const requiredMinAge = activeCfg?.minAge ?? null;
  if (requiredMinAge) {
    if (!userProfile?.dateOfBirth) {
      throw new OAuthError(
        "interaction_required",
        `Date of birth verification (${requiredMinAge}+) is required — please sign in again`,
        403,
      );
    }
    if (!meetsMinAge(userProfile.dateOfBirth, requiredMinAge)) {
      throw new OAuthError(
        "access_denied",
        `You must be at least ${requiredMinAge} years old to access this app`,
        403,
      );
    }
  }
  const requestName = Boolean(activeCfg?.requestName);
  if (requestName && (!userProfile?.firstName?.trim() || !userProfile?.lastName?.trim())) {
    throw new OAuthError(
      "interaction_required",
      "First and last name consent is required — please sign in again",
      403,
    );
  }
  const requestUsername = Boolean(activeCfg?.requestUsername);
  let resolvedUsername: string | null = null;
  if (requestUsername) {
    const mem = await getMembershipStub(params.appId, params.userEmail).get();
    resolvedUsername = mem?.username?.trim() || null;
    if (!resolvedUsername) {
      throw new OAuthError(
        "interaction_required",
        "Username selection is required — please sign in again",
        403,
      );
    }
  }

  let isWaitlisted = Boolean(params.waitlisted);
  let resolvedConfigRole: "admin" | "member" | null = null;
  if (app && activeCfg) {
    const decision = await evaluateUserAgainstStoredConfig(app, activeCfg, params.userEmail);
    if (decision.status === "denied") {
      throw new OAuthError("access_denied", "Access has been denied", 403);
    }
    if (!decision.allowed && !decision.passthroughWaitlisted) {
      throw new OAuthError("access_denied", "User is on the waitlist pending admin approval", 403);
    }
    isWaitlisted = decision.passthroughWaitlisted;
    resolvedConfigRole = decision.role;
  } else if (
    app &&
    !claimedAdminHash &&
    params.waitlisted === undefined &&
    app.accessMode === "waitlist"
  ) {
    const decision = await getAppStub(app.id).evaluateAccess({
      userId: params.userId,
      email: params.userEmail,
      isSuperadmin: isSuperadminEmail(params.userEmail),
    });
    if (decision.status === "denied") {
      throw new OAuthError("access_denied", "Access has been denied", 403);
    }
    if (decision.status === "waitlisted") {
      if (app.policyConfig.waitlistMode !== "app") {
        throw new OAuthError("access_denied", "User is on the waitlist pending admin approval", 403);
      }
      isWaitlisted = true;
    }
  }

  const sub = await computePairwiseSub(signingKey.pairwiseSecret, params.clientId, params.userId);
  const effectiveRolesMap = activeCfg ? activeCfg.roles : (app?.policyConfig.roles ?? {});

  let effectiveRole: string;
  let effectiveRoles: string[];
  let effectivePermissions: string[];
  let resolvedOrgId: string | null = null;
  let resolvedOrgName: string | null = null;

  if (isWaitlisted) {
    effectiveRole = "member";
    effectiveRoles = ["member"];
    effectivePermissions = [];
  } else if (params.orgId && app) {
    const orgApp: OriginApp = activeCfg
      ? {
          ...app,
          policyConfig: {
            ...app.policyConfig,
            orgs: activeCfg.orgs,
            defaultRole: activeCfg.defaultRole,
            multipleRoles: activeCfg.multipleRoles,
            roles: activeCfg.roles,
          },
        }
      : app;
    const orgClaims = await resolveOrgClaimsForToken(orgApp, params.userEmail, params.orgId);
    if (!orgClaims) {
      throw new OAuthError(
        "access_denied",
        "User does not have an active membership in the requested organization",
        403,
      );
    }
    resolvedOrgId = orgClaims.orgId;
    resolvedOrgName = orgClaims.orgName;
    effectiveRole = orgClaims.role;
    effectiveRoles = orgClaims.roles;
    effectivePermissions = orgClaims.permissions;
  } else if (resolvedConfigRole) {
    effectiveRole = resolvedConfigRole;
    effectiveRoles = [resolvedConfigRole];
    effectivePermissions = resolvePermissionsForRoles(effectiveRoles, effectiveRolesMap);
  } else if (claimedAdminHash) {
    effectiveRole = "admin";
    effectiveRoles = ["admin"];
    effectivePermissions = resolvePermissionsForRoles(effectiveRoles, effectiveRolesMap);
  } else {
    const appRole = await getAppStub(params.appId).getExplicitMemberRole(
      params.userEmail,
      isSuperadminEmail(params.userEmail),
    );
    effectiveRole = appRole;
    effectiveRoles = [appRole];
    effectivePermissions = resolvePermissionsForRoles(effectiveRoles, effectiveRolesMap);
  }

  const idTokenPayload: Record<string, unknown> = {
    iss: issuer,
    sub,
    aud: params.clientId,
    iat,
    exp,
    auth_time: params.authTime,
    role: effectiveRole,
    roles: effectiveRoles,
    permissions: effectivePermissions,
    policy_hash: params.policyHash,
  };
  if (params.configId) {
    idTokenPayload.config_id = params.configId;
  }
  if (claimedAdminHash) {
    idTokenPayload.admin_hash = claimedAdminHash;
  }
  if (isWaitlisted) {
    idTokenPayload.waitlisted = true;
  }
  if (resolvedOrgId) {
    idTokenPayload.org_id = resolvedOrgId;
    idTokenPayload.org_name = resolvedOrgName;
  }
  if (requestName && userProfile?.firstName && userProfile?.lastName) {
    idTokenPayload.given_name = userProfile.firstName;
    idTokenPayload.family_name = userProfile.lastName;
    idTokenPayload.name = `${userProfile.firstName} ${userProfile.lastName}`;
  }
  if (requestUsername && resolvedUsername) {
    idTokenPayload.preferred_username = resolvedUsername;
  }
  if (requiredMinAge) {
    idTokenPayload.age_verified = true;
    idTokenPayload.min_age_verified = requiredMinAge;
  }
  if (params.nonce) {
    idTokenPayload.nonce = params.nonce;
  }

  const idToken = await signEs256Jwt(idTokenPayload, signingKey.privateJwk);

  const rawAccessToken = randomToken(32);
  const accessTokenHash = await sha256Base64Url(rawAccessToken);
  const accessExpiresAt = now + ACCESS_TOKEN_TTL_SEC * 1000;

  await registry.createAccessToken({
    tokenHash: accessTokenHash,
    clientId: params.clientId,
    appId: params.appId,
    orgId: resolvedOrgId,
    policyHash: params.policyHash,
    configId: params.configId ?? null,
    adminHash: claimedAdminHash,
    userId: params.userId,
    scope: params.scope,
    expiresAt: accessExpiresAt,
    revokedAt: null,
    createdAt: now,
  });

  const scopes = new Set(params.scope.split(/\s+/));
  let rawRefreshToken: string | undefined;
  if (scopes.has("offline_access")) {
    rawRefreshToken = randomToken(36);
    const refreshHash = await sha256Base64Url(rawRefreshToken);
    const refreshExpiresAt = now + REFRESH_TOKEN_TTL_MS;

    await Promise.all([
      getUserStub(params.userId).createRefreshToken({
        tokenHash: refreshHash,
        clientId: params.clientId,
        appId: params.appId,
        orgId: resolvedOrgId,
        policyHash: params.policyHash,
        configId: params.configId ?? null,
        adminHash: claimedAdminHash,
        scope: params.scope,
        expiresAt: refreshExpiresAt,
        createdAt: now,
      }),
      registry.registerRefreshTokenIndex({
        tokenHash: refreshHash,
        userId: params.userId,
        clientId: params.clientId,
        appId: params.appId,
        expiresAt: refreshExpiresAt,
      }),
    ]);
  }

  return {
    access_token: rawAccessToken,
    token_type: "Bearer",
    expires_in: ACCESS_TOKEN_TTL_SEC,
    scope: params.scope,
    id_token: idToken,
    ...(rawRefreshToken ? { refresh_token: rawRefreshToken } : {}),
  };
}

export async function exchangeAuthorizationCode(params: {
  request: Request;
  code: string;
  redirectUri: string;
  clientId: string | null;
  codeVerifier: string | null;
}): Promise<TokenResponsePayload> {
  const registry = getRegistryStub();
  const now = Date.now();
  const codeHash = await sha256Base64Url(params.code);

  const codeRow = await registry.getAuthCode(codeHash);
  if (!codeRow) {
    throw new OAuthError("invalid_grant", "Authorization code is invalid");
  }
  if (codeRow.consumedAt !== null) {
    throw new OAuthError("invalid_grant", "Authorization code has already been used");
  }
  if (codeRow.expiresAt <= now) {
    throw new OAuthError("invalid_grant", "Authorization code has expired");
  }
  if (params.clientId && params.clientId !== codeRow.clientId) {
    throw new OAuthError("invalid_grant", "client_id does not match authorization code");
  }
  if (params.redirectUri !== codeRow.redirectUri) {
    throw new OAuthError("invalid_grant", "redirect_uri does not match authorization code");
  }

  if (!codeRow.codeChallenge || !params.codeVerifier) {
    throw new OAuthError("invalid_grant", "PKCE code_verifier is required");
  }
  const ok = await verifyPkceS256(params.codeVerifier, codeRow.codeChallenge);
  if (!ok) {
    throw new OAuthError("invalid_grant", "Invalid PKCE code_verifier");
  }

  const consumed = await registry.consumeAuthCode(codeHash);
  if (!consumed) {
    throw new OAuthError("invalid_grant", "Authorization code has already been used");
  }

  const user = await getUserStub(codeRow.userId).getProfile();
  if (!user) {
    throw new OAuthError("invalid_grant", "User not found");
  }

  return mintTokens({
    request: params.request,
    clientId: codeRow.clientId,
    appId: codeRow.appId,
    orgId: codeRow.orgId,
    policyHash: codeRow.policyHash,
    configId: codeRow.configId,
    adminHash: codeRow.adminHash,
    userId: user.id,
    userEmail: user.email,
    userProfile: user,
    scope: codeRow.scope,
    authTime: codeRow.authTime,
    nonce: codeRow.nonce,
  });
}

export async function exchangeRefreshToken(params: {
  request: Request;
  refreshToken: string;
  clientId: string | null;
  organizationId?: string | null;
  configId?: string | null;
}): Promise<TokenResponsePayload> {
  if (params.organizationId && !ORG_ID_PATTERN.test(params.organizationId.trim())) {
    throw new OAuthError(
      "invalid_request",
      "Invalid organization_id format (expected a Bouncer org_... ID)",
    );
  }
  const registry = getRegistryStub();
  const now = Date.now();
  const tokenHash = await sha256Base64Url(params.refreshToken);

  const userId = await registry.lookupRefreshTokenUser(tokenHash);
  if (!userId) {
    throw new OAuthError("invalid_grant", "Refresh token is invalid or expired");
  }

  const userStub = getUserStub(userId);
  const consumed = await userStub.consumeRefreshToken(tokenHash, params.clientId);
  if (!consumed.ok) {
    throw new OAuthError(consumed.error, consumed.description);
  }
  await registry.markRefreshTokenRevoked(tokenHash);

  const [userProfile, app] = await Promise.all([
    userStub.getProfile(),
    getAppStub(consumed.record.appId).getConfig(),
  ]);

  if (!userProfile || !app) {
    throw new OAuthError("invalid_grant", "Account or app no longer exists");
  }

  // Server-stored config_id flow: seamlessly upgrade/re-evaluate against the client's current config_id!
  const targetConfigId =
    params.configId && params.configId.trim()
      ? params.configId.trim()
      : consumed.record.configId;

  if (targetConfigId) {
    const cfgRec = await getAppConfigByIdCached(targetConfigId);
    if (!cfgRec || cfgRec.origin !== consumed.record.clientId) {
      throw new OAuthError("invalid_grant", "Unknown or mismatched config_id");
    }

    const isStoredAppAdmin = await getAppStub(app.id).canUserManage(
      userProfile.email,
      isSuperadminEmail(userProfile.email),
    );
    if (isStoredAppAdmin && cfgRec.id !== app.activeConfigId) {
      await syncAppActiveConfig(app, cfgRec);
    }

    if (cfgRec.config.requestName || cfgRec.config.requestUsername) {
      const prevCfg =
        consumed.record.configId === cfgRec.id
          ? cfgRec
          : consumed.record.configId
            ? await getAppConfigByIdCached(consumed.record.configId)
            : null;
      if (cfgRec.config.requestName && !prevCfg?.config.requestName) {
        throw new OAuthError(
          "interaction_required",
          "User consent is required to share first and last name — please sign in again",
          403,
        );
      }
      if (cfgRec.config.requestUsername && !prevCfg?.config.requestUsername) {
        throw new OAuthError(
          "interaction_required",
          "Username selection is required — please sign in again",
          403,
        );
      }
    }

    const decision = await evaluateUserAgainstStoredConfig(app, cfgRec.config, userProfile.email);
    if (!decision.allowed && !decision.passthroughWaitlisted) {
      throw new OAuthError("access_denied", "Access has been revoked or waitlisted", 403);
    }

    const targetOrgId = decision.passthroughWaitlisted
      ? null
      : params.organizationId !== undefined &&
          params.organizationId !== null &&
          params.organizationId !== ""
        ? params.organizationId.trim()
        : consumed.record.orgId;

    const computedPol = await storedConfigToComputedPolicy(cfgRec.origin, cfgRec.config);
    return mintTokens({
      request: params.request,
      clientId: consumed.record.clientId,
      appId: consumed.record.appId,
      orgId: targetOrgId,
      policyHash: computedPol.policyHash,
      configId: cfgRec.id,
      storedConfig: cfgRec.config,
      adminHash: null,
      userId: userProfile.id,
      userEmail: userProfile.email,
      userProfile,
      scope: consumed.record.scope,
      authTime: Math.floor(now / 1000),
      waitlisted: decision.passthroughWaitlisted,
    });
  }

  const carriedAdminHash = consumed.record.adminHash ?? null;

  // Re-check waitlist/denied access on refresh!
  let passthroughWaitlisted = false;
  if (!carriedAdminHash) {
    const decision = await evaluateAppAccess(app, {
      id: userProfile.id,
      email: userProfile.email,
      name: userProfile.name,
      firstName: userProfile.firstName ?? null,
      lastName: userProfile.lastName ?? null,
      dateOfBirth: userProfile.dateOfBirth ?? null,
      isSuperadmin: isSuperadminEmail(userProfile.email),
      createdAt: userProfile.createdAt,
      lastLoginAt: userProfile.lastLoginAt,
    });
    passthroughWaitlisted =
      decision.status === "waitlisted" && app.policyConfig.waitlistMode === "app";
    if (!decision.allowed && !passthroughWaitlisted) {
      throw new OAuthError("access_denied", "Access has been revoked or waitlisted", 403);
    }
  } else {
    // Even for a carried policy-admin refresh token, honor explicit denial
    const expectedHash = await hashAdminEmail(app.origin, userProfile.email);
    if (carriedAdminHash !== expectedHash) {
      throw new OAuthError("access_denied", "Invalid admin_hash binding", 403);
    }
  }

  // WorkOS-style org switching & context memory:
  // explicit organization_id switches active org; omitting remembers the last org.
  const targetOrgId = passthroughWaitlisted
    ? null
    : params.organizationId !== undefined &&
        params.organizationId !== null &&
        params.organizationId !== ""
      ? params.organizationId.trim()
      : consumed.record.orgId;

  return mintTokens({
    request: params.request,
    clientId: consumed.record.clientId,
    appId: consumed.record.appId,
    orgId: targetOrgId,
    policyHash: consumed.record.policyHash,
    adminHash: carriedAdminHash,
    userId: userProfile.id,
    userEmail: userProfile.email,
    scope: consumed.record.scope,
    authTime: Math.floor(now / 1000),
    waitlisted: passthroughWaitlisted,
  });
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

export async function startDeviceAuthorization(params: {
  request: Request;
  clientId: string;
  scope?: string | null;
  encodedPolicy?: string | null;
  configId?: string | null;
}): Promise<{
  device_code: string;
  user_code: string;
  verification_uri: string;
  verification_uri_complete: string;
  expires_in: number;
  interval: number;
}> {
  const originInfo = parseOriginClientId(params.clientId);
  if (!originInfo) {
    throw new OAuthError(
      "invalid_client",
      "client_id must be a valid origin URL (e.g. https://mycli.example.com or http://127.0.0.1).",
    );
  }

  let policy: ComputedPolicy;
  let app: OriginApp;
  let resolvedConfigId: string | null = null;

  if (params.configId) {
    const cfgRec = await getAppConfigByIdCached(params.configId);
    if (!cfgRec || cfgRec.origin !== originInfo.origin) {
      throw new OAuthError("invalid_request", "Unknown or mismatched config_id for this client_id");
    }
    resolvedConfigId = cfgRec.id;
    [policy, app] = await Promise.all([
      storedConfigToComputedPolicy(originInfo.origin, cfgRec.config),
      ensureOriginConfigApp(cfgRec),
    ]);
  } else {
    try {
      policy = await parseAndVerifyEncodedPolicy(params.encodedPolicy);
    } catch (err) {
      throw new OAuthError(
        "invalid_request",
        err instanceof Error ? err.message : "Invalid bouncer_policy",
      );
    }
    app = await ensureOriginPolicyApp(originInfo.origin, policy);
  }

  const scope = normalizeScopes(params.scope || "openid offline_access");
  const rawDeviceCode = randomToken(32);
  const deviceCodeHash = await sha256Base64Url(rawDeviceCode);
  const userCode = generateUserCode();
  const now = Date.now();

  await getRegistryStub().createDeviceCode({
    deviceCodeHash,
    userCode,
    clientId: originInfo.origin,
    appId: app.id,
    orgId: null,
    policyHash: policy.policyHash,
    configId: resolvedConfigId,
    adminHash: null,
    requestAdminHashes: policy.policy.admin_hashes,
    scope,
    status: "pending",
    userId: null,
    authTime: null,
    expiresAt: now + DEVICE_CODE_TTL_MS,
    createdAt: now,
  });

  const issuer = getIssuer(params.request);
  const verificationUri = `${issuer}/device`;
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
    throw new OAuthError("invalid_grant", "User not found");
  }

  return mintTokens({
    request: params.request,
    clientId: row.clientId,
    appId: row.appId,
    orgId: row.orgId,
    policyHash: row.policyHash,
    configId: row.configId,
    adminHash: row.adminHash,
    userId: user.id,
    userEmail: user.email,
    userProfile: user,
    scope: row.scope,
    authTime: row.authTime ?? Math.floor(now / 1000),
  });
}

export async function resolveUserInfoFromAccessToken(rawAccessToken: string): Promise<{
  sub: string;
  role: string;
  roles: string[];
  permissions: string[];
  waitlisted: boolean;
  policy_hash: string;
  config_id?: string;
  admin_hash?: string;
  org_id?: string;
  org_name?: string;
  given_name?: string;
  family_name?: string;
  name?: string;
  preferred_username?: string;
  age_verified?: boolean;
  min_age_verified?: number;
} | null> {
  const tokenHash = await sha256Base64Url(rawAccessToken);
  const registry = getRegistryStub();
  const row = await registry.getValidAccessToken(tokenHash);
  if (!row) return null;

  const [user, app, signingKey, cfgRec] = await Promise.all([
    getUserStub(row.userId).getProfile(),
    getAppStub(row.appId).getConfig(),
    ensureSigningKey(),
    row.configId ? getAppConfigByIdCached(row.configId) : Promise.resolve(null),
  ]);
  if (!user || !app) return null;

  const requiredMinAge = cfgRec?.config.minAge ?? null;
  if (requiredMinAge && !meetsMinAge(user.dateOfBirth, requiredMinAge)) {
    return null;
  }
  const extraClaims: {
    given_name?: string;
    family_name?: string;
    name?: string;
    preferred_username?: string;
    age_verified?: boolean;
    min_age_verified?: number;
  } = {};
  if (cfgRec?.config.requestName && user.firstName && user.lastName) {
    extraClaims.given_name = user.firstName;
    extraClaims.family_name = user.lastName;
    extraClaims.name = `${user.firstName} ${user.lastName}`;
  }
  if (cfgRec?.config.requestUsername) {
    const mem = await getMembershipStub(row.appId, user.email).get();
    if (mem?.username) {
      extraClaims.preferred_username = mem.username;
    }
  }
  if (requiredMinAge) {
    extraClaims.age_verified = true;
    extraClaims.min_age_verified = requiredMinAge;
  }

  let isWaitlisted = false;
  let configRole: "admin" | "member" | null = null;
  if (cfgRec) {
    const decision = await evaluateUserAgainstStoredConfig(app, cfgRec.config, user.email);
    if (decision.status === "denied") return null;
    if (!decision.allowed && !decision.passthroughWaitlisted) return null;
    isWaitlisted = decision.passthroughWaitlisted;
    configRole = decision.role;
  } else if (app.accessMode === "waitlist" && !row.adminHash) {
    const decision = await getAppStub(app.id).evaluateAccess({
      userId: user.id,
      email: user.email,
      isSuperadmin: isSuperadminEmail(user.email),
    });
    if (decision.status === "denied") return null;
    if (decision.status === "waitlisted") {
      if (app.policyConfig.waitlistMode !== "app") return null;
      isWaitlisted = true;
    }
  }

  const sub = await computePairwiseSub(signingKey.pairwiseSecret, row.clientId, row.userId);
  const rolesMap = cfgRec ? cfgRec.config.roles : app.policyConfig.roles;

  if (isWaitlisted) {
    return {
      sub,
      role: "member",
      roles: ["member"],
      permissions: [],
      waitlisted: true,
      policy_hash: row.policyHash,
      ...(row.configId ? { config_id: row.configId } : {}),
      ...extraClaims,
    };
  }

  if (row.orgId) {
    const orgApp: OriginApp = cfgRec
      ? {
          ...app,
          policyConfig: {
            ...app.policyConfig,
            orgs: cfgRec.config.orgs,
            defaultRole: cfgRec.config.defaultRole,
            multipleRoles: cfgRec.config.multipleRoles,
            roles: cfgRec.config.roles,
          },
        }
      : app;
    const orgClaims = await resolveOrgClaimsForToken(orgApp, user.email, row.orgId);
    if (!orgClaims) return null;
    return {
      sub,
      org_id: orgClaims.orgId,
      org_name: orgClaims.orgName,
      role: orgClaims.role,
      roles: orgClaims.roles,
      permissions: orgClaims.permissions,
      waitlisted: false,
      policy_hash: row.policyHash,
      ...(row.configId ? { config_id: row.configId } : {}),
      ...(row.adminHash ? { admin_hash: row.adminHash } : {}),
      ...extraClaims,
    };
  }

  const appRole = configRole
    ? configRole
    : row.adminHash
      ? "admin"
      : await getAppStub(row.appId).getExplicitMemberRole(user.email, isSuperadminEmail(user.email));
  const roles = [appRole];
  const permissions = resolvePermissionsForRoles(roles, rolesMap);
  return {
    sub,
    role: appRole,
    roles,
    permissions,
    waitlisted: false,
    policy_hash: row.policyHash,
    ...(row.configId ? { config_id: row.configId } : {}),
    ...(row.adminHash ? { admin_hash: row.adminHash } : {}),
    ...extraClaims,
  };
}

export async function revokeToken(rawToken: string): Promise<void> {
  const registry = getRegistryStub();
  const tokenHash = await sha256Base64Url(rawToken);
  const refreshOwner = await registry.lookupRefreshTokenUser(tokenHash);

  const ops: Promise<unknown>[] = [
    registry.revokeAccessToken(tokenHash),
    registry.markRefreshTokenRevoked(tokenHash),
  ];
  if (refreshOwner) {
    ops.push(getUserStub(refreshOwner).revokeRefreshToken(tokenHash));
  }
  await Promise.all(ops);
}

export function buildDiscoveryDocument(issuer: string): Record<string, unknown> {
  return {
    issuer,
    authorization_endpoint: `${issuer}/oauth/authorize`,
    token_endpoint: `${issuer}/oauth/token`,
    config_endpoint: `${issuer}/oauth/config`,
    device_authorization_endpoint: `${issuer}/oauth/device_authorization`,
    userinfo_endpoint: `${issuer}/oauth/userinfo`,
    jwks_uri: `${issuer}/.well-known/jwks.json`,
    revocation_endpoint: `${issuer}/oauth/revoke`,
    end_session_endpoint: `${issuer}/oauth/logout`,
    response_types_supported: ["code"],
    grant_types_supported: [
      "authorization_code",
      "refresh_token",
      "urn:ietf:params:oauth:grant-type:device_code",
    ],
    subject_types_supported: ["pairwise"],
    id_token_signing_alg_values_supported: ["ES256"],
    scopes_supported: ["openid", "offline_access"],
    token_endpoint_auth_methods_supported: ["none"],
    code_challenge_methods_supported: ["S256"],
    claims_supported: [
      "sub",
      "iss",
      "aud",
      "exp",
      "iat",
      "auth_time",
      "nonce",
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
      "age_verified",
      "min_age_verified",
      "policy_hash",
      "config_id",
      "admin_hash",
    ],
  };
}

export const CORS_HEADERS: Record<string, string> = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, PATCH, DELETE, OPTIONS",
  "Access-Control-Allow-Headers": "Authorization, Content-Type",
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
