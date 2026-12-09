import type {
  AccessTokenClaims,
  AppRecord,
  TemporaryAccountMode,
  TemporaryAccountRecord,
  UserProfileRecord,
} from "@/do";
import { type IssuedAccessTokenFormat, accessTokenFormatFor } from "./access-token-core";
import { issueAccessToken } from "./access-tokens";
import { meetsMinAge, validateDateOfBirth } from "./age";
import { loadAppManifest, loadAppManifestFresh, manifestOAuthError } from "./app-manifest";
import { readBodyWithLimit } from "./app-manifest-core";
import { type AppPolicy, AppPolicyError, parseDeviceReturnUri } from "./app-policy";
import { authenticateAppToken, isAppTokenRejection, readBearerToken } from "./app-token";
import { appDisplayName, evaluateAccess, getAppForClient, isCanonicalApp, isPrivateApp } from "./apps";
import { recordAuditLog } from "./audit";
import { NO_AVATAR_CHOICE, avatarClaim, avatarClaims } from "./avatar";
import { shouldEnforceBotHeuristics } from "./bot-guard";
import { extractEdgeSignals, verifyPowSolution } from "./bot-guard-core";
import {
  SHORT_TOKEN_LENGTH,
  computePairwiseSub,
  randomCrockfordBase32,
  randomId,
  randomToken,
  sha256Base64Url,
  signJwt,
} from "./crypto";
import {
  getAppStub,
  getEnv,
  getIssuer,
  getOrgMembershipStub,
  getOrgStub,
  getRegistryStub,
  getUserStub,
  isDevMode,
} from "./db";
import { computeIpBindingHash, matchesIpBindingHash, parseStrictClientIp } from "./ip-binding";
import { getSigningKey } from "./issuer-keys";
import { OAuthClientError, normalizeResourceUri } from "./oauth-clients";
import { OAuthError } from "./oauth-error";
import {
  ACCESS_TOKEN_TTL_SEC,
  CORS_HEADERS,
  ID_TOKEN_TTL_SEC,
  REFRESH_TOKEN_TTL_MS,
  isAppClientId,
  jsonResponse,
  normalizeScopes,
} from "./oidc";
import { type ResolvedOrgClaims, resolveOrgClaimsForToken, slugifyOrgName } from "./orgs";
import { resolvePermissionsForRoles } from "./policy";
import { isPrivateClientId } from "./private-app-core";
import {
  RATE_LIMITS,
  RateLimitError,
  enforceIpRateLimit,
  enforceOriginRateLimit,
  enforceRateLimit,
  getClientIp,
  rateLimitJsonResponse,
} from "./rate-limit";
import { mintUserToken } from "./routed-token";
import {
  DEFAULT_TEMP_WORKSPACE_NAME,
  MAX_TEMP_ACCOUNT_TTL_SEC,
  TEMP_CHALLENGE_TTL_MS,
  TEMP_JWT_ACCESS_TTL_WITH_REFRESH_SEC,
  TemporaryInputError,
  type TemporaryTokenFormat,
  chooseTemporaryPowDifficulty,
  hashTemporaryClaimToken,
  parseAgentName,
  parseWorkspaceName,
  signTemporaryChallengeToken,
  temporaryEmailForUserId,
  temporaryTokenExp,
  validateTemporaryTokenFormat,
  verifyTemporaryChallengeToken,
} from "./temporary-account-core";

export interface TemporaryChallengeResponse {
  challenge: string;
  algorithm: "sha256";
  salt: string;
  difficulty: number;
  expires_in: number;
}

export interface TemporaryAccountTokenResponse {
  access_token: string;
  token_type: "Bearer";
  expires_in: number;
  scope: string;
  id_token?: string;
  refresh_token?: string;
  temporary: true;
  temporary_expires_at: number;
  claim_url: string;
  org_id?: string;
}

export type LiveTemporaryStatus =
  | {
      ok: true;
      account: TemporaryAccountRecord;
      /** `true` while unclaimed OR while post-claim finalization is still pending. */
      temporary: boolean;
      temporaryExpiresAtSec?: number;
      orgClaims: ResolvedOrgClaims | null;
    }
  | {
      ok: false;
      reason:
        | "not_found"
        | "expired"
        | "revoked"
        | "disabled"
        | "org_missing_or_removed";
    };

async function getChallengeSigningSecret(): Promise<string> {
  const key = await getRegistryStub().ensureSigningKey();
  return key.pairwiseSecret;
}

async function loadTemporaryEnabledApp(
  rawClientId: string,
): Promise<{ app: AppRecord; policy: AppPolicy }> {
  const clientId = rawClientId.trim();
  if (!clientId || !isAppClientId(clientId)) {
    throw new OAuthError(
      "invalid_client",
      "client_id must be a public app origin or private app URN with temporary_accounts enabled",
      400,
    );
  }
  let manifest: Awaited<ReturnType<typeof loadAppManifest>>;
  try {
    manifest = await loadAppManifest(clientId);
  } catch (err) {
    manifestOAuthError(err, "invalid_client");
  }
  if (!manifest.policy.nativeClients || !manifest.policy.temporaryAccounts) {
    throw new OAuthError(
      "unauthorized_client",
      `Temporary accounts are not enabled for ${clientId} (set native_clients: true and temporary_accounts: true in its policy)`,
      403,
    );
  }
  const app = await getAppForClient(manifest);
  return { app, policy: manifest.policy };
}

function validateTemporaryReturnUri(
  raw: string,
  app: AppRecord,
  policy: AppPolicy,
): string {
  let normalized: string | null;
  try {
    normalized = parseDeviceReturnUri(raw, app.origin, "return_uri");
  } catch (err) {
    if (!(err instanceof AppPolicyError)) throw err;
    normalized = null;
  }
  if (normalized === null || !policy.deviceReturnUris.includes(normalized)) {
    throw new OAuthError(
      "invalid_request",
      "return_uri must be one of the device_return_uris in the app's policy",
    );
  }
  return normalized;
}

async function issueTemporaryChallengeForApp(
  request: Request,
  app: AppRecord,
  clientIpOverride?: string | null,
): Promise<TemporaryChallengeResponse> {
  const [secret, ipHash] = await Promise.all([
    getChallengeSigningSecret(),
    computeIpBindingHash(request, clientIpOverride),
  ]);
  const signals = extractEdgeSignals(request);
  const difficulty = chooseTemporaryPowDifficulty(signals, {
    devMode: isDevMode(),
    configuredBits: getEnv().TEMP_ACCOUNT_POW_BITS,
    enforceHeuristics: shouldEnforceBotHeuristics(request),
  });
  const now = Date.now();
  const salt = randomToken(18);
  const challenge = await signTemporaryChallengeToken(
    {
      v: 1,
      n: salt,
      iat: now,
      exp: now + TEMP_CHALLENGE_TTL_MS,
      ip: ipHash,
      cid: app.clientId,
      bits: difficulty,
    },
    secret,
  );
  return {
    challenge,
    algorithm: "sha256",
    salt,
    difficulty,
    expires_in: Math.floor(TEMP_CHALLENGE_TTL_MS / 1000),
  };
}

/**
 * Issues a short-lived, IP-bound and `client_id`-bound SHA-256 Proof-of-Work challenge for
 * provisioning a temporary account (`POST /oauth/temporary/challenge`).
 */
export async function issueTemporaryChallenge(
  request: Request,
  rawClientId: string,
): Promise<TemporaryChallengeResponse> {
  const { app } = await loadTemporaryEnabledApp(rawClientId);
  return issueTemporaryChallengeForApp(request, app);
}

/**
 * Provisions a temporary ("burner") account, optionally creating a temporary organization when the
 * app has `orgs: true`, and issues initial OAuth 2.1 tokens + a single-use Claim URL
 * (`POST /oauth/temporary`).
 *
 * When `policy.temporaryAccountPow === "optional"`, callers may omit `challenge`/`solution` unless
 * the request originates from a Tor exit (`country === "T1"`), in which case Bouncer returns
 * `error: "pow_required"` with an inline fresh challenge object.
 */
export async function provisionTemporaryAccount(params: {
  request: Request;
  clientId: string;
  challenge?: string | null;
  solution?: string | null;
  scope?: string | null;
  resource?: string | null;
  workspaceName?: unknown;
  agentName?: unknown;
  returnUri?: string | null;
  tokenFormat?: unknown;
  /** End-user IP forwarded by an app authenticated with a valid app token matching `clientId`. */
  clientIpOverride?: string | null;
}): Promise<TemporaryAccountTokenResponse> {
  const { app, policy } = await loadTemporaryEnabledApp(params.clientId);

  let workspaceName: string | null;
  let agentName: string | null;
  let effectiveTokenFormat: TemporaryTokenFormat;
  try {
    workspaceName = parseWorkspaceName(params.workspaceName);
    agentName = parseAgentName(params.agentName);
    effectiveTokenFormat =
      params.tokenFormat !== undefined && params.tokenFormat !== null
        ? validateTemporaryTokenFormat(params.tokenFormat, '"token_format"')
        : policy.temporaryTokenFormat;
  } catch (err) {
    if (err instanceof TemporaryInputError) {
      throw new OAuthError("invalid_request", err.message);
    }
    throw err;
  }

  let normalizedResource: string | null = null;
  if (params.resource && params.resource.trim()) {
    if (isPrivateApp(app)) {
      throw new OAuthError(
        "invalid_target",
        `Private apps take no resource parameter: their tokens' only audience is ${app.clientId}`,
      );
    }
    const parsed = normalizeResourceUri(params.resource);
    if (!parsed) {
      throw new OAuthError(
        "invalid_target",
        "Invalid RFC 8707 resource parameter (must be an https:// or loopback http:// URI without fragment)",
      );
    }
    if (new URL(parsed).origin !== app.origin) {
      throw new OAuthError(
        "invalid_target",
        `Temporary account resource must be on ${app.origin}`,
      );
    }
    normalizedResource = parsed;
  }

  let returnUri: string | null = null;
  if (params.returnUri !== undefined && params.returnUri !== null) {
    if (typeof params.returnUri !== "string") {
      throw new OAuthError("invalid_request", "return_uri must be a string");
    }
    if (params.returnUri.trim()) {
      returnUri = validateTemporaryReturnUri(params.returnUri, app, policy);
    }
  }

  const effectiveScope = normalizeScopes(params.scope ?? "openid offline_access", {
    preserveExact: true,
    defaultScope: "openid offline_access",
  });

  const now = Date.now();
  const rawChallenge = params.challenge?.trim() ?? "";
  const rawSolution = params.solution?.trim() ?? "";
  const hasPow = Boolean(rawChallenge || rawSolution);

  if (hasPow && (!rawChallenge || !rawSolution)) {
    throw new OAuthError(
      "invalid_request",
      "Both challenge and solution must be provided together",
    );
  }

  if (hasPow) {
    // Validate signed challenge, IP binding, client_id binding, and PoW BEFORE burning the nonce.
    const [secret, ipHash] = await Promise.all([
      getChallengeSigningSecret(),
      computeIpBindingHash(params.request, params.clientIpOverride),
    ]);
    const payload = await verifyTemporaryChallengeToken(rawChallenge, secret, now);
    if (!payload) {
      throw new OAuthError("invalid_grant", "Challenge token is invalid or expired");
    }
    if (payload.cid !== app.clientId) {
      throw new OAuthError("invalid_grant", "Challenge token was not issued for this client_id");
    }
    if (!matchesIpBindingHash(payload.ip, ipHash)) {
      throw new OAuthError("invalid_grant", "Challenge token does not match requester network");
    }
    if (!verifyPowSolution(payload.n, rawSolution, payload.bits)) {
      throw new OAuthError("invalid_grant", "Invalid proof-of-work solution");
    }

    // Single-use consumption (rejects expired or replayed nonces atomically in RegistryDO).
    const nonceHash = await sha256Base64Url(`temp-nonce:v1:${payload.n}`);
    const fresh = await getRegistryStub().consumeBotNonce(nonceHash, payload.exp);
    if (!fresh) {
      throw new OAuthError("invalid_grant", "Challenge token was already used or expired");
    }
  } else {
    if (policy.temporaryAccountPow !== "optional") {
      throw new OAuthError(
        "invalid_request",
        "challenge and solution are required (obtain a challenge from POST /oauth/temporary/challenge)",
      );
    }
    // Never require PoW merely for low Cloudflare botScore (curl itself scores low),
    // but still require PoW for Tor exits (`country === "T1"`) with an inline fresh challenge.
    const signals = extractEdgeSignals(params.request);
    if (signals.country?.toUpperCase() === "T1") {
      const freshChallenge = await issueTemporaryChallengeForApp(
        params.request,
        app,
        params.clientIpOverride,
      );
      throw new OAuthError(
        "pow_required",
        "Proof-of-work challenge is required for this request",
        400,
        undefined,
        { challenge: freshChallenge },
      );
    }
  }

  // Pre-generate all cleanup identifiers and write the authoritative AppDO record FIRST
  // (write-ahead provisioning) so AppDO.alarm() can always clean up partial remote state on crash.
  const mode: TemporaryAccountMode = policy.orgs ? "org" : "personal";
  const tempId = randomId("ta_", 16);
  const tempUserId = randomId("tmp_", 16);
  const tempEmail = temporaryEmailForUserId(tempUserId);
  const orgId = mode === "org" ? randomId("org_", 12) : null;
  const resolvedWorkspaceName =
    mode === "org"
      ? workspaceName ?? (agentName ? `${agentName} Workspace` : DEFAULT_TEMP_WORKSPACE_NAME)
      : workspaceName;
  const rawClaimToken = randomCrockfordBase32(SHORT_TOKEN_LENGTH);
  const claimTokenHash = await hashTemporaryClaimToken(rawClaimToken);
  const expiresAt = now + policy.temporaryAccountTtlSec * 1000;
  const expiresAtSec = Math.floor(expiresAt / 1000);

  const appStub = getAppStub(app.id);
  const account = await appStub.createTemporaryAccount({
    id: tempId,
    mode,
    tempUserId,
    tempEmail,
    clientId: app.clientId,
    orgId,
    resource: normalizedResource,
    scope: effectiveScope,
    agentName,
    workspaceName: resolvedWorkspaceName,
    returnUri,
    claimTokenHash,
    expiresAt,
    createdAt: now,
  });

  try {
    // 1. Initialize temporary principal's UserDO (never registered in RegistryDO.users_index).
    await getUserStub(tempUserId).upsertProfile({
      id: tempUserId,
      email: tempEmail,
      name: agentName ?? "Temporary Agent",
      createdAt: now,
      touchLogin: false,
    });

    // 2. Initialize temporary organization & org admin membership when `mode === "org"`.
    let orgClaims: ResolvedOrgClaims | null = null;
    if (mode === "org" && orgId) {
      const orgName = resolvedWorkspaceName ?? DEFAULT_TEMP_WORKSPACE_NAME;
      const org = await getOrgStub(orgId).init({
        id: orgId,
        appId: app.id,
        name: orgName,
        slug: slugifyOrgName(orgName),
        domains: [],
        autoJoinDomains: false,
        temporaryAccountId: tempId,
        temporaryExpiresAt: expiresAt,
        metadata: {},
        createdAt: now,
      });
      if (!org) {
        throw new Error("Could not initialize temporary organization");
      }
      await getOrgMembershipStub(app.id, orgId, tempEmail).upsertOrgMembership({
        appId: app.id,
        orgId,
        email: tempEmail,
        userId: tempUserId,
        status: "active",
        roles: ["admin"],
      });
      orgClaims = {
        orgId: org.id,
        orgName: org.name,
        role: "admin",
        roles: ["admin"],
        permissions: resolvePermissionsForRoles(["admin"], policy.roles),
      };
    }

    // 3. Register global claim lookup index (refusing collision instead of overwriting).
    const registeredClaim = await getRegistryStub().registerTemporaryClaimIndex({
      claimTokenHash,
      tempAccountId: tempId,
      appId: app.id,
      expiresAt,
      createdAt: now,
    });
    if (!registeredClaim) {
      throw new Error("Could not allocate a unique claim token");
    }

    // 4. Mint tokens (for `mode === "personal"`, opaque-only & no `id_token` while unclaimed;
    //    for `tokenFormat === "short"`, 12-char Crockford Base32 opaque covering the temp TTL).
    const issued = await mintTemporaryGrantTokens({
      request: params.request,
      app,
      policy,
      account,
      temporary: true,
      temporaryExpiresAtSec: expiresAtSec,
      orgClaims,
      resource: normalizedResource,
      scope: effectiveScope,
      authTime: Math.floor(now / 1000),
      grantType: "temporary_account",
      issueRefreshToken: effectiveScope.split(/\s+/).includes("offline_access"),
      tokenFormat: effectiveTokenFormat,
    });

    if (issued.familyId) {
      const bound = await appStub.setTemporaryAccountFamilyId(tempId, issued.familyId);
      if (!bound) {
        throw new OAuthError("invalid_grant", "Temporary account is no longer active");
      }
    }

    const issuer = getIssuer(params.request);
    const claimUrl = `${issuer}/claim?token=${encodeURIComponent(rawClaimToken)}`;

    await recordAuditLog({
      action: "temporary_account.created",
      category: "oauth",
      app: { id: app.id, name: appDisplayName(app, policy), origin: app.origin },
      actor: { type: "user", id: tempUserId, label: agentName ?? tempId },
      target: {
        type: "temporary_account",
        id: tempId,
        label: resolvedWorkspaceName ?? agentName ?? tempId,
      },
      orgId,
      request: params.request,
      metadata: {
        mode,
        ttlSeconds: policy.temporaryAccountTtlSec,
        tokenFormat: effectiveTokenFormat,
        powVerified: hasPow,
        resource: normalizedResource,
        agentName: agentName ?? undefined,
      },
    });

    return {
      access_token: issued.access_token,
      token_type: "Bearer",
      expires_in: issued.expires_in,
      scope: effectiveScope,
      ...(issued.id_token ? { id_token: issued.id_token } : {}),
      ...(issued.refresh_token ? { refresh_token: issued.refresh_token } : {}),
      temporary: true,
      temporary_expires_at: expiresAtSec,
      claim_url: claimUrl,
      ...(orgId ? { org_id: orgId } : {}),
    };
  } catch (err) {
    // Trigger prompt alarm cleanup of any partial state created before the failure.
    await appStub.markTemporaryAccountExpired(tempId).catch(() => {});
    throw err;
  }
}

/**
 * Mints access, optional ID, and optional refresh tokens for a temporary account (both initial
 * unclaimed creation and subsequent unclaimed or claimed-org refreshes).
 *
 * Security invariants:
 * - `app_role` is ALWAYS `"member"` (never `"admin"`).
 * - In `mode === "personal"`, unclaimed tokens are ALWAYS opaque `bat_...` with NO `id_token`,
 *   eliminating any offline-verifiable credential that could survive subject transfer.
 * - While unclaimed, BOTH `id_token` and `access_token` `exp` are capped at `temporaryExpiresAtSec`.
 * - Refresh tokens use the standard 30-day storage lifetime in `UserDO.refresh_tokens`, while
 *   unclaimed TTL is enforced authoritatively against `AppDO` on every refresh (so a timely claim
 *   just before expiry never strands an idle CLI).
 */
export async function mintTemporaryGrantTokens(params: {
  request: Request;
  app: AppRecord;
  policy: AppPolicy;
  account: TemporaryAccountRecord;
  temporary: boolean;
  temporaryExpiresAtSec?: number;
  orgClaims: ResolvedOrgClaims | null;
  resource: string | null;
  scope: string;
  authTime: number;
  grantType: "temporary_account" | "refresh_token";
  issueRefreshToken: boolean;
  refreshFamilyId?: string;
  tokenFormat?: TemporaryTokenFormat;
}): Promise<{
  access_token: string;
  token_type: "Bearer";
  expires_in: number;
  scope: string;
  id_token?: string;
  refresh_token?: string;
  familyId?: string;
}> {
  const { app, policy, account, orgClaims } = params;
  const now = Date.now();
  const iat = Math.floor(now / 1000);
  const issuer = getIssuer(params.request);
  const signingKey = await getSigningKey();
  const sub = await computePairwiseSub(signingKey.pairwiseSecret, app.clientId, account.tempUserId);
  const scopes = new Set(params.scope.split(/\s+/).filter(Boolean));
  // A temporary account never sees the consent screen, so it never has a pick.
  const avatar = avatarClaims(
    issuer,
    await avatarClaim({
      config: policy.avatar,
      subject: sub,
      choice: NO_AVATAR_CHOICE,
      pairwiseSecret: signingKey.pairwiseSecret,
    }),
  );

  const role = orgClaims ? orgClaims.role : "member";
  const roles = orgClaims ? [...orgClaims.roles] : ["member"];
  const permissions = orgClaims
    ? [...orgClaims.permissions]
    : resolvePermissionsForRoles(["member"], policy.roles);

  const isPersonalUnclaimed = account.mode === "personal" && params.temporary;
  const useShortAccessToken =
    params.temporary &&
    params.temporaryExpiresAtSec !== undefined &&
    (params.tokenFormat ?? policy.temporaryTokenFormat) === "short";
  const requestedFormat: IssuedAccessTokenFormat = useShortAccessToken
    ? "short"
    : isPersonalUnclaimed
      ? "opaque"
      : accessTokenFormatFor(policy, params.resource);

  let accessExp: number;
  if (params.temporary && params.temporaryExpiresAtSec !== undefined) {
    const maxAccessTtl = useShortAccessToken
      ? MAX_TEMP_ACCOUNT_TTL_SEC
      : requestedFormat === "jwt" && params.issueRefreshToken
        ? TEMP_JWT_ACCESS_TTL_WITH_REFRESH_SEC
        : ACCESS_TOKEN_TTL_SEC;
    accessExp = temporaryTokenExp(iat, params.temporaryExpiresAtSec * 1000, maxAccessTtl);
  } else {
    accessExp = iat + ACCESS_TOKEN_TTL_SEC;
  }
  if (accessExp <= iat) {
    throw new OAuthError("invalid_grant", "Temporary account has expired");
  }

  let idToken: string | undefined;
  // Never mint an offline-verifiable ID token while unclaimed in personal mode.
  if (!isPersonalUnclaimed && scopes.has("openid")) {
    const idExp =
      params.temporary && params.temporaryExpiresAtSec !== undefined
        ? temporaryTokenExp(iat, params.temporaryExpiresAtSec * 1000, ID_TOKEN_TTL_SEC)
        : iat + ID_TOKEN_TTL_SEC;
    const idClaims: Record<string, unknown> = {
      iss: issuer,
      sub,
      aud: app.clientId,
      iat,
      exp: idExp,
      auth_time: params.authTime,
      client_auth: "none",
      app_role: "member",
      role,
      roles,
      permissions,
      ...(orgClaims ? { org_id: orgClaims.orgId, org_name: orgClaims.orgName } : {}),
      ...(params.temporary && params.temporaryExpiresAtSec !== undefined
        ? { temporary: true, temporary_expires_at: params.temporaryExpiresAtSec }
        : {}),
      ...avatar,
    };
    idToken = await signJwt(idClaims, signingKey.privateJwk, "JWT");
  }

  const accessClaims: AccessTokenClaims = {
    iss: issuer,
    sub,
    aud: params.resource ?? app.clientId,
    client_id: app.clientId,
    client_auth: "none",
    scope: params.scope,
    iat,
    exp: accessExp,
    jti: randomId("at_", 12),
    actor_type: "user",
    app_role: "member",
    role,
    roles,
    permissions,
    ...(orgClaims ? { org_id: orgClaims.orgId, org_name: orgClaims.orgName } : {}),
    ...(params.temporary && params.temporaryExpiresAtSec !== undefined
      ? { temporary: true, temporary_expires_at: params.temporaryExpiresAtSec }
      : {}),
    ...avatar,
  };

  let refreshRaw: string | undefined;
  let familyId: string | undefined;
  if (params.issueRefreshToken) {
    const raw = await mintUserToken("refresh", account.tempUserId);
    const hash = await sha256Base64Url(raw);
    familyId = params.refreshFamilyId ?? hash;
    const created = await getUserStub(account.tempUserId).createRefreshToken({
      tokenHash: hash,
      clientId: app.clientId,
      appId: app.id,
      orgId: orgClaims?.orgId ?? account.orgId,
      resource: params.resource,
      publicClient: true,
      nameConsent: false,
      authTime: params.authTime,
      familyId,
      scope: params.scope,
      // Normal 30-day storage TTL; unclaimed expiry is enforced authoritatively against AppDO.
      expiresAt: now + REFRESH_TOKEN_TTL_MS,
      createdAt: now,
      device: null,
      impersonationId: null,
      temporaryAccountId: account.id,
    });
    if (!created) {
      throw new OAuthError("invalid_grant", "Refresh token is invalid or expired");
    }
    refreshRaw = raw;
  }

  const accessToken = await issueAccessToken({
    claims: accessClaims,
    format: requestedFormat,
    app,
    signingJwk: signingKey.privateJwk,
    grant: {
      clientId: app.clientId,
      orgId: orgClaims?.orgId ?? account.orgId,
      resource: params.resource,
      grantType: params.grantType,
      shareName: false,
      userId: account.tempUserId,
      scope: params.scope,
      impersonationId: null,
      temporaryAccountId: account.id,
    },
  });

  return {
    access_token: accessToken,
    token_type: "Bearer",
    expires_in: accessExp - iat,
    scope: params.scope,
    ...(idToken ? { id_token: idToken } : {}),
    ...(refreshRaw ? { refresh_token: refreshRaw } : {}),
    ...(familyId ? { familyId } : {}),
  };
}

/**
 * Evaluates a temporary account's authoritative live state for `/oauth/introspect`,
 * `/oauth/userinfo`, and `grant_type=refresh_token`.
 *
 * Always checks live org existence and active membership for `mode === "org"` (both unclaimed and
 * claimed, including while finalization is pending) so deleted orgs or removed/downgraded members
 * never receive stale org-admin claims.
 */
export async function resolveLiveTemporaryAccount(params: {
  app: AppRecord;
  policy: AppPolicy;
  temporaryAccountId: string;
}): Promise<LiveTemporaryStatus> {
  const { app, policy } = params;
  if (!policy.nativeClients) {
    return { ok: false, reason: "disabled" };
  }
  const appStub = getAppStub(app.id);
  let account = await appStub.getTemporaryAccount(params.temporaryAccountId);
  if (!account) {
    return { ok: false, reason: "not_found" };
  }

  const now = Date.now();
  if (account.state === "expired") {
    return { ok: false, reason: "expired" };
  }
  if (account.state === "unclaimed") {
    if (!policy.temporaryAccounts) {
      return { ok: false, reason: "disabled" };
    }
    if (account.expiresAt <= now) {
      return { ok: false, reason: "expired" };
    }
    if (account.mode === "org") {
      if (!account.orgId) return { ok: false, reason: "org_missing_or_removed" };
      const orgClaims = await resolveOrgClaimsForToken(app, policy, account.tempEmail, account.orgId);
      if (!orgClaims) return { ok: false, reason: "org_missing_or_removed" };
      return {
        ok: true,
        account,
        temporary: true,
        temporaryExpiresAtSec: Math.floor(account.expiresAt / 1000),
        orgClaims,
      };
    }
    return {
      ok: true,
      account,
      temporary: true,
      temporaryExpiresAtSec: Math.floor(account.expiresAt / 1000),
      orgClaims: null,
    };
  }

  // `account.state === "claimed"`
  if (account.agentTokensRevoked || account.mode === "personal") {
    return { ok: false, reason: "revoked" };
  }
  if (!account.orgId) {
    return { ok: false, reason: "org_missing_or_removed" };
  }
  const orgId = account.orgId;

  // Always check live org & membership FIRST (even if finalization is still pending).
  const orgClaims = await resolveOrgClaimsForToken(app, policy, account.tempEmail, orgId);
  if (!orgClaims) {
    return { ok: false, reason: "org_missing_or_removed" };
  }

  // If finalization was interrupted, attempt on-demand completion before lifting `temporary`.
  if (account.claimFinalizedAt === null) {
    try {
      const fin = await finalizeTemporaryAccountClaim(app, account);
      if (fin.deleted) {
        return { ok: false, reason: "org_missing_or_removed" };
      }
      const refreshed = await appStub.getTemporaryAccount(account.id);
      if (refreshed) account = refreshed;
    } catch {
      // Finalization still pending: keep temporary restrictions active rather than lifting early.
    }
  }

  // Re-read live org name after promotion (e.g. if claimant renamed the workspace).
  const finalOrgClaims =
    account.claimFinalizedAt !== null
      ? await resolveOrgClaimsForToken(app, policy, account.tempEmail, orgId)
      : orgClaims;
  if (!finalOrgClaims) {
    return { ok: false, reason: "org_missing_or_removed" };
  }

  if (account.claimFinalizedAt === null) {
    return {
      ok: true,
      account,
      temporary: true,
      temporaryExpiresAtSec: Math.floor(account.expiresAt / 1000),
      orgClaims: finalOrgClaims,
    };
  }

  return {
    ok: true,
    account,
    temporary: false,
    orgClaims: finalOrgClaims,
  };
}

/**
 * Idempotent, crash-safe post-claim finalization, called immediately after `AppDO` commits a claim
 * and retried by `AppDO.alarm()` until `claim_finalized_at` is set.
 */
export async function finalizeTemporaryAccountClaim(
  app: AppRecord,
  account: TemporaryAccountRecord,
): Promise<{ ok: boolean; deleted: boolean }> {
  const appStub = getAppStub(app.id);

  if (account.mode === "org") {
    if (!account.orgId || !account.claimedByUserId || !account.claimedByEmail) {
      await appStub.markTemporaryAccountOrgDeleted(account.id);
      return { ok: false, deleted: true };
    }

    const promoName = account.claimedWorkspaceName?.trim() || null;
    const promo = await getOrgStub(account.orgId).promoteFromTemporary({
      expectedTempAccountId: account.id,
      name: promoName,
      slug: promoName ? slugifyOrgName(promoName) : null,
    });
    if (promo === "deleted") {
      if (account.familyId) {
        await getUserStub(account.tempUserId).revokeRefreshFamilyById(account.familyId).catch(() => {});
      }
      await appStub.markTemporaryAccountOrgDeleted(account.id);
      return { ok: false, deleted: true };
    }

    const grant = await getOrgMembershipStub(
      app.id,
      account.orgId,
      account.claimedByEmail,
    ).grantOnceOrgMembership({
      appId: app.id,
      orgId: account.orgId,
      email: account.claimedByEmail,
      userId: account.claimedByUserId,
      status: "active",
      roles: ["admin"],
      once: `temp_claim:${account.id}`,
    });
    if (grant.status === "org_deleted") {
      if (account.familyId) {
        await getUserStub(account.tempUserId).revokeRefreshFamilyById(account.familyId).catch(() => {});
      }
      await appStub.markTemporaryAccountOrgDeleted(account.id);
      return { ok: false, deleted: true };
    }

    if (account.agentTokensRevoked) {
      await getOrgMembershipStub(app.id, account.orgId, account.tempEmail).removeOrgMembership();
      if (account.familyId) {
        await getUserStub(account.tempUserId).revokeRefreshFamilyById(account.familyId);
      }
    }

    await appStub.markTemporaryAccountClaimFinalized(account.id);
    return { ok: true, deleted: false };
  }

  // `mode === "personal"`: always revoke the temporary agent's refresh family.
  if (account.familyId) {
    await getUserStub(account.tempUserId).revokeRefreshFamilyById(account.familyId);
  }
  await appStub.markTemporaryAccountClaimFinalized(account.id);
  return { ok: true, deleted: false };
}

/**
 * Cleans up an expired temporary account's remote DO state and writes an idempotent
 * `temporary_account.expired` audit log entry. Uses the write-ahead record identifiers directly so
 * even a membership whose OrgDO pointer failed during provisioning is never stranded.
 */
export async function cleanupExpiredTemporaryAccount(
  app: AppRecord,
  account: TemporaryAccountRecord,
): Promise<void> {
  if (account.orgId) {
    // Directly remove the temporary principal's membership even if OrgDO.registerMemberRef failed.
    await getOrgMembershipStub(app.id, account.orgId, account.tempEmail).removeOrgMembership();
    await getOrgStub(account.orgId).destroy();
  }
  await getUserStub(account.tempUserId).destroyTemporaryUser();

  await recordAuditLog({
    id: `aud_ta_exp_${account.id}`,
    action: "temporary_account.expired",
    category: "oauth",
    app: { id: app.id, name: app.name, origin: app.origin },
    actor: { type: "system", label: "Bouncer" },
    target: {
      type: "temporary_account",
      id: account.id,
      label: account.workspaceName ?? account.agentName ?? account.id,
    },
    orgId: account.orgId,
    metadata: {
      mode: account.mode,
      expiredAt: account.expiresAt,
    },
  });
}

/**
 * Ensures any legacy app that predated `AppDO.subjects` completes its one-time subject backfill
 * before checking personal-mode claim eligibility.
 */
export async function ensureLegacySubjectBackfillForClaim(
  app: AppRecord,
  policy: AppPolicy,
): Promise<void> {
  if (isPrivateApp(app)) return;
  const appStub = getAppStub(app.id);
  const candidates = await appStub.subjectBackfillCandidates();
  if (candidates === null) return;
  const signingKey = await getSigningKey();
  const entries = await Promise.all(
    candidates.map(async (userId) => ({
      userId,
      sub: await computePairwiseSub(signingKey.pairwiseSecret, app.clientId, userId),
    })),
  );
  await appStub.completeSubjectBackfill(entries, {
    reserveWaitlisted: policy.waitlistMode === "app",
  });
}

export type ClaimExecutionResult =
  | {
      status: "claimed";
      appName: string;
      appOrigin: string;
      appClientId: string;
      mode: TemporaryAccountMode;
      orgId: string | null;
      workspaceName: string | null;
      returnUri: string | null;
      agentTokensRevoked: boolean;
    }
  | { status: "waitlisted"; appName: string }
  | { status: "denied"; appName: string }
  | { status: "age_restricted"; appName: string; minAge: number }
  | { status: "already_has_account"; appName: string }
  | { status: "invalid" | "already_claimed" | "expired" | "disabled"; error: string };

/**
 * Executes the atomic claim ceremony for a signed-in human user.
 * Enforces fresh policy, `min_age`, `waitlist` (`access.allowed === true`), org existence (for
 * `mode === "org"`), durable personal identity check (for `mode === "personal"`), atomic commit,
 * crash-safe finalization, and audit logging.
 */
export async function executeTemporaryAccountClaim(params: {
  request: Request;
  rawToken: string;
  user: UserProfileRecord;
  workspaceName?: unknown;
  revokeAgentTokens?: boolean;
  dateOfBirth?: string | null;
}): Promise<ClaimExecutionResult> {
  const token = params.rawToken.trim();
  if (!token) {
    return { status: "invalid", error: "Missing claim token." };
  }
  const claimTokenHash = await hashTemporaryClaimToken(token);
  const index = await getRegistryStub().getTemporaryClaimIndex(claimTokenHash);
  if (!index) {
    return { status: "invalid", error: "This claim link is invalid or has expired." };
  }

  const appStub = getAppStub(index.appId);
  const [app, account] = await Promise.all([
    appStub.getConfig(),
    appStub.getTemporaryAccount(index.tempAccountId),
  ]);
  if (!app || !(await isCanonicalApp(app)) || !account || account.claimTokenHash !== claimTokenHash) {
    return { status: "invalid", error: "This claim link is invalid or has expired." };
  }

  let policy: AppPolicy;
  try {
    policy = (await loadAppManifestFresh(app.clientId)).policy;
  } catch {
    return {
      status: "disabled",
      error: "Could not load this app's policy right now. Please try again shortly.",
    };
  }
  const displayName = appDisplayName(app, policy);

  if (!policy.nativeClients || !policy.temporaryAccounts) {
    return {
      status: "disabled",
      error: `${displayName} does not allow claiming temporary accounts right now.`,
    };
  }

  const now = Date.now();
  if (account.state === "claimed") {
    return { status: "already_claimed", error: "This temporary workspace has already been claimed." };
  }
  if (account.state === "expired" || account.expiresAt <= now) {
    return {
      status: "expired",
      error: "This temporary workspace has expired and can no longer be claimed.",
    };
  }

  // Validate optional new workspace name for org-mode claims before touching DOB or access.
  let chosenWorkspaceName: string | null = null;
  if (account.mode === "org") {
    if (params.workspaceName !== undefined && params.workspaceName !== null) {
      try {
        chosenWorkspaceName = parseWorkspaceName(params.workspaceName);
      } catch (err) {
        if (err instanceof TemporaryInputError) {
          return { status: "invalid", error: err.message };
        }
        throw err;
      }
    }
    // Check that the temporary org hasn't been deleted by the app beforehand.
    const org = account.orgId ? await getOrgStub(account.orgId).getConfig() : null;
    if (!org || org.appId !== app.id) {
      await appStub.markTemporaryAccountExpired(account.id);
      return {
        status: "expired",
        error: "This temporary workspace was deleted and can no longer be claimed.",
      };
    }
  } else {
    // Personal mode: complete any legacy subject backfill and verify no prior durable identity.
    await ensureLegacySubjectBackfillForClaim(app, policy);
    if (await appStub.hasPersonalAppIdentity(params.user.id, policy.waitlistMode)) {
      return { status: "already_has_account", appName: displayName };
    }
  }

  // Enforce `min_age` (saving DOB once if missing, same as /authorize and /device).
  let effectiveDob = params.user.dateOfBirth ?? null;
  if (policy.minAge) {
    if (!effectiveDob) {
      const rawDob = params.dateOfBirth?.trim();
      if (!rawDob) {
        return {
          status: "invalid",
          error: `Date of birth is required to verify you meet ${displayName}'s minimum age (${policy.minAge}+).`,
        };
      }
      let validatedDob: string;
      try {
        validatedDob = validateDateOfBirth(rawDob);
      } catch (err) {
        return {
          status: "invalid",
          error: err instanceof Error ? err.message : "Invalid date of birth",
        };
      }
      const updated = await getUserStub(params.user.id).updateProfileDetails({
        dateOfBirth: validatedDob,
      });
      effectiveDob = updated?.dateOfBirth ?? validatedDob;
    }
    if (!meetsMinAge(effectiveDob, policy.minAge)) {
      return { status: "age_restricted", appName: displayName, minAge: policy.minAge };
    }
  }

  // Enforce waitlist: ONLY `access.allowed === true` may claim (even under `waitlist_mode: "app"`).
  const access = await evaluateAccess(app, policy, params.user);
  if (access.status === "denied") {
    return { status: "denied", appName: displayName };
  }
  if (!access.allowed) {
    return { status: "waitlisted", appName: displayName };
  }

  if (account.mode === "org") {
    const revoke = Boolean(params.revokeAgentTokens);
    const committed = await appStub.commitOrgTemporaryAccountClaim({
      id: account.id,
      claimTokenHash,
      userId: params.user.id,
      email: params.user.email,
      workspaceName: chosenWorkspaceName,
      revokeAgentTokens: revoke,
    });
    if (!committed.ok) {
      if (committed.reason === "already_claimed") {
        return { status: "already_claimed", error: "This temporary workspace has already been claimed." };
      }
      if (committed.reason === "expired") {
        return {
          status: "expired",
          error: "This temporary workspace has expired and can no longer be claimed.",
        };
      }
      return { status: "invalid", error: "This claim link is invalid." };
    }

    const finalized = await finalizeTemporaryAccountClaim(app, committed.account);
    if (finalized.deleted) {
      return {
        status: "expired",
        error: "This temporary workspace was deleted and can no longer be claimed.",
      };
    }

    const finalWorkspaceName = chosenWorkspaceName ?? committed.account.workspaceName ?? DEFAULT_TEMP_WORKSPACE_NAME;
    await recordAuditLog({
      action: "temporary_account.claimed",
      category: "oauth",
      app: { id: app.id, name: displayName, origin: app.origin },
      actor: {
        type: "user",
        id: params.user.id,
        email: params.user.email,
        label: params.user.email,
      },
      target: {
        type: "temporary_account",
        id: account.id,
        label: finalWorkspaceName,
      },
      orgId: account.orgId,
      request: params.request,
      metadata: {
        mode: "org",
        agentTokensRevoked: revoke,
        workspaceName: finalWorkspaceName,
      },
    });

    return {
      status: "claimed",
      appName: displayName,
      appOrigin: app.origin,
      appClientId: app.clientId,
      mode: "org",
      orgId: account.orgId,
      workspaceName: finalWorkspaceName,
      returnUri: account.returnUri,
      agentTokensRevoked: revoke,
    };
  }

  // `mode === "personal"`
  const signingKey = await getSigningKey();
  const tempSub = await computePairwiseSub(
    signingKey.pairwiseSecret,
    app.clientId,
    account.tempUserId,
  );
  const committed = await appStub.commitPersonalTemporaryAccountClaim({
    id: account.id,
    claimTokenHash,
    userId: params.user.id,
    email: params.user.email,
    tempSub,
    waitlistMode: policy.waitlistMode,
  });
  if (!committed.ok) {
    if (committed.reason === "already_has_account") {
      return { status: "already_has_account", appName: displayName };
    }
    if (committed.reason === "already_claimed") {
      return { status: "already_claimed", error: "This temporary workspace has already been claimed." };
    }
    if (committed.reason === "expired") {
      return {
        status: "expired",
        error: "This temporary workspace has expired and can no longer be claimed.",
      };
    }
    return { status: "invalid", error: "This claim link is invalid." };
  }

  await finalizeTemporaryAccountClaim(app, committed.account);

  await recordAuditLog({
    action: "temporary_account.claimed",
    category: "oauth",
    app: { id: app.id, name: displayName, origin: app.origin },
    actor: {
      type: "user",
      id: params.user.id,
      email: params.user.email,
      label: params.user.email,
    },
    target: {
      type: "temporary_account",
      id: account.id,
      label: account.workspaceName ?? account.agentName ?? account.id,
    },
    orgId: null,
    request: params.request,
    metadata: {
      mode: "personal",
      agentTokensRevoked: true,
    },
  });

  return {
    status: "claimed",
    appName: displayName,
    appOrigin: app.origin,
    appClientId: app.clientId,
    mode: "personal",
    orgId: null,
    workspaceName: account.workspaceName,
    returnUri: account.returnUri,
    agentTokensRevoked: true,
  };
}

const MAX_TEMP_CREATE_BODY_BYTES = 16 * 1024;
const CLIENT_IP_HEADER = "bouncer-client-ip";

async function parseTemporaryCreateBody(request: Request): Promise<Record<string, unknown>> {
  const bytes = await readBodyWithLimit(request, MAX_TEMP_CREATE_BODY_BYTES);
  if (!bytes) {
    throw new OAuthError(
      "invalid_request",
      `Request body is larger than ${MAX_TEMP_CREATE_BODY_BYTES} bytes`,
      413,
    );
  }
  const text = new TextDecoder().decode(bytes);
  if (!text.trim()) return {};
  const ct = request.headers.get("content-type") || "";
  if (ct.includes("application/json")) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(text);
    } catch {
      throw new OAuthError("invalid_request", "Invalid JSON body");
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new OAuthError("invalid_request", "JSON body must be an object");
    }
    return parsed as Record<string, unknown>;
  }
  const out: Record<string, string> = {};
  for (const [k, v] of new URLSearchParams(text).entries()) out[k] = v;
  return out;
}

function optionalBodyString(body: Record<string, unknown>, key: string): string | null {
  const value = body[key];
  if (value === undefined || value === null) return null;
  if (typeof value !== "string") {
    throw new OAuthError("invalid_request", `${key} must be a string`);
  }
  return value;
}

function invalidAppTokenResponse(description: string): Response {
  return jsonResponse(
    { error: "invalid_client", error_description: description },
    {
      status: 401,
      headers: { ...CORS_HEADERS, "WWW-Authenticate": 'Bearer error="invalid_token"' },
    },
  );
}

/**
 * HTTP handler for `POST /oauth/temporary`. Supports both direct unauthenticated callers (with
 * PoW, or without PoW when `temporary_account_pow: "optional"` and not a Tor exit) and
 * app-proxied callers authenticated with `Authorization: Bearer bapp_...` (honoring
 * `Bouncer-Client-IP` strictly when the app token matches `client_id`).
 */
export async function handleTemporaryAccountPost(request: Request): Promise<Response> {
  try {
    let clientId: string;
    let clientIpOverride: string | null = null;
    let body: Record<string, unknown>;

    if (request.headers.has("authorization")) {
      const appToken = readBearerToken(request);
      if (!appToken) {
        await enforceIpRateLimit(request, RATE_LIMITS.tempCreateIp);
        return invalidAppTokenResponse(
          "Authorization header must be a Bearer app token (bapp_...)",
        );
      }
      let appClaims: Awaited<ReturnType<typeof authenticateAppToken>>;
      try {
        appClaims = await authenticateAppToken(appToken);
      } catch (err) {
        if (isAppTokenRejection(err)) {
          await enforceIpRateLimit(request, RATE_LIMITS.tempCreateIp);
          return invalidAppTokenResponse(err.message);
        }
        throw err;
      }
      body = await parseTemporaryCreateBody(request);
      const requestedClientId =
        typeof body.client_id === "string" ? body.client_id.trim() : "";
      if (requestedClientId && requestedClientId !== appClaims.client_id) {
        throw new OAuthError(
          "unauthorized_client",
          "App token does not match the requested client_id",
          403,
        );
      }
      clientId = requestedClientId || appClaims.client_id;
      await enforceOriginRateLimit(request, RATE_LIMITS.tempCreateOrigin, clientId);
      if (isPrivateClientId(clientId)) {
        // Private apps can be registered at will, so Bouncer-Client-IP is never trusted to bypass
        // the real connecting IP's per-IP temporary account creation budget.
        await enforceIpRateLimit(request, RATE_LIMITS.tempCreateIp);
      } else {
        // Verified public app: honor strictly parsed Bouncer-Client-IP for the per-agent-IP budget
        // while also bounding both the app (30/60s) and the real connecting IP (60/60s via
        // tempCreateProxyIp, capping multi-subdomain amplification to 2x one app's origin budget).
        clientIpOverride = parseStrictClientIp(request.headers.get(CLIENT_IP_HEADER));
        await enforceIpRateLimit(request, RATE_LIMITS.tempCreateProxyIp);
        await enforceRateLimit({
          request,
          binding: RATE_LIMITS.tempCreateIp,
          key: clientIpOverride ?? getClientIp(request),
        });
      }
    } else {
      await enforceIpRateLimit(request, RATE_LIMITS.tempCreateIp);
      body = await parseTemporaryCreateBody(request);
      clientId = typeof body.client_id === "string" ? body.client_id.trim() : "";
      if (!clientId) {
        throw new OAuthError("invalid_request", "Missing client_id");
      }
      await enforceOriginRateLimit(request, RATE_LIMITS.tempCreateOrigin, clientId);
    }

    const result = await provisionTemporaryAccount({
      request,
      clientId,
      challenge: optionalBodyString(body, "challenge"),
      solution: optionalBodyString(body, "solution"),
      scope: optionalBodyString(body, "scope"),
      resource: optionalBodyString(body, "resource"),
      workspaceName: body.workspace_name,
      agentName: body.agent_name,
      returnUri: optionalBodyString(body, "return_uri"),
      tokenFormat: optionalBodyString(body, "token_format"),
      clientIpOverride,
    });
    return jsonResponse(result, { headers: CORS_HEADERS });
  } catch (err) {
    if (err instanceof RateLimitError) {
      return rateLimitJsonResponse(err, CORS_HEADERS);
    }
    if (err instanceof OAuthError) {
      return jsonResponse(err.body(), { status: err.status, headers: CORS_HEADERS });
    }
    if (err instanceof OAuthClientError) {
      return jsonResponse(
        { error: err.errorCode, error_description: err.errorDescription },
        { status: err.status, headers: CORS_HEADERS },
      );
    }
    return jsonResponse(
      {
        error: "server_error",
        error_description: err instanceof Error ? err.message : "Unexpected error",
      },
      { status: 500, headers: CORS_HEADERS },
    );
  }
}
