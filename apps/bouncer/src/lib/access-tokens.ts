import type { AccessTokenClaims, AccessTokenRecord } from "@/do";
import {
  type AccessTokenBinding,
  type AccessTokenCacheEntry,
  INTROSPECTION_CACHE_TTL_SEC,
  type IntrospectionResponse,
  type IssuedAccessTokenFormat,
  OPAQUE_ACCESS_TOKEN_BYTES,
  OPAQUE_ACCESS_TOKEN_PREFIX,
  accessTokenKvExpirationTtl,
  accessTokenKvKey,
  buildIntrospectionResponse,
  currentProtocolClaims,
  hashAccessToken,
  isShortAccessToken,
  parseAccessTokenCacheEntry,
} from "./access-token-core";
import { AppManifestError } from "./app-manifest";
import type { AppPolicy } from "./app-policy";
import { isAppTokenShaped } from "./app-token-core";
import { type AppRef, getAppPolicy, isCanonicalApp } from "./apps";
import {
  type PrivateJwk,
  SHORT_TOKEN_LENGTH,
  randomCrockfordBase32,
  randomToken,
  signJwt,
} from "./crypto";
import { getAppStub, getEnv, getRegistryStub } from "./db";
import { grantManifestRequirement } from "./grant-rules";
import { ImpersonationRefused, requireLiveImpersonation } from "./impersonation";
import { resolvePermissionsForRoles } from "./policy";
import { RATE_LIMITS, enforceIpRateLimit, enforceOriginRateLimit } from "./rate-limit";
import { MAX_TEMP_ACCOUNT_TTL_SEC } from "./temporary-account-core";
import { resolveLiveTemporaryAccount } from "./temporary-accounts";

const SHORT_TOKEN_INSERT_ATTEMPTS = 5;

export type { IntrospectionResponse };

function getKv(): KVNamespace | null {
  return getEnv().CONFIG_KV ?? null;
}

function nowSec(): number {
  return Math.floor(Date.now() / 1000);
}

async function putCacheEntry(
  kv: KVNamespace,
  tokenHash: string,
  entry: AccessTokenCacheEntry,
  expSec: number,
): Promise<void> {
  await kv.put(accessTokenKvKey(tokenHash), JSON.stringify(entry), {
    expirationTtl: accessTokenKvExpirationTtl(expSec, nowSec()),
  });
}

/** The record fields of a grant, besides those `issueAccessToken` fills in. */
export type AccessTokenGrant = Omit<
  AccessTokenRecord,
  "tokenHash" | "appId" | "claims" | "expiresAt" | "revokedAt" | "createdAt"
>;

/**
 * Mints an access token carrying `claims`: an ML-DSA-65 `at+jwt`, an opaque `bat_` string, or
 * (strictly for bounded-TTL temporary accounts) a 12-character Crockford Base32 opaque token.
 * All are recorded in RegistryDO, so any can be introspected and revoked.
 *
 * The KV entry is written before the token is returned, so no revocation (which writes the
 * tombstone after it) can be overtaken by it.
 */
export async function issueAccessToken(params: {
  claims: AccessTokenClaims;
  format: IssuedAccessTokenFormat;
  /** The app the grant is bound to. */
  app: AppRef;
  grant: AccessTokenGrant;
  signingJwk: PrivateJwk;
}): Promise<string> {
  const { claims, app, grant } = params;
  const registry = getRegistryStub();
  let rawToken: string;
  let tokenHash: string;

  if (params.format === "short") {
    if (!grant.temporaryAccountId) {
      throw new Error("Short access tokens may only be issued for temporary accounts");
    }
    if (claims.exp - claims.iat > MAX_TEMP_ACCOUNT_TTL_SEC) {
      throw new Error(`Short access token TTL exceeds ${MAX_TEMP_ACCOUNT_TTL_SEC}s`);
    }
    let allocated: { raw: string; hash: string } | null = null;
    for (let attempt = 0; attempt < SHORT_TOKEN_INSERT_ATTEMPTS; attempt++) {
      const candidate = randomCrockfordBase32(SHORT_TOKEN_LENGTH);
      const candidateHash = await hashAccessToken(candidate);
      const inserted = await registry.tryCreateAccessToken({
        ...grant,
        appId: app.id,
        tokenHash: candidateHash,
        claims,
        expiresAt: claims.exp * 1000,
        revokedAt: null,
        createdAt: Date.now(),
      });
      if (inserted) {
        allocated = { raw: candidate, hash: candidateHash };
        break;
      }
    }
    if (!allocated) {
      throw new Error("Could not allocate a unique short access token");
    }
    rawToken = allocated.raw;
    tokenHash = allocated.hash;
  } else {
    rawToken =
      params.format === "jwt"
        ? await signJwt({ ...claims }, params.signingJwk, "at+jwt")
        : `${OPAQUE_ACCESS_TOKEN_PREFIX}${randomToken(OPAQUE_ACCESS_TOKEN_BYTES)}`;
    tokenHash = await hashAccessToken(rawToken);

    await registry.createAccessToken({
      ...grant,
      appId: app.id,
      tokenHash,
      claims,
      expiresAt: claims.exp * 1000,
      revokedAt: null,
      createdAt: Date.now(),
    });
  }

  const kv = getKv();
  if (kv) {
    const binding: AccessTokenBinding = {
      appId: app.id,
      appClientId: app.clientId,
      appOrigin: app.origin,
      resource: grant.resource ?? null,
      impersonationId: grant.impersonationId ?? null,
      temporaryAccountId: grant.temporaryAccountId ?? null,
      delegated: grant.grantType === "token_exchange",
    };
    try {
      await putCacheEntry(kv, tokenHash, { active: true, claims, binding }, claims.exp);
    } catch (err) {
      // Introspection falls back to RegistryDO on a KV miss, so a failed write only costs speed.
      console.error("access token KV cache write failed", err);
    }
  }
  return rawToken;
}

/** A token's claims and binding from RegistryDO (a KV miss), or null when it is not live. */
async function loadFromRegistry(
  tokenHash: string,
): Promise<{ claims: AccessTokenClaims; binding: AccessTokenBinding } | null> {
  const row = await getRegistryStub().getValidAccessToken(tokenHash);
  const claims = currentProtocolClaims(row?.claims);
  if (!row || !claims) return null;
  const app = await getAppStub(row.appId).getConfig();
  if (!app) return null;
  return {
    claims,
    binding: {
      appId: app.id,
      appClientId: app.clientId,
      appOrigin: app.origin,
      resource: row.resource ?? null,
      impersonationId: row.impersonationId ?? null,
      temporaryAccountId: row.temporaryAccountId ?? null,
      delegated: row.grantType === "token_exchange",
    },
  };
}

/**
 * Verifies that the app a grant is bound to still stands behind it, as at redemption and refresh:
 * still its `client_id`'s canonical app, with a document that still resolves (cached). A token of
 * an admin impersonation or temporary account also checks its live state and projects any live
 * transitions (e.g., temporary -> claimed, org rename, or role change) onto the introspection result.
 */
async function applyLiveBinding(
  response: Extract<IntrospectionResponse, { active: true }>,
  claims: AccessTokenClaims,
  binding: AccessTokenBinding,
): Promise<IntrospectionResponse> {
  const app = { id: binding.appId, clientId: binding.appClientId, origin: binding.appOrigin };
  if (!(await isCanonicalApp(app))) return { active: false };
  let policy: AppPolicy;
  try {
    policy = await getAppPolicy(
      app,
      grantManifestRequirement(claims.client_id, binding.appClientId, binding.resource),
    );
  } catch (err) {
    if (err instanceof AppManifestError) return { active: false };
    throw err;
  }
  if (binding.delegated && !policy.trustedClients.includes(claims.client_id)) {
    return { active: false };
  }
  if (!binding.impersonationId && !binding.temporaryAccountId) return response;
  const record = await getAppStub(app.id).getConfig();
  if (!record) return { active: false };
  if (binding.impersonationId) {
    try {
      await requireLiveImpersonation({ app: record, policy, impersonationId: binding.impersonationId });
    } catch (err) {
      if (err instanceof ImpersonationRefused) return { active: false };
      throw err;
    }
  }
  if (binding.temporaryAccountId) {
    const live = await resolveLiveTemporaryAccount({
      app: record,
      policy,
      temporaryAccountId: binding.temporaryAccountId,
    });
    if (!live.ok) return { active: false };
    const projected: Extract<IntrospectionResponse, { active: true }> = {
      ...response,
      app_role: "member",
    };
    if (live.orgClaims) {
      projected.org_id = live.orgClaims.orgId;
      projected.org_name = live.orgClaims.orgName;
      projected.role = live.orgClaims.role;
      projected.roles = [...live.orgClaims.roles];
      projected.permissions = [...live.orgClaims.permissions];
    } else {
      delete projected.org_id;
      delete projected.org_name;
      projected.role = "member";
      projected.roles = ["member"];
      projected.permissions = resolvePermissionsForRoles(["member"], policy.roles);
    }
    if (live.temporary && live.temporaryExpiresAtSec !== undefined) {
      projected.temporary = true;
      projected.temporary_expires_at = live.temporaryExpiresAtSec;
    } else {
      delete projected.temporary;
      delete projected.temporary_expires_at;
    }
    return projected;
  }
  return response;
}

/**
 * RFC 7662 introspection for the app `caller` (authenticated by its app token), asking about a
 * token for `resource`, one of its own audiences. Reads KV first; only a miss reaches RegistryDO,
 * and misses are rate limited per IP so random tokens cannot load the registry.
 */
export async function introspectAccessToken(params: {
  request: Request;
  token: string;
  resource: string;
  caller: { clientId: string; appId: string };
}): Promise<IntrospectionResponse> {
  // An app token authenticates apps; it is never an access token.
  if (isAppTokenShaped(params.token)) return { active: false };
  const short = isShortAccessToken(params.token);
  const tokenHash = await hashAccessToken(params.token);
  const kv = getKv();
  const cached = kv
    ? parseAccessTokenCacheEntry(
        await kv.get(accessTokenKvKey(tokenHash), {
          type: "json",
          cacheTtl: INTROSPECTION_CACHE_TTL_SEC,
        }),
      )
    : null;

  let chargedShortMiss = false;
  let found: { claims: AccessTokenClaims; binding: AccessTokenBinding } | null;
  if (cached) {
    found = cached.active ? cached : null;
  } else {
    if (short) {
      // Charged BEFORE RegistryDO so callers ignoring 429s cannot test guesses at higher rates;
      // budget (120/60s per app) is 4x RL_TEMP_CREATE_ORIGIN (30/60s) to absorb cross-region KV lag.
      await enforceOriginRateLimit(
        params.request,
        RATE_LIMITS.shortTokenMissApp,
        params.caller.clientId,
      );
      chargedShortMiss = true;
    }
    await enforceIpRateLimit(params.request, RATE_LIMITS.oauthIntrospectMissIp);
    found = await loadFromRegistry(tokenHash);
  }

  const response = buildIntrospectionResponse(found, params, nowSec());
  const finalResponse =
    response.active && found ? await applyLiveBinding(response, found.claims, found.binding) : response;
  // Also bound cross-app short-token probing (where KV hit an active token belonging to another app).
  if (!finalResponse.active && short && !chargedShortMiss && found && found.binding.appId !== params.caller.appId) {
    await enforceOriginRateLimit(
      params.request,
      RATE_LIMITS.shortTokenMissApp,
      params.caller.clientId,
    );
  }
  return finalResponse;
}

/** KV allows one write per second to a key, and a token's mint may have just written it. */
const TOMBSTONE_WRITE_ATTEMPTS = 3;
const TOMBSTONE_RETRY_DELAY_MS = 1_100;

/**
 * Revokes an access token in RegistryDO and replaces its KV entry with a tombstone. Returns
 * false when the hash is not an access token.
 *
 * Revoking again is safe and cheap: a tombstone already in KV is left alone, and one that is
 * missing (an earlier attempt failed) is written, so a retry always closes the cache.
 */
export async function revokeAccessToken(tokenHash: string): Promise<boolean> {
  const revoked = await getRegistryStub().revokeAccessToken(tokenHash);
  if (!revoked) return false;
  const kv = getKv();
  if (!kv) return true;

  const expSec = Math.ceil(revoked.expiresAt / 1000);
  for (let attempt = 1; ; attempt++) {
    // Another revocation of the same token may already have published the tombstone.
    if (await hasTombstone(kv, tokenHash)) return true;
    try {
      await putCacheEntry(kv, tokenHash, { active: false }, expSec);
      return true;
    } catch (err) {
      if (attempt >= TOMBSTONE_WRITE_ATTEMPTS) {
        if (await hasTombstone(kv, tokenHash)) return true;
        throw err;
      }
      await new Promise((resolve) => setTimeout(resolve, TOMBSTONE_RETRY_DELAY_MS));
    }
  }
}

/** Whether KV already holds a tombstone. A failed read counts as "unknown", so the caller writes. */
async function hasTombstone(kv: KVNamespace, tokenHash: string): Promise<boolean> {
  try {
    const entry = parseAccessTokenCacheEntry(await kv.get(accessTokenKvKey(tokenHash), { type: "json" }));
    return entry?.active === false;
  } catch (err) {
    console.error("access token KV read failed during revocation", err);
    return false;
  }
}
