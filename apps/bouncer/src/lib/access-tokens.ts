import type { AccessTokenClaims, AccessTokenFormat, AccessTokenRecord } from "@/do";
import {
  type AccessTokenCacheEntry,
  INTROSPECTION_CACHE_TTL_SEC,
  type IntrospectionResponse,
  OPAQUE_ACCESS_TOKEN_BYTES,
  OPAQUE_ACCESS_TOKEN_PREFIX,
  accessTokenFormatFor,
  accessTokenKvExpirationTtl,
  accessTokenKvKey,
  buildIntrospectionResponse,
  parseAccessTokenCacheEntry,
} from "./access-token-core";
import { type PrivateJwk, randomToken, sha256Base64Url, signJwt } from "./crypto";
import { getEnv, getRegistryStub } from "./db";
import { fetchProtectedResourceMetadata } from "./oauth-clients";
import { RATE_LIMITS, enforceIpRateLimit } from "./rate-limit";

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

/**
 * Format of access tokens minted for `resource`, as declared in its protected resource metadata.
 * Callers have already consumed a one-time grant, so an unreachable or broken metadata document
 * (or cache) means "no preference" rather than a failed exchange.
 */
export async function resolveAccessTokenFormat(
  resource: string,
  issuer: string,
): Promise<AccessTokenFormat> {
  try {
    return accessTokenFormatFor(
      await fetchProtectedResourceMetadata(resource, { expectedIssuer: issuer }),
    );
  } catch (err) {
    console.error("protected resource metadata lookup failed; minting the default format", err);
    return accessTokenFormatFor(null);
  }
}

export type AccessTokenGrant = Omit<
  AccessTokenRecord,
  "tokenHash" | "claims" | "expiresAt" | "revokedAt" | "createdAt"
>;

/**
 * Mints an access token carrying `claims`: an ML-DSA-65 `at+jwt` or an opaque `bat_` string.
 * Both are recorded in RegistryDO, so either can be introspected and revoked.
 *
 * The KV entry is written before the token is returned, so no revocation (which writes the
 * tombstone after it) can be overtaken by it.
 */
export async function issueAccessToken(params: {
  claims: AccessTokenClaims;
  format: AccessTokenFormat;
  grant: AccessTokenGrant;
  signingJwk: PrivateJwk;
}): Promise<string> {
  const { claims } = params;
  const rawToken =
    params.format === "jwt"
      ? await signJwt({ ...claims }, params.signingJwk, "at+jwt")
      : `${OPAQUE_ACCESS_TOKEN_PREFIX}${randomToken(OPAQUE_ACCESS_TOKEN_BYTES)}`;
  const tokenHash = await sha256Base64Url(rawToken);

  await getRegistryStub().createAccessToken({
    ...params.grant,
    tokenHash,
    claims,
    expiresAt: claims.exp * 1000,
    revokedAt: null,
    createdAt: Date.now(),
  });

  const kv = getKv();
  if (kv) {
    try {
      await putCacheEntry(kv, tokenHash, { active: true, claims }, claims.exp);
    } catch (err) {
      // Introspection falls back to RegistryDO on a KV miss, so a failed write only costs speed.
      console.error("access token KV cache write failed", err);
    }
  }
  return rawToken;
}

/**
 * RFC 7662 introspection for the resource server identifying itself as `resource`.
 * Reads KV first; only a miss reaches RegistryDO, and misses are rate limited per IP so random
 * tokens cannot be used to load the registry.
 */
export async function introspectAccessToken(params: {
  request: Request;
  token: string;
  resource: string;
}): Promise<IntrospectionResponse> {
  const tokenHash = await sha256Base64Url(params.token);
  const kv = getKv();
  const cached = kv
    ? parseAccessTokenCacheEntry(
        await kv.get(accessTokenKvKey(tokenHash), {
          type: "json",
          cacheTtl: INTROSPECTION_CACHE_TTL_SEC,
        }),
      )
    : null;

  let claims: AccessTokenClaims | null;
  if (cached) {
    claims = cached.active ? cached.claims : null;
  } else {
    await enforceIpRateLimit(params.request, "oauth-introspect-miss", RATE_LIMITS.oauthIntrospectMissIp);
    claims = (await getRegistryStub().getValidAccessToken(tokenHash))?.claims ?? null;
  }
  return buildIntrospectionResponse(claims, params.resource, nowSec());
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
