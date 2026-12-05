import type { AccessTokenClaims, AccessTokenFormat } from "@/do";
import type { VerifiedProtectedResourceMetadata } from "./oauth-clients-core";

/** Prefix of opaque access tokens, so secret scanners and humans can recognize them. */
export const OPAQUE_ACCESS_TOKEN_PREFIX = "bat_";
export const OPAQUE_ACCESS_TOKEN_BYTES = 32;

export const ACCESS_TOKEN_KV_PREFIX = "at:v1:";

/**
 * Edge cache TTL of introspection KV reads (Cloudflare KV's minimum). A location that has
 * already read a token keeps serving that read for this long, so a revocation reaches it after
 * this TTL plus KV's global propagation (Cloudflare documents up to about 60 seconds). That makes
 * revocation eventually consistent within roughly a minute, not a hard deadline.
 */
export const INTROSPECTION_CACHE_TTL_SEC = 30;

/** Cloudflare KV rejects `expirationTtl` below 60 seconds. */
const KV_MIN_EXPIRATION_TTL_SEC = 60;

/** What KV holds for a token hash: its claims, or a tombstone once it is revoked. */
export type AccessTokenCacheEntry =
  | { active: true; claims: AccessTokenClaims }
  | { active: false };

/** RFC 7662 introspection response. Inactive tokens reveal nothing else. */
export type IntrospectionResponse =
  | ({ active: true; token_type: "Bearer" } & AccessTokenClaims)
  | { active: false };

/** The resource server picks the format of tokens minted for it; opaque unless it opts out. */
export function accessTokenFormatFor(
  metadata: VerifiedProtectedResourceMetadata | null,
): AccessTokenFormat {
  return metadata?.bouncer?.accessTokenFormat ?? "opaque";
}

export function accessTokenKvKey(tokenHash: string): string {
  return `${ACCESS_TOKEN_KV_PREFIX}${tokenHash}`;
}

/** KV expiration for an entry that only matters until the token's own `exp`. */
export function accessTokenKvExpirationTtl(expSec: number, nowSec: number): number {
  return Math.max(KV_MIN_EXPIRATION_TTL_SEC, expSec - nowSec);
}

export function parseAccessTokenCacheEntry(raw: unknown): AccessTokenCacheEntry | null {
  if (!raw || typeof raw !== "object") return null;
  const entry = raw as { active?: unknown; claims?: unknown };
  if (entry.active === false) return { active: false };
  if (entry.active === true && entry.claims && typeof entry.claims === "object") {
    return { active: true, claims: entry.claims as AccessTokenClaims };
  }
  return null;
}

/**
 * Whether a token minted for `aud` may be accepted by the resource server identifying itself as
 * `resource`: exact string equality, the same comparison a JWT `aud` check makes.
 */
export function audienceMatches(aud: string, resource: string): boolean {
  const expected = resource.trim();
  return expected !== "" && aud === expected;
}

export function buildIntrospectionResponse(
  claims: AccessTokenClaims | null,
  resource: string,
  nowSec: number,
): IntrospectionResponse {
  if (!claims || claims.exp <= nowSec || !audienceMatches(claims.aud, resource)) {
    return { active: false };
  }
  return { active: true, token_type: "Bearer", ...claims };
}
