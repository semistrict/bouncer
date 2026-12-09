import type { AccessTokenClaims, AccessTokenFormat } from "@/do";
import type { AppPolicy } from "./app-policy";
import { isShortToken, normalizeShortToken, sha256Base64Url } from "./crypto";
import { isPrivateClientId } from "./private-app-core";

/** Prefix of opaque access tokens, so secret scanners and humans can recognize them. */
export const OPAQUE_ACCESS_TOKEN_PREFIX = "bat_";
export const OPAQUE_ACCESS_TOKEN_BYTES = 32;

/** Domain separator for 12-character Crockford Base32 short access tokens (disjoint from `bat_` and JWTs). */
export const SHORT_ACCESS_TOKEN_HASH_DOMAIN = "bouncer-short-token:v1:";

/** Internal wire format of an issued access token (`short` is strictly for temporary accounts). */
export type IssuedAccessTokenFormat = AccessTokenFormat | "short";

const BAT_OPAQUE_ACCESS_TOKEN_RE = /^bat_[A-Za-z0-9_-]+$/;

export const normalizeShortAccessToken = normalizeShortToken;
export const isShortAccessToken = isShortToken;

/** Matches both standard `bat_...` opaque access tokens and 12-char Crockford Base32 short tokens. */
export function isOpaqueAccessToken(token: string): boolean {
  if (typeof token !== "string") return false;
  const trimmed = token.trim();
  return BAT_OPAQUE_ACCESS_TOKEN_RE.test(trimmed) || isShortAccessToken(trimmed);
}

/**
 * Hashes an access token for `RegistryDO.access_tokens` and `CONFIG_KV` lookup.
 * Short 12-char Crockford Base32 tokens are canonicalized and hashed under a dedicated domain
 * separator so there is zero hash-space overlap with `bat_...` tokens or JWTs.
 */
export async function hashAccessToken(rawToken: string): Promise<string> {
  const canonicalShort = normalizeShortAccessToken(rawToken);
  if (canonicalShort !== null) {
    return sha256Base64Url(`${SHORT_ACCESS_TOKEN_HASH_DOMAIN}${canonicalShort}`);
  }
  return sha256Base64Url(rawToken);
}

/**
 * KV key prefix of access token cache entries. `v2` entries carry the grant's app binding and
 * claims of the well-known app protocol (`app_role`, no `config_id`); `v1` entries, written
 * under the old protocol, are never read.
 */
export const ACCESS_TOKEN_KV_PREFIX = "at:v2:";

/**
 * Edge cache TTL of introspection KV reads (Cloudflare KV's minimum). A location that has
 * already read a token keeps serving that read for this long, so a revocation reaches it after
 * this TTL plus KV's global propagation (Cloudflare documents up to about 60 seconds). That makes
 * revocation eventually consistent within roughly a minute, not a hard deadline.
 */
export const INTROSPECTION_CACHE_TTL_SEC = 30;

/** Cloudflare KV rejects `expirationTtl` below 60 seconds. */
const KV_MIN_EXPIRATION_TTL_SEC = 60;

/**
 * The app a token's grant is bound to. Introspection re-checks it on every call: the app must be
 * the caller, still its `client_id`'s canonical app, with a document that still resolves.
 */
export interface AccessTokenBinding {
  appId: string;
  /** The app's `client_id`. Entries written before private apps carry only `appOrigin`. */
  appClientId: string;
  appOrigin: string;
  /** The grant's RFC 8707 resource, or null. */
  resource: string | null;
  /** The admin impersonation the grant belongs to (checked live on every introspection), or null. */
  impersonationId: string | null;
  /** The temporary account the grant belongs to (checked live on every introspection), or null. */
  temporaryAccountId: string | null;
  /** True when minted via cross-app token exchange (introspection re-checks `trusted_clients`). */
  delegated?: boolean;
}

/** What KV holds for a token hash: its claims and binding, or a tombstone once it is revoked. */
export type AccessTokenCacheEntry =
  | { active: true; claims: AccessTokenClaims; binding: AccessTokenBinding }
  | { active: false };

/** RFC 7662 introspection response. Inactive tokens reveal nothing else. */
export type IntrospectionResponse =
  | ({ active: true; token_type: "Bearer" } & AccessTokenClaims)
  | { active: false };

/**
 * Format of an access token minted for `resource` (or an agent's audience) under the policy of
 * the app that owns it. Tokens for Bouncer's own APIs (no resource) are always opaque.
 */
export function accessTokenFormatFor(
  policy: Pick<AppPolicy, "accessTokenFormat">,
  resource: string | null,
): AccessTokenFormat {
  return resource ? policy.accessTokenFormat : "opaque";
}

export function accessTokenKvKey(tokenHash: string): string {
  return `${ACCESS_TOKEN_KV_PREFIX}${tokenHash}`;
}

/** KV expiration for an entry that only matters until the token's own `exp`. */
export function accessTokenKvExpirationTtl(expSec: number, nowSec: number): number {
  return Math.max(KV_MIN_EXPIRATION_TTL_SEC, expSec - nowSec);
}

/**
 * Stored claims of a token minted under the well-known app protocol, or null. Tokens minted
 * before it carry no `app_role` (and requester-chosen `config_id` roles), so they never
 * introspect as active.
 */
export function currentProtocolClaims(raw: unknown): AccessTokenClaims | null {
  if (!raw || typeof raw !== "object") return null;
  const claims = raw as Partial<AccessTokenClaims>;
  return claims.app_role === "admin" || claims.app_role === "member"
    ? (claims as AccessTokenClaims)
    : null;
}

function parseBinding(raw: unknown): AccessTokenBinding | null {
  if (!raw || typeof raw !== "object") return null;
  const b = raw as Partial<AccessTokenBinding>;
  if (typeof b.appId !== "string" || typeof b.appOrigin !== "string") return null;
  if (b.resource !== null && typeof b.resource !== "string") return null;
  if (b.appClientId !== undefined && typeof b.appClientId !== "string") return null;
  if (b.impersonationId !== undefined && b.impersonationId !== null && typeof b.impersonationId !== "string") return null;
  if (b.temporaryAccountId !== undefined && b.temporaryAccountId !== null && typeof b.temporaryAccountId !== "string") return null;
  if (b.delegated !== undefined && typeof b.delegated !== "boolean") return null;
  // Every entry written before private apps belongs to a public app, whose client_id is its origin;
  // every entry written before impersonation / temporary accounts / delegation belongs to none.
  return {
    appId: b.appId,
    appClientId: b.appClientId ?? b.appOrigin,
    appOrigin: b.appOrigin,
    resource: b.resource,
    impersonationId: b.impersonationId ?? null,
    temporaryAccountId: b.temporaryAccountId ?? null,
    delegated: b.delegated ?? false,
  };
}

export function parseAccessTokenCacheEntry(raw: unknown): AccessTokenCacheEntry | null {
  if (!raw || typeof raw !== "object") return null;
  const entry = raw as { active?: unknown; claims?: unknown; binding?: unknown };
  if (entry.active === false) return { active: false };
  if (entry.active !== true) return null;
  const claims = currentProtocolClaims(entry.claims);
  const binding = parseBinding(entry.binding);
  return claims && binding ? { active: true, claims, binding } : null;
}

/**
 * Whether a token minted for `aud` may be accepted by the resource server identifying itself as
 * `resource`: exact string equality, the same comparison a JWT `aud` check makes.
 */
export function audienceMatches(aud: string, resource: string): boolean {
  const expected = resource.trim();
  return expected !== "" && aud === expected;
}

/** Whether `resource` is on `origin`. */
export function isResourceOnOrigin(resource: string, origin: string): boolean {
  try {
    return new URL(resource.trim()).origin === origin;
  } catch {
    return false;
  }
}

/**
 * Whether the app `callerClientId` may introspect tokens for `resource`: a public app for URLs on
 * its verified origin (its client_id included); a private app, which owns no URL, only for its own
 * client_id.
 */
export function isCallerAudience(resource: string, callerClientId: string): boolean {
  if (isPrivateClientId(callerClientId)) return resource.trim() === callerClientId;
  return isResourceOnOrigin(resource, callerClientId);
}

/**
 * The introspection answer from a token's claims and binding: active only while unexpired, for
 * exactly the audience the caller names, only when that audience is the caller's own
 * ({@link isCallerAudience}), and only when the token's grant is bound to the caller's own app.
 * Whether that app still stands behind the grant is checked separately (it needs the app
 * directory and manifest).
 */
export function buildIntrospectionResponse(
  found: { claims: AccessTokenClaims; binding: Pick<AccessTokenBinding, "appId"> } | null,
  params: { resource: string; caller: { clientId: string; appId: string } },
  nowSec: number,
): IntrospectionResponse {
  if (
    !found ||
    found.claims.exp <= nowSec ||
    found.binding.appId !== params.caller.appId ||
    !isCallerAudience(params.resource, params.caller.clientId) ||
    !audienceMatches(found.claims.aud, params.resource)
  ) {
    return { active: false };
  }
  return { active: true, token_type: "Bearer", ...found.claims };
}
