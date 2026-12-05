import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { deepFreeze, setBounded } from "./cache.js";
import { base64UrlDecode, decodeBase64UrlJson } from "./pkce.js";
import {
  type BouncerAccessTokenClaims,
  BouncerError,
  type BouncerIdTokenClaims,
  DEFAULT_BOUNCER_ISSUER,
  type JwksCacheEntry,
  type JwksDocument,
  type PublicJwk,
  type TokenBindingOptions,
  type VerifyAccessTokenOptions,
} from "./types.js";

const encoder = new TextEncoder();
const ML_DSA_65_ALG = "ML-DSA-65";
const ML_DSA_65_PUBLIC_KEY_LEN = 1952;
const ML_DSA_65_SIGNATURE_LEN = 3309;

function isMlDsa65Key(jwk: PublicJwk): jwk is PublicJwk & { pub: string } {
  return jwk.kty === "AKP" && jwk.alg === ML_DSA_65_ALG && typeof jwk.pub === "string" && jwk.pub !== "";
}

/**
 * Picks the ML-DSA-65 verification key. A `kid` that matches no usable key is `unknown_kid`
 * (so callers refetch the JWKS); without a `kid`, exactly one usable key must exist.
 */
function selectMlDsa65Key(jwks: JwksDocument, kid: string | undefined): PublicJwk & { pub: string } {
  const usable = (Array.isArray(jwks.keys) ? jwks.keys : []).filter(isMlDsa65Key);
  if (kid) {
    const match = usable.find((k) => k.kid === kid);
    if (!match) {
      throw new BouncerError("unknown_kid", `ML-DSA-65 signing key "${kid}" not found in JWKS`);
    }
    return match;
  }
  if (usable.length !== 1) {
    throw new BouncerError(
      "invalid_token",
      `JWT has no kid and the JWKS has ${usable.length} ML-DSA-65 keys (expected exactly 1)`,
    );
  }
  return usable[0];
}

function verifyMlDsa65Jws(
  headerB64: string,
  payloadB64: string,
  sigB64: string,
  header: { alg?: string; kid?: string },
  jwks: JwksDocument,
  errorLabel: string,
): void {
  if (header.alg !== ML_DSA_65_ALG) {
    throw new BouncerError("invalid_token", `Unsupported JWT algorithm: ${header.alg ?? "none"}`);
  }

  const jwk = selectMlDsa65Key(jwks, header.kid);

  let pubBytes: Uint8Array;
  let sigBytes: Uint8Array;
  try {
    pubBytes = base64UrlDecode(jwk.pub);
    sigBytes = base64UrlDecode(sigB64);
  } catch {
    throw new BouncerError("invalid_signature", `${errorLabel} has invalid key or signature encoding`);
  }

  if (
    pubBytes.length !== ML_DSA_65_PUBLIC_KEY_LEN ||
    sigBytes.length !== ML_DSA_65_SIGNATURE_LEN
  ) {
    throw new BouncerError("invalid_signature", `${errorLabel} has invalid ML-DSA-65 key or signature length`);
  }

  const verified = ml_dsa65.verify(
    sigBytes,
    encoder.encode(`${headerB64}.${payloadB64}`),
    pubBytes,
  );
  if (!verified) {
    throw new BouncerError("invalid_signature", `${errorLabel} signature verification failed`);
  }
}

/** Strips trailing slashes so `https://idp.example/` and `https://idp.example` compare equal. */
export function normalizeIssuer(issuer: string): string {
  return issuer.replace(/\/+$/, "");
}

function assertIssuer(actual: unknown, expected: string, label: string): void {
  const normalizedExpected = normalizeIssuer(expected);
  if (typeof actual !== "string" || normalizeIssuer(actual) !== normalizedExpected) {
    throw new BouncerError(
      "invalid_issuer",
      `${label} issuer mismatch: expected "${normalizedExpected}", got "${String(actual ?? "")}"`,
    );
  }
}

/** Throws unless one of the token's `aud` values is in `expected`. */
function assertAudience(aud: unknown, expected: string[], label: string): void {
  const tokenAudiences = Array.isArray(aud) ? aud : typeof aud === "string" ? [aud] : [];
  if (!expected.some((e) => tokenAudiences.includes(e))) {
    throw new BouncerError(
      "invalid_audience",
      `${label} audience mismatch: expected one of [${expected.join(", ")}]`,
    );
  }
}

export function toAudienceList(raw: string | string[] | undefined): string[] {
  if (!raw) return [];
  return (Array.isArray(raw) ? raw : [raw]).map((s) => s.trim()).filter(Boolean);
}

/** RFC 9068 access tokens are typed `at+jwt` (or the full media type `application/at+jwt`). */
function isAccessTokenTyp(typ: unknown): boolean {
  const normalized = typeof typ === "string" ? typ.toLowerCase() : "";
  return normalized === "at+jwt" || normalized === "application/at+jwt";
}

/** Throws unless the token's `config_id`, `policy_hash`, and `admin_hash` match `options`. */
function assertTokenBinding(
  payload: { config_id?: unknown; policy_hash?: unknown; admin_hash?: unknown },
  options: TokenBindingOptions,
  label: string,
): void {
  if (options.expectedConfigId !== undefined && payload.config_id !== options.expectedConfigId) {
    throw new BouncerError(
      "config_mismatch",
      `${label} config_id mismatch: expected "${options.expectedConfigId}", got "${String(payload.config_id ?? "")}"`,
    );
  }
  if (
    options.expectedPolicyHash !== undefined &&
    payload.policy_hash !== options.expectedPolicyHash
  ) {
    throw new BouncerError(
      "policy_mismatch",
      `${label} policy_hash mismatch: expected "${options.expectedPolicyHash}", got "${String(payload.policy_hash ?? "")}"`,
    );
  }
  if (
    options.expectedAdminHashes !== undefined &&
    typeof payload.admin_hash === "string" &&
    payload.admin_hash.length > 0 &&
    !options.expectedAdminHashes.includes(payload.admin_hash)
  ) {
    throw new BouncerError(
      "policy_mismatch",
      `${label} admin_hash is not in this client's configured admins list`,
    );
  }
}

export interface VerifyIdTokenOptions extends TokenBindingOptions {
  issuer: string;
  /** Expected audience (your `client_id`), or a list of accepted audiences. */
  audience: string | string[];
  maxAge?: number;
  clockSkewSec?: number;
  nowSec?: number;
}

export async function verifyIdTokenWithJwks(
  idToken: string,
  jwks: JwksDocument,
  options: VerifyIdTokenOptions,
): Promise<BouncerIdTokenClaims> {
  const parts = idToken.split(".");
  if (parts.length !== 3) {
    throw new BouncerError("invalid_token", "Malformed JWT: expected 3 segments");
  }

  const [headerB64, payloadB64, sigB64] = parts;
  let header: { alg?: string; typ?: string; kid?: string };
  let payload: BouncerIdTokenClaims;
  try {
    header = decodeBase64UrlJson<{ alg?: string; typ?: string; kid?: string }>(headerB64);
    payload = decodeBase64UrlJson<BouncerIdTokenClaims>(payloadB64);
  } catch {
    throw new BouncerError("invalid_token", "Malformed JWT encoding");
  }

  // Bouncer signs access tokens with the same keys; never accept one as an ID token.
  if (isAccessTokenTyp(header.typ)) {
    throw new BouncerError("invalid_token", `An access token (typ "${header.typ}") is not an ID token`);
  }

  verifyMlDsa65Jws(headerB64, payloadB64, sigB64, header, jwks, "ID token");

  assertIssuer(payload.iss, options.issuer, "ID token");

  const expectedAudiences = toAudienceList(options.audience);
  if (expectedAudiences.length === 0) {
    throw new BouncerError("invalid_config", "verifyIdToken requires an expected audience");
  }
  assertAudience(payload.aud, expectedAudiences, "ID token");

  if (typeof payload.sub !== "string" || !payload.sub) {
    throw new BouncerError("invalid_token", "ID token is missing sub claim");
  }

  assertTokenBinding(payload, options, "ID token");

  const nowSec = options.nowSec ?? Math.floor(Date.now() / 1000);
  const skew = options.clockSkewSec ?? 60;

  if (typeof payload.exp !== "number" || payload.exp + skew < nowSec) {
    throw new BouncerError("token_expired", "ID token has expired");
  }
  if (typeof payload.iat === "number" && payload.iat - skew > nowSec) {
    throw new BouncerError("invalid_token", "ID token issued in the future");
  }
  if (
    options.maxAge !== undefined &&
    (typeof payload.auth_time !== "number" || nowSec - payload.auth_time > options.maxAge + skew)
  ) {
    throw new BouncerError("auth_too_old", "Authentication is older than maxAge");
  }

  return payload;
}

export interface VerifyAccessTokenWithJwksOptions extends VerifyAccessTokenOptions {
  issuer: string;
  /**
   * Resolves the verifying app's own config_id, used for tokens an origin client obtained for
   * its own origin (see `isSameOriginClientToken`). Without it (or `expectedConfigId`), such
   * tokens are refused. `BouncerClient.verifyAccessToken` supplies its own.
   */
  ownConfigId?: () => Promise<string>;
}

/**
 * Verifies a Post-Quantum ML-DSA-65 JWT access token (`typ: "at+jwt"`) issued by Bouncer against a JWKS document.
 * Enforces `alg === "ML-DSA-65"`, `typ === "at+jwt"`, cryptographic signature, `iss`, `aud` / `resource`,
 * `exp`, `iat`, `sub`, `client_id`, any `requiredScopes`, and any `expectedConfigId` /
 * `expectedPolicyHash` / `expectedAdminHashes` binding.
 */
export async function verifyAccessTokenWithJwks(
  accessToken: string,
  jwks: JwksDocument,
  options: VerifyAccessTokenWithJwksOptions,
): Promise<BouncerAccessTokenClaims> {
  const parts = accessToken.split(".");
  if (parts.length !== 3) {
    throw new BouncerError("invalid_token", "Malformed JWT access token: expected 3 segments");
  }

  const [headerB64, payloadB64, sigB64] = parts;
  let header: { alg?: string; typ?: string; kid?: string };
  let payload: BouncerAccessTokenClaims;
  try {
    header = decodeBase64UrlJson<{ alg?: string; typ?: string; kid?: string }>(headerB64);
    payload = decodeBase64UrlJson<BouncerAccessTokenClaims>(payloadB64);
  } catch {
    throw new BouncerError("invalid_token", "Malformed JWT access token encoding");
  }

  if (!isAccessTokenTyp(header.typ)) {
    throw new BouncerError(
      "invalid_token",
      `Invalid access token typ "${header.typ ?? ""}" (expected "at+jwt")`,
    );
  }

  verifyMlDsa65Jws(headerB64, payloadB64, sigB64, header, jwks, "Access token");
  const claims = assertAccessTokenClaims(payload, options);
  await assertSameOriginBinding(claims, options);
  return claims;
}

/**
 * Tokens an origin client obtained for its own origin carry roles from a requester-chosen
 * config_id: accept them only under the app's own config (`ownConfigId`, always checked when
 * given), or else an explicit `expectedConfigId` (already checked by `assertAccessTokenClaims`).
 * Without either, fail closed with `invalid_config`; another config fails with `config_mismatch`.
 */
export async function assertSameOriginBinding(
  claims: BouncerAccessTokenClaims,
  options: Pick<VerifyAccessTokenWithJwksOptions, "expectedConfigId" | "ownConfigId">,
): Promise<void> {
  if (!isSameOriginClientToken(claims)) return;
  if (options.ownConfigId) {
    assertTokenBinding(claims, { expectedConfigId: await options.ownConfigId() }, "Access token");
  } else if (options.expectedConfigId === undefined) {
    throw new BouncerError(
      "invalid_config",
      "This token was issued to the origin it is for, so its roles come from a config_id the requester chose: pass expectedConfigId (your config_id) or use BouncerClient.verifyAccessToken",
    );
  }
}

/**
 * The checks every Bouncer access token's claims must pass, whether they came from a verified
 * JWT payload or an introspection response: `iss`, `aud` / `resource`, `sub`, `client_id`,
 * `exp`, `iat`, any `requiredScopes`, and any `expectedConfigId` / `expectedPolicyHash` /
 * `expectedAdminHashes` binding.
 */
export function assertAccessTokenClaims(
  payload: BouncerAccessTokenClaims,
  options: VerifyAccessTokenWithJwksOptions,
): BouncerAccessTokenClaims {
  assertIssuer(payload.iss, options.issuer, "Access token");
  const expectedAudiences = toAudienceList(options.audience ?? options.resource);
  if (expectedAudiences.length === 0) {
    throw new BouncerError(
      "invalid_config",
      "verifyAccessToken requires an expected audience or resource URI",
    );
  }
  assertAudience(payload.aud, expectedAudiences, "Access token");

  if (typeof payload.sub !== "string" || !payload.sub) {
    throw new BouncerError("invalid_token", "Access token is missing sub claim");
  }
  if (typeof payload.client_id !== "string" || !payload.client_id) {
    throw new BouncerError("invalid_token", "Access token is missing client_id claim");
  }

  assertTokenBinding(payload, options, "Access token");

  const nowSec = options.nowSec ?? Math.floor(Date.now() / 1000);
  const skew = options.clockSkewSec ?? 60;

  if (typeof payload.exp !== "number" || payload.exp + skew < nowSec) {
    throw new BouncerError("token_expired", "Access token has expired");
  }
  if (typeof payload.iat === "number" && payload.iat - skew > nowSec) {
    throw new BouncerError("invalid_token", "Access token issued in the future");
  }

  assertRequiredScopes(payload.scope, options.requiredScopes);
  return payload;
}

function originOf(value: unknown): string | null {
  if (typeof value !== "string") return null;
  try {
    return new URL(value).origin;
  } catch {
    return null;
  }
}

/**
 * Whether an origin client (`client_id` is an exact origin) obtained this token for an audience
 * on that same origin. Its roles then come from whatever `config_id` (or `bouncer_policy`) the
 * authorization request named, so they are trustworthy only under the app's own config. Tokens
 * for another origin's resource carry the policy that resource publishes, and agent or
 * registered clients' tokens carry the app's own settings.
 */
export function isSameOriginClientToken(claims: BouncerAccessTokenClaims): boolean {
  const clientOrigin = originOf(claims.client_id);
  if (!clientOrigin || clientOrigin !== claims.client_id) return false;
  const audiences = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
  return audiences.some((aud) => originOf(aud) === clientOrigin);
}

/** Throws `insufficient_scope` (403) unless the space-separated `scope` grants every required scope. */
export function assertRequiredScopes(scope: unknown, requiredScopes: string[] | undefined): void {
  if (!requiredScopes || requiredScopes.length === 0) return;
  const granted = new Set(typeof scope === "string" ? scope.split(/\s+/).filter(Boolean) : []);
  const missing = requiredScopes.filter((s) => !granted.has(s));
  if (missing.length > 0) {
    throw new BouncerError(
      "insufficient_scope",
      `Access token is missing required scope(s): ${missing.join(", ")}`,
      403,
    );
  }
}

export interface FetchJwksOptions {
  /** Custom `fetch` (default: the global `fetch`, resolved at call time). */
  fetch?: typeof fetch;
  /** How long a cached JWKS stays fresh, in milliseconds (default 300000 = 5 minutes). */
  cacheTtlMs?: number;
  /** Skip the cache and refetch (e.g. after an unknown `kid`). */
  forceRefresh?: boolean;
  /** Cache to use instead of the module-wide one, keyed by JWKS URI. */
  cache?: Map<string, JwksCacheEntry>;
}

const DEFAULT_JWKS_CACHE_TTL_MS = 5 * 60 * 1000;
/** The module-wide JWKS cache, shared with `BouncerClient`'s default cache. */
export const sharedJwksCache = new Map<string, JwksCacheEntry>();

/**
 * Fetches a JWKS document by URI, with an in-memory cache (at most 256 URIs). Works for any OIDC
 * provider. The returned document is frozen: it is shared with every other caller.
 */
export async function fetchJwks(jwksUri: string, options: FetchJwksOptions = {}): Promise<JwksDocument> {
  const cache = options.cache ?? sharedJwksCache;
  const ttlMs = options.cacheTtlMs ?? DEFAULT_JWKS_CACHE_TTL_MS;
  const now = Date.now();
  const cached = cache.get(jwksUri);
  if (!options.forceRefresh && cached && now - cached.fetchedAt < ttlMs) {
    setBounded(cache, jwksUri, cached);
    return cached.doc;
  }
  const fetchImpl = options.fetch ?? globalThis.fetch;
  const res = await fetchImpl(jwksUri, { headers: { Accept: "application/json" } });
  if (!res.ok) {
    throw new BouncerError("jwks_failed", `Failed to fetch JWKS (${res.status})`, res.status);
  }
  const doc = (await res.json()) as JwksDocument;
  if (!doc || !Array.isArray(doc.keys)) {
    throw new BouncerError("jwks_failed", "JWKS document has no keys array");
  }
  setBounded(cache, jwksUri, { doc: deepFreeze(doc), fetchedAt: now });
  return doc;
}

/** The JWKS URI Bouncer publishes for `issuer`. */
export function bouncerJwksUri(issuer: string): string {
  return `${normalizeIssuer(issuer)}/.well-known/jwks.json`;
}

/**
 * Verifies against a cached JWKS, refetching once if the token's `kid` is unknown
 * (the issuer rotated its keys since the cache was filled).
 */
export async function verifyWithJwksRefresh<T>(
  loadJwks: (forceRefresh: boolean) => Promise<JwksDocument>,
  verify: (jwks: JwksDocument) => Promise<T>,
): Promise<T> {
  try {
    return await verify(await loadJwks(false));
  } catch (err) {
    if (err instanceof BouncerError && err.code === "unknown_kid") {
      return verify(await loadJwks(true));
    }
    throw err;
  }
}

export interface StandaloneJwksOptions {
  /** Pre-fetched JWKS document (skips the network). */
  jwks?: JwksDocument;
  /** JWKS URI (default: `<issuer>/.well-known/jwks.json`). */
  jwksUri?: string;
  /** Custom `fetch` (default: the global `fetch`, resolved at call time). */
  fetch?: typeof fetch;
  /** JWKS cache TTL in milliseconds (default 300000 = 5 minutes). */
  jwksCacheTtlMs?: number;
}

export function standaloneJwksLoader(
  issuer: string,
  options: StandaloneJwksOptions,
): (forceRefresh: boolean) => Promise<JwksDocument> {
  if (options.jwks) {
    const doc = options.jwks;
    return async () => doc;
  }
  const jwksUri = options.jwksUri ?? bouncerJwksUri(issuer);
  return (forceRefresh) =>
    fetchJwks(jwksUri, { fetch: options.fetch, cacheTtlMs: options.jwksCacheTtlMs, forceRefresh });
}

export interface StandaloneVerifyIdTokenOptions
  extends Omit<VerifyIdTokenOptions, "issuer">,
    StandaloneJwksOptions {
  /** Expected issuer (default `https://bouncer.semistrict.com`). */
  issuer?: string;
}

/**
 * Verifies an ML-DSA-65 ID token from Bouncer, or any OIDC provider that signs with ML-DSA-65
 * (pass `issuer` and, if it is not at `<issuer>/.well-known/jwks.json`, `jwksUri`).
 */
export async function verifyIdToken(
  idToken: string,
  options: StandaloneVerifyIdTokenOptions,
): Promise<BouncerIdTokenClaims> {
  const issuer = normalizeIssuer(options.issuer ?? DEFAULT_BOUNCER_ISSUER);
  return verifyWithJwksRefresh(standaloneJwksLoader(issuer, options), (jwks) =>
    verifyIdTokenWithJwks(idToken, jwks, { ...options, issuer }),
  );
}

