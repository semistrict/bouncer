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
  header: JwsHeader,
  jwks: JwksDocument,
  errorLabel: string,
): void {
  if (header.alg !== ML_DSA_65_ALG) {
    throw new BouncerError("invalid_token", `Unsupported JWT algorithm: ${String(header.alg ?? "none")}`);
  }

  const jwk = selectMlDsa65Key(jwks, typeof header.kid === "string" ? header.kid : undefined);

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

export interface JwsHeader {
  alg?: unknown;
  typ?: unknown;
  kid?: unknown;
}

/**
 * Decodes a compact JWS signed by an ML-DSA-65 key of `jwks` and verifies its signature. The
 * caller checks `typ` and the claims: Bouncer signs ID tokens, access tokens and device
 * certificates with the same keys.
 */
export function verifyBouncerJws(
  token: string,
  jwks: JwksDocument,
  errorLabel: string,
): { header: JwsHeader; payload: Record<string, unknown> } {
  const parts = token.split(".");
  if (parts.length !== 3) {
    throw new BouncerError("invalid_token", `Malformed ${errorLabel}: expected 3 segments`);
  }
  const [headerB64, payloadB64, sigB64] = parts;
  let header: JwsHeader;
  let payload: Record<string, unknown>;
  try {
    header = decodeBase64UrlJson<JwsHeader>(headerB64);
    payload = decodeBase64UrlJson<Record<string, unknown>>(payloadB64);
  } catch {
    throw new BouncerError("invalid_token", `Malformed ${errorLabel} encoding`);
  }
  if (!header || typeof header !== "object" || !payload || typeof payload !== "object" || Array.isArray(payload)) {
    throw new BouncerError("invalid_token", `Malformed ${errorLabel} encoding`);
  }
  verifyMlDsa65Jws(headerB64, payloadB64, sigB64, header, jwks, errorLabel);
  return { header, payload };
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

export interface VerifyIdTokenOptions {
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
  // Bouncer signs access tokens and device certificates with the same keys: only an ID token's
  // own typ ("JWT", or none from other providers) is accepted.
  const { header, payload: rawPayload } = verifyBouncerJws(idToken, jwks, "ID token");
  if (header.typ !== undefined && (typeof header.typ !== "string" || header.typ.toUpperCase() !== "JWT")) {
    throw new BouncerError("invalid_token", `Not an ID token (typ "${String(header.typ)}")`);
  }
  const payload = rawPayload as unknown as BouncerIdTokenClaims;

  assertIssuer(payload.iss, options.issuer, "ID token");

  const expectedAudiences = toAudienceList(options.audience);
  if (expectedAudiences.length === 0) {
    throw new BouncerError("invalid_config", "verifyIdToken requires an expected audience");
  }
  assertAudience(payload.aud, expectedAudiences, "ID token");

  if (typeof payload.sub !== "string" || !payload.sub) {
    throw new BouncerError("invalid_token", "ID token is missing sub claim");
  }

  const nowSec = options.nowSec ?? Math.floor(Date.now() / 1000);
  const skew = options.clockSkewSec ?? 60;

  if (typeof payload.exp !== "number" || payload.exp + skew < nowSec) {
    throw new BouncerError("token_expired", "ID token has expired");
  }
  if (
    payload.temporary === true &&
    typeof payload.temporary_expires_at === "number" &&
    payload.temporary_expires_at + skew < nowSec
  ) {
    throw new BouncerError("token_expired", "Temporary account has expired");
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
}

/**
 * Verifies a Post-Quantum ML-DSA-65 JWT access token (`typ: "at+jwt"`) issued by Bouncer against a JWKS document.
 * Enforces `alg === "ML-DSA-65"`, `typ === "at+jwt"`, cryptographic signature, `iss`, `aud` / `resource`,
 * `exp`, `iat`, `sub`, `client_id`, and any `requiredScopes`.
 */
export async function verifyAccessTokenWithJwks(
  accessToken: string,
  jwks: JwksDocument,
  options: VerifyAccessTokenWithJwksOptions,
): Promise<BouncerAccessTokenClaims> {
  const { header, payload } = verifyBouncerJws(accessToken, jwks, "JWT access token");
  if (!isAccessTokenTyp(header.typ)) {
    throw new BouncerError(
      "invalid_token",
      `Invalid access token typ "${String(header.typ ?? "")}" (expected "at+jwt")`,
    );
  }
  return assertAccessTokenClaims(payload as unknown as BouncerAccessTokenClaims, options);
}

/**
 * The checks every Bouncer access token's claims must pass, whether they came from a verified
 * JWT payload or an introspection response: `iss`, `aud` / `resource`, `sub`, `client_id`,
 * `exp`, `iat`, and any `requiredScopes`.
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

  const nowSec = options.nowSec ?? Math.floor(Date.now() / 1000);
  const skew = options.clockSkewSec ?? 60;

  if (typeof payload.exp !== "number" || payload.exp + skew < nowSec) {
    throw new BouncerError("token_expired", "Access token has expired");
  }
  if (
    payload.temporary === true &&
    typeof payload.temporary_expires_at === "number" &&
    payload.temporary_expires_at + skew < nowSec
  ) {
    throw new BouncerError("token_expired", "Temporary account has expired");
  }
  if (typeof payload.iat === "number" && payload.iat - skew > nowSec) {
    throw new BouncerError("invalid_token", "Access token issued in the future");
  }

  assertRequiredScopes(payload.scope, options.requiredScopes);
  return payload;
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
  // Public keys: never with ambient credentials (cookies), whatever the page's origin.
  const res = await fetchImpl(jwksUri, { credentials: "omit", headers: { Accept: "application/json" } });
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
