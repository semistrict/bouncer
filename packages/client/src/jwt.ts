import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { base64UrlDecode, decodeBase64UrlJson } from "./pkce.js";
import {
  type BouncerAccessTokenClaims,
  BouncerError,
  type BouncerIdTokenClaims,
  DEFAULT_BOUNCER_ISSUER,
  type JwksDocument,
  type PublicJwk,
  type StandaloneVerifyAccessTokenOptions,
  type VerifyAccessTokenOptions,
} from "./types.js";

const encoder = new TextEncoder();
const ML_DSA_65_ALG = "ML-DSA-65";
const ML_DSA_65_PUBLIC_KEY_LEN = 1952;
const ML_DSA_65_SIGNATURE_LEN = 3309;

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

  const jwk: PublicJwk | undefined = header.kid
    ? jwks.keys.find((k) => k.kid === header.kid)
    : jwks.keys[0];

  if (!jwk) {
    throw new BouncerError("unknown_kid", `Signing key "${header.kid ?? ""}" not found in JWKS`);
  }

  if (jwk.kty !== "AKP" || jwk.alg !== ML_DSA_65_ALG || typeof jwk.pub !== "string" || !jwk.pub) {
    throw new BouncerError(
      "invalid_token",
      `Unsupported JWK key type "${String((jwk as { kty?: unknown }).kty ?? "")}" (expected AKP/ML-DSA-65)`,
    );
  }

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

export interface VerifyIdTokenOptions {
  issuer: string;
  audience: string;
  expectedConfigId?: string;
  expectedPolicyHash?: string;
  expectedAdminHashes?: string[];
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
  let header: { alg?: string; kid?: string };
  let payload: BouncerIdTokenClaims;
  try {
    header = decodeBase64UrlJson<{ alg?: string; kid?: string }>(headerB64);
    payload = decodeBase64UrlJson<BouncerIdTokenClaims>(payloadB64);
  } catch {
    throw new BouncerError("invalid_token", "Malformed JWT encoding");
  }

  verifyMlDsa65Jws(headerB64, payloadB64, sigB64, header, jwks, "ID token");

  const normalizedIssuer = options.issuer.replace(/\/+$/, "");
  if (payload.iss !== normalizedIssuer) {
    throw new BouncerError(
      "invalid_issuer",
      `ID token issuer mismatch: expected "${normalizedIssuer}", got "${payload.iss}"`,
    );
  }

  const audMatch = Array.isArray(payload.aud)
    ? payload.aud.includes(options.audience)
    : payload.aud === options.audience;
  if (!audMatch) {
    throw new BouncerError(
      "invalid_audience",
      `ID token audience mismatch: expected "${options.audience}"`,
    );
  }

  if (
    options.expectedConfigId !== undefined &&
    payload.config_id !== options.expectedConfigId
  ) {
    throw new BouncerError(
      "config_mismatch",
      `ID token config_id mismatch: expected "${options.expectedConfigId}", got "${payload.config_id ?? ""}"`,
    );
  }

  if (
    options.expectedPolicyHash !== undefined &&
    payload.policy_hash !== options.expectedPolicyHash
  ) {
    throw new BouncerError(
      "policy_mismatch",
      `ID token policy_hash mismatch: expected "${options.expectedPolicyHash}", got "${payload.policy_hash ?? ""}"`,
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
      "ID token admin_hash is not in this client's configured admins list",
    );
  }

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
}

function normalizeExpectedAudiences(
  options: Pick<VerifyAccessTokenOptions, "audience" | "resource">,
): string[] {
  const raw = options.audience ?? options.resource;
  if (!raw) return [];
  const list = Array.isArray(raw) ? raw : [raw];
  return list.map((s) => s.trim()).filter(Boolean);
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

  const normalizedTyp = typeof header.typ === "string" ? header.typ.toLowerCase() : "";
  if (normalizedTyp !== "at+jwt" && normalizedTyp !== "application/at+jwt") {
    throw new BouncerError(
      "invalid_token",
      `Invalid access token typ "${header.typ ?? ""}" (expected "at+jwt")`,
    );
  }

  verifyMlDsa65Jws(headerB64, payloadB64, sigB64, header, jwks, "Access token");

  const normalizedIssuer = options.issuer.replace(/\/+$/, "");
  if (payload.iss !== normalizedIssuer) {
    throw new BouncerError(
      "invalid_issuer",
      `Access token issuer mismatch: expected "${normalizedIssuer}", got "${payload.iss}"`,
    );
  }

  const expectedAudiences = normalizeExpectedAudiences(options);
  if (expectedAudiences.length === 0) {
    throw new BouncerError(
      "invalid_config",
      "verifyAccessToken requires an expected audience or resource URI",
    );
  }

  const tokenAudiences = Array.isArray(payload.aud)
    ? payload.aud
    : typeof payload.aud === "string"
      ? [payload.aud]
      : [];
  const audMatch = expectedAudiences.some((expected) => tokenAudiences.includes(expected));
  if (!audMatch) {
    throw new BouncerError(
      "invalid_audience",
      `Access token audience mismatch: expected one of [${expectedAudiences.join(", ")}]`,
    );
  }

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
  if (typeof payload.iat === "number" && payload.iat - skew > nowSec) {
    throw new BouncerError("invalid_token", "Access token issued in the future");
  }

  if (options.requiredScopes && options.requiredScopes.length > 0) {
    const granted = new Set(
      typeof payload.scope === "string" ? payload.scope.split(/\s+/).filter(Boolean) : [],
    );
    const missing = options.requiredScopes.filter((s) => !granted.has(s));
    if (missing.length > 0) {
      throw new BouncerError(
        "insufficient_scope",
        `Access token is missing required scope(s): ${missing.join(", ")}`,
        403,
      );
    }
  }

  return payload;
}

const standaloneJwksCache = new Map<string, { doc: JwksDocument; fetchedAt: number }>();

async function fetchJwksForIssuer(
  issuer: string,
  fetchImpl: typeof fetch,
  ttlMs: number,
  forceRefresh: boolean,
): Promise<JwksDocument> {
  const normalized = issuer.replace(/\/+$/, "");
  const now = Date.now();
  const cached = standaloneJwksCache.get(normalized);
  if (!forceRefresh && cached && now - cached.fetchedAt < ttlMs) {
    return cached.doc;
  }
  const res = await fetchImpl(`${normalized}/.well-known/jwks.json`, {
    headers: { Accept: "application/json" },
  });
  if (!res.ok) {
    throw new BouncerError("jwks_failed", `Failed to fetch JWKS (${res.status})`, res.status);
  }
  const doc = (await res.json()) as JwksDocument;
  standaloneJwksCache.set(normalized, { doc, fetchedAt: now });
  return doc;
}

/**
 * Standalone helper for RFC 9728 Protected Resources (e.g. MCP servers) to verify Bouncer
 * Post-Quantum ML-DSA-65 JWT access tokens (`typ: "at+jwt"`) directly against Bouncer's JWKS endpoint with caching.
 */
export async function verifyAccessToken(
  accessToken: string,
  options: StandaloneVerifyAccessTokenOptions,
): Promise<BouncerAccessTokenClaims> {
  const issuer = (options.issuer ?? DEFAULT_BOUNCER_ISSUER).replace(/\/+$/, "");
  if (options.jwks) {
    return verifyAccessTokenWithJwks(accessToken, options.jwks, {
      ...options,
      issuer,
    });
  }
  const fetchImpl = options.fetch ?? globalThis.fetch.bind(globalThis);
  const ttlMs = options.jwksCacheTtlMs ?? 5 * 60 * 1000;
  const jwks = await fetchJwksForIssuer(issuer, fetchImpl, ttlMs, false);
  try {
    return await verifyAccessTokenWithJwks(accessToken, jwks, {
      ...options,
      issuer,
    });
  } catch (err) {
    if (err instanceof BouncerError && err.code === "unknown_kid") {
      const refreshed = await fetchJwksForIssuer(issuer, fetchImpl, ttlMs, true);
      return verifyAccessTokenWithJwks(accessToken, refreshed, {
        ...options,
        issuer,
      });
    }
    throw err;
  }
}
