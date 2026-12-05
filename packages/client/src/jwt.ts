import { base64UrlDecode, decodeBase64UrlJson } from "./pkce";
import {
  BouncerError,
  type BouncerIdTokenClaims,
  type JwksDocument,
  type PublicJwk,
} from "./types";

const encoder = new TextEncoder();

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

  if (header.alg !== "ES256") {
    throw new BouncerError("invalid_token", `Unsupported JWT algorithm: ${header.alg ?? "none"}`);
  }

  const jwk: PublicJwk | undefined = header.kid
    ? jwks.keys.find((k) => k.kid === header.kid)
    : jwks.keys[0];

  if (!jwk) {
    throw new BouncerError("unknown_kid", `Signing key "${header.kid ?? ""}" not found in JWKS`);
  }

  const key = await crypto.subtle.importKey(
    "jwk",
    jwk,
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["verify"],
  );

  const sigBytes = base64UrlDecode(sigB64);
  const verified = await crypto.subtle.verify(
    { name: "ECDSA", hash: "SHA-256" },
    key,
    sigBytes.buffer as ArrayBuffer,
    encoder.encode(`${headerB64}.${payloadB64}`),
  );

  if (!verified) {
    throw new BouncerError("invalid_signature", "ID token signature verification failed");
  }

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
