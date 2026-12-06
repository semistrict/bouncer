import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import {
  BOUNCER_SIGNING_ALG,
  ML_DSA_65_PUBLIC_KEY_LEN,
  ML_DSA_65_SIGNATURE_LEN,
  base64UrlDecode,
} from "./crypto";

/**
 * RFC 7523 JWT client assertions signed with ML-DSA-65 (`docs/app-protocol.md`,
 * "Authenticating as the app"). Pure: unit-testable without Worker bindings.
 */

export const CLIENT_ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
export const CLIENT_ASSERTION_MAX_LIFETIME_SEC = 120;
export const CLIENT_ASSERTION_CLOCK_SKEW_SEC = 30;

export interface ClientAssertionClaims {
  iss: string;
  sub: string;
  aud: string | string[];
  iat: number;
  exp: number;
  jti: string;
}

export interface ParsedClientAssertion {
  kid: string;
  claims: ClientAssertionClaims;
  /** The whole payload, for claims beyond the RFC 7523 ones (a private app's `bouncer_json`). */
  payload: Record<string, unknown>;
  signingInput: string;
  signature: Uint8Array;
}

/**
 * The instant (Unix ms) from which an assertion is no longer accepted: its `exp` plus the clock
 * skew. The window is exclusive, and the same boundary governs validation, the replay record's
 * lifetime and its cleanup, so a replay record is only ever dropped once its assertion would be
 * refused anyway.
 */
export function assertionAcceptanceEndMs(exp: number): number {
  return (exp + CLIENT_ASSERTION_CLOCK_SKEW_SEC) * 1000;
}

/** Whether an assertion whose acceptance ends at `endMs` is still accepted at `nowMs`. */
export function isWithinAcceptance(endMs: number, nowMs: number): boolean {
  return nowMs < endMs;
}

export class ClientAssertionError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ClientAssertionError";
  }
}

const decoder = new TextDecoder();
const encoder = new TextEncoder();

function decodeJsonSegment(segment: string, what: string): Record<string, unknown> {
  try {
    const value = JSON.parse(decoder.decode(base64UrlDecode(segment)));
    if (value && typeof value === "object" && !Array.isArray(value)) {
      return value as Record<string, unknown>;
    }
  } catch {
    // fall through
  }
  throw new ClientAssertionError(`client_assertion ${what} is not a base64url JSON object`);
}

/** Parses a compact JWS client assertion and checks its header and claim types. */
export function parseClientAssertion(jws: string): ParsedClientAssertion {
  const parts = jws.trim().split(".");
  if (parts.length !== 3 || parts.some((p) => !p)) {
    throw new ClientAssertionError("client_assertion must be a compact JWS (header.payload.signature)");
  }
  const [headerB64, payloadB64, sigB64] = parts;
  const header = decodeJsonSegment(headerB64, "header");
  if (header.alg !== BOUNCER_SIGNING_ALG) {
    throw new ClientAssertionError(`client_assertion alg must be "${BOUNCER_SIGNING_ALG}"`);
  }
  if (typeof header.kid !== "string" || !header.kid || header.kid.length > 128) {
    throw new ClientAssertionError("client_assertion header needs a kid");
  }
  const payload = decodeJsonSegment(payloadB64, "payload");
  const { iss, sub, aud, iat, exp, jti } = payload;
  if (typeof iss !== "string" || typeof sub !== "string") {
    throw new ClientAssertionError("client_assertion needs string iss and sub claims");
  }
  if (typeof aud !== "string" && !(Array.isArray(aud) && aud.every((a) => typeof a === "string"))) {
    throw new ClientAssertionError("client_assertion needs an aud claim");
  }
  if (typeof iat !== "number" || typeof exp !== "number") {
    throw new ClientAssertionError("client_assertion needs numeric iat and exp claims");
  }
  if (typeof jti !== "string" || !jti) {
    throw new ClientAssertionError("client_assertion needs a jti claim");
  }
  let signature: Uint8Array;
  try {
    signature = base64UrlDecode(sigB64);
  } catch {
    throw new ClientAssertionError("client_assertion signature is not base64url");
  }
  if (signature.length !== ML_DSA_65_SIGNATURE_LEN) {
    throw new ClientAssertionError("client_assertion signature has the wrong length for ML-DSA-65");
  }
  return {
    kid: header.kid,
    claims: { iss, sub, aud: aud as string | string[], iat, exp, jti },
    payload,
    signingInput: `${headerB64}.${payloadB64}`,
    signature,
  };
}

/**
 * Checks `iss == sub == clientId`, that `aud` names the token endpoint, and the lifetime
 * (`exp - iat` ≤ 120 s, within {@link assertionAcceptanceEndMs}, not issued in the future;
 * 30 s clock skew).
 */
export function validateClientAssertionClaims(
  claims: ClientAssertionClaims,
  expected: { clientId: string; audience: string; nowMs: number },
): void {
  if (claims.iss !== expected.clientId || claims.sub !== expected.clientId) {
    throw new ClientAssertionError("client_assertion iss and sub must both equal client_id");
  }
  const audiences = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
  if (!audiences.includes(expected.audience)) {
    throw new ClientAssertionError(`client_assertion aud must be "${expected.audience}"`);
  }
  if (claims.exp <= claims.iat || claims.exp - claims.iat > CLIENT_ASSERTION_MAX_LIFETIME_SEC) {
    throw new ClientAssertionError(
      `client_assertion lifetime (exp - iat) must be 1–${CLIENT_ASSERTION_MAX_LIFETIME_SEC} seconds`,
    );
  }
  if (!isWithinAcceptance(assertionAcceptanceEndMs(claims.exp), expected.nowMs)) {
    throw new ClientAssertionError("client_assertion has expired");
  }
  if ((claims.iat - CLIENT_ASSERTION_CLOCK_SKEW_SEC) * 1000 > expected.nowMs) {
    throw new ClientAssertionError("client_assertion was issued in the future");
  }
}

/** Verifies the assertion's ML-DSA-65 signature with a base64url public key. */
export function verifyClientAssertionSignature(
  parsed: ParsedClientAssertion,
  publicKeyB64Url: string,
): boolean {
  const publicKey = base64UrlDecode(publicKeyB64Url);
  if (publicKey.length !== ML_DSA_65_PUBLIC_KEY_LEN) return false;
  return ml_dsa65.verify(parsed.signature, encoder.encode(parsed.signingInput), publicKey);
}
