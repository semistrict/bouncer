import { type EdgeRequestSignals, MAX_POW_BITS } from "./bot-guard-core";
import {
  base64UrlDecode,
  base64UrlEncode,
  normalizeShortToken,
  sha256Base64Url,
  timingSafeEqual,
} from "./crypto";

export const DEFAULT_TEMP_ACCOUNT_TTL_SEC = 3600; // 60 minutes
export const MIN_TEMP_ACCOUNT_TTL_SEC = 300; // 5 minutes
export const MAX_TEMP_ACCOUNT_TTL_SEC = 86400; // 24 hours

export type TemporaryTokenFormat = "default" | "short";
export type TemporaryAccountPow = "required" | "optional";

export const SHORT_CLAIM_TOKEN_HASH_DOMAIN = "bouncer-short-claim:v1:";

export const TEMP_CHALLENGE_TTL_MS = 5 * 60 * 1000; // 5 minutes
export const TEMP_CLAIM_RETENTION_MS = 24 * 60 * 60 * 1000; // 24 hours
/** Cap for unclaimed `at+jwt` access tokens issued with `offline_access` (10 minutes). */
export const TEMP_JWT_ACCESS_TTL_WITH_REFRESH_SEC = 600;

export const TEMP_POW_BITS_DEFAULT = 18;
export const TEMP_POW_BITS_DEV = 12;
export const TEMP_POW_BITS_MIN = 12;
export const TEMP_POW_BITS_ELEVATED_DELTA = 2;

export const TEMP_USER_ID_PREFIX = "tmp_";
export const TEMP_EMAIL_DOMAIN = "temporary.bouncer.invalid";
export const DEFAULT_TEMP_WORKSPACE_NAME = "Temporary Workspace";

const MAX_WORKSPACE_NAME_LEN = 80;
const MAX_AGENT_NAME_LEN = 64;
const TEMP_CHALLENGE_DOMAIN = "bouncer-temp-challenge:v1";

/** Control chars (C0, DEL, C1) and bidi formatting characters (same rule as `device_name`). */
const FORBIDDEN_LABEL_CHARS = /[\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/;

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export function isTemporaryUserId(userId: string | null | undefined): boolean {
  return typeof userId === "string" && userId.startsWith(TEMP_USER_ID_PREFIX);
}

export function temporaryEmailForUserId(tempUserId: string): string {
  return `${tempUserId.toLowerCase()}@${TEMP_EMAIL_DOMAIN}`;
}

export function isTemporaryEmail(email: string | null | undefined): boolean {
  return typeof email === "string" && email.trim().toLowerCase().endsWith(`@${TEMP_EMAIL_DOMAIN}`);
}

export class TemporaryInputError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "TemporaryInputError";
  }
}

function parseLabel(raw: unknown, field: string, maxLen: number): string | null {
  if (raw === undefined || raw === null) return null;
  if (typeof raw !== "string") {
    throw new TemporaryInputError(`${field} must be a string`);
  }
  const trimmed = raw.trim();
  if (!trimmed) return null;
  if (FORBIDDEN_LABEL_CHARS.test(trimmed)) {
    throw new TemporaryInputError(`${field} contains invalid control or directional characters`);
  }
  if (Array.from(trimmed).length > maxLen) {
    throw new TemporaryInputError(`${field} must be at most ${maxLen} characters`);
  }
  return trimmed;
}

export function parseWorkspaceName(raw: unknown): string | null {
  return parseLabel(raw, "workspace_name", MAX_WORKSPACE_NAME_LEN);
}

export function parseAgentName(raw: unknown): string | null {
  return parseLabel(raw, "agent_name", MAX_AGENT_NAME_LEN);
}

export function validateTemporaryAccountTtl(raw: unknown): number {
  if (raw === undefined || raw === null) return DEFAULT_TEMP_ACCOUNT_TTL_SEC;
  if (
    typeof raw !== "number" ||
    !Number.isInteger(raw) ||
    raw < MIN_TEMP_ACCOUNT_TTL_SEC ||
    raw > MAX_TEMP_ACCOUNT_TTL_SEC
  ) {
    throw new TemporaryInputError(
      `"temporary_account_ttl_seconds" must be an integer between ${MIN_TEMP_ACCOUNT_TTL_SEC} and ${MAX_TEMP_ACCOUNT_TTL_SEC}`,
    );
  }
  return raw;
}

export function validateTemporaryTokenFormat(
  raw: unknown,
  field = '"temporary_token_format"',
): TemporaryTokenFormat {
  if (raw === undefined || raw === null) return "default";
  if (raw !== "default" && raw !== "short") {
    throw new TemporaryInputError(`${field} must be "default" or "short"`);
  }
  return raw;
}

export function validateTemporaryAccountPow(raw: unknown): TemporaryAccountPow {
  if (raw === undefined || raw === null) return "required";
  if (raw !== "required" && raw !== "optional") {
    throw new TemporaryInputError('"temporary_account_pow" must be "required" or "optional"');
  }
  return raw;
}

/**
 * Hashes a temporary-account `/claim` token for lookup.
 * Short 12-character Crockford Base32 tokens are canonicalized and hashed under a dedicated
 * domain separator; legacy 43-character base64url tokens continue using raw SHA-256.
 */
export async function hashTemporaryClaimToken(rawToken: string): Promise<string> {
  const canonicalShort = normalizeShortToken(rawToken);
  if (canonicalShort !== null) {
    return sha256Base64Url(`${SHORT_CLAIM_TOKEN_HASH_DOMAIN}${canonicalShort}`);
  }
  return sha256Base64Url(rawToken.trim());
}

/**
 * Picks SHA-256 PoW difficulty (leading zero bits) for temporary account creation.
 * Unlike browser login, automated CLI/agent User-Agents are expected and NOT penalized;
 * Tor exits, verified crawlers, and low Cloudflare bot/trust scores raise difficulty.
 */
export function chooseTemporaryPowDifficulty(
  signals: EdgeRequestSignals,
  options: {
    devMode: boolean;
    configuredBits?: string;
    enforceHeuristics: boolean;
  },
): number {
  let base = options.devMode && !options.enforceHeuristics ? TEMP_POW_BITS_DEV : TEMP_POW_BITS_DEFAULT;
  if (options.configuredBits) {
    const parsed = Number.parseInt(options.configuredBits.trim(), 10);
    if (Number.isInteger(parsed)) {
      base = Math.max(TEMP_POW_BITS_MIN, Math.min(MAX_POW_BITS, parsed));
    }
  }
  const elevated =
    signals.country === "T1" ||
    (signals.botScore !== null && signals.botScore < 30) ||
    (signals.clientTrustScore !== null && signals.clientTrustScore < 30) ||
    signals.verifiedBot;
  if (elevated) {
    return Math.min(MAX_POW_BITS, base + TEMP_POW_BITS_ELEVATED_DELTA);
  }
  return base;
}

export interface TemporaryChallengePayload {
  v: 1;
  /** Random single-use nonce (also serves as the PoW salt). */
  n: string;
  /** Issued-at timestamp in ms. */
  iat: number;
  /** Expiry timestamp in ms. */
  exp: number;
  /** Hashed normalized IP binding of the requester. */
  ip: string;
  /** Bound app `client_id`. */
  cid: string;
  /** Required PoW difficulty in leading zero bits. */
  bits: number;
}

async function hmacSha256Base64Url(secret: string, domain: string, data: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw",
    textEncoder.encode(`${domain}:${secret}`),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign("HMAC", key, textEncoder.encode(data));
  return base64UrlEncode(new Uint8Array(sig));
}

export async function signTemporaryChallengeToken(
  payload: TemporaryChallengePayload,
  secret: string,
): Promise<string> {
  const body = base64UrlEncode(textEncoder.encode(JSON.stringify(payload)));
  const sig = await hmacSha256Base64Url(secret, TEMP_CHALLENGE_DOMAIN, body);
  return `${body}.${sig}`;
}

export async function verifyTemporaryChallengeToken(
  token: string,
  secret: string,
  now = Date.now(),
): Promise<TemporaryChallengePayload | null> {
  if (!token || token.length > 2048) return null;
  const dot = token.indexOf(".");
  if (dot <= 0 || dot !== token.lastIndexOf(".")) return null;
  const body = token.slice(0, dot);
  const sig = token.slice(dot + 1);
  if (!sig) return null;

  const expectedSig = await hmacSha256Base64Url(secret, TEMP_CHALLENGE_DOMAIN, body);
  if (!timingSafeEqual(sig, expectedSig)) return null;

  try {
    const parsed = JSON.parse(
      textDecoder.decode(base64UrlDecode(body)),
    ) as Partial<TemporaryChallengePayload>;
    if (
      parsed.v !== 1 ||
      typeof parsed.n !== "string" ||
      parsed.n.length < 12 ||
      typeof parsed.iat !== "number" ||
      !Number.isFinite(parsed.iat) ||
      typeof parsed.exp !== "number" ||
      !Number.isFinite(parsed.exp) ||
      typeof parsed.ip !== "string" ||
      !parsed.ip ||
      typeof parsed.cid !== "string" ||
      !parsed.cid ||
      typeof parsed.bits !== "number" ||
      !Number.isInteger(parsed.bits) ||
      parsed.bits < 0 ||
      parsed.bits > MAX_POW_BITS
    ) {
      return null;
    }
    if (parsed.iat > now + 30_000) return null;
    if (parsed.exp <= now) return null;
    if (parsed.exp - parsed.iat > TEMP_CHALLENGE_TTL_MS + 60_000) return null;
    return parsed as TemporaryChallengePayload;
  } catch {
    return null;
  }
}

/** Bounds a temporary token's `exp` (Unix seconds) to both `maxTtlSec` and the temporary account's deadline. */
export function temporaryTokenExp(iatSec: number, expiresAtMs: number, maxTtlSec: number): number {
  const deadlineSec = Math.floor(expiresAtMs / 1000);
  return Math.min(iatSec + maxTtlSec, deadlineSec);
}
