import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import type { PqOriginPublicKeyRecord } from "@/do";
import { base64UrlDecode, base64UrlEncode } from "./crypto";
import {
  CIMD_FETCH_TIMEOUT_MS,
  MAX_CIMD_BYTES,
  isBlockedSsrfHostname,
  isLoopbackHostname,
  parseCacheTtlSec,
} from "./oauth-clients-core";

export const PQ_AUTH_SCHEME = "Bouncer-PQ";
export const PQ_ALG = "ML-DSA-65" as const;
export const PQ_TYP = "bouncer-app-auth+jwt" as const;
export const ML_DSA_65_PUBLIC_KEY_BYTES = 1952;
export const ML_DSA_65_SECRET_KEY_BYTES = 4032;
export const ML_DSA_65_SIGNATURE_BYTES = 3309;
export const ML_DSA_65_SEED_BYTES = 32;
export const PQ_AUTH_MAX_TTL_SEC = 120;
export const PQ_AUTH_CLOCK_SKEW_SEC = 30;

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export class PqAuthError extends Error {
  constructor(
    public readonly code: string,
    message: string,
    public readonly status = 401,
  ) {
    super(message);
    this.name = "PqAuthError";
  }
}

export interface PqAppAuthHeader {
  alg: string;
  typ: string;
  kid: string;
}

export interface PqAppAuthPayload {
  iss: string;
  aud: string;
  iat: number;
  exp: number;
  jti: string;
  htm: string;
  htu: string;
  bh: string;
  act_sub?: string;
}

export interface ParsedPqAppAuthToken {
  header: PqAppAuthHeader;
  payload: PqAppAuthPayload;
  signingInput: string;
  signatureBytes: Uint8Array;
}

export interface DiscoveredOriginPqConfig {
  origin: string;
  keys: PqOriginPublicKeyRecord[];
  requirePqAppAuth: boolean;
  expiresAt: number;
}

const pqOriginCache = new Map<string, DiscoveredOriginPqConfig | null>();
const MAX_PQ_CACHE_ENTRIES = 200;

export function clearPqOriginCacheForTests(): void {
  pqOriginCache.clear();
}

export function getPqOriginFromIsolate(
  origin: string,
): { hit: true; value: DiscoveredOriginPqConfig | null } | { hit: false } {
  if (!pqOriginCache.has(origin)) return { hit: false };
  const val = pqOriginCache.get(origin) ?? null;
  if (val && val.expiresAt <= Date.now()) {
    pqOriginCache.delete(origin);
    return { hit: false };
  }
  pqOriginCache.delete(origin);
  pqOriginCache.set(origin, val);
  return { hit: true, value: val };
}

export function setPqOriginInIsolate(origin: string, value: DiscoveredOriginPqConfig | null): void {
  if (pqOriginCache.has(origin)) {
    pqOriginCache.delete(origin);
  } else if (pqOriginCache.size >= MAX_PQ_CACHE_ENTRIES) {
    const oldest = pqOriginCache.keys().next().value;
    if (oldest !== undefined) pqOriginCache.delete(oldest);
  }
  pqOriginCache.set(origin, value);
}

export async function sha256BytesBase64Url(bytes: Uint8Array): Promise<string> {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  const digest = await crypto.subtle.digest("SHA-256", copy.buffer);
  return base64UrlEncode(digest);
}

export function decodeBase64UrlJson<T>(b64url: string): T {
  const bytes = base64UrlDecode(b64url);
  return JSON.parse(decoder.decode(bytes)) as T;
}

export function parsePqAppAuthToken(rawToken: string): ParsedPqAppAuthToken {
  const parts = rawToken.trim().split(".");
  if (parts.length !== 3) {
    throw new PqAuthError("invalid_token", "Malformed Bouncer-PQ token: expected 3 segments", 401);
  }
  const [headerB64, payloadB64, sigB64] = parts;
  let header: PqAppAuthHeader;
  let payload: PqAppAuthPayload;
  let signatureBytes: Uint8Array;
  try {
    header = decodeBase64UrlJson<PqAppAuthHeader>(headerB64);
    payload = decodeBase64UrlJson<PqAppAuthPayload>(payloadB64);
    signatureBytes = base64UrlDecode(sigB64);
  } catch {
    throw new PqAuthError("invalid_token", "Malformed Bouncer-PQ token encoding", 401);
  }

  if (header.alg !== PQ_ALG) {
    throw new PqAuthError(
      "invalid_token",
      `Unsupported PQ algorithm "${String(header.alg)}" (expected "${PQ_ALG}")`,
      401,
    );
  }
  if (header.typ !== PQ_TYP) {
    throw new PqAuthError(
      "invalid_token",
      `Invalid PQ token typ "${String(header.typ)}" (expected "${PQ_TYP}")`,
      401,
    );
  }
  if (typeof header.kid !== "string" || !header.kid.trim() || header.kid.length > 128) {
    throw new PqAuthError("invalid_token", "Missing or invalid kid in Bouncer-PQ header", 401);
  }
  if (signatureBytes.length !== ML_DSA_65_SIGNATURE_BYTES) {
    throw new PqAuthError(
      "invalid_signature",
      `Invalid ML-DSA-65 signature length (${signatureBytes.length}, expected ${ML_DSA_65_SIGNATURE_BYTES})`,
      401,
    );
  }

  return {
    header: { alg: header.alg, typ: header.typ, kid: header.kid.trim() },
    payload,
    signingInput: `${headerB64}.${payloadB64}`,
    signatureBytes,
  };
}

export function validatePqAppAuthClaims(params: {
  payload: PqAppAuthPayload;
  expectedIssuer: string;
  expectedMethod: string;
  expectedUrl: string;
  expectedBodyHash: string;
  allowLoopbackHttp: boolean;
  nowSec?: number;
}): { origin: string; jti: string; expMs: number; actSub: string | null } {
  const { payload } = params;
  if (typeof payload.iss !== "string" || !payload.iss.trim()) {
    throw new PqAuthError("invalid_token", "Missing iss (app origin) in Bouncer-PQ token", 401);
  }

  let issUrl: URL;
  try {
    issUrl = new URL(payload.iss.trim());
  } catch {
    throw new PqAuthError("invalid_token", "Invalid iss origin URL in Bouncer-PQ token", 401);
  }
  if (issUrl.origin !== payload.iss.trim()) {
    throw new PqAuthError("invalid_token", "iss must be an exact origin without path", 401);
  }
  const isHttps = issUrl.protocol === "https:";
  const isAllowedDevLoopback =
    params.allowLoopbackHttp && issUrl.protocol === "http:" && isLoopbackHostname(issUrl.hostname);
  if (!isHttps && !isAllowedDevLoopback) {
    throw new PqAuthError(
      "invalid_token",
      "Bouncer-PQ iss origin must use https://",
      401,
    );
  }
  if (isHttps && isBlockedSsrfHostname(issUrl.hostname)) {
    throw new PqAuthError(
      "invalid_token",
      "Bouncer-PQ iss origin host is blocked by SSRF policy",
      401,
    );
  }

  const normalizedAud = params.expectedIssuer.replace(/\/+$/, "");
  if (payload.aud !== normalizedAud) {
    throw new PqAuthError(
      "invalid_audience",
      `Bouncer-PQ aud mismatch: expected "${normalizedAud}", got "${String(payload.aud)}"`,
      401,
    );
  }

  if (
    typeof payload.htm !== "string" ||
    payload.htm.toUpperCase() !== params.expectedMethod.toUpperCase()
  ) {
    throw new PqAuthError("invalid_token", "Bouncer-PQ HTTP method (htm) mismatch", 401);
  }

  const reqUrl = new URL(params.expectedUrl);
  const expectedHtu = `${reqUrl.origin}${reqUrl.pathname}`;
  if (typeof payload.htu !== "string" || payload.htu !== expectedHtu) {
    throw new PqAuthError(
      "invalid_token",
      `Bouncer-PQ URL (htu) mismatch: expected "${expectedHtu}"`,
      401,
    );
  }

  if (typeof payload.bh !== "string" || payload.bh !== params.expectedBodyHash) {
    throw new PqAuthError("invalid_token", "Bouncer-PQ request body hash (bh) mismatch", 401);
  }

  if (typeof payload.jti !== "string" || payload.jti.trim().length < 8 || payload.jti.length > 128) {
    throw new PqAuthError("invalid_token", "Missing or invalid jti nonce in Bouncer-PQ token", 401);
  }

  const nowSec = params.nowSec ?? Math.floor(Date.now() / 1000);
  if (typeof payload.iat !== "number" || typeof payload.exp !== "number") {
    throw new PqAuthError("invalid_token", "Missing iat/exp timestamps in Bouncer-PQ token", 401);
  }
  if (payload.exp <= payload.iat || payload.exp - payload.iat > PQ_AUTH_MAX_TTL_SEC) {
    throw new PqAuthError(
      "invalid_token",
      `Bouncer-PQ token lifetime must be between 1 and ${PQ_AUTH_MAX_TTL_SEC} seconds`,
      401,
    );
  }
  if (payload.exp + PQ_AUTH_CLOCK_SKEW_SEC < nowSec) {
    throw new PqAuthError("token_expired", "Bouncer-PQ token has expired", 401);
  }
  if (payload.iat - PQ_AUTH_CLOCK_SKEW_SEC > nowSec) {
    throw new PqAuthError("invalid_token", "Bouncer-PQ token issued in the future", 401);
  }

  return {
    origin: issUrl.origin,
    jti: payload.jti.trim(),
    expMs: (payload.exp + PQ_AUTH_CLOCK_SKEW_SEC) * 1000,
    actSub: typeof payload.act_sub === "string" && payload.act_sub.trim() ? payload.act_sub.trim() : null,
  };
}

export async function parsePqKeyEntries(rawKeys: unknown): Promise<PqOriginPublicKeyRecord[]> {
  if (!Array.isArray(rawKeys)) return [];
  const out: PqOriginPublicKeyRecord[] = [];
  for (const item of rawKeys) {
    if (!item || typeof item !== "object" || Array.isArray(item)) continue;
    const obj = item as Record<string, unknown>;
    if (obj.alg !== PQ_ALG) continue;
    if (typeof obj.kid !== "string" || !obj.kid.trim() || obj.kid.length > 128) continue;
    if (typeof obj.public_key !== "string" || !obj.public_key.trim()) continue;
    let pkBytes: Uint8Array;
    try {
      pkBytes = base64UrlDecode(obj.public_key.trim());
    } catch {
      continue;
    }
    if (pkBytes.length !== ML_DSA_65_PUBLIC_KEY_BYTES) continue;
    const pkSha256 = await sha256BytesBase64Url(pkBytes);
    out.push({
      kid: obj.kid.trim(),
      alg: PQ_ALG,
      public_key: obj.public_key.trim(),
      pk_sha256: pkSha256,
    });
    if (out.length >= 10) break;
  }
  return out;
}

/** The single location an origin publishes its ML-DSA-65 public keys at. */
export function wellKnownBouncerUrl(origin: string): string {
  return `${origin}/.well-known/bouncer.json`;
}

/** Fetches `<origin>/.well-known/bouncer.json`; returns `null` when it is missing or unusable. */
async function fetchWellKnownBouncerJson(
  url: string,
  fetchImpl: typeof fetch,
): Promise<{ doc: Record<string, unknown>; cacheControl: string | null } | null> {
  let res: Response;
  try {
    res = await fetchImpl(url, {
      method: "GET",
      headers: { Accept: "application/json" },
      redirect: "manual",
      signal: AbortSignal.timeout(CIMD_FETCH_TIMEOUT_MS),
    });
  } catch {
    return null;
  }
  if (!res.ok) return null;
  const ct = (res.headers.get("content-type") || "").toLowerCase();
  if (ct && !ct.includes("json")) return null;

  const rawText = await res.text();
  if (rawText.length > MAX_CIMD_BYTES) return null;

  let doc: unknown;
  try {
    doc = JSON.parse(rawText);
  } catch {
    return null;
  }
  if (!doc || typeof doc !== "object" || Array.isArray(doc)) return null;
  return { doc: doc as Record<string, unknown>, cacheControl: res.headers.get("cache-control") };
}

export async function discoverOriginPqKeysCore(
  origin: string,
  opts: {
    fetchImpl: typeof fetch;
    allowLoopbackHttp: boolean;
    forceRefresh?: boolean;
  },
): Promise<{ config: DiscoveredOriginPqConfig | null; ttlSec: number; noStore: boolean }> {
  let parsedOrigin: URL;
  try {
    parsedOrigin = new URL(origin);
  } catch {
    return { config: null, ttlSec: 0, noStore: true };
  }
  if (parsedOrigin.origin !== origin) {
    return { config: null, ttlSec: 0, noStore: true };
  }

  const isHttps = parsedOrigin.protocol === "https:";
  const isDevLoopback =
    opts.allowLoopbackHttp &&
    parsedOrigin.protocol === "http:" &&
    isLoopbackHostname(parsedOrigin.hostname);

  if (!isHttps && !isDevLoopback) {
    return { config: null, ttlSec: 0, noStore: true };
  }
  if (isHttps) {
    if (parsedOrigin.port && parsedOrigin.port !== "443") {
      return { config: null, ttlSec: 0, noStore: true };
    }
    if (isBlockedSsrfHostname(parsedOrigin.hostname)) {
      return { config: null, ttlSec: 0, noStore: true };
    }
  }

  if (!opts.forceRefresh) {
    const memHit = getPqOriginFromIsolate(origin);
    if (memHit.hit) {
      return {
        config: memHit.value,
        ttlSec: memHit.value
          ? Math.max(0, Math.floor((memHit.value.expiresAt - Date.now()) / 1000))
          : 60,
        noStore: false,
      };
    }
  }

  const fetched = await fetchWellKnownBouncerJson(wellKnownBouncerUrl(origin), opts.fetchImpl);
  const keys =
    fetched &&
    (typeof fetched.doc.origin !== "string" || fetched.doc.origin.trim() === origin)
      ? await parsePqKeyEntries(fetched.doc.keys)
      : [];

  if (!fetched || keys.length === 0) {
    setPqOriginInIsolate(origin, null);
    return { config: null, ttlSec: 60, noStore: false };
  }

  const { ttlSec, noStore } = parseCacheTtlSec(fetched.cacheControl);
  const config: DiscoveredOriginPqConfig = {
    origin,
    keys,
    requirePqAppAuth: Boolean(fetched.doc.require_pq_app_auth),
    expiresAt: Date.now() + ttlSec * 1000,
  };
  if (!noStore && ttlSec > 0) {
    setPqOriginInIsolate(origin, config);
  }
  return { config, ttlSec, noStore };
}

export async function verifyMlDsa65Signature(params: {
  signingInput: string;
  signatureBytes: Uint8Array;
  publicKeyB64Url: string;
}): Promise<boolean> {
  let pkBytes: Uint8Array;
  try {
    pkBytes = base64UrlDecode(params.publicKeyB64Url);
  } catch {
    return false;
  }
  if (pkBytes.length !== ML_DSA_65_PUBLIC_KEY_BYTES) {
    return false;
  }
  return ml_dsa65.verify(params.signatureBytes, encoder.encode(params.signingInput), pkBytes);
}

/**
 * Generates or deterministically derives a FIPS 204 ML-DSA-65 keypair (useful for tests & tooling).
 */
export function generateMlDsa65KeyPair(seed?: Uint8Array): {
  seed: Uint8Array;
  publicKey: Uint8Array;
  secretKey: Uint8Array;
  publicKeyB64Url: string;
  secretKeyB64Url: string;
} {
  const actualSeed = seed ?? crypto.getRandomValues(new Uint8Array(ML_DSA_65_SEED_BYTES));
  const kp = ml_dsa65.keygen(actualSeed);
  return {
    seed: actualSeed,
    publicKey: kp.publicKey,
    secretKey: kp.secretKey,
    publicKeyB64Url: base64UrlEncode(kp.publicKey),
    secretKeyB64Url: base64UrlEncode(kp.secretKey),
  };
}

export async function signPqAppAuthToken(params: {
  origin: string;
  issuer: string;
  kid: string;
  secretKey: Uint8Array;
  method: string;
  url: string;
  body?: string | Uint8Array;
  jti?: string;
  actSub?: string;
  ttlSec?: number;
  nowSec?: number;
}): Promise<string> {
  const nowSec = params.nowSec ?? Math.floor(Date.now() / 1000);
  const ttlSec = Math.max(1, Math.min(PQ_AUTH_MAX_TTL_SEC, params.ttlSec ?? 60));
  const bodyBytes =
    params.body === undefined
      ? new Uint8Array(0)
      : typeof params.body === "string"
        ? encoder.encode(params.body)
        : params.body;
  const bh = await sha256BytesBase64Url(bodyBytes);
  const reqUrl = new URL(params.url);
  const htu = `${reqUrl.origin}${reqUrl.pathname}`;

  const header: PqAppAuthHeader = { alg: PQ_ALG, typ: PQ_TYP, kid: params.kid };
  const payload: PqAppAuthPayload = {
    iss: params.origin,
    aud: params.issuer.replace(/\/+$/, ""),
    iat: nowSec,
    exp: nowSec + ttlSec,
    jti: params.jti ?? `pqa_${base64UrlEncode(crypto.getRandomValues(new Uint8Array(16)))}`,
    htm: params.method.toUpperCase(),
    htu,
    bh,
    ...(params.actSub ? { act_sub: params.actSub } : {}),
  };

  const headerB64 = base64UrlEncode(encoder.encode(JSON.stringify(header)));
  const payloadB64 = base64UrlEncode(encoder.encode(JSON.stringify(payload)));
  const signingInput = `${headerB64}.${payloadB64}`;
  const sig = ml_dsa65.sign(encoder.encode(signingInput), params.secretKey);
  return `${signingInput}.${base64UrlEncode(sig)}`;
}
