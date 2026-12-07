import { base64UrlDecode, base64UrlEncode, timingSafeEqual } from "./crypto";
import { isDisposableEmail } from "./email-address";

export const KNOWN_BROWSER_COOKIE_NAME = "bouncer_known";
export const KNOWN_BROWSER_TTL_MS = 180 * 24 * 60 * 60 * 1000; // 180 days
export const LOGIN_CHALLENGE_TTL_MS = 10 * 60 * 1000; // 10 minutes
export const MIN_NEW_USER_DWELL_MS = 500;

export const POW_BITS_KNOWN_BROWSER = 12;
export const POW_BITS_NEW_BROWSER = 15;
export const POW_BITS_ELEVATED_RISK = 18;
export const MAX_POW_BITS = 22;

export const TURNSTILE_LOGIN_ACTION = "login";
const TURNSTILE_SITEVERIFY_URL = "https://challenges.cloudflare.com/turnstile/v0/siteverify";
const MAX_TURNSTILE_TOKEN_LENGTH = 2048;

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

// --- Compact RFC 6234 SHA-256 for fast client-side PoW solving & instant server verification ---

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

/** Synchronous SHA-256 returning 32 bytes; used for client PoW solving without async IPC overhead. */
export function sha256Sync(input: string): Uint8Array {
  const bytes = textEncoder.encode(input);
  const bitLen = bytes.length * 8;
  const paddedLen = Math.ceil((bytes.length + 9) / 64) * 64;
  const buf = new Uint8Array(paddedLen);
  buf.set(bytes);
  buf[bytes.length] = 0x80;
  const view = new DataView(buf.buffer);
  view.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
  view.setUint32(paddedLen - 4, bitLen >>> 0, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const w = new Uint32Array(64);

  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i++) {
      w[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i++) {
      const s0 =
        ((w[i - 15] >>> 7) | (w[i - 15] << 25)) ^
        ((w[i - 15] >>> 18) | (w[i - 15] << 14)) ^
        (w[i - 15] >>> 3);
      const s1 =
        ((w[i - 2] >>> 17) | (w[i - 2] << 15)) ^
        ((w[i - 2] >>> 19) | (w[i - 2] << 13)) ^
        (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  const out = new Uint8Array(32);
  const outView = new DataView(out.buffer);
  outView.setUint32(0, h0, false);
  outView.setUint32(4, h1, false);
  outView.setUint32(8, h2, false);
  outView.setUint32(12, h3, false);
  outView.setUint32(16, h4, false);
  outView.setUint32(20, h5, false);
  outView.setUint32(24, h6, false);
  outView.setUint32(28, h7, false);
  return out;
}

export function hasLeadingZeroBits(digest: Uint8Array, bits: number): boolean {
  if (bits <= 0) return true;
  if (bits > digest.length * 8) return false;
  const fullBytes = Math.floor(bits / 8);
  for (let i = 0; i < fullBytes; i++) {
    if (digest[i] !== 0) return false;
  }
  const remBits = bits % 8;
  if (remBits > 0) {
    const mask = (0xff << (8 - remBits)) & 0xff;
    if ((digest[fullBytes] & mask) !== 0) return false;
  }
  return true;
}

export function verifyPowSolution(salt: string, powNonce: string, bits: number): boolean {
  if (!salt || !powNonce || powNonce.length > 64) return false;
  if (!Number.isInteger(bits) || bits < 0 || bits > MAX_POW_BITS) return false;
  return hasLeadingZeroBits(sha256Sync(`${salt}:${powNonce}`), bits);
}

/**
 * Solves the SHA-256 leading-zero-bits Proof-of-Work challenge in small chunks so the browser UI
 * stays responsive.
 */
export async function solvePowChallenge(
  salt: string,
  bits: number,
  signal?: AbortSignal,
): Promise<string> {
  const safeBits = Math.max(0, Math.min(MAX_POW_BITS, Math.floor(bits)));
  let counter = 0;
  const chunkSize = 4096;

  while (true) {
    if (signal?.aborted) {
      throw new Error("Proof-of-work cancelled");
    }
    const end = counter + chunkSize;
    for (; counter < end; counter++) {
      const candidate = counter.toString(36);
      if (hasLeadingZeroBits(sha256Sync(`${salt}:${candidate}`), safeBits)) {
        return candidate;
      }
    }
    await new Promise<void>((resolve) => setTimeout(resolve, 0));
  }
}

// --- HMAC-SHA-256 helpers for signed form challenges and returning-browser trust cookies ---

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

export interface LoginChallengePayload {
  v: 1;
  /** Random single-use nonce (also serves as the PoW salt). */
  n: string;
  /** Issued-at timestamp in ms. */
  iat: number;
  /** Hashed normalized IP binding of the browser that loaded the form. */
  ip: string;
  /** Required PoW difficulty in leading zero bits. */
  bits: number;
  /** Whether the browser presented a valid returning-browser trust cookie. */
  kb: boolean;
}

export async function signLoginChallengeToken(
  payload: LoginChallengePayload,
  secret: string,
): Promise<string> {
  const body = base64UrlEncode(textEncoder.encode(JSON.stringify(payload)));
  const sig = await hmacSha256Base64Url(secret, "bouncer-login-challenge:v1", body);
  return `${body}.${sig}`;
}

export async function verifyLoginChallengeToken(
  token: string,
  secret: string,
  now = Date.now(),
): Promise<LoginChallengePayload | null> {
  if (!token || token.length > 1024) return null;
  const dot = token.indexOf(".");
  if (dot <= 0 || dot !== token.lastIndexOf(".")) return null;
  const body = token.slice(0, dot);
  const sig = token.slice(dot + 1);
  if (!sig) return null;

  const expectedSig = await hmacSha256Base64Url(secret, "bouncer-login-challenge:v1", body);
  if (!timingSafeEqual(sig, expectedSig)) return null;

  try {
    const parsed = JSON.parse(textDecoder.decode(base64UrlDecode(body))) as Partial<LoginChallengePayload>;
    if (
      parsed.v !== 1 ||
      typeof parsed.n !== "string" ||
      parsed.n.length < 12 ||
      typeof parsed.iat !== "number" ||
      !Number.isFinite(parsed.iat) ||
      typeof parsed.ip !== "string" ||
      !parsed.ip ||
      typeof parsed.bits !== "number" ||
      !Number.isInteger(parsed.bits) ||
      parsed.bits < 0 ||
      parsed.bits > MAX_POW_BITS ||
      typeof parsed.kb !== "boolean"
    ) {
      return null;
    }
    if (parsed.iat > now + 30_000) return null;
    if (now - parsed.iat > LOGIN_CHALLENGE_TTL_MS) return null;
    return parsed as LoginChallengePayload;
  } catch {
    return null;
  }
}

interface KnownBrowserPayload {
  v: 1;
  iat: number;
  exp: number;
}

export async function signKnownBrowserToken(secret: string, now = Date.now()): Promise<string> {
  const payload: KnownBrowserPayload = {
    v: 1,
    iat: now,
    exp: now + KNOWN_BROWSER_TTL_MS,
  };
  const body = base64UrlEncode(textEncoder.encode(JSON.stringify(payload)));
  const sig = await hmacSha256Base64Url(secret, "bouncer-known-browser:v1", body);
  return `${body}.${sig}`;
}

export async function verifyKnownBrowserToken(
  token: string | undefined,
  secret: string,
  now = Date.now(),
): Promise<boolean> {
  if (!token || token.length > 512) return false;
  const dot = token.indexOf(".");
  if (dot <= 0 || dot !== token.lastIndexOf(".")) return false;
  const body = token.slice(0, dot);
  const sig = token.slice(dot + 1);
  const expectedSig = await hmacSha256Base64Url(secret, "bouncer-known-browser:v1", body);
  if (!timingSafeEqual(sig, expectedSig)) return false;

  try {
    const parsed = JSON.parse(textDecoder.decode(base64UrlDecode(body))) as Partial<KnownBrowserPayload>;
    return (
      parsed.v === 1 &&
      typeof parsed.iat === "number" &&
      typeof parsed.exp === "number" &&
      parsed.exp > now &&
      parsed.iat <= now + 30_000
    );
  } catch {
    return false;
  }
}

export function buildKnownBrowserCookieHeader(token: string, isSecure: boolean): string {
  const parts = [
    `${KNOWN_BROWSER_COOKIE_NAME}=${encodeURIComponent(token)}`,
    "Path=/",
    "HttpOnly",
    "SameSite=Lax",
    `Max-Age=${Math.floor(KNOWN_BROWSER_TTL_MS / 1000)}`,
  ];
  if (isSecure) {
    parts.push("Secure");
  }
  return parts.join("; ");
}

// --- Edge / Request Signal Extraction, CSRF, Prefetch & Risk Assessment ---

export interface EdgeRequestSignals {
  userAgent: string;
  origin: string | null;
  referer: string | null;
  secFetchSite: string | null;
  country: string | null;
  asn: number | null;
  botScore: number | null;
  verifiedBot: boolean;
  clientTrustScore: number | null;
}

interface CfPropertiesLike {
  country?: string;
  asn?: number;
  clientTrustScore?: number;
  botManagement?: {
    score?: number;
    verifiedBot?: boolean;
  };
}

export function extractEdgeSignals(request: Request): EdgeRequestSignals {
  const cf = (request as Request & { cf?: CfPropertiesLike }).cf;
  const botScore =
    typeof cf?.botManagement?.score === "number" && Number.isFinite(cf.botManagement.score)
      ? cf.botManagement.score
      : null;
  const clientTrustScore =
    typeof cf?.clientTrustScore === "number" && Number.isFinite(cf.clientTrustScore)
      ? cf.clientTrustScore
      : null;
  return {
    userAgent: request.headers.get("user-agent")?.trim() ?? "",
    origin: request.headers.get("origin")?.trim() ?? null,
    referer: request.headers.get("referer")?.trim() ?? null,
    secFetchSite: request.headers.get("sec-fetch-site")?.trim().toLowerCase() ?? null,
    country: request.headers.get("cf-ipcountry")?.trim() ?? cf?.country ?? null,
    asn: typeof cf?.asn === "number" ? cf.asn : null,
    botScore,
    verifiedBot: cf?.botManagement?.verifiedBot === true,
    clientTrustScore,
  };
}

const AUTOMATED_UA_RE =
  /\b(curl|wget|python-requests|python-urllib|httpx|aiohttp|go-http-client|axios|node-fetch|undici|postmanruntime|scrapy|headlesschrome|phantomjs|slimerjs|playwright|puppeteer|selenium|webdriver|libwww-perl|mechanize|httpclient)\b/i;

const SCANNER_UA_RE =
  /\b(safelinks|proofpoint|barracuda|mimecast|microsoft office|ms-office|slackbot|discordbot|twitterbot|facebookexternalhit|whatsapp|telegrambot|linkedinbot|google-safety|applebot|bingbot|googlebot|yandexbot|baiduspider|duckduckbot|urlscan|virustotal)\b/i;

export function isAutomatedUserAgent(userAgent: string): boolean {
  const ua = userAgent.trim();
  if (!ua) return true;
  return AUTOMATED_UA_RE.test(ua);
}

/**
 * Detects browser prefetch / prerender requests and automated email security link scanners
 * so they cannot accidentally consume or trigger single-use magic links.
 */
export function isPrefetchOrScannerRequest(request: Request): boolean {
  const purposeHeaders = [
    request.headers.get("sec-purpose"),
    request.headers.get("purpose"),
    request.headers.get("x-purpose"),
    request.headers.get("x-moz"),
  ];
  for (const val of purposeHeaders) {
    if (val && /\b(prefetch|preview|prerender)\b/i.test(val)) {
      return true;
    }
  }
  const ua = request.headers.get("user-agent") ?? "";
  return SCANNER_UA_RE.test(ua);
}

/**
 * Validates that a browser state-changing auth request originates from Bouncer's own origin.
 * Always rejects cross-site / mismatched Origin or Referer. When `requireExplicitBrowserOrigin`
 * is true (used for new users in production), also rejects raw script calls that omit both
 * `Origin` and `Sec-Fetch-Site`.
 */
export function isSameOriginRequest(
  request: Request,
  expectedOrigin: string,
  requireExplicitBrowserOrigin = false,
): boolean {
  const normalizedExpected = expectedOrigin.toLowerCase().replace(/\/+$/, "");

  const secFetchSite = request.headers.get("sec-fetch-site")?.trim().toLowerCase();
  if (secFetchSite && secFetchSite !== "same-origin" && secFetchSite !== "none") {
    return false;
  }

  const origin = request.headers.get("origin")?.trim();
  if (origin) {
    if (origin.toLowerCase().replace(/\/+$/, "") !== normalizedExpected) {
      return false;
    }
  }

  const referer = request.headers.get("referer")?.trim();
  if (!origin && referer) {
    try {
      const refOrigin = new URL(referer).origin.toLowerCase();
      if (refOrigin !== normalizedExpected) {
        return false;
      }
    } catch {
      return false;
    }
  }

  if (requireExplicitBrowserOrigin) {
    const hasMatchingOrigin =
      Boolean(origin) && origin!.toLowerCase().replace(/\/+$/, "") === normalizedExpected;
    const hasSameOriginFetch = secFetchSite === "same-origin";
    if (!hasMatchingOrigin && !hasSameOriginFetch) {
      return false;
    }
  }

  return true;
}

/** Picks adaptive SHA-256 PoW difficulty based on browser recognition and edge risk signals. */
export function choosePowDifficulty(signals: EdgeRequestSignals, knownBrowser: boolean): number {
  const elevated =
    signals.country === "T1" ||
    (signals.botScore !== null && signals.botScore < 40) ||
    (signals.clientTrustScore !== null && signals.clientTrustScore < 30) ||
    signals.verifiedBot ||
    isAutomatedUserAgent(signals.userAgent);

  if (elevated) {
    return POW_BITS_ELEVATED_RISK;
  }
  return knownBrowser ? POW_BITS_KNOWN_BROWSER : POW_BITS_NEW_BROWSER;
}

export interface BotRiskDecision {
  allowed: boolean;
  riskScore: number;
  reasons: string[];
  userMessage?: string;
}

export function assessLoginBotRisk(params: {
  email: string;
  isExistingUser: boolean;
  knownBrowser: boolean;
  signals: EdgeRequestSignals;
  honeypot?: string | null;
  webdriver?: boolean;
  dwellMs: number | null;
  turnstilePassed: boolean;
  enforceHeuristics: boolean;
}): BotRiskDecision {
  const reasons: string[] = [];
  let riskScore = 0;
  const isNewUser = !params.isExistingUser;

  // 1. Honeypot trap (always enforced)
  if (params.honeypot && params.honeypot.trim().length > 0) {
    return {
      allowed: false,
      riskScore: 100,
      reasons: ["honeypot_filled"],
      userMessage: "Unable to complete sign-in. Please refresh the page and try again.",
    };
  }

  // 2. Disposable / throwaway email domains (always enforced; blocks burner signup spam)
  if (isDisposableEmail(params.email)) {
    return {
      allowed: false,
      riskScore: 100,
      reasons: ["disposable_email"],
      userMessage:
        "Disposable or temporary email addresses are not supported. Please use a permanent email address.",
    };
  }

  // 3. Verified crawler/search bots should never trigger login emails
  if (params.signals.verifiedBot) {
    return {
      allowed: false,
      riskScore: 100,
      reasons: ["verified_bot"],
      userMessage: "Automated sign-in requests are not allowed.",
    };
  }

  // 4. Cloudflare Bot Management score (when available)
  if (params.signals.botScore !== null) {
    if (params.signals.botScore < 15) {
      return {
        allowed: false,
        riskScore: 100,
        reasons: ["cf_bot_score_critical"],
        userMessage: "Automated sign-in requests are not allowed.",
      };
    }
    if (params.signals.botScore < 30) {
      reasons.push("cf_bot_score_low");
      riskScore += params.turnstilePassed ? 20 : 55;
    } else if (params.signals.botScore < 50) {
      reasons.push("cf_bot_score_medium");
      riskScore += params.turnstilePassed ? 10 : 25;
    }
  }

  // 5. Cloudflare client trust score (when available)
  if (params.signals.clientTrustScore !== null && params.signals.clientTrustScore < 15) {
    reasons.push("cf_trust_score_low");
    riskScore += params.turnstilePassed ? 15 : 45;
  }

  // 6. Tor exit node
  if (params.signals.country === "T1") {
    reasons.push("tor_exit");
    riskScore += params.turnstilePassed ? 15 : 35;
  }

  // 7. Browser / automation heuristics (active in production, and opt-in during dev/e2e)
  if (params.enforceHeuristics) {
    if (isAutomatedUserAgent(params.signals.userAgent)) {
      return {
        allowed: false,
        riskScore: 100,
        reasons: [...reasons, "automated_user_agent"],
        userMessage: "Automated sign-in requests are not allowed. Please use a standard browser.",
      };
    }

    if (params.webdriver) {
      reasons.push("navigator_webdriver");
      // Especially strict for new users: automated browsers cannot create new accounts
      // without passing Turnstile.
      riskScore += isNewUser && !params.turnstilePassed ? 60 : 25;
    }

    if (params.dwellMs !== null && params.dwellMs < MIN_NEW_USER_DWELL_MS) {
      reasons.push("submit_too_fast");
      riskScore += isNewUser ? 55 : 20;
    }

    if (!params.knownBrowser && isNewUser) {
      // Unrecognized browser creating a new user gets a small base risk bias so any
      // secondary suspicious signal trips the stricter new-user threshold.
      riskScore += 10;
    }
  }

  // Stricter cutoff for new users than returning users on a known browser
  const blockThreshold = isNewUser ? 50 : params.knownBrowser ? 85 : 70;
  if (riskScore >= blockThreshold) {
    return {
      allowed: false,
      riskScore,
      reasons,
      userMessage:
        "We couldn't verify this sign-in request. Please refresh the page and try again.",
    };
  }

  return { allowed: true, riskScore, reasons };
}

// --- Cloudflare Turnstile Siteverify ---

export interface TurnstileSiteverifyResult {
  ok: boolean;
  reason?: string;
  errorCodes?: string[];
  ephemeralId?: string;
}

export function parseExpectedHostnames(
  configuredHostnames: string | undefined,
  issuerUrl: string,
  allowLocalhost: boolean,
): Set<string> {
  const out = new Set<string>();
  const raw = configuredHostnames?.trim();
  const candidates = raw
    ? raw.split(",").map((s) => s.trim().toLowerCase()).filter(Boolean)
    : (() => {
        try {
          return [new URL(issuerUrl).hostname.toLowerCase()];
        } catch {
          return [];
        }
      })();

  for (const host of candidates) {
    if (!allowLocalhost && (host === "localhost" || host === "127.0.0.1" || host === "::1")) {
      continue;
    }
    out.add(host);
  }
  return out;
}

export async function verifyTurnstileSiteverify(params: {
  secret: string;
  token: string | null | undefined;
  remoteIp?: string;
  expectedAction: string;
  expectedHostnames: Set<string>;
  fetchImpl?: typeof fetch;
}): Promise<TurnstileSiteverifyResult> {
  const token = typeof params.token === "string" ? params.token.trim() : "";
  if (!token || token.length > MAX_TURNSTILE_TOKEN_LENGTH) {
    return { ok: false, reason: "missing_or_invalid_token" };
  }
  if (params.expectedHostnames.size === 0) {
    return { ok: false, reason: "no_expected_hostnames" };
  }

  const form = new URLSearchParams({
    secret: params.secret,
    response: token,
  });
  if (params.remoteIp && params.remoteIp !== "unknown") {
    form.set("remoteip", params.remoteIp);
  }

  const doFetch = params.fetchImpl ?? fetch;
  let body: {
    success?: boolean;
    action?: string;
    hostname?: string;
    "error-codes"?: string[];
    metadata?: { ephemeral_id?: string };
  };

  try {
    const res = await doFetch(TURNSTILE_SITEVERIFY_URL, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      signal: AbortSignal.timeout(10_000),
      body: form,
    });
    if (!res.ok) {
      return { ok: false, reason: `siteverify_http_${res.status}` };
    }
    body = (await res.json()) as typeof body;
  } catch {
    return { ok: false, reason: "siteverify_network_error" };
  }

  if (body.success !== true) {
    return {
      ok: false,
      reason: "siteverify_rejected",
      errorCodes: Array.isArray(body["error-codes"]) ? body["error-codes"] : undefined,
    };
  }

  if (body.action !== params.expectedAction) {
    return { ok: false, reason: "action_mismatch" };
  }

  const hostname = typeof body.hostname === "string" ? body.hostname.toLowerCase() : "";
  if (!params.expectedHostnames.has(hostname)) {
    return { ok: false, reason: "hostname_mismatch" };
  }

  return {
    ok: true,
    ephemeralId:
      typeof body.metadata?.ephemeral_id === "string" ? body.metadata.ephemeral_id : undefined,
  };
}
