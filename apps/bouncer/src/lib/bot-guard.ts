import { randomToken, sha256Base64Url } from "./crypto";
import { getEnv, getIssuer, getRegistryStub, isDevMode } from "./db";
import { computeIpBindingHash, matchesIpBindingHash } from "./ip-binding";
import { getClientIp } from "./rate-limit-core";
import {
  KNOWN_BROWSER_COOKIE_NAME,
  LOGIN_CHALLENGE_TTL_MS,
  TURNSTILE_LOGIN_ACTION,
  assessLoginBotRisk,
  buildKnownBrowserCookieHeader,
  choosePowDifficulty,
  extractEdgeSignals,
  isSameOriginRequest,
  parseExpectedHostnames,
  signKnownBrowserToken,
  signLoginChallengeToken,
  verifyKnownBrowserToken,
  verifyLoginChallengeToken,
  verifyPowSolution,
  verifyTurnstileSiteverify,
} from "./bot-guard-core";

export {
  KNOWN_BROWSER_COOKIE_NAME,
  TURNSTILE_LOGIN_ACTION,
  isPrefetchOrScannerRequest,
  isSameOriginRequest,
} from "./bot-guard-core";

export class BotCheckError extends Error {
  constructor(
    message: string,
    public readonly reasons: string[] = [],
  ) {
    super(message);
    this.name = "BotCheckError";
  }
}

export interface LoginChallengeConfig {
  challengeToken: string;
  powSalt: string;
  powBits: number;
  turnstileSiteKey: string | null;
}

export interface LoginBotProof {
  challengeToken?: string | null;
  powNonce?: string | null;
  turnstileToken?: string | null;
  honeypot?: string | null;
  webdriver?: boolean;
}

function parseCookieValue(cookieHeader: string | null, name: string): string | undefined {
  if (!cookieHeader) return undefined;
  for (const part of cookieHeader.split(";")) {
    const idx = part.indexOf("=");
    if (idx <= 0) continue;
    if (part.slice(0, idx).trim() !== name) continue;
    const raw = part.slice(idx + 1).trim();
    try {
      return decodeURIComponent(raw);
    } catch {
      return raw;
    }
  }
  return undefined;
}

function isSecureRequest(request?: Request): boolean {
  if (!request) return true;
  try {
    return new URL(request.url).protocol === "https:";
  } catch {
    return true;
  }
}

/**
 * In development, strict browser automation & dwell-time heuristics apply only when the request
 * asks for them (`x-bouncer-enforce-bot-check: 1`) so Playwright e2e tests run normally while
 * still exercising the real bot-guard enforcement path in dedicated security tests.
 */
export function shouldEnforceBotHeuristics(request?: Request): boolean {
  if (!isDevMode()) return true;
  return request?.headers.get("x-bouncer-enforce-bot-check") === "1";
}

async function getBotSigningSecret(): Promise<string> {
  const key = await getRegistryStub().ensureSigningKey();
  return key.pairwiseSecret;
}

export function getTurnstileConfig(): {
  siteKey: string | null;
  secretKey: string | null;
  configured: boolean;
} {
  const env = getEnv();
  const siteKey = env.TURNSTILE_SITE_KEY?.trim() || null;
  const secretKey = env.TURNSTILE_SECRET_KEY?.trim() || null;
  // In DEV_MODE, only enable Turnstile when TURNSTILE_SECRET_KEY is also explicitly provided
  // (e.g. via .dev.vars), so local dev & Playwright e2e don't inherit production's sitekey alone.
  if (isDevMode() && !secretKey) {
    return { siteKey: null, secretKey: null, configured: false };
  }
  return {
    siteKey,
    secretKey,
    // Fail closed in production if either key is configured
    configured: Boolean(siteKey || secretKey),
  };
}

export async function hasKnownBrowserCookie(request: Request): Promise<boolean> {
  const raw = parseCookieValue(request.headers.get("cookie"), KNOWN_BROWSER_COOKIE_NAME);
  if (!raw) return false;
  const secret = await getBotSigningSecret();
  return verifyKnownBrowserToken(raw, secret);
}

export async function buildKnownBrowserSetCookieHeader(request?: Request): Promise<string> {
  const secret = await getBotSigningSecret();
  const token = await signKnownBrowserToken(secret);
  return buildKnownBrowserCookieHeader(token, isSecureRequest(request));
}

/**
 * Issues a short-lived IP-bound signed form challenge with adaptive SHA-256 Proof-of-Work
 * difficulty and optional Turnstile sitekey for `MagicLoginCard`.
 */
export async function issueLoginChallenge(request: Request): Promise<LoginChallengeConfig> {
  const [secret, ipHash, knownBrowser] = await Promise.all([
    getBotSigningSecret(),
    computeIpBindingHash(request),
    hasKnownBrowserCookie(request),
  ]);
  const signals = extractEdgeSignals(request);
  const powBits = choosePowDifficulty(signals, knownBrowser);
  const nonce = randomToken(18);
  const challengeToken = await signLoginChallengeToken(
    {
      v: 1,
      n: nonce,
      iat: Date.now(),
      ip: ipHash,
      bits: powBits,
      kb: knownBrowser,
    },
    secret,
  );
  const { siteKey } = getTurnstileConfig();

  return {
    challengeToken,
    powSalt: nonce,
    powBits,
    turnstileSiteKey: siteKey,
  };
}

function logBotRejection(params: {
  reasons: string[];
  isNewUser: boolean;
  riskScore?: number;
  signals: ReturnType<typeof extractEdgeSignals>;
  ipHashPrefix: string;
}) {
  console.warn(
    JSON.stringify({
      event: "bouncer.login.bot_blocked",
      reasons: params.reasons,
      isNewUser: params.isNewUser,
      riskScore: params.riskScore,
      country: params.signals.country,
      asn: params.signals.asn,
      botScore: params.signals.botScore,
      ipHashPrefix: params.ipHashPrefix,
    }),
  );
}

/**
 * Runs all layered bot defenses before Bouncer sends a magic-link email:
 * 1. Same-origin / CSRF check (strict explicit browser header check for new users).
 * 2. Honeypot & disposable email check.
 * 3. Cloudflare Turnstile `siteverify` (fail-closed whenever Turnstile is configured).
 * 4. IP-bound signed form challenge + single-use nonce + SHA-256 Proof-of-Work verification.
 * 5. Layered edge & behavioral risk assessment (significantly stricter for new users).
 */
export async function enforceLoginBotGuard(params: {
  email: string;
  isExistingUser: boolean;
  request: Request;
  proof?: LoginBotProof;
  fetchImpl?: typeof fetch;
}): Promise<{ ipHash: string; knownBrowser: boolean }> {
  const { email, isExistingUser, request, proof } = params;
  const isNewUser = !isExistingUser;
  const enforceHeuristics = shouldEnforceBotHeuristics(request);
  const issuerOrigin = getIssuer(request);
  const signals = extractEdgeSignals(request);
  const [ipHash, secret, knownBrowser] = await Promise.all([
    computeIpBindingHash(request),
    getBotSigningSecret(),
    hasKnownBrowserCookie(request),
  ]);
  const ipHashPrefix = ipHash.slice(0, 12);

  // 1. Same-origin check (strict explicit header requirement for new users when heuristics enabled)
  if (!isSameOriginRequest(request, issuerOrigin, enforceHeuristics && isNewUser)) {
    logBotRejection({ reasons: ["cross_origin_or_missing_origin"], isNewUser, signals, ipHashPrefix });
    throw new BotCheckError(
      "Sign-in requests must come from the Bouncer sign-in page.",
      ["cross_origin_or_missing_origin"],
    );
  }

  // 2. Turnstile verification (canonical fail-closed server-side siteverify when configured)
  const turnstile = getTurnstileConfig();
  let turnstilePassed = false;
  if (turnstile.configured) {
    if (!turnstile.secretKey) {
      logBotRejection({ reasons: ["turnstile_misconfigured"], isNewUser, signals, ipHashPrefix });
      throw new BotCheckError(
        "Bot verification is temporarily unavailable. Please try again shortly.",
        ["turnstile_misconfigured"],
      );
    }
    const expectedHostnames = parseExpectedHostnames(
      getEnv().TURNSTILE_HOSTNAMES,
      issuerOrigin,
      isDevMode(),
    );
    const verification = await verifyTurnstileSiteverify({
      secret: turnstile.secretKey,
      token: proof?.turnstileToken,
      remoteIp: getClientIp(request),
      expectedAction: TURNSTILE_LOGIN_ACTION,
      expectedHostnames,
      fetchImpl: params.fetchImpl,
    });
    if (!verification.ok) {
      const reason = `turnstile_${verification.reason ?? "failed"}`;
      logBotRejection({ reasons: [reason], isNewUser, signals, ipHashPrefix });
      throw new BotCheckError(
        "Please complete the human verification check and try again.",
        [reason],
      );
    }
    turnstilePassed = true;
  }

  // 3. Verify signed form challenge + IP binding + PoW + single-use nonce (always required)
  let dwellMs: number | null = null;
  const rawChallengeToken = proof?.challengeToken?.trim() ?? "";
  if (!rawChallengeToken) {
    logBotRejection({ reasons: ["missing_challenge_token"], isNewUser, signals, ipHashPrefix });
    throw new BotCheckError(
      "Verification challenge expired or missing. Please refresh the page and try again.",
      ["missing_challenge_token"],
    );
  }
  {
    const now = Date.now();
    const payload = await verifyLoginChallengeToken(rawChallengeToken, secret, now);
    if (!payload) {
      logBotRejection({ reasons: ["invalid_or_expired_challenge"], isNewUser, signals, ipHashPrefix });
      throw new BotCheckError(
        "Verification challenge expired. Please refresh the page and try again.",
        ["invalid_or_expired_challenge"],
      );
    }
    if (!matchesIpBindingHash(payload.ip, ipHash)) {
      logBotRejection({ reasons: ["challenge_ip_mismatch"], isNewUser, signals, ipHashPrefix });
      throw new BotCheckError(
        "Your network changed before submitting. Please refresh the page and try again.",
        ["challenge_ip_mismatch"],
      );
    }
    const powNonce = proof?.powNonce?.trim() ?? "";
    if (!verifyPowSolution(payload.n, powNonce, payload.bits)) {
      logBotRejection({ reasons: ["invalid_pow_solution"], isNewUser, signals, ipHashPrefix });
      throw new BotCheckError(
        "Browser verification failed. Please refresh the page and try again.",
        ["invalid_pow_solution"],
      );
    }
    const nonceHash = await sha256Base64Url(`bot-nonce:v1:${payload.n}`);
    const fresh = await getRegistryStub().consumeBotNonce(nonceHash, payload.iat + LOGIN_CHALLENGE_TTL_MS);
    if (!fresh) {
      logBotRejection({ reasons: ["replayed_challenge_nonce"], isNewUser, signals, ipHashPrefix });
      throw new BotCheckError(
        "This verification challenge was already used. Please try again.",
        ["replayed_challenge_nonce"],
      );
    }
    dwellMs = Math.max(0, now - payload.iat);
  }

  // 4. Layered risk evaluation (honeypot, disposable email, CF signals, UA, webdriver, dwell time)
  const decision = assessLoginBotRisk({
    email,
    isExistingUser,
    knownBrowser,
    signals,
    honeypot: proof?.honeypot,
    webdriver: proof?.webdriver,
    dwellMs,
    turnstilePassed,
    enforceHeuristics,
  });

  if (!decision.allowed) {
    logBotRejection({
      reasons: decision.reasons,
      isNewUser,
      riskScore: decision.riskScore,
      signals,
      ipHashPrefix,
    });
    throw new BotCheckError(
      decision.userMessage ?? "Automated sign-in requests are not allowed.",
      decision.reasons,
    );
  }

  return { ipHash, knownBrowser };
}
