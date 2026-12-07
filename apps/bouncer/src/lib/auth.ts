import { recordAuditLog } from "./audit";
import {
  type LoginBotProof,
  buildKnownBrowserSetCookieHeader,
  enforceLoginBotGuard,
  isPrefetchOrScannerRequest,
  isSameOriginRequest,
} from "./bot-guard";
import {
  randomId,
  randomNumericCode,
  randomToken,
  sha256Base64Url,
  timingSafeEqual,
} from "./crypto";
import {
  getIssuer,
  getRegistryStub,
  getUserStub,
  isSuperadminEmail,
} from "./db";
import { sendMagicLinkEmail } from "./email";
import { canonicalEmailForRateLimit, isValidEmail, normalizeEmail } from "./email-address";
import { computeIpBindingHash, matchesIpBindingHash } from "./ip-binding";
import {
  RATE_LIMITS,
  enforceIpRateLimit,
  enforceRateLimit,
} from "./rate-limit";
import type { LoginTransferRecord } from "@/do/types";
import type { SessionAuthMethod } from "./impersonation-core";
import {
  type ClaimOutcome,
  type LoginTransferCode,
  LOGIN_TRANSFER_TOKEN_BYTES,
  LOGIN_TRANSFER_TOKEN_ROTATE_MS,
  LOGIN_TRANSFER_TOKEN_TTL_MS,
  LOGIN_TRANSFER_TTL_MS,
  isLoginTransferToken,
} from "./login-transfer-core";

export const SESSION_COOKIE_NAME = "bouncer_session";
export const REMEMBER_ME_TTL_MS = 30 * 24 * 60 * 60 * 1000; // 30 days
export const EPHEMERAL_SESSION_TTL_MS = 2 * 60 * 60 * 1000; // 2 hours
export const MAGIC_LINK_TTL_MS = 15 * 60 * 1000; // 15 minutes
export const MAX_MAGIC_CODE_ATTEMPTS = 5;

export interface AuthUser {
  id: string;
  email: string;
  name: string | null;
  firstName: string | null;
  lastName: string | null;
  dateOfBirth: string | null;
  isSuperadmin: boolean;
  createdAt: number;
  lastLoginAt: number;
}

export interface AuthSession {
  id: string;
  userId: string;
  rememberMe: boolean;
  userAgent: string | null;
  ipCountry: string | null;
  /** How the session was created; null on sessions from before it was recorded. */
  authMethod: SessionAuthMethod | null;
  createdAt: number;
  lastSeenAt: number;
  expiresAt: number;
}

export interface SessionWithUser {
  session: AuthSession;
  user: AuthUser;
}

export { isValidEmail, normalizeEmail };

const RETURN_TO_BASE = "https://bouncer.invalid";

/**
 * A `returnTo` as a path on Bouncer itself, else "/", to prevent open redirects. It is resolved
 * the way a browser resolves it, so a string that only looks relative (`/\\evil.example`,
 * `//evil.example`, one with a tab or newline) cannot leave Bouncer.
 */
export function sanitizeReturnTo(returnTo?: string | null): string {
  if (!returnTo || !returnTo.startsWith("/")) return "/";
  let url: URL;
  try {
    url = new URL(returnTo, RETURN_TO_BASE);
  } catch {
    return "/";
  }
  // A path that normalizes to "//host..." would read as another host the next time it is parsed.
  if (url.origin !== RETURN_TO_BASE || url.pathname.startsWith("//")) return "/";
  return `${url.pathname}${url.search}${url.hash}`;
}

export function parseCookieHeader(cookieHeader: string | null): Record<string, string> {
  const map: Record<string, string> = {};
  if (!cookieHeader) return map;
  for (const part of cookieHeader.split(";")) {
    const idx = part.indexOf("=");
    if (idx <= 0) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    try {
      map[key] = decodeURIComponent(val);
    } catch {
      map[key] = val;
    }
  }
  return map;
}

export function isSecureRequest(request?: Request): boolean {
  if (!request) return true;
  try {
    const url = new URL(request.url);
    return url.protocol === "https:";
  } catch {
    return true;
  }
}

export function buildSessionCookieHeader(
  rawToken: string,
  rememberMe: boolean,
  request?: Request,
): string {
  const parts = [
    `${SESSION_COOKIE_NAME}=${encodeURIComponent(rawToken)}`,
    "Path=/",
    "HttpOnly",
    "SameSite=Lax",
  ];
  if (isSecureRequest(request)) {
    parts.push("Secure");
  }
  // When rememberMe is true, persist cookie for 30 days.
  // When false, omit Max-Age so the browser treats it as a session-only cookie.
  if (rememberMe) {
    parts.push(`Max-Age=${Math.floor(REMEMBER_ME_TTL_MS / 1000)}`);
  }
  return parts.join("; ");
}

export function buildClearSessionCookieHeader(request?: Request): string {
  const parts = [
    `${SESSION_COOKIE_NAME}=`,
    "Path=/",
    "HttpOnly",
    "SameSite=Lax",
    "Max-Age=0",
    "Expires=Thu, 01 Jan 1970 00:00:00 GMT",
  ];
  if (isSecureRequest(request)) {
    parts.push("Secure");
  }
  return parts.join("; ");
}

export async function upsertUserByEmail(email: string): Promise<AuthUser> {
  const profile = await getRegistryStub().upsertUserByEmail(normalizeEmail(email), {
    touchLogin: true,
  });
  return {
    id: profile.id,
    email: profile.email,
    name: profile.name,
    firstName: profile.firstName ?? null,
    lastName: profile.lastName ?? null,
    dateOfBirth: profile.dateOfBirth ?? null,
    isSuperadmin: isSuperadminEmail(profile.email),
    createdAt: profile.createdAt,
    lastLoginAt: profile.lastLoginAt,
  };
}

export async function createSession(params: {
  user: AuthUser;
  rememberMe: boolean;
  /** How the user proved who they are (only a direct email proof can start an impersonation). */
  authMethod: SessionAuthMethod;
  request?: Request;
}): Promise<{ session: AuthSession; rawToken: string; cookieHeader: string }> {
  const now = Date.now();
  const ttl = params.rememberMe ? REMEMBER_ME_TTL_MS : EPHEMERAL_SESSION_TTL_MS;
  const expiresAt = now + ttl;
  const id = randomId("ses_", 12);
  const rawToken = randomToken(32);
  const tokenHash = await sha256Base64Url(rawToken);
  const userAgent = params.request?.headers.get("user-agent")?.slice(0, 240) ?? null;
  const ipCountry =
    params.request?.headers.get("cf-ipcountry") ??
    (params.request as { cf?: { country?: string } } | undefined)?.cf?.country ??
    null;

  const session = await getUserStub(params.user.id).createSession({
    id,
    tokenHash,
    rememberMe: params.rememberMe,
    userAgent,
    ipCountry,
    authMethod: params.authMethod,
    createdAt: now,
    expiresAt,
  });

  await getRegistryStub().registerSessionIndex({
    tokenHash,
    sessionId: id,
    userId: params.user.id,
    userEmail: params.user.email,
    rememberMe: params.rememberMe,
    userAgent,
    ipCountry,
    createdAt: now,
    expiresAt,
  });

  return {
    session,
    rawToken,
    cookieHeader: buildSessionCookieHeader(rawToken, params.rememberMe, params.request),
  };
}

export async function getSessionFromRequest(
  request: Request,
): Promise<SessionWithUser | null> {
  const cookies = parseCookieHeader(request.headers.get("cookie"));
  const rawToken = cookies[SESSION_COOKIE_NAME];
  if (!rawToken) return null;

  const tokenHash = await sha256Base64Url(rawToken);
  const idx = await getRegistryStub().lookupSessionByTokenHash(tokenHash);
  if (!idx) return null;

  const verified = await getUserStub(idx.userId).verifySession(tokenHash);
  if (!verified) return null;

  return {
    session: verified.session,
    user: {
      id: verified.profile.id,
      email: verified.profile.email,
      name: verified.profile.name,
      firstName: verified.profile.firstName ?? null,
      lastName: verified.profile.lastName ?? null,
      dateOfBirth: verified.profile.dateOfBirth ?? null,
      isSuperadmin: isSuperadminEmail(verified.profile.email),
      createdAt: verified.profile.createdAt,
      lastLoginAt: verified.profile.lastLoginAt,
    },
  };
}

export async function revokeSessionById(userId: string, sessionId: string): Promise<void> {
  await Promise.all([
    getUserStub(userId).revokeSession(sessionId),
    getRegistryStub().markSessionRevoked(sessionId),
  ]);
}

export async function startMagicLinkChallenge(params: {
  email: string;
  rememberMe: boolean;
  returnTo?: string | null;
  /** Names the app the sign-in continues to (from the sanitized `returnTo`), after admission. */
  resolveAppName?: (returnTo: string) => Promise<string | null>;
  botProof?: LoginBotProof;
  request: Request;
}): Promise<{
  challengeId: string;
  pollToken: string;
  email: string;
  expiresAt: number;
}> {
  const email = normalizeEmail(params.email);
  if (!isValidEmail(email)) {
    throw new Error("Please enter a valid email address.");
  }

  const registry = getRegistryStub();
  const existingUser = await registry.findUserByEmail(email);
  const isNewUser = existingUser === null;

  // Enforce per-inbox (canonicalized across +tags and Gmail dots) and per-IP rate limits.
  await enforceRateLimit({
    request: params.request,
    binding: RATE_LIMITS.magicSendEmail,
    key: canonicalEmailForRateLimit(email),
    message: "Too many sign-in emails sent to this address. Try again shortly.",
  });
  await enforceIpRateLimit(
    params.request,
    RATE_LIMITS.magicSendIp,
    "Too many sign-in requests from this IP. Try again shortly.",
  );
  if (isNewUser) {
    await enforceIpRateLimit(
      params.request,
      RATE_LIMITS.magicNewUserIp,
      "Too many new-account sign-in requests from this IP. Try again shortly.",
    );
  }

  const { ipHash } = await enforceLoginBotGuard({
    email,
    isExistingUser: !isNewUser,
    request: params.request,
    proof: params.botProof,
  });

  const challengeId = randomId("chg_", 12);
  const rawToken = randomToken(32);
  const rawCode = randomNumericCode(6);
  const pollToken = randomToken(24);
  const now = Date.now();
  const expiresAt = now + MAGIC_LINK_TTL_MS;
  const returnTo = sanitizeReturnTo(params.returnTo);

  const [tokenHash, codeHash, pollTokenHash] = await Promise.all([
    sha256Base64Url(rawToken),
    sha256Base64Url(rawCode),
    sha256Base64Url(pollToken),
  ]);

  // Supersede older pending links/codes for this email so at most one challenge is live at a time.
  await registry.supersedePendingMagicChallenges(email);
  await registry.createMagicChallenge({
    id: challengeId,
    email,
    tokenHash,
    codeHash,
    pollTokenHash,
    createdIpHash: ipHash,
    rememberMe: params.rememberMe,
    returnTo,
    status: "pending",
    verifiedUserId: null,
    attempts: 0,
    createdAt: now,
    expiresAt,
  });

  const issuer = getIssuer(params.request);
  const magicLink = `${issuer}/magic?token=${encodeURIComponent(rawToken)}`;

  const appName = (await params.resolveAppName?.(returnTo)) ?? null;
  await sendMagicLinkEmail({
    to: email,
    magicLink,
    code: rawCode,
    appName,
    rememberMe: params.rememberMe,
  });

  await recordAuditLog({
    action: "auth.magic_link_requested",
    category: "auth",
    actor: { type: "user", email, label: email },
    target: { type: "magic_challenge", id: challengeId, label: email },
    request: params.request,
    metadata: {
      rememberMe: params.rememberMe,
      appName,
    },
  });

  return {
    challengeId,
    pollToken,
    email,
    expiresAt,
  };
}

export async function verifyMagicLinkToken(params: {
  token: string;
  request: Request;
}): Promise<{
  user: AuthUser;
  session: AuthSession;
  cookieHeader: string;
  knownBrowserCookieHeader: string;
  returnTo: string;
}> {
  if (isPrefetchOrScannerRequest(params.request)) {
    throw new Error("Please open this sign-in link directly in your browser.");
  }
  if (!isSameOriginRequest(params.request, getIssuer(params.request))) {
    throw new Error("Invalid sign-in request origin.");
  }

  await enforceIpRateLimit(
    params.request,
    RATE_LIMITS.magicVerifyIp,
    "Too many verification attempts. Try again shortly.",
  );
  const registry = getRegistryStub();
  const now = Date.now();
  const tokenHash = await sha256Base64Url(params.token);

  const challenge = await registry.getMagicChallengeByTokenHash(tokenHash);
  if (!challenge) {
    throw new Error("Invalid or unknown magic link.");
  }
  if (challenge.expiresAt <= now) {
    throw new Error("This magic link has expired. Please request a new one.");
  }
  if (challenge.status === "superseded") {
    throw new Error("A newer sign-in link was requested. Please use the latest email.");
  }
  if (challenge.status === "locked") {
    throw new Error("This sign-in session was locked after too many incorrect attempts. Please request a new link.");
  }
  if (challenge.status !== "pending") {
    throw new Error("This magic link has already been used.");
  }

  const user = await upsertUserByEmail(challenge.email);

  const transitioned = await registry.transitionMagicChallenge({
    id: challenge.id,
    fromStatus: "pending",
    toStatus: "verified",
    verifiedUserId: user.id,
  });
  if (!transitioned) {
    throw new Error("This magic link has already been used.");
  }

  const [{ session, cookieHeader }, knownBrowserCookieHeader] = await Promise.all([
    createSession({
      authMethod: "email_link",
      user,
      rememberMe: challenge.rememberMe,
      request: params.request,
    }),
    buildKnownBrowserSetCookieHeader(params.request),
  ]);

  await recordAuditLog({
    action: "auth.login_magic_link",
    category: "auth",
    actor: { type: "user", id: user.id, email: user.email, label: user.email },
    target: { type: "session", id: session.id, label: user.email },
    request: params.request,
    metadata: { rememberMe: challenge.rememberMe },
  });

  return {
    user,
    session,
    cookieHeader,
    knownBrowserCookieHeader,
    returnTo: sanitizeReturnTo(challenge.returnTo),
  };
}

export async function verifyMagicCode(params: {
  challengeId: string;
  pollToken: string;
  code: string;
  request: Request;
}): Promise<{
  user: AuthUser;
  session: AuthSession;
  cookieHeader: string;
  knownBrowserCookieHeader: string;
  returnTo: string;
}> {
  if (!isSameOriginRequest(params.request, getIssuer(params.request))) {
    throw new Error("Invalid sign-in request origin.");
  }

  await enforceIpRateLimit(
    params.request,
    RATE_LIMITS.magicVerifyIp,
    "Too many verification attempts. Try again shortly.",
  );
  const registry = getRegistryStub();
  const now = Date.now();
  const cleanedCode = params.code.replace(/\s+/g, "");
  if (!/^\d{6}$/.test(cleanedCode)) {
    throw new Error("Please enter the 6-digit code from your email.");
  }

  const challenge = await registry.getMagicChallengeById(params.challengeId);
  if (!challenge) {
    throw new Error("Sign-in session not found. Please start again.");
  }

  const [pollHash, requestIpHash] = await Promise.all([
    sha256Base64Url(params.pollToken),
    computeIpBindingHash(params.request),
  ]);
  if (!timingSafeEqual(pollHash, challenge.pollTokenHash)) {
    throw new Error("Invalid sign-in session.");
  }
  if (challenge.expiresAt <= now) {
    throw new Error("This code has expired. Please request a new magic link.");
  }
  if (challenge.status === "superseded") {
    throw new Error("A newer sign-in code was requested. Please use the latest email.");
  }
  if (challenge.status === "locked" || challenge.attempts >= MAX_MAGIC_CODE_ATTEMPTS) {
    throw new Error("Too many incorrect attempts. Please request a new magic link.");
  }
  if (challenge.status !== "pending") {
    throw new Error("This sign-in code has already been used.");
  }

  // Lock 6-digit sign-in code redemption to the IP address that requested it.
  if (!matchesIpBindingHash(challenge.createdIpHash, requestIpHash)) {
    await registry.incrementMagicAttempts(challenge.id, MAX_MAGIC_CODE_ATTEMPTS);
    console.warn(
      JSON.stringify({
        event: "bouncer.login.code_ip_mismatch",
        challengeId: challenge.id,
      }),
    );
    throw new Error(
      "This sign-in code can only be used from the same IP address where it was requested. Please request a new code.",
    );
  }

  const providedHash = await sha256Base64Url(cleanedCode);
  if (!timingSafeEqual(providedHash, challenge.codeHash)) {
    const attempts = await registry.incrementMagicAttempts(challenge.id, MAX_MAGIC_CODE_ATTEMPTS);
    await recordAuditLog({
      action: "auth.login_code_failed",
      category: "auth",
      actor: { type: "user", email: challenge.email, label: challenge.email },
      target: { type: "magic_challenge", id: challenge.id, label: challenge.email },
      request: params.request,
      metadata: { attempts },
    });
    throw new Error("Incorrect code. Please check your email and try again.");
  }

  const user = await upsertUserByEmail(challenge.email);
  const transitioned = await registry.transitionMagicChallenge({
    id: challenge.id,
    fromStatus: "pending",
    toStatus: "consumed",
    verifiedUserId: user.id,
  });
  if (!transitioned) {
    throw new Error("This sign-in code has already been used.");
  }

  const [{ session, cookieHeader }, knownBrowserCookieHeader] = await Promise.all([
    createSession({
      authMethod: "email_code",
      user,
      rememberMe: challenge.rememberMe,
      request: params.request,
    }),
    buildKnownBrowserSetCookieHeader(params.request),
  ]);

  await recordAuditLog({
    action: "auth.login_magic_code",
    category: "auth",
    actor: { type: "user", id: user.id, email: user.email, label: user.email },
    target: { type: "session", id: session.id, label: user.email },
    request: params.request,
    metadata: { rememberMe: challenge.rememberMe },
  });

  return {
    user,
    session,
    cookieHeader,
    knownBrowserCookieHeader,
    returnTo: sanitizeReturnTo(challenge.returnTo),
  };
}

export async function pollMagicChallengeStatus(params: {
  challengeId: string;
  pollToken: string;
  request: Request;
}): Promise<
  | { status: "pending" }
  | { status: "expired" }
  | { status: "consumed" }
  | {
      status: "authenticated";
      returnTo: string;
      cookieHeader: string;
      knownBrowserCookieHeader: string;
      user: AuthUser;
    }
> {
  const registry = getRegistryStub();
  const now = Date.now();
  const challenge = await registry.getMagicChallengeById(params.challengeId);

  if (!challenge) {
    return { status: "expired" };
  }

  const [pollHash, requestIpHash] = await Promise.all([
    sha256Base64Url(params.pollToken),
    computeIpBindingHash(params.request),
  ]);
  if (!timingSafeEqual(pollHash, challenge.pollTokenHash)) {
    return { status: "expired" };
  }
  if (!matchesIpBindingHash(challenge.createdIpHash, requestIpHash)) {
    return { status: "expired" };
  }

  if (challenge.status === "consumed") {
    return { status: "consumed" };
  }

  if (
    challenge.expiresAt <= now ||
    challenge.status === "superseded" ||
    challenge.status === "locked"
  ) {
    return { status: "expired" };
  }

  if (challenge.status === "verified" && challenge.verifiedUserId) {
    const claimed = await registry.transitionMagicChallenge({
      id: challenge.id,
      fromStatus: "verified",
      toStatus: "consumed",
    });
    if (!claimed) {
      return { status: "consumed" };
    }

    const user = await upsertUserByEmail(challenge.email);
    const [{ session, cookieHeader }, knownBrowserCookieHeader] = await Promise.all([
      createSession({
        authMethod: "email_poll",
        user,
        rememberMe: challenge.rememberMe,
        request: params.request,
      }),
      buildKnownBrowserSetCookieHeader(params.request),
    ]);

    await recordAuditLog({
      action: "auth.login_magic_poll",
      category: "auth",
      actor: { type: "user", id: user.id, email: user.email, label: user.email },
      target: { type: "session", id: session.id, label: user.email },
      request: params.request,
      metadata: { rememberMe: challenge.rememberMe },
    });

    return {
      status: "authenticated",
      returnTo: sanitizeReturnTo(challenge.returnTo),
      cookieHeader,
      knownBrowserCookieHeader,
      user,
    };
  }

  return { status: "pending" };
}

// --- Scan-to-Sign-In Login Transfer (see login-transfer-core.ts) ---

export function summarizeUserAgent(ua: string | null | undefined): string {
  if (!ua) return "Unknown browser";
  const os = /iPhone|iPad/i.test(ua)
    ? "iOS"
    : /Android/i.test(ua)
      ? "Android"
      : /Mac OS X|Macintosh/i.test(ua)
        ? "macOS"
        : /Windows/i.test(ua)
          ? "Windows"
          : /Linux/i.test(ua)
            ? "Linux"
            : "Device";
  const browser = /Edg\//i.test(ua)
    ? "Edge"
    : /Firefox\//i.test(ua)
      ? "Firefox"
      : /Chrome\//i.test(ua)
        ? "Chrome"
        : /Safari\//i.test(ua)
          ? "Safari"
          : "Browser";
  return `${os} · ${browser}`;
}

async function issueLoginTransferToken(now: number): Promise<{
  code: LoginTransferCode;
  tokenHash: string;
  tokenExpiresAt: number;
}> {
  const token = randomToken(LOGIN_TRANSFER_TOKEN_BYTES);
  return {
    code: { token, rotateInMs: LOGIN_TRANSFER_TOKEN_ROTATE_MS },
    tokenHash: await sha256Base64Url(token),
    tokenExpiresAt: now + LOGIN_TRANSFER_TOKEN_TTL_MS,
  };
}

async function loadLoginTransferForPoller(params: {
  transferId: string;
  pollToken: string;
  request?: Request;
}): Promise<LoginTransferRecord | null> {
  const transfer = await getRegistryStub().getLoginTransferById(params.transferId);
  if (!transfer) return null;
  const pollHash = await sha256Base64Url(params.pollToken);
  if (!timingSafeEqual(pollHash, transfer.pollTokenHash)) return null;
  if (params.request) {
    const requestIpHash = await computeIpBindingHash(params.request);
    if (!matchesIpBindingHash(transfer.createdIpHash, requestIpHash)) return null;
  }
  return transfer;
}

export async function startLoginTransfer(params: {
  rememberMe: boolean;
  returnTo?: string | null;
  /** Names the app the sign-in continues to (from the sanitized `returnTo`), after admission. */
  resolveAppName?: (returnTo: string) => Promise<string | null>;
  request: Request;
}): Promise<{
  transferId: string;
  pollToken: string;
  code: LoginTransferCode;
}> {
  if (!isSameOriginRequest(params.request, getIssuer(params.request))) {
    throw new Error("Invalid sign-in request origin.");
  }

  await enforceIpRateLimit(
    params.request,
    RATE_LIMITS.transferCreateIp,
    "Too many scan sign-in codes requested. Try again shortly.",
  );

  const returnTo = sanitizeReturnTo(params.returnTo);
  const transferId = randomId("xfr_", 12);
  const pollToken = randomToken(24);
  const now = Date.now();
  const targetCountry =
    params.request.headers.get("cf-ipcountry") ??
    (params.request as { cf?: { country?: string } }).cf?.country ??
    null;

  const [first, pollTokenHash, createdIpHash] = await Promise.all([
    issueLoginTransferToken(now),
    sha256Base64Url(pollToken),
    computeIpBindingHash(params.request),
  ]);

  await getRegistryStub().createLoginTransfer(
    {
      id: transferId,
      pollTokenHash,
      claimedTokenHash: null,
      createdIpHash,
      rememberMe: params.rememberMe,
      returnTo,
      appName: (await params.resolveAppName?.(returnTo)) ?? null,
      targetUserAgent: params.request.headers.get("user-agent")?.slice(0, 240) ?? null,
      targetCountry,
      status: "pending",
      approvedUserId: null,
      approvedEmail: null,
      createdAt: now,
      expiresAt: now + LOGIN_TRANSFER_TTL_MS,
    },
    { tokenHash: first.tokenHash, expiresAt: first.tokenExpiresAt },
  );

  return { transferId, pollToken, code: first.code };
}

/**
 * Re-keys the QR code of a transfer that is still waiting for a scan. Returns
 * null once the transfer was scanned, decided, or expired; polling says which.
 */
export async function rotateLoginTransferToken(params: {
  transferId: string;
  pollToken: string;
  request?: Request;
}): Promise<LoginTransferCode | null> {
  const transfer = await loadLoginTransferForPoller(params);
  if (!transfer) return null;
  const now = Date.now();
  const next = await issueLoginTransferToken(now);
  const rotated = await getRegistryStub().rotateLoginTransferToken({
    id: transfer.id,
    tokenHash: next.tokenHash,
    tokenExpiresAt: next.tokenExpiresAt,
    now,
  });
  return rotated ? next.code : null;
}

export async function updateLoginTransferRememberMe(params: {
  transferId: string;
  pollToken: string;
  rememberMe: boolean;
  request?: Request;
}): Promise<void> {
  const transfer = await loadLoginTransferForPoller(params);
  if (!transfer || transfer.status !== "pending") return;
  await getRegistryStub().updateLoginTransferRememberMe(transfer.id, params.rememberMe);
}

const CLAIM_ERRORS: Record<Exclude<ClaimOutcome, "claimed">, string> = {
  not_found: "This sign-in code is not valid. Scan the code on the other screen again.",
  expired: "This sign-in code expired. Scan the code on the other screen again.",
  used: "This sign-in code was already used.",
};

/**
 * Called by the phone as soon as it opens a scanned QR code, before the user
 * is necessarily signed in there, so the code cannot go stale during sign-in.
 */
export async function claimLoginTransfer(params: {
  token: string;
  request: Request;
}): Promise<{ valid: true } | { valid: false; error: string }> {
  await enforceIpRateLimit(
    params.request,
    RATE_LIMITS.transferActionIp,
    "Too many scan attempts. Try again shortly.",
  );
  if (!isLoginTransferToken(params.token)) {
    return { valid: false, error: CLAIM_ERRORS.not_found };
  }
  const outcome = await getRegistryStub().claimLoginTransfer({
    tokenHash: await sha256Base64Url(params.token),
    now: Date.now(),
  });
  return outcome === "claimed" ? { valid: true } : { valid: false, error: CLAIM_ERRORS[outcome] };
}

/** The transfer a phone claimed with this token, while it still awaits the phone's decision. */
async function loadClaimedLoginTransfer(token: string): Promise<LoginTransferRecord | null> {
  if (!isLoginTransferToken(token)) return null;
  const transfer = await getRegistryStub().getLoginTransferByClaimedTokenHash(
    await sha256Base64Url(token),
  );
  if (!transfer || transfer.status !== "scanned" || transfer.expiresAt <= Date.now()) {
    return null;
  }
  return transfer;
}

export async function lookupLoginTransferByToken(params: {
  token: string;
  request: Request;
}): Promise<
  | {
      valid: true;
      appName: string | null;
      targetDevice: string;
      targetCountry: string | null;
      rememberMe: boolean;
    }
  | { valid: false; error: string }
> {
  await enforceIpRateLimit(
    params.request,
    RATE_LIMITS.transferActionIp,
    "Too many scan attempts. Try again shortly.",
  );

  const transfer = await loadClaimedLoginTransfer(params.token);
  if (!transfer) {
    return { valid: false, error: "This sign-in code is invalid, expired, or already used." };
  }
  return {
    valid: true,
    appName: transfer.appName,
    targetDevice: summarizeUserAgent(transfer.targetUserAgent),
    targetCountry: transfer.targetCountry,
    rememberMe: transfer.rememberMe,
  };
}

export async function approveLoginTransferByToken(params: {
  token: string;
  approve: boolean;
  user: AuthUser;
  request: Request;
}): Promise<{ status: "approved" | "denied" }> {
  await enforceIpRateLimit(
    params.request,
    RATE_LIMITS.transferActionIp,
    "Too many scan attempts. Try again shortly.",
  );

  const transfer = await loadClaimedLoginTransfer(params.token);
  if (!transfer) {
    throw new Error("This sign-in code is invalid, expired, or already used.");
  }

  const nextStatus = params.approve ? "approved" : "denied";
  const ok = await getRegistryStub().transitionLoginTransfer({
    id: transfer.id,
    fromStatus: "scanned",
    toStatus: nextStatus,
    approvedUserId: params.user.id,
    approvedEmail: params.user.email,
  });
  if (!ok) {
    throw new Error("This sign-in code has already been used.");
  }

  await recordAuditLog({
    action: params.approve ? "auth.login_transfer_approved" : "auth.login_transfer_denied",
    category: "auth",
    actor: { type: "user", id: params.user.id, email: params.user.email, label: params.user.email },
    target: { type: "login_transfer", id: transfer.id, label: transfer.appName ?? "Bouncer" },
    request: params.request,
    metadata: {
      rememberMe: transfer.rememberMe,
      targetCountry: transfer.targetCountry,
    },
  });

  return { status: nextStatus };
}

export async function pollLoginTransferStatus(params: {
  transferId: string;
  pollToken: string;
  request: Request;
}): Promise<
  | { status: "pending" }
  | { status: "scanned" }
  | { status: "denied" }
  | { status: "expired" }
  | { status: "consumed" }
  | {
      status: "authenticated";
      returnTo: string;
      cookieHeader: string;
      knownBrowserCookieHeader: string;
      user: AuthUser;
    }
> {
  const registry = getRegistryStub();
  const transfer = await loadLoginTransferForPoller(params);
  if (!transfer) {
    return { status: "expired" };
  }

  if (transfer.status === "consumed") {
    return { status: "consumed" };
  }
  if (transfer.status === "denied") {
    return { status: "denied" };
  }
  if (transfer.expiresAt <= Date.now()) {
    return { status: "expired" };
  }

  if (transfer.status === "approved" && transfer.approvedEmail) {
    const claimed = await registry.transitionLoginTransfer({
      id: transfer.id,
      fromStatus: "approved",
      toStatus: "consumed",
    });
    if (!claimed) {
      return { status: "consumed" };
    }

    const user = await upsertUserByEmail(transfer.approvedEmail);
    const [{ session, cookieHeader }, knownBrowserCookieHeader] = await Promise.all([
      createSession({
        authMethod: "transfer",
        user,
        rememberMe: transfer.rememberMe,
        request: params.request,
      }),
      buildKnownBrowserSetCookieHeader(params.request),
    ]);

    await recordAuditLog({
      action: "auth.login_scan",
      category: "auth",
      actor: { type: "user", id: user.id, email: user.email, label: user.email },
      target: { type: "session", id: session.id, label: user.email },
      request: params.request,
      metadata: {
        rememberMe: transfer.rememberMe,
        transferId: transfer.id,
      },
    });

    return {
      status: "authenticated",
      returnTo: sanitizeReturnTo(transfer.returnTo),
      cookieHeader,
      knownBrowserCookieHeader,
      user,
    };
  }

  return { status: transfer.status === "scanned" ? "scanned" : "pending" };
}
