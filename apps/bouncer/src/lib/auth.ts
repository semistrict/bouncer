import { accountContextForReturnTo } from "./accounts-core";
import { BrowserAccounts } from "./accounts";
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
import { getIssuer, getRegistryStub } from "./db";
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
  type LoginTransferDirection,
  LOGIN_TRANSFER_TOKEN_BYTES,
  LOGIN_TRANSFER_TOKEN_ROTATE_MS,
  LOGIN_TRANSFER_TOKEN_TTL_MS,
  LOGIN_TRANSFER_TTL_MS,
  formatConfirmCode,
  isLoginTransferToken,
} from "./login-transfer-core";
import { type AuthSession, type AuthUser, authUserFromProfile, createSession } from "./sessions";

export const MAGIC_LINK_TTL_MS = 15 * 60 * 1000; // 15 minutes
export const MAX_MAGIC_CODE_ATTEMPTS = 5;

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

export async function upsertUserByEmail(email: string): Promise<AuthUser> {
  const profile = await getRegistryStub().upsertUserByEmail(normalizeEmail(email), {
    touchLogin: true,
  });
  return authUserFromProfile(profile);
}

/** A completed sign-in: the cookies that sign the browser in, and where it continues. */
export interface SignedIn {
  user: AuthUser;
  session: AuthSession;
  setCookies: string[];
  returnTo: string;
}

/**
 * Signs `user` in to the browser of `request` with a new session: adds the account (chosen for
 * where the sign-in continues, `returnTo`; accounts-core.ts) and marks the browser as returning.
 */
async function signInBrowser(params: {
  user: AuthUser;
  rememberMe: boolean;
  authMethod: SessionAuthMethod;
  returnTo: string;
  request: Request;
}): Promise<SignedIn> {
  const [{ session, rawToken }, knownBrowserCookieHeader] = await Promise.all([
    createSession(params),
    buildKnownBrowserSetCookieHeader(params.request),
  ]);
  const accountCookies = await BrowserAccounts.fromRequest(params.request).add(
    { user: params.user, session, rawToken },
    accountContextForReturnTo(params.returnTo),
  );
  return {
    user: params.user,
    session,
    setCookies: [...accountCookies, knownBrowserCookieHeader],
    returnTo: params.returnTo,
  };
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
}): Promise<SignedIn> {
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

  const signedIn = await signInBrowser({
    authMethod: "email_link",
    user,
    rememberMe: challenge.rememberMe,
    returnTo: sanitizeReturnTo(challenge.returnTo),
    request: params.request,
  });

  await recordAuditLog({
    action: "auth.login_magic_link",
    category: "auth",
    actor: { type: "user", id: user.id, email: user.email, label: user.email },
    target: { type: "session", id: signedIn.session.id, label: user.email },
    request: params.request,
    metadata: { rememberMe: challenge.rememberMe },
  });

  return signedIn;
}

export async function verifyMagicCode(params: {
  challengeId: string;
  pollToken: string;
  code: string;
  request: Request;
}): Promise<SignedIn> {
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

  const signedIn = await signInBrowser({
    authMethod: "email_code",
    user,
    rememberMe: challenge.rememberMe,
    returnTo: sanitizeReturnTo(challenge.returnTo),
    request: params.request,
  });

  await recordAuditLog({
    action: "auth.login_magic_code",
    category: "auth",
    actor: { type: "user", id: user.id, email: user.email, label: user.email },
    target: { type: "session", id: signedIn.session.id, label: user.email },
    request: params.request,
    metadata: { rememberMe: challenge.rememberMe },
  });

  return signedIn;
}

export async function pollMagicChallengeStatus(params: {
  challengeId: string;
  pollToken: string;
  request: Request;
}): Promise<
  | { status: "pending" }
  | { status: "expired" }
  | { status: "consumed" }
  | ({ status: "authenticated" } & SignedIn)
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
    const signedIn = await signInBrowser({
      authMethod: "email_poll",
      user,
      rememberMe: challenge.rememberMe,
      returnTo: sanitizeReturnTo(challenge.returnTo),
      request: params.request,
    });

    await recordAuditLog({
      action: "auth.login_magic_poll",
      category: "auth",
      actor: { type: "user", id: user.id, email: user.email, label: user.email },
      target: { type: "session", id: signedIn.session.id, label: user.email },
      request: params.request,
      metadata: { rememberMe: challenge.rememberMe },
    });

    return { status: "authenticated", ...signedIn };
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
      direction: "pull",
      pollTokenHash,
      claimedTokenHash: null,
      claimerPollTokenHash: null,
      claimerIpHash: null,
      initiatorSessionId: null,
      confirmCode: null,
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
 * Starts a push login transfer from an already signed-in browser (e.g. a computer) so another
 * device (e.g. a phone) can scan its rotating QR code and sign in as the same account once the
 * computer approves.
 */
export async function startPushLoginTransfer(params: {
  user: AuthUser;
  session: AuthSession;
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

  const transferId = randomId("xfr_", 12);
  const pollToken = randomToken(24);
  const now = Date.now();

  const [first, pollTokenHash, createdIpHash] = await Promise.all([
    issueLoginTransferToken(now),
    sha256Base64Url(pollToken),
    computeIpBindingHash(params.request),
  ]);

  await getRegistryStub().createLoginTransfer(
    {
      id: transferId,
      direction: "push",
      pollTokenHash,
      claimedTokenHash: null,
      claimerPollTokenHash: null,
      claimerIpHash: null,
      initiatorSessionId: params.session.id,
      confirmCode: null,
      createdIpHash,
      rememberMe: true,
      returnTo: "/",
      appName: null,
      targetUserAgent: null,
      targetCountry: null,
      status: "pending",
      approvedUserId: params.user.id,
      approvedEmail: params.user.email,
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
  if (!transfer || transfer.direction !== "pull" || transfer.status !== "pending") return;
  await getRegistryStub().updateLoginTransferRememberMe(transfer.id, params.rememberMe, "pending");
}

const CLAIM_ERRORS: Record<Exclude<ClaimOutcome, "claimed">, string> = {
  not_found: "This sign-in code is not valid. Scan the code on the other screen again.",
  expired: "This sign-in code expired. Scan the code on the other screen again.",
  used: "This sign-in code was already used.",
};

export type ClaimLoginTransferResult =
  | { valid: true; direction: "pull" }
  | {
      valid: true;
      direction: "push";
      transferId: string;
      claimerPollToken: string;
      confirmCode: string;
    }
  | { valid: false; error: string };

/**
 * Called by the scanning device as soon as it opens `/scan#t=<token>`, so the rotating code
 * cannot go stale. Works for both `pull` (unauthenticated device showed QR) and `push`
 * (signed-in device showed QR). For `push`, the account's email is never revealed here.
 */
export async function claimLoginTransfer(params: {
  token: string;
  rememberMe?: boolean;
  returnTo?: string | null;
  resolveAppName?: (returnTo: string) => Promise<string | null>;
  expectedDirection?: LoginTransferDirection;
  request: Request;
}): Promise<ClaimLoginTransferResult> {
  if (isPrefetchOrScannerRequest(params.request)) {
    return { valid: false, error: "Please open this sign-in link directly in your browser." };
  }
  await enforceIpRateLimit(
    params.request,
    RATE_LIMITS.transferActionIp,
    "Too many scan attempts. Try again shortly.",
  );
  if (!isLoginTransferToken(params.token)) {
    return { valid: false, error: CLAIM_ERRORS.not_found };
  }

  const returnTo = sanitizeReturnTo(params.returnTo);
  const claimerPollToken = randomToken(24);
  const confirmCode = formatConfirmCode(randomNumericCode(4));
  const targetCountry =
    params.request.headers.get("cf-ipcountry") ??
    (params.request as { cf?: { country?: string } }).cf?.country ??
    null;
  const [tokenHash, claimerPollTokenHash, claimerIpHash, appName] = await Promise.all([
    sha256Base64Url(params.token),
    sha256Base64Url(claimerPollToken),
    computeIpBindingHash(params.request),
    params.resolveAppName ? params.resolveAppName(returnTo) : Promise.resolve(null),
  ]);

  const res = await getRegistryStub().claimLoginTransfer({
    tokenHash,
    now: Date.now(),
    expectedDirection: params.expectedDirection,
    pushClaim: {
      claimerPollTokenHash,
      claimerIpHash,
      confirmCode,
      targetUserAgent: params.request.headers.get("user-agent")?.slice(0, 240) ?? null,
      targetCountry,
      rememberMe: params.rememberMe ?? true,
      returnTo,
      appName,
    },
  });
  if (res.outcome === "wrong_direction") {
    return {
      valid: false,
      error:
        res.actualDirection === "pull"
          ? "That QR code is for signing in another device. To sign in here, open Scan on a device where you are already signed in."
          : "That QR code is for signing in this device, not approving another one.",
    };
  }
  if (res.outcome !== "claimed") {
    return { valid: false, error: CLAIM_ERRORS[res.outcome] };
  }
  if (res.direction === "push") {
    return {
      valid: true,
      direction: "push",
      transferId: res.transferId,
      claimerPollToken,
      confirmCode: res.confirmCode,
    };
  }
  return { valid: true, direction: "pull" };
}

/** The pull transfer a phone claimed with this token, while it still awaits the phone's decision. */
async function loadClaimedLoginTransfer(token: string): Promise<LoginTransferRecord | null> {
  if (!isLoginTransferToken(token)) return null;
  const transfer = await getRegistryStub().getLoginTransferByClaimedTokenHash(
    await sha256Base64Url(token),
  );
  if (
    !transfer ||
    transfer.direction !== "pull" ||
    transfer.status !== "scanned" ||
    transfer.expiresAt <= Date.now()
  ) {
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
      direction: "pull",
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
  | ({ status: "authenticated" } & SignedIn)
> {
  const registry = getRegistryStub();
  const transfer = await loadLoginTransferForPoller(params);
  if (!transfer || transfer.direction !== "pull") {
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
    const signedIn = await signInBrowser({
      authMethod: "transfer",
      user,
      rememberMe: transfer.rememberMe,
      returnTo: sanitizeReturnTo(transfer.returnTo),
      request: params.request,
    });

    await recordAuditLog({
      action: "auth.login_scan",
      category: "auth",
      actor: { type: "user", id: user.id, email: user.email, label: user.email },
      target: { type: "session", id: signedIn.session.id, label: user.email },
      request: params.request,
      metadata: {
        direction: "pull",
        rememberMe: transfer.rememberMe,
        transferId: transfer.id,
      },
    });

    return { status: "authenticated", ...signedIn };
  }

  return { status: transfer.status === "scanned" ? "scanned" : "pending" };
}

/** Verifies the push transfer still belongs to a live session in the initiator's browser. */
async function hasLivePushInitiatorSession(
  browser: BrowserAccounts,
  transfer: LoginTransferRecord,
): Promise<boolean> {
  if (!transfer.approvedUserId || !transfer.initiatorSessionId) return false;
  const account = await browser.get(transfer.approvedUserId);
  return account !== null && account.session.id === transfer.initiatorSessionId;
}

/** Polled by the signed-in computer showing a push QR code. */
export async function pollPushLoginTransferStatus(params: {
  transferId: string;
  pollToken: string;
  browser: BrowserAccounts;
  request: Request;
}): Promise<
  | { status: "pending" }
  | {
      status: "scanned";
      appName: string | null;
      targetDevice: string;
      targetCountry: string | null;
      confirmCode: string;
      rememberMe: boolean;
    }
  | { status: "approved" }
  | { status: "consumed" }
  | { status: "denied" }
  | { status: "expired" }
> {
  const transfer = await loadLoginTransferForPoller(params);
  if (!transfer || transfer.direction !== "push") {
    return { status: "expired" };
  }
  if (transfer.status === "consumed") return { status: "consumed" };
  if (transfer.status === "denied") return { status: "denied" };
  if (transfer.expiresAt <= Date.now()) return { status: "expired" };
  if (!(await hasLivePushInitiatorSession(params.browser, transfer))) {
    return { status: "expired" };
  }
  if (transfer.status === "approved") return { status: "approved" };
  if (transfer.status === "scanned") {
    return {
      status: "scanned",
      appName: transfer.appName,
      targetDevice: summarizeUserAgent(transfer.targetUserAgent),
      targetCountry: transfer.targetCountry,
      confirmCode: transfer.confirmCode ?? "",
      rememberMe: transfer.rememberMe,
    };
  }
  return { status: "pending" };
}

/** Called by the signed-in computer to approve or decline a scanned push transfer. */
export async function decidePushLoginTransfer(params: {
  transferId: string;
  pollToken: string;
  approve: boolean;
  browser: BrowserAccounts;
  request: Request;
}): Promise<{ status: "approved" | "denied" }> {
  if (!isSameOriginRequest(params.request, getIssuer(params.request))) {
    throw new Error("Invalid sign-in request origin.");
  }
  await enforceIpRateLimit(
    params.request,
    RATE_LIMITS.transferActionIp,
    "Too many scan attempts. Try again shortly.",
  );

  const transfer = await loadLoginTransferForPoller(params);
  if (
    !transfer ||
    transfer.direction !== "push" ||
    transfer.status !== "scanned" ||
    transfer.expiresAt <= Date.now() ||
    !transfer.approvedUserId ||
    !transfer.approvedEmail
  ) {
    throw new Error("This sign-in code is invalid, expired, or already used.");
  }
  if (!(await hasLivePushInitiatorSession(params.browser, transfer))) {
    throw new Error("Your session ended. Sign in again and generate a new code.");
  }

  const nextStatus = params.approve ? "approved" : "denied";
  const ok = await getRegistryStub().transitionLoginTransfer({
    id: transfer.id,
    fromStatus: "scanned",
    toStatus: nextStatus,
  });
  if (!ok) {
    throw new Error("This sign-in code has already been used.");
  }

  await recordAuditLog({
    action: params.approve ? "auth.login_transfer_approved" : "auth.login_transfer_denied",
    category: "auth",
    actor: {
      type: "user",
      id: transfer.approvedUserId,
      email: transfer.approvedEmail,
      label: transfer.approvedEmail,
    },
    target: { type: "login_transfer", id: transfer.id, label: "Bouncer" },
    request: params.request,
    metadata: {
      direction: "push",
      rememberMe: transfer.rememberMe,
      targetCountry: transfer.targetCountry,
    },
  });

  return { status: nextStatus };
}

async function loadPushTransferForClaimer(params: {
  transferId: string;
  claimerPollToken: string;
  request: Request;
}): Promise<LoginTransferRecord | null> {
  const transfer = await getRegistryStub().getLoginTransferById(params.transferId);
  if (!transfer || transfer.direction !== "push" || !transfer.claimerPollTokenHash) return null;
  const [pollHash, requestIpHash] = await Promise.all([
    sha256Base64Url(params.claimerPollToken),
    computeIpBindingHash(params.request),
  ]);
  if (!timingSafeEqual(pollHash, transfer.claimerPollTokenHash)) return null;
  if (!matchesIpBindingHash(transfer.claimerIpHash, requestIpHash)) return null;
  return transfer;
}

/** Polled by the phone that scanned a push QR code; signs the phone in once approved. */
export async function pollPushTransferForClaimer(params: {
  transferId: string;
  claimerPollToken: string;
  request: Request;
}): Promise<
  | { status: "scanned" }
  | { status: "denied" }
  | { status: "expired" }
  | { status: "consumed" }
  | ({ status: "authenticated" } & SignedIn)
> {
  const registry = getRegistryStub();
  const transfer = await loadPushTransferForClaimer(params);
  if (!transfer) return { status: "expired" };
  if (transfer.status === "consumed") return { status: "consumed" };
  if (transfer.status === "denied") return { status: "denied" };
  if (transfer.expiresAt <= Date.now()) return { status: "expired" };

  if (transfer.status === "approved" && transfer.approvedEmail) {
    const claimed = await registry.transitionLoginTransfer({
      id: transfer.id,
      fromStatus: "approved",
      toStatus: "consumed",
    });
    if (!claimed) return { status: "consumed" };

    const user = await upsertUserByEmail(transfer.approvedEmail);
    const signedIn = await signInBrowser({
      authMethod: "transfer",
      user,
      rememberMe: transfer.rememberMe,
      returnTo: sanitizeReturnTo(transfer.returnTo),
      request: params.request,
    });

    await recordAuditLog({
      action: "auth.login_scan",
      category: "auth",
      actor: { type: "user", id: user.id, email: user.email, label: user.email },
      target: { type: "session", id: signedIn.session.id, label: user.email },
      request: params.request,
      metadata: {
        direction: "push",
        rememberMe: transfer.rememberMe,
        transferId: transfer.id,
      },
    });

    return { status: "authenticated", ...signedIn };
  }

  return { status: "scanned" };
}

/** Updates the phone's "Remember me" choice while waiting for the computer to approve. */
export async function updatePushTransferClaimerRememberMe(params: {
  transferId: string;
  claimerPollToken: string;
  rememberMe: boolean;
  request: Request;
}): Promise<void> {
  const transfer = await loadPushTransferForClaimer(params);
  if (!transfer || transfer.status !== "scanned" || transfer.expiresAt <= Date.now()) return;
  await getRegistryStub().updateLoginTransferRememberMe(transfer.id, params.rememberMe, "scanned");
}

/** Lets the scanning phone cancel a push transfer before the computer approves it. */
export async function cancelPushTransferByClaimer(params: {
  transferId: string;
  claimerPollToken: string;
  request: Request;
}): Promise<{ ok: true }> {
  if (!isSameOriginRequest(params.request, getIssuer(params.request))) {
    throw new Error("Invalid sign-in request origin.");
  }
  await enforceIpRateLimit(
    params.request,
    RATE_LIMITS.transferActionIp,
    "Too many scan attempts. Try again shortly.",
  );
  const transfer = await loadPushTransferForClaimer(params);
  if (transfer && transfer.status === "scanned") {
    await getRegistryStub().transitionLoginTransfer({
      id: transfer.id,
      fromStatus: "scanned",
      toStatus: "denied",
    });
  }
  return { ok: true };
}
