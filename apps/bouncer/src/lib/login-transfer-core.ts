/**
 * Scan-to-sign-in ("login transfer") rules shared by the server, the Registry
 * Durable Object, and both browser sides.
 *
 * Supports two directions over one rotating-QR protocol (`${origin}/scan#t=<token>`):
 *
 * - `pull`: An unauthenticated device shows a rotating QR code. A signed-in phone scans it,
 *   claims the transfer, chooses which signed-in account to share (if several), and approves.
 *   The showing device polls and receives a session for that account.
 *
 * - `push`: An already signed-in device (e.g. a computer) shows a rotating QR code for one of
 *   its signed-in accounts. Another device (e.g. a phone) scans it and claims the transfer
 *   once (receiving a private claimer poll token and a 4-digit confirmation code; never seeing
 *   the account's email yet). The signed-in computer sees the scanning device + matching code
 *   and approves (or declines). The phone polls and receives a session for that account,
 *   keeping any other accounts already signed in on the phone.
 *
 * In both directions, the QR token re-keys every LOGIN_TRANSFER_TOKEN_ROTATE_MS while waiting,
 * and each token stops working LOGIN_TRANSFER_TOKEN_TTL_MS after it was issued, so a photo of
 * the screen goes stale quickly. The first scan claims the transfer and retires all other
 * rotating tokens.
 */

export const LOGIN_TRANSFER_TTL_MS = 5 * 60 * 1000;
export const LOGIN_TRANSFER_TOKEN_ROTATE_MS = 20 * 1000;
export const LOGIN_TRANSFER_TOKEN_TTL_MS = 60 * 1000;
export const LOGIN_TRANSFER_TOKEN_BYTES = 16;
/** Tokens of one transfer that can be live at once on schedule; extra rotations retire the oldest. */
export const LOGIN_TRANSFER_MAX_LIVE_TOKENS =
  Math.ceil(LOGIN_TRANSFER_TOKEN_TTL_MS / LOGIN_TRANSFER_TOKEN_ROTATE_MS) + 1;

/** base64url of LOGIN_TRANSFER_TOKEN_BYTES random bytes, no padding. */
const TOKEN_PATTERN = /^[A-Za-z0-9_-]{22}$/;
const FRAGMENT_KEY = "t";

export type LoginTransferDirection = "pull" | "push";

export interface LoginTransferCode {
  /** Goes into the QR code URL; see buildScanUrl. */
  token: string;
  /** When the showing device should fetch the next code; relative, so clock skew does not matter. */
  rotateInMs: number;
}

export type LoginTransferStatus = "pending" | "scanned" | "approved" | "denied" | "consumed";

export function isLoginTransferToken(value: string): boolean {
  return TOKEN_PATTERN.test(value);
}

/** Formats 4 numeric digits as `12-34` so both screens are easy to compare at a glance. */
export function formatConfirmCode(digits: string): string {
  const clean = digits.replace(/\D/g, "").slice(0, 4);
  if (clean.length !== 4) return clean;
  return `${clean.slice(0, 2)}-${clean.slice(2, 4)}`;
}

/** The URL a phone camera opens. The token sits in the fragment so it never reaches server logs. */
export function buildScanUrl(origin: string, token: string): string {
  return `${origin}/scan#${FRAGMENT_KEY}=${token}`;
}

/** Reads the token from a `/scan` location hash (`#t=...`), or null. */
export function parseScanHash(hash: string): string | null {
  const token = new URLSearchParams(hash.replace(/^#/, "")).get(FRAGMENT_KEY);
  return token && isLoginTransferToken(token) ? token : null;
}

/**
 * Extracts a login-transfer token from a scanned or pasted QR URL, requiring it to match
 * `expectedOrigin` and `/scan#t=<token>` so external/phishing QR codes are always ignored.
 */
export function parseScanUrlToken(raw: string, expectedOrigin: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  try {
    const url = new URL(trimmed);
    const expected = new URL(expectedOrigin);
    if (url.origin !== expected.origin || url.pathname !== "/scan") return null;
    return parseScanHash(url.hash);
  } catch {
    return null;
  }
}

export type ClaimOutcome = "claimed" | "not_found" | "expired" | "used";

/**
 * Decides a scanner's claim of a transfer with a scanned token.
 *
 * `claimedBySameToken` is the transfer this token already claimed: for `pull` transfers, a reload
 * of the approving phone page re-uses that claim while it awaits a decision; for `push` transfers,
 * the QR token is strictly single-claim (the claiming browser holds its own poll token instead),
 * so a second scan of the same QR token is always rejected as `used`.
 */
export function decideClaim(input: {
  now: number;
  claimedBySameToken: {
    direction?: LoginTransferDirection;
    status: LoginTransferStatus;
    expiresAt: number;
  } | null;
  token: { expiresAt: number } | null;
  transfer: { status: LoginTransferStatus; expiresAt: number } | null;
}): ClaimOutcome {
  const { now, claimedBySameToken, token, transfer } = input;
  if (claimedBySameToken) {
    if (claimedBySameToken.expiresAt <= now) return "expired";
    if (claimedBySameToken.direction === "push") return "used";
    return claimedBySameToken.status === "scanned" ? "claimed" : "used";
  }
  if (!token || !transfer) return "not_found";
  if (token.expiresAt <= now || transfer.expiresAt <= now) return "expired";
  return transfer.status === "pending" ? "claimed" : "used";
}
