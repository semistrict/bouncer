/**
 * Scan-to-sign-in ("login transfer") rules shared by the server, the Registry
 * Durable Object, and both browser sides.
 *
 * The device that wants to sign in shows a standard QR code holding
 * `${origin}/scan#t=<token>`. A phone's built-in camera opens that URL. The
 * token re-keys every LOGIN_TRANSFER_TOKEN_ROTATE_MS while the transfer is
 * waiting, and each token stops working LOGIN_TRANSFER_TOKEN_TTL_MS after it
 * was issued, so a photo of the screen goes stale quickly. The first scan
 * claims the transfer with its token; from then on only that token can look up
 * or decide the transfer, and the code stops re-keying.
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

/** The URL a phone camera opens. The token sits in the fragment so it never reaches server logs. */
export function buildScanUrl(origin: string, token: string): string {
  return `${origin}/scan#${FRAGMENT_KEY}=${token}`;
}

/** Reads the token from a `/scan` location hash (`#t=...`), or null. */
export function parseScanHash(hash: string): string | null {
  const token = new URLSearchParams(hash.replace(/^#/, "")).get(FRAGMENT_KEY);
  return token && isLoginTransferToken(token) ? token : null;
}

export type ClaimOutcome = "claimed" | "not_found" | "expired" | "used";

/**
 * Decides a phone's claim of a transfer with a scanned token.
 *
 * `claimedBySameToken` is the transfer this token already claimed (a reload of
 * the phone page); otherwise `token` and `transfer` describe the live token row
 * and the transfer it belongs to.
 */
export function decideClaim(input: {
  now: number;
  claimedBySameToken: { status: LoginTransferStatus; expiresAt: number } | null;
  token: { expiresAt: number } | null;
  transfer: { status: LoginTransferStatus; expiresAt: number } | null;
}): ClaimOutcome {
  const { now, claimedBySameToken, token, transfer } = input;
  if (claimedBySameToken) {
    if (claimedBySameToken.expiresAt <= now) return "expired";
    return claimedBySameToken.status === "scanned" ? "claimed" : "used";
  }
  if (!token || !transfer) return "not_found";
  if (token.expiresAt <= now || transfer.expiresAt <= now) return "expired";
  return transfer.status === "pending" ? "claimed" : "used";
}
