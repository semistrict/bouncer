import { base64UrlDecode, base64UrlEncode } from "./crypto";

/**
 * App tokens (`bapp_…`): short-lived bearer tokens for the management API, issued once an app
 * authenticates with a client assertion (`grant_type=client_credentials`). Only Bouncer
 * verifies them, so they are HMAC-SHA256 tokens rather than signed JWTs: verification costs
 * microseconds and needs no storage.
 */

export const APP_TOKEN_PREFIX = "bapp_";
export const APP_TOKEN_TTL_SEC = 600;

export interface AppTokenClaims {
  /** v2: apps are identified by `client_id` (a public app's origin, or a private app's URN). */
  v: 2;
  client_id: string;
  /** The app's id. */
  app: string;
  /** The `kid` of the app key that authenticated; the token dies when it is unpublished. */
  kid: string;
  iat: number;
  exp: number;
}

/**
 * Whether `token` is shaped as an app token (by its `bapp_` prefix, distinct from opaque access
 * tokens' `bat_`). App tokens are only ever accepted by the management API and as the caller
 * credential of introspection; never as an access token.
 */
export function isAppTokenShaped(token: string): boolean {
  return token.startsWith(APP_TOKEN_PREFIX);
}

export class AppTokenError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "AppTokenError";
  }
}

const encoder = new TextEncoder();
const decoder = new TextDecoder();

/** Derives the HMAC key from a server secret: HKDF-SHA256(secret, info = "bouncer-app-token-v1"). */
export async function deriveAppTokenKey(secret: string): Promise<CryptoKey> {
  const ikm = await crypto.subtle.importKey("raw", encoder.encode(secret), "HKDF", false, [
    "deriveKey",
  ]);
  return crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: new Uint8Array(0),
      info: encoder.encode("bouncer-app-token-v1"),
    },
    ikm,
    { name: "HMAC", hash: "SHA-256", length: 256 },
    false,
    ["sign", "verify"],
  );
}

export async function mintAppToken(claims: AppTokenClaims, key: CryptoKey): Promise<string> {
  const payload = base64UrlEncode(encoder.encode(JSON.stringify(claims)));
  const mac = await crypto.subtle.sign("HMAC", key, encoder.encode(payload));
  return `${APP_TOKEN_PREFIX}${payload}.${base64UrlEncode(mac)}`;
}

/** Verifies an app token's MAC and expiry and returns its claims. */
export async function verifyAppToken(
  token: string,
  key: CryptoKey,
  nowSec: number,
): Promise<AppTokenClaims> {
  if (!isAppTokenShaped(token)) {
    throw new AppTokenError("Not an app token");
  }
  const body = token.slice(APP_TOKEN_PREFIX.length);
  const dot = body.indexOf(".");
  if (dot <= 0 || dot !== body.lastIndexOf(".")) {
    throw new AppTokenError("Malformed app token");
  }
  const payload = body.slice(0, dot);
  let mac: Uint8Array;
  try {
    mac = base64UrlDecode(body.slice(dot + 1));
  } catch {
    throw new AppTokenError("Malformed app token");
  }
  if (!(await crypto.subtle.verify("HMAC", key, Uint8Array.from(mac), encoder.encode(payload)))) {
    throw new AppTokenError("App token signature is invalid");
  }
  const claims = JSON.parse(decoder.decode(base64UrlDecode(payload))) as AppTokenClaims;
  if (claims.v !== 2) {
    throw new AppTokenError("Unsupported app token version");
  }
  if (claims.exp <= nowSec) {
    throw new AppTokenError("App token has expired");
  }
  return claims;
}
