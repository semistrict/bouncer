import { base64UrlDecode, base64UrlEncode, randomBytes, randomToken } from "./crypto";

/**
 * Refresh tokens and authorization codes that name their user's UserDO themselves, so redeeming
 * or revoking one needs no global index:
 *
 *     <prefix><seal>.<secret>
 *
 * - `seal`: base64url(nonce ‖ AES-256-GCM(userId)), additional data = the prefix (a code's seal
 *   cannot pose as a refresh token's). Tokens go to apps and the user id is the same in every
 *   app, so it is encrypted, and under a fresh random nonce, so two tokens of one user share
 *   nothing an app could correlate.
 * - `secret`: 32 random bytes; the token's strength. The UserDO stores only the SHA-256 of the
 *   whole token, as before.
 *
 * A seal that fails to open (tampered, or from another deployment) routes nowhere: the caller
 * answers `invalid_grant`.
 */
export const ROUTED_TOKEN_PREFIXES = {
  refresh: "brt_",
  code: "bac_",
  handoff: "bhc_",
} as const;

export type RoutedTokenKind = keyof typeof ROUTED_TOKEN_PREFIXES;

/** HKDF `info` for the routing key; distinct from every other use of the server secret. */
const ROUTING_KEY_INFO = "bouncer:routed-token:aes-256-gcm:v1";
const NONCE_BYTES = 12;
const TAG_BYTES = 16;
const SECRET_BYTES = 32;

const encoder = new TextEncoder();
const decoder = new TextDecoder();

const SHAPE = /^([a-z]+_)([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]{43})$/;

/** The AES-256-GCM key sealing user ids, derived (HKDF-SHA256) from a server secret. */
export async function deriveRoutingKey(serverSecret: string): Promise<CryptoKey> {
  const base = await crypto.subtle.importKey("raw", encoder.encode(serverSecret), "HKDF", false, [
    "deriveKey",
  ]);
  return crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: encoder.encode(ROUTING_KEY_INFO) },
    base,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

export async function mintRoutedToken(
  key: CryptoKey,
  kind: RoutedTokenKind,
  userId: string,
): Promise<string> {
  const prefix = ROUTED_TOKEN_PREFIXES[kind];
  const nonce = randomBytes(NONCE_BYTES);
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: "AES-GCM", iv: nonce, additionalData: encoder.encode(prefix) },
      key,
      encoder.encode(userId),
    ),
  );
  const seal = new Uint8Array(NONCE_BYTES + ciphertext.length);
  seal.set(nonce);
  seal.set(ciphertext, NONCE_BYTES);
  return `${prefix}${base64UrlEncode(seal)}.${randomToken(SECRET_BYTES)}`;
}

/**
 * Whether `token` has the routed shape of `kind`. Tokens minted before routing (48 base64url
 * characters, never a `.`) never do.
 */
export function isRoutedToken(kind: RoutedTokenKind, token: string): boolean {
  return SHAPE.exec(token)?.[1] === ROUTED_TOKEN_PREFIXES[kind];
}

/** The user a routed token of `kind` belongs to, or null when it is not one or its seal is bad. */
export async function routedTokenUser(
  key: CryptoKey,
  kind: RoutedTokenKind,
  token: string,
): Promise<string | null> {
  const match = SHAPE.exec(token);
  const prefix = ROUTED_TOKEN_PREFIXES[kind];
  if (!match || match[1] !== prefix) return null;
  try {
    const seal = base64UrlDecode(match[2]);
    if (seal.length <= NONCE_BYTES + TAG_BYTES) return null;
    const plaintext = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: seal.subarray(0, NONCE_BYTES), additionalData: encoder.encode(prefix) },
      key,
      seal.subarray(NONCE_BYTES),
    );
    return decoder.decode(plaintext);
  } catch {
    return null;
  }
}
