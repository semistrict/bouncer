import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export const BOUNCER_SIGNING_ALG = "ML-DSA-65" as const;
export const ML_DSA_65_SEED_LEN = 32;
export const ML_DSA_65_PUBLIC_KEY_LEN = 1952;
export const ML_DSA_65_SECRET_KEY_LEN = 4032;
export const ML_DSA_65_SIGNATURE_LEN = 3309;

export function base64UrlEncode(input: Uint8Array | ArrayBuffer): string {
  const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function base64UrlDecode(str: string): Uint8Array<ArrayBuffer> {
  const padded = str.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((str.length + 3) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export function randomBytes(length: number): Uint8Array<ArrayBuffer> {
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  return bytes;
}

export function randomToken(byteLength = 32): string {
  return base64UrlEncode(randomBytes(byteLength));
}

export function randomId(prefix: string, byteLength = 12): string {
  return `${prefix}${base64UrlEncode(randomBytes(byteLength))}`;
}

/**
 * Cryptographically uniform 6-digit code using rejection sampling (no modulo bias).
 */
export function randomNumericCode(digits = 6): string {
  let out = "";
  const buf = new Uint8Array(16);
  while (out.length < digits) {
    crypto.getRandomValues(buf);
    for (let i = 0; i < buf.length && out.length < digits; i++) {
      if (buf[i] < 250) {
        out += String(buf[i] % 10);
      }
    }
  }
  return out;
}

/** Crockford Base32 alphabet (32 characters = 5 bits per character; omits I, L, O, U). */
export const CROCKFORD_BASE32_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
export const SHORT_TOKEN_LENGTH = 12;

const SHORT_TOKEN_INPUT_RE = /^[0-9A-Za-z]{12}$/;
const SHORT_TOKEN_CANONICAL_RE = /^[0-9A-HJKMNP-TV-Z]{12}$/;

/**
 * Cryptographically uniform Crockford Base32 string (60 bits of entropy at length 12).
 * Because 32 divides 256 evenly, `byte & 31` has zero modulo bias.
 */
export function randomCrockfordBase32(length = SHORT_TOKEN_LENGTH): string {
  const bytes = randomBytes(length);
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += CROCKFORD_BASE32_ALPHABET[bytes[i] & 31];
  }
  return out;
}

/**
 * Normalizes a 12-character Crockford Base32 token: strips whitespace and hyphens, validates
 * strictly ASCII alphanumeric input of length 12, uppercases, maps `I`/`L` -> `1` and `O` -> `0`,
 * and rejects `U` or any non-Crockford character. Returns `null` when not a valid 12-char token.
 */
export function normalizeShortToken(token: string): string | null {
  if (typeof token !== "string") return null;
  const stripped = token.replace(/[\s-]+/g, "");
  if (!SHORT_TOKEN_INPUT_RE.test(stripped)) return null;
  const canonical = stripped.toUpperCase().replace(/[IL]/g, "1").replace(/O/g, "0");
  return SHORT_TOKEN_CANONICAL_RE.test(canonical) ? canonical : null;
}

export function isShortToken(token: string): boolean {
  return normalizeShortToken(token) !== null;
}

export async function sha256Base64Url(value: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(value));
  return base64UrlEncode(digest);
}

export function timingSafeEqual(a: string, b: string): boolean {
  const aBytes = encoder.encode(a);
  const bBytes = encoder.encode(b);
  const maxLen = Math.max(aBytes.length, bBytes.length);
  let diff = aBytes.length ^ bBytes.length;
  for (let i = 0; i < maxLen; i++) {
    diff |= (aBytes[i] ?? 0) ^ (bBytes[i] ?? 0);
  }
  return diff === 0;
}

export async function verifyPkceS256(
  codeVerifier: string,
  codeChallenge: string,
): Promise<boolean> {
  if (!codeVerifier || codeVerifier.length < 43 || codeVerifier.length > 128) {
    return false;
  }
  const computed = await sha256Base64Url(codeVerifier);
  return timingSafeEqual(computed, codeChallenge);
}

/** HMAC-SHA256 of `message` under Bouncer's pairwise secret. */
async function pairwiseHmac(pairwiseSecret: string, message: string): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(pairwiseSecret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, encoder.encode(message)));
}

export async function computePairwiseSub(
  pairwiseSecret: string,
  clientId: string,
  userId: string,
): Promise<string> {
  const mac = await pairwiseHmac(pairwiseSecret, `pairwise:v1:${clientId}:${userId}`);
  return `usr_${base64UrlEncode(mac).slice(0, 28)}`;
}

/**
 * A certified device's ID (docs/app-protocol.md, "Device certificates"): the same for the same user
 * signing in to the same app with exactly the same keys, different per user and per app, and not
 * linkable across apps without Bouncer's secret.
 */
export async function computeDeviceId(
  pairwiseSecret: string,
  appClientId: string,
  userId: string,
  deviceKeysSha256: string,
): Promise<string> {
  const mac = await pairwiseHmac(
    pairwiseSecret,
    `device:v1:${appClientId}:${userId}:${deviceKeysSha256}`,
  );
  return `dev_${base64UrlEncode(mac).slice(0, 28)}`;
}

/**
 * The seed of a user's avatar in one app (lib/avatar.ts): keyed from the pairwise `sub` that app
 * sees and the user's pick for it, so it differs per app and per pick, and neither the `sub` nor
 * the user can be recovered from it (or from the avatar's URL) without Bouncer's secret. The first
 * 16 bytes of the MAC, canonical base64url (22 characters; the last carries 4 zero bits).
 */
export async function computeAvatarSeed(
  pairwiseSecret: string,
  sub: string,
  variant: number,
): Promise<string> {
  const mac = await pairwiseHmac(pairwiseSecret, `avatar:v1:${sub}:${variant}`);
  return base64UrlEncode(mac.subarray(0, 16));
}

/**
 * Post-Quantum NIST FIPS 204 ML-DSA-65 public JWK following IETF JOSE AKP
 * (`draft-ietf-cose-dilithium` / `draft-ietf-jose-akp`).
 */
export interface PublicJwk {
  kty: "AKP";
  alg: "ML-DSA-65";
  use: "sig";
  kid: string;
  /** Base64url-encoded 1952-byte FIPS 204 ML-DSA-65 public key. */
  pub: string;
}

/** Bouncer's FIPS 203 ML-KEM-768 encapsulation key (apps seal their policy to it). */
export interface EncryptionJwk {
  kty: "AKP";
  alg: "ML-KEM-768";
  use: "enc";
  kid: string;
  /** Base64url-encoded 1184-byte FIPS 203 ML-KEM-768 encapsulation key. */
  pub: string;
}

export interface PrivateJwk extends PublicJwk {
  /** Base64url-encoded 32-byte FIPS 204 ML-DSA-65 seed (per IETF JOSE AKP). */
  priv: string;
}

const expandedSecretKeyCache = new Map<string, Uint8Array>();

function expandMlDsa65SecretKey(privateJwk: PrivateJwk): Uint8Array {
  const cacheKey = `${privateJwk.kid}:${privateJwk.priv}`;
  const cached = expandedSecretKeyCache.get(cacheKey);
  if (cached) return cached;

  const rawPriv = base64UrlDecode(privateJwk.priv);
  let secretKey: Uint8Array;
  if (rawPriv.length === ML_DSA_65_SEED_LEN) {
    secretKey = ml_dsa65.keygen(rawPriv).secretKey;
  } else if (rawPriv.length === ML_DSA_65_SECRET_KEY_LEN) {
    secretKey = rawPriv;
  } else {
    throw new Error(
      `Invalid ML-DSA-65 private key length: expected ${ML_DSA_65_SEED_LEN}-byte seed or ${ML_DSA_65_SECRET_KEY_LEN}-byte secret key`,
    );
  }

  if (expandedSecretKeyCache.size >= 32) {
    const oldest = expandedSecretKeyCache.keys().next().value;
    if (oldest !== undefined) expandedSecretKeyCache.delete(oldest);
  }
  expandedSecretKeyCache.set(cacheKey, secretKey);
  return secretKey;
}

export async function generateSigningKeyPair(): Promise<{
  kid: string;
  publicJwk: PublicJwk;
  privateJwk: PrivateJwk;
  pairwiseSecret: string;
}> {
  const seed = randomBytes(ML_DSA_65_SEED_LEN);
  const kp = ml_dsa65.keygen(seed);

  const kid = randomId("key_", 8);
  const publicJwk: PublicJwk = {
    kty: "AKP",
    alg: BOUNCER_SIGNING_ALG,
    use: "sig",
    kid,
    pub: base64UrlEncode(kp.publicKey),
  };
  const privateJwk: PrivateJwk = {
    ...publicJwk,
    priv: base64UrlEncode(seed),
  };

  return {
    kid,
    publicJwk,
    privateJwk,
    pairwiseSecret: randomToken(32),
  };
}

export async function signJwt(
  payload: Record<string, unknown>,
  privateJwk: PrivateJwk,
  typ = "JWT",
): Promise<string> {
  if (privateJwk.kty !== "AKP" || privateJwk.alg !== BOUNCER_SIGNING_ALG) {
    throw new Error(`Unsupported signing key: expected AKP/${BOUNCER_SIGNING_ALG}`);
  }
  const header = {
    alg: BOUNCER_SIGNING_ALG,
    typ,
    kid: privateJwk.kid,
  };
  const headerB64 = base64UrlEncode(encoder.encode(JSON.stringify(header)));
  const payloadB64 = base64UrlEncode(encoder.encode(JSON.stringify(payload)));
  const signingInput = `${headerB64}.${payloadB64}`;

  const secretKey = expandMlDsa65SecretKey(privateJwk);
  const sig = ml_dsa65.sign(encoder.encode(signingInput), secretKey);
  return `${signingInput}.${base64UrlEncode(sig)}`;
}

export async function verifyJwt(
  token: string,
  publicJwk: PublicJwk,
): Promise<Record<string, unknown>> {
  const parts = token.split(".");
  if (parts.length !== 3) {
    throw new Error("Invalid JWT format");
  }
  const [headerB64, payloadB64, sigB64] = parts;
  let header: { alg?: unknown };
  try {
    header = JSON.parse(decoder.decode(base64UrlDecode(headerB64))) as { alg?: unknown };
  } catch {
    throw new Error("Invalid JWT header");
  }
  if (header.alg !== BOUNCER_SIGNING_ALG) {
    throw new Error(`Unsupported JWT algorithm: ${String(header.alg ?? "none")}`);
  }
  if (publicJwk.kty !== "AKP" || publicJwk.alg !== BOUNCER_SIGNING_ALG || !publicJwk.pub) {
    throw new Error("Unsupported JWK key type (expected AKP/ML-DSA-65)");
  }

  const pubBytes = base64UrlDecode(publicJwk.pub);
  const sigBytes = base64UrlDecode(sigB64);
  if (pubBytes.length !== ML_DSA_65_PUBLIC_KEY_LEN || sigBytes.length !== ML_DSA_65_SIGNATURE_LEN) {
    throw new Error("Invalid ML-DSA-65 key or signature length");
  }

  const valid = ml_dsa65.verify(sigBytes, encoder.encode(`${headerB64}.${payloadB64}`), pubBytes);
  if (!valid) {
    throw new Error("Invalid JWT signature");
  }
  return JSON.parse(decoder.decode(base64UrlDecode(payloadB64))) as Record<string, unknown>;
}
