const encoder = new TextEncoder();
const decoder = new TextDecoder();

export function base64UrlEncode(input: Uint8Array | ArrayBuffer): string {
  const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function base64UrlDecode(str: string): Uint8Array {
  const padded = str.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((str.length + 3) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export function randomBytes(length: number): Uint8Array {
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

export async function computePairwiseSub(
  pairwiseSecret: string,
  clientId: string,
  userId: string,
): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(pairwiseSecret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign(
    "HMAC",
    key,
    encoder.encode(`pairwise:v1:${clientId}:${userId}`),
  );
  return `usr_${base64UrlEncode(sig).slice(0, 28)}`;
}

export interface PublicJwk {
  kty: "EC";
  crv: "P-256";
  x: string;
  y: string;
  kid: string;
  use: "sig";
  alg: "ES256";
}

export interface PrivateJwk extends PublicJwk {
  d: string;
}

export async function generateSigningKeyPair(): Promise<{
  kid: string;
  publicJwk: PublicJwk;
  privateJwk: PrivateJwk;
  pairwiseSecret: string;
}> {
  const kp = (await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;

  const rawPublic = (await crypto.subtle.exportKey("jwk", kp.publicKey)) as JsonWebKey;
  const rawPrivate = (await crypto.subtle.exportKey("jwk", kp.privateKey)) as JsonWebKey;

  const kid = randomId("key_", 8);
  const publicJwk: PublicJwk = {
    kty: "EC",
    crv: "P-256",
    x: rawPublic.x!,
    y: rawPublic.y!,
    kid,
    use: "sig",
    alg: "ES256",
  };
  const privateJwk: PrivateJwk = {
    ...publicJwk,
    d: rawPrivate.d!,
  };

  return {
    kid,
    publicJwk,
    privateJwk,
    pairwiseSecret: randomToken(32),
  };
}

export async function signEs256Jwt(
  payload: Record<string, unknown>,
  privateJwk: PrivateJwk,
  typ = "JWT",
): Promise<string> {
  const header = {
    alg: "ES256",
    typ,
    kid: privateJwk.kid,
  };
  const headerB64 = base64UrlEncode(encoder.encode(JSON.stringify(header)));
  const payloadB64 = base64UrlEncode(encoder.encode(JSON.stringify(payload)));
  const signingInput = `${headerB64}.${payloadB64}`;

  const key = await crypto.subtle.importKey(
    "jwk",
    privateJwk,
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    key,
    encoder.encode(signingInput),
  );
  return `${signingInput}.${base64UrlEncode(sig)}`;
}

export async function verifyEs256Jwt(
  token: string,
  publicJwk: PublicJwk,
): Promise<Record<string, unknown>> {
  const parts = token.split(".");
  if (parts.length !== 3) {
    throw new Error("Invalid JWT format");
  }
  const [headerB64, payloadB64, sigB64] = parts;
  const key = await crypto.subtle.importKey(
    "jwk",
    publicJwk,
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["verify"],
  );
  const sigBytes = base64UrlDecode(sigB64);
  const valid = await crypto.subtle.verify(
    { name: "ECDSA", hash: "SHA-256" },
    key,
    sigBytes.buffer as ArrayBuffer,
    encoder.encode(`${headerB64}.${payloadB64}`),
  );
  if (!valid) {
    throw new Error("Invalid JWT signature");
  }
  return JSON.parse(decoder.decode(base64UrlDecode(payloadB64))) as Record<string, unknown>;
}
