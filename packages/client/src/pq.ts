import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { base64UrlDecode, base64UrlEncode, decodeBase64UrlJson } from "./pkce.js";
import {
  BouncerError,
  type BouncerOriginKeyConfig,
  type BouncerPqPublicKeyEntry,
  DEFAULT_BOUNCER_ISSUER,
} from "./types.js";

export const PQ_AUTH_SCHEME = "Bouncer-PQ";
export const PQ_ALG = "ML-DSA-65" as const;
export const PQ_TYP = "bouncer-app-auth+jwt" as const;
export const ML_DSA_65_SEED_BYTES = 32;
export const ML_DSA_65_PUBLIC_KEY_BYTES = 1952;
export const ML_DSA_65_SECRET_KEY_BYTES = 4032;
export const ML_DSA_65_SIGNATURE_BYTES = 3309;

const encoder = new TextEncoder();

async function sha256BytesBase64Url(bytes: Uint8Array): Promise<string> {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  const digest = await crypto.subtle.digest("SHA-256", copy.buffer);
  return base64UrlEncode(digest);
}

function decodeSeedBytes(seed: string | Uint8Array): Uint8Array {
  if (seed instanceof Uint8Array) {
    if (seed.length !== ML_DSA_65_SEED_BYTES) {
      throw new BouncerError(
        "invalid_config",
        `ML-DSA-65 seed must be exactly ${ML_DSA_65_SEED_BYTES} bytes`,
      );
    }
    return seed;
  }
  const clean = seed.trim().replace(/^bqs_/, "");
  const decoded = base64UrlDecode(clean);
  if (decoded.length !== ML_DSA_65_SEED_BYTES) {
    throw new BouncerError(
      "invalid_config",
      `ML-DSA-65 seed must decode to ${ML_DSA_65_SEED_BYTES} bytes`,
    );
  }
  return decoded;
}

function decodeSecretKeyBytes(secretKey: string | Uint8Array): Uint8Array {
  const bytes = secretKey instanceof Uint8Array ? secretKey : base64UrlDecode(secretKey.trim());
  if (bytes.length !== ML_DSA_65_SECRET_KEY_BYTES) {
    throw new BouncerError(
      "invalid_config",
      `ML-DSA-65 secretKey must be ${ML_DSA_65_SECRET_KEY_BYTES} bytes`,
    );
  }
  return bytes;
}

export interface GeneratedOriginKeyPair {
  kid: string;
  alg: "ML-DSA-65";
  /** Compact 32-byte FIPS 204 seed (`bqs_...`) — store this in an env secret (e.g. `BOUNCER_ORIGIN_SEED`). */
  seed: string;
  /** Base64url-encoded 1952-byte FIPS 204 ML-DSA-65 public key. */
  publicKey: string;
  /** Base64url-encoded 4032-byte FIPS 204 ML-DSA-65 secret key. */
  secretKey: string;
  /** Base64url SHA-256 digest of the public key bytes (for DNS TXT `_bouncer.<host>`). */
  publicKeySha256: string;
  /** Ready-to-publish key entry for `/.well-known/bouncer.json`. */
  wellKnownKey: BouncerPqPublicKeyEntry;
  /** Ready-to-publish DNS TXT value for `_bouncer.<hostname>`. */
  dnsTxtRecord: string;
}

/**
 * Generates (or deterministically derives from a 32-byte `bqs_...` seed) a NIST FIPS 204
 * Post-Quantum `ML-DSA-65` origin keypair for authenticating management calls to Bouncer.
 */
export async function generateOriginKeyPair(options?: {
  seed?: string | Uint8Array;
  kid?: string;
}): Promise<GeneratedOriginKeyPair> {
  const seedBytes = options?.seed
    ? decodeSeedBytes(options.seed)
    : crypto.getRandomValues(new Uint8Array(ML_DSA_65_SEED_BYTES));

  const kp = ml_dsa65.keygen(seedBytes);
  const publicKey = base64UrlEncode(kp.publicKey);
  const secretKey = base64UrlEncode(kp.secretKey);
  const publicKeySha256 = await sha256BytesBase64Url(kp.publicKey);
  const kid = options?.kid?.trim() || defaultKid(publicKeySha256);

  return {
    kid,
    alg: PQ_ALG,
    seed: `bqs_${base64UrlEncode(seedBytes)}`,
    publicKey,
    secretKey,
    publicKeySha256,
    wellKnownKey: {
      kid,
      alg: PQ_ALG,
      use: "sig",
      public_key: publicKey,
    },
    dnsTxtRecord: `v=bouncer1; alg=${PQ_ALG}; kid=${kid}; pk_sha256=${publicKeySha256}`,
  };
}

/** Default key ID: `pq_` + the first 12 chars of the base64url SHA-256 of the public key. */
function defaultKid(publicKeySha256: string): string {
  return `pq_${publicKeySha256.slice(0, 12)}`;
}

/**
 * Resolves the signing key and `kid` for an origin key config. `kid` defaults to the same
 * derivation as {@link generateOriginKeyPair} when the public key is known (i.e. from a seed).
 */
export async function resolveOriginKeyMaterial(config: BouncerOriginKeyConfig): Promise<{
  kid: string;
  secretKey: Uint8Array;
  publicKey?: Uint8Array;
}> {
  const explicitKid = config.kid?.trim();
  if (config.seed !== undefined) {
    const kp = ml_dsa65.keygen(decodeSeedBytes(config.seed));
    return {
      kid: explicitKid || defaultKid(await sha256BytesBase64Url(kp.publicKey)),
      secretKey: kp.secretKey,
      publicKey: kp.publicKey,
    };
  }
  if (config.secretKey !== undefined) {
    if (!explicitKid) {
      throw new BouncerError(
        "invalid_config",
        "originKey.kid is required with a raw secretKey (it can only be derived from a seed)",
      );
    }
    return { kid: explicitKid, secretKey: decodeSecretKeyBytes(config.secretKey) };
  }
  throw new BouncerError(
    "invalid_config",
    "originKey must provide either a 32-byte seed (`bqs_...`) or raw ML-DSA-65 secretKey",
  );
}

export interface SignAppAuthTokenParams {
  origin: string;
  issuer?: string;
  originKey: BouncerOriginKeyConfig;
  method: string;
  url: string;
  body?: string | Uint8Array;
  actSub?: string;
  ttlSec?: number;
  nowSec?: number;
  jti?: string;
}

/**
 * Signs a short-lived, single-use, request-bound NIST FIPS 204 `ML-DSA-65` assertion
 * (`Authorization: Bouncer-PQ <token>`) binding HTTP method (`htm`), URL (`htu`), and body SHA-256 (`bh`).
 */
export async function signAppAuthToken(params: SignAppAuthTokenParams): Promise<string> {
  const material = await resolveOriginKeyMaterial(params.originKey);
  const nowSec = params.nowSec ?? Math.floor(Date.now() / 1000);
  const ttlSec = Math.max(1, Math.min(120, params.ttlSec ?? 60));
  const bodyBytes =
    params.body === undefined
      ? new Uint8Array(0)
      : typeof params.body === "string"
        ? encoder.encode(params.body)
        : params.body;
  const bh = await sha256BytesBase64Url(bodyBytes);
  const reqUrl = new URL(params.url);
  const htu = `${reqUrl.origin}${reqUrl.pathname}`;
  const issuer = (params.issuer ?? DEFAULT_BOUNCER_ISSUER).replace(/\/+$/, "");

  const header: Record<string, unknown> = {
    alg: PQ_ALG,
    typ: PQ_TYP,
    kid: material.kid,
  };
  if (params.originKey.includePublicKeyInHeader && material.publicKey) {
    header.pk = base64UrlEncode(material.publicKey);
  }

  const payload: Record<string, unknown> = {
    iss: params.origin,
    aud: issuer,
    iat: nowSec,
    exp: nowSec + ttlSec,
    jti: params.jti ?? `pqa_${base64UrlEncode(crypto.getRandomValues(new Uint8Array(16)))}`,
    htm: params.method.toUpperCase(),
    htu,
    bh,
    ...(params.actSub ? { act_sub: params.actSub } : {}),
  };

  const headerB64 = base64UrlEncode(encoder.encode(JSON.stringify(header)));
  const payloadB64 = base64UrlEncode(encoder.encode(JSON.stringify(payload)));
  const signingInput = `${headerB64}.${payloadB64}`;
  const sig = ml_dsa65.sign(encoder.encode(signingInput), material.secretKey);
  return `${signingInput}.${base64UrlEncode(sig)}`;
}

/**
 * Verifies a `Bouncer-PQ` ML-DSA-65 token offline against a known base64url ML-DSA-65 public key.
 */
export async function verifyAppAuthToken(
  token: string,
  publicKeyB64Url: string,
  options: {
    expectedOrigin: string;
    expectedIssuer?: string;
    expectedMethod: string;
    expectedUrl: string;
    expectedBody?: string | Uint8Array;
    nowSec?: number;
  },
): Promise<{
  iss: string;
  aud: string;
  kid: string;
  jti: string;
  htm: string;
  htu: string;
  bh: string;
  iat: number;
  exp: number;
}> {
  const parts = token.trim().split(".");
  if (parts.length !== 3) {
    throw new BouncerError("invalid_token", "Malformed Bouncer-PQ token");
  }
  const [headerB64, payloadB64, sigB64] = parts;
  const header = decodeBase64UrlJson<{ alg?: string; typ?: string; kid?: string }>(headerB64);
  const payload = decodeBase64UrlJson<Record<string, unknown>>(payloadB64);

  if (header.alg !== PQ_ALG || header.typ !== PQ_TYP || !header.kid) {
    throw new BouncerError("invalid_token", "Invalid Bouncer-PQ header");
  }

  const pkBytes = base64UrlDecode(publicKeyB64Url);
  const sigBytes = base64UrlDecode(sigB64);
  if (pkBytes.length !== ML_DSA_65_PUBLIC_KEY_BYTES || sigBytes.length !== ML_DSA_65_SIGNATURE_BYTES) {
    throw new BouncerError("invalid_signature", "Invalid ML-DSA-65 key or signature length");
  }

  const ok = ml_dsa65.verify(sigBytes, encoder.encode(`${headerB64}.${payloadB64}`), pkBytes);
  if (!ok) {
    throw new BouncerError("invalid_signature", "ML-DSA-65 signature verification failed");
  }

  const expectedIssuer = (options.expectedIssuer ?? DEFAULT_BOUNCER_ISSUER).replace(/\/+$/, "");
  const reqUrl = new URL(options.expectedUrl);
  const expectedHtu = `${reqUrl.origin}${reqUrl.pathname}`;
  const bodyBytes =
    options.expectedBody === undefined
      ? new Uint8Array(0)
      : typeof options.expectedBody === "string"
        ? encoder.encode(options.expectedBody)
        : options.expectedBody;
  const expectedBh = await sha256BytesBase64Url(bodyBytes);

  if (payload.iss !== options.expectedOrigin) {
    throw new BouncerError("invalid_issuer", "Bouncer-PQ iss mismatch");
  }
  if (payload.aud !== expectedIssuer) {
    throw new BouncerError("invalid_audience", "Bouncer-PQ aud mismatch");
  }
  if (payload.htm !== options.expectedMethod.toUpperCase()) {
    throw new BouncerError("invalid_token", "Bouncer-PQ htm mismatch");
  }
  if (payload.htu !== expectedHtu) {
    throw new BouncerError("invalid_token", "Bouncer-PQ htu mismatch");
  }
  if (payload.bh !== expectedBh) {
    throw new BouncerError("invalid_token", "Bouncer-PQ bh mismatch");
  }

  const nowSec = options.nowSec ?? Math.floor(Date.now() / 1000);
  if (typeof payload.exp !== "number" || payload.exp + 30 < nowSec) {
    throw new BouncerError("token_expired", "Bouncer-PQ token expired");
  }

  return {
    iss: String(payload.iss),
    aud: String(payload.aud),
    kid: header.kid,
    jti: String(payload.jti),
    htm: String(payload.htm),
    htu: String(payload.htu),
    bh: String(payload.bh),
    iat: Number(payload.iat),
    exp: payload.exp,
  };
}
