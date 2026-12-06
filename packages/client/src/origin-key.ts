import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { base64UrlDecode, base64UrlEncode, generateRandomString } from "./pkce.js";
import {
  BouncerError,
  type BouncerOriginKeyConfig,
  type BouncerPqPublicKeyEntry,
  DEFAULT_BOUNCER_ISSUER,
  type OriginKeyMaterial,
} from "./types.js";

const ML_DSA_65_SEED_BYTES = 32;
/** Lifetime of a client assertion (docs/app-protocol.md: `exp = iat + 60`). */
const CLIENT_ASSERTION_TTL_SEC = 60;
export const CLIENT_ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

const encoder = new TextEncoder();

/** The 32 seed bytes of an origin key (`bqs_...` base64url or raw bytes). */
export function decodeSeed(seed: string | Uint8Array): Uint8Array {
  const bytes = seed instanceof Uint8Array ? seed : base64UrlDecode(seed.trim().replace(/^bqs_/, ""));
  if (bytes.length !== ML_DSA_65_SEED_BYTES) {
    throw new BouncerError(
      "invalid_config",
      `ML-DSA-65 seed must be exactly ${ML_DSA_65_SEED_BYTES} bytes`,
    );
  }
  return bytes;
}

/** Default key ID: `pq_` + the first 12 chars of the base64url SHA-256 of the public key. */
async function defaultKid(publicKey: Uint8Array): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new Uint8Array(publicKey));
  return `pq_${base64UrlEncode(digest).slice(0, 12)}`;
}

/** Derives the ML-DSA-65 keypair and `kid` of an origin key from its seed. */
export async function deriveOriginKey(config: BouncerOriginKeyConfig): Promise<OriginKeyMaterial> {
  const { publicKey, secretKey } = ml_dsa65.keygen(decodeSeed(config.seed));
  const kid = config.kid?.trim() || (await defaultKid(publicKey));
  return {
    kid,
    secretKey,
    wellKnownKey: { kid, alg: "ML-DSA-65", use: "sig", public_key: base64UrlEncode(publicKey) },
  };
}

export interface GeneratedOriginKeyPair {
  kid: string;
  alg: "ML-DSA-65";
  /** Compact 32-byte FIPS 204 seed (`bqs_...`): store it as a secret (e.g. `BOUNCER_ORIGIN_SEED`). */
  seed: string;
  /** Base64url-encoded 1952-byte FIPS 204 ML-DSA-65 public key. */
  publicKey: string;
  /** Ready-to-publish key entry for `/.well-known/bouncer.json`. */
  wellKnownKey: BouncerPqPublicKeyEntry;
}

/**
 * Generates a NIST FIPS 204 `ML-DSA-65` origin key, or derives it from an existing 32-byte
 * `bqs_...` seed: the key an app proves it is its origin with.
 */
export async function generateOriginKeyPair(options?: {
  seed?: string | Uint8Array;
  kid?: string;
}): Promise<GeneratedOriginKeyPair> {
  const seed = options?.seed
    ? decodeSeed(options.seed)
    : crypto.getRandomValues(new Uint8Array(ML_DSA_65_SEED_BYTES));
  const { kid, wellKnownKey } = await deriveOriginKey({ seed, kid: options?.kid });
  return {
    kid,
    alg: "ML-DSA-65",
    seed: `bqs_${base64UrlEncode(seed)}`,
    publicKey: wellKnownKey.public_key,
    wellKnownKey,
  };
}

/**
 * Signs an RFC 7523 client assertion for the app `clientId` with an already derived origin key,
 * addressed to `<issuer><endpoint>` (the token endpoint by default), with any `claims` added.
 */
export function signClientAssertionWithKey(
  key: OriginKeyMaterial,
  clientId: string,
  issuer: string,
  options: { endpoint?: string; claims?: Record<string, unknown> } = {},
): string {
  const iat = Math.floor(Date.now() / 1000);
  const header = { alg: "ML-DSA-65", typ: "JWT", kid: key.kid };
  const payload = {
    ...options.claims,
    iss: clientId,
    sub: clientId,
    aud: `${issuer.replace(/\/+$/, "")}${options.endpoint ?? "/oauth/token"}`,
    iat,
    exp: iat + CLIENT_ASSERTION_TTL_SEC,
    jti: generateRandomString(16),
  };
  const signingInput = `${base64UrlEncode(encoder.encode(JSON.stringify(header)))}.${base64UrlEncode(
    encoder.encode(JSON.stringify(payload)),
  )}`;
  const signature = ml_dsa65.sign(encoder.encode(signingInput), key.secretKey);
  return `${signingInput}.${base64UrlEncode(signature)}`;
}

export interface SignClientAssertionParams {
  /** The app's `client_id` (its origin, or a private app's URN): the assertion's `iss` and `sub`. */
  clientId: string;
  /** Bouncer issuer (default `https://bouncer.semistrict.com`); `aud` is `<issuer>/oauth/token`. */
  issuer?: string;
  originKey: BouncerOriginKeyConfig;
}

/**
 * Signs the RFC 7523 JWT client assertion (ML-DSA-65, valid 60 s) an app sends as
 * `client_assertion` on `POST <issuer>/oauth/token` to prove it is `clientId`.
 */
export async function signClientAssertion(params: SignClientAssertionParams): Promise<string> {
  return signClientAssertionWithKey(
    await deriveOriginKey(params.originKey),
    params.clientId,
    params.issuer ?? DEFAULT_BOUNCER_ISSUER,
  );
}
