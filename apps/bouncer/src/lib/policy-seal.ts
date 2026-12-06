import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { base64UrlDecode, base64UrlEncode } from "./crypto";

/**
 * Sealing an app policy to Bouncer's ML-KEM-768 key, exactly as specified in
 * `docs/app-protocol.md` ("Policy encryption"):
 *
 *   (ek, ss) = ML-KEM-768.Encaps(pub)
 *   key      = HKDF-SHA256(ikm = ss, salt = "", info = "bouncer-policy-v1:" || client_id, L = 32)
 *   ct       = AES-256-GCM.Seal(key, iv, plaintext, aad = client_id)
 */

export const POLICY_SEAL_ALG = "ML-KEM-768+A256GCM" as const;
export const ML_KEM_768_SEED_BYTES = 64;
export const ML_KEM_768_PUBLIC_KEY_BYTES = 1184;
export const ML_KEM_768_CIPHERTEXT_BYTES = 1088;
const AES_GCM_IV_BYTES = 12;
const AES_GCM_TAG_BYTES = 16;

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export interface SealedPolicy {
  alg: typeof POLICY_SEAL_ALG;
  kid: string;
  /** Base64url ML-KEM-768 ciphertext (1088 bytes). */
  ek: string;
  /** Base64url AES-GCM IV (12 bytes). */
  iv: string;
  /** Base64url AES-256-GCM ciphertext with its 16-byte tag. */
  ct: string;
}

export class PolicySealError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "PolicySealError";
  }
}

async function deriveAesKey(sharedSecret: Uint8Array, clientId: string): Promise<CryptoKey> {
  const ikm = await crypto.subtle.importKey("raw", Uint8Array.from(sharedSecret), "HKDF", false, [
    "deriveKey",
  ]);
  return crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: new Uint8Array(0),
      info: encoder.encode(`bouncer-policy-v1:${clientId}`),
    },
    ikm,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

/** Derives the ML-KEM-768 key pair from its 64-byte seed (`d || z`, FIPS 203). */
export function mlKem768KeyPairFromSeed(seed: Uint8Array): {
  publicKey: Uint8Array;
  secretKey: Uint8Array;
} {
  if (seed.length !== ML_KEM_768_SEED_BYTES) {
    throw new PolicySealError(`ML-KEM-768 seed must be ${ML_KEM_768_SEED_BYTES} bytes`);
  }
  return ml_kem768.keygen(seed);
}

/** Seals `plaintext` (the policy JSON) for the app `clientId` to an ML-KEM-768 public key. */
export async function sealPolicy(params: {
  clientId: string;
  plaintext: string;
  kid: string;
  publicKey: Uint8Array;
}): Promise<SealedPolicy> {
  if (params.publicKey.length !== ML_KEM_768_PUBLIC_KEY_BYTES) {
    throw new PolicySealError("Invalid ML-KEM-768 public key length");
  }
  const { cipherText, sharedSecret } = ml_kem768.encapsulate(params.publicKey);
  const key = await deriveAesKey(sharedSecret, params.clientId);
  const iv = crypto.getRandomValues(new Uint8Array(AES_GCM_IV_BYTES));
  const ct = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: encoder.encode(params.clientId) },
    key,
    encoder.encode(params.plaintext),
  );
  return {
    alg: POLICY_SEAL_ALG,
    kid: params.kid,
    ek: base64UrlEncode(cipherText),
    iv: base64UrlEncode(iv),
    ct: base64UrlEncode(ct),
  };
}

function decodeField(value: unknown, name: string, expectedBytes?: number): Uint8Array {
  if (typeof value !== "string" || !value) {
    throw new PolicySealError(`Sealed policy is missing "${name}"`);
  }
  let bytes: Uint8Array;
  try {
    bytes = base64UrlDecode(value);
  } catch {
    throw new PolicySealError(`Sealed policy "${name}" is not base64url`);
  }
  if (expectedBytes !== undefined && bytes.length !== expectedBytes) {
    throw new PolicySealError(`Sealed policy "${name}" must be ${expectedBytes} bytes`);
  }
  return bytes;
}

/** Validates the shape of a `policy` object from `bouncer.json`. */
export function parseSealedPolicy(raw: unknown): SealedPolicy {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new PolicySealError("policy must be an object");
  }
  const obj = raw as Record<string, unknown>;
  if (obj.alg !== POLICY_SEAL_ALG) {
    throw new PolicySealError(`policy.alg must be "${POLICY_SEAL_ALG}"`);
  }
  if (typeof obj.kid !== "string" || !obj.kid || obj.kid.length > 128) {
    throw new PolicySealError("policy.kid is missing or invalid");
  }
  decodeField(obj.ek, "ek", ML_KEM_768_CIPHERTEXT_BYTES);
  decodeField(obj.iv, "iv", AES_GCM_IV_BYTES);
  const ct = decodeField(obj.ct, "ct");
  if (ct.length < AES_GCM_TAG_BYTES) {
    throw new PolicySealError("policy.ct is too short");
  }
  return {
    alg: POLICY_SEAL_ALG,
    kid: obj.kid,
    ek: obj.ek as string,
    iv: obj.iv as string,
    ct: obj.ct as string,
  };
}

/**
 * Opens a sealed policy for the app `clientId` (a public app's origin, or a private app's URN) with
 * the ML-KEM-768 secret key; returns the plaintext JSON.
 */
export async function openPolicy(params: {
  clientId: string;
  sealed: SealedPolicy;
  secretKey: Uint8Array;
}): Promise<string> {
  const ek = decodeField(params.sealed.ek, "ek", ML_KEM_768_CIPHERTEXT_BYTES);
  const iv = decodeField(params.sealed.iv, "iv", AES_GCM_IV_BYTES);
  const ct = decodeField(params.sealed.ct, "ct");
  const sharedSecret = ml_kem768.decapsulate(ek, params.secretKey);
  const key = await deriveAesKey(sharedSecret, params.clientId);
  let plaintext: ArrayBuffer;
  try {
    plaintext = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: Uint8Array.from(iv), additionalData: encoder.encode(params.clientId) },
      key,
      Uint8Array.from(ct),
    );
  } catch {
    throw new PolicySealError("Sealed policy does not decrypt for this app and key");
  }
  return decoder.decode(plaintext);
}
