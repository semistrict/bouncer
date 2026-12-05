import type { EncryptionKeyRecord, SigningKeyRecord } from "@/do";
import { type EncryptionJwk, type PublicJwk, base64UrlDecode } from "./crypto";
import { getRegistryStub } from "./db";
import { IsolateCache } from "./isolate-cache";
import { mlKem768KeyPairFromSeed } from "./policy-seal";

/**
 * Bouncer's own keys, cached in the isolate so hot paths do not call the global RegistryDO:
 * - the active ML-DSA-65 signing key (+ pairwise secret), re-read every few minutes so a
 *   rotation propagates;
 * - ML-KEM-768 decryption keys by `kid` (immutable, cached until evicted).
 */

const ACTIVE_KEY_TTL_MS = 5 * 60 * 1000;

let activeSigningKey: { value: SigningKeyRecord; expiresAt: number } | null = null;
let activeEncryptionKey: { value: EncryptionKeyRecord; expiresAt: number } | null = null;
const decryptionKeys = new IsolateCache<Uint8Array>(16);

export async function getSigningKey(): Promise<SigningKeyRecord> {
  const now = Date.now();
  if (activeSigningKey && activeSigningKey.expiresAt > now) {
    return activeSigningKey.value;
  }
  const value = await getRegistryStub().ensureSigningKey();
  activeSigningKey = { value, expiresAt: now + ACTIVE_KEY_TTL_MS };
  return value;
}

export async function getActiveEncryptionKey(): Promise<EncryptionKeyRecord> {
  const now = Date.now();
  if (activeEncryptionKey && activeEncryptionKey.expiresAt > now) {
    return activeEncryptionKey.value;
  }
  const value = await getRegistryStub().ensureEncryptionKey();
  activeEncryptionKey = { value, expiresAt: now + ACTIVE_KEY_TTL_MS };
  return value;
}

/** The ML-KEM-768 secret key for `kid` (active or retired), or null when Bouncer has no such key. */
export async function getDecryptionKey(kid: string): Promise<Uint8Array | null> {
  const cached = decryptionKeys.get(kid);
  if (cached.hit) return cached.value;
  const record = await getRegistryStub().getEncryptionKey(kid);
  if (!record) return null;
  const { secretKey } = mlKem768KeyPairFromSeed(base64UrlDecode(record.seed));
  decryptionKeys.set(kid, secretKey, Number.POSITIVE_INFINITY);
  return secretKey;
}

export function toEncryptionJwk(record: EncryptionKeyRecord): EncryptionJwk {
  return { kty: "AKP", alg: "ML-KEM-768", use: "enc", kid: record.kid, pub: record.publicKey };
}

/** Bouncer's ML-DSA-65 signature verification keys. */
export async function getSigningJwks(): Promise<{ keys: PublicJwk[] }> {
  return getRegistryStub().getPublicJwks();
}

/** The published JWKS: signature keys plus the active policy encryption key. */
export async function getPublishedJwks(): Promise<{ keys: Array<PublicJwk | EncryptionJwk> }> {
  const [signing, encryption] = await Promise.all([getSigningJwks(), getActiveEncryptionKey()]);
  return { keys: [...signing.keys, toEncryptionJwk(encryption)] };
}
