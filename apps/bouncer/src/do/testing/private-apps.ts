import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { base64UrlDecode, base64UrlEncode } from "@/lib/crypto";
import { getRegistryStub } from "@/lib/db";
import { sealPolicy } from "@/lib/policy-seal";
import { PRIVATE_APP_PATH, registerPrivateApp } from "@/lib/private-app";
import { derivePrivateClientId } from "@/lib/private-app-core";

/**
 * Private apps in unit tests: real ML-DSA-65 keys, client assertions and sealed policies, so tests
 * run Bouncer's own registration, policy and token code end to end (no fetches: a private app's
 * document lives in its AppDO). Use with an installed test env (`installTestEnv`).
 */

export const ISSUER = "https://bouncer.semistrict.com";
export const KID = "pq_test";
const encoder = new TextEncoder();

export interface Key {
  publicKey: Uint8Array;
  secretKey: Uint8Array;
}

/**
 * A key no other test in the file used: lib/ caches apps and documents per isolate by client_id, so
 * reusing a key across tests (each with a fresh registry) would read another test's app.
 */
let nextKeyByte = 1;
export function key(): Key {
  return ml_dsa65.keygen(new Uint8Array(32).fill(nextKeyByte++));
}

/** A compact JWS signed with ML-DSA-65. */
export function jws(secret: Uint8Array, kid: string, payload: Record<string, unknown>): string {
  const segment = (value: unknown) => base64UrlEncode(encoder.encode(JSON.stringify(value)));
  const input = `${segment({ alg: "ML-DSA-65", typ: "JWT", kid })}.${segment(payload)}`;
  return `${input}.${base64UrlEncode(ml_dsa65.sign(encoder.encode(input), secret))}`;
}

/** Client assertion claims for `clientId` to `aud`, valid for a minute. */
export function claims(clientId: string, aud: string, extra: Record<string, unknown> = {}) {
  const iat = Math.floor(Date.now() / 1000);
  return {
    iss: clientId,
    sub: clientId,
    aud,
    iat,
    exp: iat + 60,
    jti: crypto.randomUUID(),
    ...extra,
  };
}

/** Seals `policy` to Bouncer's current encryption key for `clientId`. */
export async function sealed(clientId: string, policy: Record<string, unknown>) {
  const kem = await getRegistryStub().ensureEncryptionKey();
  return sealPolicy({
    clientId,
    plaintext: JSON.stringify({ v: 1, ...policy }),
    kid: kem.kid,
    publicKey: base64UrlDecode(kem.publicKey),
  });
}

/** A private app's document for `origin` and `k`, with `policy` sealed to it (or to `sealFor`). */
export async function document(origin: string, k: Key, policy?: Record<string, unknown>, sealFor?: string) {
  const clientId = await derivePrivateClientId(origin, k.publicKey);
  return {
    clientId,
    bouncer_json: {
      origin,
      keys: [{ kid: KID, alg: "ML-DSA-65", public_key: base64UrlEncode(k.publicKey) }],
      ...(policy ? { policy: await sealed(sealFor ?? clientId, policy) } : {}),
    },
  };
}

/** Registers (or re-registers) the private app of `origin` and `k` with `policy`. */
export async function register(origin: string, k: Key, policy?: Record<string, unknown>) {
  const doc = await document(origin, k, policy);
  return registerPrivateApp({
    issuer: ISSUER,
    clientId: null,
    clientAssertion: jws(
      k.secretKey,
      KID,
      claims(doc.clientId, `${ISSUER}${PRIVATE_APP_PATH}`, { bouncer_json: doc.bouncer_json }),
    ),
  });
}

/** How a private app authenticates at the token endpoint: a fresh client assertion. */
export function assertedClientAuth(clientId: string, k: Key) {
  return {
    clientId,
    clientSecret: null,
    clientAssertion: jws(k.secretKey, KID, claims(clientId, `${ISSUER}/oauth/token`)),
    authMethod: "private_key_jwt" as const,
  };
}
