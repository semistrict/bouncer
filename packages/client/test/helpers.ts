import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import {
  BouncerClient,
  type BouncerClientConfig,
  base64UrlEncode,
  createBouncerClientCache,
} from "../src/index.js";

/**
 * A client with its own cache. Tests reuse one issuer with fresh keys and mock responses, so the
 * isolate-wide default cache would carry one test's config_id and JWKS into the next.
 */
export function isolatedClient(config: BouncerClientConfig): BouncerClient {
  return new BouncerClient({ cache: createBouncerClientCache(), ...config });
}

export async function generateTestKeyPair(kid = "test-key-1") {
  const seed = new Uint8Array(32);
  crypto.getRandomValues(seed);
  const pair = ml_dsa65.keygen(seed);
  return {
    publicJwk: {
      kty: "AKP" as const,
      alg: "ML-DSA-65" as const,
      use: "sig",
      kid,
      pub: base64UrlEncode(pair.publicKey),
    },
    privateKey: pair.secretKey,
  };
}

export async function signJwt(
  payload: Record<string, unknown>,
  privateKey: Uint8Array,
  /** `null` omits the `kid` header. */
  kid: string | null = "test-key-1",
  typ = "JWT",
) {
  const enc = new TextEncoder();
  const header = kid === null ? { alg: "ML-DSA-65", typ } : { alg: "ML-DSA-65", typ, kid };
  const h = base64UrlEncode(enc.encode(JSON.stringify(header)));
  const p = base64UrlEncode(enc.encode(JSON.stringify(payload)));
  const sig = ml_dsa65.sign(enc.encode(`${h}.${p}`), privateKey);
  return `${h}.${p}.${base64UrlEncode(sig)}`;
}

export function requestUrl(input: string | URL | Request): string {
  return typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
}

export function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}
