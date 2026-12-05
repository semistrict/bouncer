import { readFileSync } from "node:fs";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import {
  BouncerClient,
  type BouncerClientConfig,
  type BouncerPolicy,
  type SealedPolicy,
  base64UrlDecode,
  base64UrlEncode,
  createBouncerClientCache,
} from "../src/index.js";

/**
 * A client with its own cache. Tests reuse one issuer with fresh keys and mock responses, so the
 * isolate-wide default cache would carry one test's JWKS and app token into the next.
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

/** Splits a compact JWS and checks its ML-DSA-65 signature against `publicKey` (base64url). */
export function decodeVerifiedJws(jws: string, publicKey: string) {
  const [h, p, sig] = jws.split(".");
  const signed = ml_dsa65.verify(
    base64UrlDecode(sig),
    new TextEncoder().encode(`${h}.${p}`),
    base64UrlDecode(publicKey),
  );
  const decode = (segment: string) => JSON.parse(new TextDecoder().decode(base64UrlDecode(segment)));
  return { signed, header: decode(h), payload: decode(p) };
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

/** docs/testdata/policy-seal-v1.json: the sealed-policy vector every implementation must open. */
export const policySealFixture = JSON.parse(
  readFileSync(new URL("../../../docs/testdata/policy-seal-v1.json", import.meta.url), "utf8"),
) as {
  bouncer_kem_seed: string;
  bouncer_kem_kid: string;
  bouncer_kem_public_key: string;
  origin: string;
  policy: BouncerPolicy;
  plaintext: string;
  envelope: SealedPolicy;
};

/** The fixture's Bouncer ML-KEM-768 keypair, derived from its 64-byte `d || z` seed. */
export const fixtureKemKeyPair = ml_kem768.keygen(base64UrlDecode(policySealFixture.bouncer_kem_seed));

/** The fixture's Bouncer encryption key as a JWKS entry. */
export const fixtureKemJwk = {
  kty: "AKP" as const,
  alg: "ML-KEM-768" as const,
  use: "enc",
  kid: policySealFixture.bouncer_kem_kid,
  pub: policySealFixture.bouncer_kem_public_key,
};

/**
 * Opens a sealed policy exactly as docs/app-protocol.md specifies Bouncer does: ML-KEM-768
 * decapsulation, HKDF-SHA256 (empty salt, `info = "bouncer-policy-v1:" || origin`), and
 * AES-256-GCM with the origin as AAD. Returns the plaintext JSON.
 */
export async function openPolicy(
  envelope: SealedPolicy,
  origin: string,
  kemSecretKey: Uint8Array,
): Promise<string> {
  const encoder = new TextEncoder();
  const sharedSecret = ml_kem768.decapsulate(base64UrlDecode(envelope.ek), kemSecretKey);
  const ikm = await crypto.subtle.importKey("raw", new Uint8Array(sharedSecret), "HKDF", false, [
    "deriveKey",
  ]);
  const key = await crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: new Uint8Array(0),
      info: encoder.encode(`bouncer-policy-v1:${origin}`),
    },
    ikm,
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"],
  );
  const plaintext = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: base64UrlDecode(envelope.iv), additionalData: encoder.encode(origin) },
    key,
    base64UrlDecode(envelope.ct),
  );
  return new TextDecoder().decode(plaintext);
}

export interface RecordedRequest {
  method: string;
  url: string;
  headers: Headers;
  body: string;
}

/** A route handler of a fake Bouncer; `call` counts calls to that route from 1. */
export type FakeRoute = (request: RecordedRequest, call: number) => Response | Promise<Response>;

/**
 * A fake Bouncer at `issuer`: routes are keyed `"<METHOD> <path>"` (e.g. `"POST /oauth/token"`),
 * every request is recorded, and any unrouted request fails the test.
 */
export function fakeBouncer(issuer: string, routes: Record<string, FakeRoute>) {
  const requests: RecordedRequest[] = [];
  const calls = new Map<string, number>();
  const fetchImpl: typeof fetch = async (input, init) => {
    const url = requestUrl(input);
    const method = init?.method ?? "GET";
    const request = { method, url, headers: new Headers(init?.headers), body: String(init?.body ?? "") };
    requests.push(request);
    const route = url.startsWith(issuer) ? `${method} ${url.slice(issuer.length)}` : "";
    const handler = routes[route];
    if (!handler) throw new Error(`Unexpected fetch: ${method} ${url}`);
    const call = (calls.get(route) ?? 0) + 1;
    calls.set(route, call);
    return handler(request, call);
  };
  return { fetchImpl, requests };
}

/** A recorded form body as a plain object. */
export function formOf(request: RecordedRequest): Record<string, string> {
  return Object.fromEntries(new URLSearchParams(request.body));
}
