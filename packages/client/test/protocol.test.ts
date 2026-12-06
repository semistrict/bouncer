import { afterEach, describe, expect, it, vi } from "vitest";
import {
  BouncerError,
  CLIENT_ASSERTION_TYPE,
  base64UrlDecode,
  base64UrlEncode,
  findPolicyEncryptionKey,
  generateOriginKeyPair,
  sealPolicy,
  signClientAssertion,
} from "../src/index.js";
import {
  decodeVerifiedJws,
  fakeBouncer,
  fixtureKemJwk,
  fixtureKemKeyPair,
  generateTestKeyPair,
  isolatedClient,
  json,
  openPolicy,
  policySealFixture,
} from "./helpers.js";

const ISSUER = "https://bouncer.test";
const ORIGIN = "https://app.example.com";
const SEED = new Uint8Array(32).fill(9);

async function rejection(promise: Promise<unknown>): Promise<{ code: string; message: string }> {
  const err = await promise.then(
    () => {
      throw new Error("expected a rejection");
    },
    (e: unknown) => e,
  );
  expect(err).toBeInstanceOf(BouncerError);
  return { code: (err as BouncerError).code, message: (err as BouncerError).message };
}

afterEach(() => {
  vi.useRealTimers();
});

describe("policy-seal-v1 fixture", () => {
  it("derives the fixture's ML-KEM-768 public key from its seed", () => {
    expect(base64UrlEncode(fixtureKemKeyPair.publicKey)).toBe(policySealFixture.bouncer_kem_public_key);
  });

  it("opens the fixture envelope for its origin", async () => {
    const plaintext = await openPolicy(
      policySealFixture.envelope,
      policySealFixture.origin,
      fixtureKemKeyPair.secretKey,
    );
    expect(plaintext).toBe(policySealFixture.plaintext);
    expect(JSON.parse(plaintext)).toEqual(policySealFixture.policy);
  });

  it("does not open the fixture envelope for any other origin", async () => {
    await expect(
      openPolicy(policySealFixture.envelope, "https://evil.example.com", fixtureKemKeyPair.secretKey),
    ).rejects.toMatchObject({ name: "OperationError" });
  });

  it("builds the fixture's exact plaintext from the equivalent client config", () => {
    const client = isolatedClient({
      origin: policySealFixture.origin,
      name: "Fixture App",
      waitlist: true,
      waitlistMode: "bouncer",
      admins: ["owner@example.com"],
      allowedDomains: ["example.com"],
      defaultRole: "member",
      roles: { editor: ["docs:write"] },
      nativeClients: true,
    });
    expect(JSON.stringify(client.policy)).toBe(policySealFixture.plaintext);
  });
});

describe("sealPolicy", () => {
  it("round-trips through the spec's open for the same client_id only", async () => {
    const policy = { v: 1 as const, name: "Round Trip", admins: ["a@example.com"], min_age: 18 };
    const sealed = await sealPolicy({ clientId: ORIGIN, policy, key: fixtureKemJwk });

    expect(sealed).toEqual({
      alg: "ML-KEM-768+A256GCM",
      kid: "kem_fixture",
      ek: expect.stringMatching(/^[A-Za-z0-9_-]+$/),
      iv: expect.stringMatching(/^[A-Za-z0-9_-]{16}$/),
      ct: expect.stringMatching(/^[A-Za-z0-9_-]+$/),
    });
    expect(base64UrlDecode(sealed.ek).length).toBe(1088);
    expect(base64UrlDecode(sealed.ct).length).toBe(JSON.stringify(policy).length + 16);
    expect(await openPolicy(sealed, ORIGIN, fixtureKemKeyPair.secretKey)).toBe(JSON.stringify(policy));
    await expect(
      openPolicy(sealed, "https://other.example.com", fixtureKemKeyPair.secretKey),
    ).rejects.toMatchObject({ name: "OperationError" });
  });

  it("rejects a key that is not an ML-KEM-768 public key", async () => {
    expect(
      await rejection(sealPolicy({ clientId: ORIGIN, policy: { v: 1 }, key: { kid: "k", pub: "AAAA" } })),
    ).toEqual({ code: "invalid_key", message: "ML-KEM-768 public key must be 1184 bytes, got 3" });
  });

  it("finds Bouncer's encryption key among its signing keys", async () => {
    const { publicJwk } = await generateTestKeyPair();
    expect(findPolicyEncryptionKey({ keys: [publicJwk, fixtureKemJwk] })).toEqual(fixtureKemJwk);
    expect(findPolicyEncryptionKey({ keys: [publicJwk] })).toBeUndefined();
  });
});

describe("signClientAssertion", () => {
  it("signs RFC 7523 claims for the origin, audienced to the token endpoint, valid 60 s", async () => {
    vi.useFakeTimers({ now: new Date("2026-12-05T12:00:00Z"), toFake: ["Date"] });
    const pair = await generateOriginKeyPair({ seed: SEED });
    const assertion = await signClientAssertion({
      clientId: ORIGIN,
      issuer: `${ISSUER}/`,
      originKey: { seed: pair.seed },
    });

    const iat = Date.parse("2026-12-05T12:00:00Z") / 1000;
    expect(decodeVerifiedJws(assertion, pair.publicKey)).toEqual({
      signed: true,
      header: { alg: "ML-DSA-65", typ: "JWT", kid: pair.kid },
      payload: {
        iss: ORIGIN,
        sub: ORIGIN,
        aud: `${ISSUER}/oauth/token`,
        iat,
        exp: iat + 60,
        jti: expect.stringMatching(/^[A-Za-z0-9_-]{22}$/),
      },
    });
    expect(CLIENT_ASSERTION_TYPE).toBe("urn:ietf:params:oauth:client-assertion-type:jwt-bearer");
  });

  it("uses a fresh jti for every assertion and an explicit kid when given", async () => {
    const pair = await generateOriginKeyPair({ seed: SEED });
    const sign = () => signClientAssertion({ clientId: ORIGIN, originKey: { seed: SEED, kid: "pq_custom" } });
    const [a, b] = [decodeVerifiedJws(await sign(), pair.publicKey), decodeVerifiedJws(await sign(), pair.publicKey)];
    expect(a.header.kid).toBe("pq_custom");
    expect(a.payload.aud).toBe("https://bouncer.semistrict.com/oauth/token");
    expect(a.payload.jti).not.toBe(b.payload.jti);
  });
});

describe("generateOriginKeyPair", () => {
  it("derives the same key and default kid from a seed", async () => {
    const generated = await generateOriginKeyPair();
    const derived = await generateOriginKeyPair({ seed: generated.seed });
    expect(derived).toEqual(generated);
    expect(generated.kid).toMatch(/^pq_[A-Za-z0-9_-]{12}$/);
    expect(generated.wellKnownKey).toEqual({
      kid: generated.kid,
      alg: "ML-DSA-65",
      use: "sig",
      public_key: generated.publicKey,
    });
    expect(base64UrlDecode(generated.publicKey).length).toBe(1952);
  });

  it("rejects a seed that is not 32 bytes", async () => {
    expect(await rejection(generateOriginKeyPair({ seed: new Uint8Array(31) }))).toEqual({
      code: "invalid_config",
      message: "ML-DSA-65 seed must be exactly 32 bytes",
    });
  });
});

describe("/.well-known/bouncer.json", () => {
  async function webApp(jwksKeys: () => unknown[], config: { jwksCacheTtlMs?: number } = {}) {
    const pair = await generateOriginKeyPair({ seed: SEED });
    const bouncer = fakeBouncer(ISSUER, {
      "GET /.well-known/jwks.json": () => json({ keys: jwksKeys() }),
    });
    const client = isolatedClient({
      issuer: ISSUER,
      origin: ORIGIN,
      originKey: { seed: SEED },
      name: "My App",
      waitlist: true,
      admins: ["owner@example.com"],
      fetch: bouncer.fetchImpl,
      ...config,
    });
    return { client, pair, requests: bouncer.requests };
  }

  it("publishes the origin, its key, and the policy sealed to Bouncer's encryption key", async () => {
    const { publicJwk } = await generateTestKeyPair();
    const { client, pair } = await webApp(() => [publicJwk, fixtureKemJwk]);

    const doc = await client.getWellKnownBouncerJson();
    expect(doc).toEqual({
      origin: ORIGIN,
      keys: [pair.wellKnownKey],
      policy: {
        alg: "ML-KEM-768+A256GCM",
        kid: "kem_fixture",
        ek: expect.any(String),
        iv: expect.any(String),
        ct: expect.any(String),
      },
    });
    expect(await openPolicy(doc.policy, ORIGIN, fixtureKemKeyPair.secretKey)).toBe(
      '{"v":1,"name":"My App","waitlist":true,"admins":["owner@example.com"]}',
    );
  });

  it("reuses the sealed document until the encryption key's kid changes", async () => {
    let encKid = "kem_fixture";
    const { client } = await webApp(() => [{ ...fixtureKemJwk, kid: encKid }], { jwksCacheTtlMs: 0 });

    const first = await client.getWellKnownBouncerJson();
    expect(await client.getWellKnownBouncerJson()).toBe(first);

    encKid = "kem_rotated";
    const rotated = await client.getWellKnownBouncerJson();
    expect(rotated.policy.kid).toBe("kem_rotated");
    expect(rotated.policy.ek).not.toBe(first.policy.ek);
  });

  it("refetches the JWKS once, then fails, when Bouncer publishes no encryption key", async () => {
    const { publicJwk } = await generateTestKeyPair();
    const { client, requests } = await webApp(() => [publicJwk]);
    expect(await rejection(client.getWellKnownBouncerJson())).toEqual({
      code: "jwks_failed",
      message: 'Bouncer\'s JWKS has no ML-KEM-768 encryption key (use "enc") to seal the policy to',
    });
    expect(requests.map((r) => r.url)).toEqual([
      `${ISSUER}/.well-known/jwks.json`,
      `${ISSUER}/.well-known/jwks.json`,
    ]);
  });

  it("serves the document with JSON and cache headers, and nothing for other paths", async () => {
    const { client } = await webApp(() => [fixtureKemJwk]);

    const res = await client.handleWellKnownRequest(new Request(`${ORIGIN}/.well-known/bouncer.json`));
    expect(res?.status).toBe(200);
    expect(Object.fromEntries(res!.headers)).toEqual({
      "cache-control": "public, max-age=300",
      "content-type": "application/json",
    });
    expect(await res!.json()).toEqual(await client.getWellKnownBouncerJson());

    const head = await client.handleWellKnownRequest(
      new Request(`${ORIGIN}/.well-known/bouncer.json`, { method: "HEAD" }),
    );
    expect(head?.status).toBe(200);
    expect(await head!.text()).toBe("");

    const post = await client.handleWellKnownRequest(
      new Request(`${ORIGIN}/.well-known/bouncer.json`, { method: "POST" }),
    );
    expect(post?.status).toBe(405);
    expect(post?.headers.get("Allow")).toBe("GET, HEAD");

    expect(await client.handleWellKnownRequest(new Request(`${ORIGIN}/other`))).toBeNull();
  });

  it("refuses to build or serve a document without an origin key", async () => {
    const client = isolatedClient({
      issuer: ISSUER,
      origin: ORIGIN,
      fetch: async () => {
        throw new Error("no network expected");
      },
    });
    expect(await rejection(client.getWellKnownBouncerJson())).toEqual({
      code: "invalid_config",
      message:
        "getWellKnownBouncerJson needs originKey (the origin's ML-DSA-65 seed), which only the web app holds",
    });
    expect(await rejection(client.handleWellKnownRequest(new Request(`${ORIGIN}/anything`)))).toEqual({
      code: "invalid_config",
      message:
        "handleWellKnownRequest needs originKey (the origin's ML-DSA-65 seed), which only the web app holds",
    });
  });
});
