import { describe, expect, it } from "vitest";
import {
  BouncerError,
  type JwksCacheEntry,
  base64UrlDecode,
  claimsToUser,
  fetchJwks,
  verifyIdToken,
  verifyIdTokenWithJwks,
} from "../src/index.js";
import { generateTestKeyPair, json, requestUrl, signJwt } from "./helpers.js";

const ISSUER = "https://idp.example";
const NOW = 1_800_000_000;

function idClaims(overrides: Record<string, unknown> = {}) {
  return {
    iss: ISSUER,
    sub: "usr_1",
    aud: "https://app.example",
    exp: NOW + 600,
    iat: NOW,
    role: "member",
    ...overrides,
  };
}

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

describe("verifyIdTokenWithJwks", () => {
  it("accepts only an ID token's typ (JWT, or none), never an access token or device certificate", async () => {
    const { publicJwk, privateKey } = await generateTestKeyPair();
    const verify = (token: string) =>
      verifyIdTokenWithJwks(token, { keys: [publicJwk] }, { issuer: ISSUER, audience: "https://app.example", nowSec: NOW });
    for (const typ of ["at+jwt", "bouncer-device-cert+jwt", "JOSE"]) {
      const token = await signJwt(idClaims(), privateKey, "test-key-1", typ);
      expect(await rejection(verify(token))).toEqual({ code: "invalid_token", message: `Not an ID token (typ "${typ}")` });
    }
    await expect(verify(await signJwt(idClaims(), privateKey, "test-key-1", "jwt"))).resolves.toMatchObject({ sub: "usr_1" });
  });

  it("rejects an ID token without sub", async () => {
    const { publicJwk, privateKey } = await generateTestKeyPair();
    const token = await signJwt(idClaims({ sub: "" }), privateKey);
    expect(
      await rejection(
        verifyIdTokenWithJwks(token, { keys: [publicJwk] }, { issuer: ISSUER, audience: "https://app.example", nowSec: NOW }),
      ),
    ).toEqual({ code: "invalid_token", message: "ID token is missing sub claim" });
  });

  it("accepts any audience from a list and compares issuers without trailing slashes", async () => {
    const { publicJwk, privateKey } = await generateTestKeyPair();
    const token = await signJwt(idClaims({ iss: `${ISSUER}/`, aud: ["https://other.example", "https://app.example"] }), privateKey);
    const claims = await verifyIdTokenWithJwks(token, { keys: [publicJwk] }, {
      issuer: ISSUER,
      audience: ["https://nope.example", "https://app.example"],
      nowSec: NOW,
    });
    expect(claims.sub).toBe("usr_1");
  });

  it("skips non-ML-DSA-65 keys and needs a single usable key when the token has no kid", async () => {
    const { publicJwk, privateKey } = await generateTestKeyPair();
    const rsaKey = { kty: "RSA", kid: "rsa-1", n: "abc", e: "AQAB" } as unknown as typeof publicJwk;
    const noKid = await signJwt(idClaims(), privateKey, null);
    const claims = await verifyIdTokenWithJwks(noKid, { keys: [rsaKey, publicJwk] }, {
      issuer: ISSUER,
      audience: "https://app.example",
      nowSec: NOW,
    });
    expect(claims.sub).toBe("usr_1");

    const second = await generateTestKeyPair("test-key-2");
    expect(
      await rejection(
        verifyIdTokenWithJwks(noKid, { keys: [publicJwk, second.publicJwk] }, { issuer: ISSUER, audience: "https://app.example", nowSec: NOW }),
      ),
    ).toEqual({
      code: "invalid_token",
      message: "JWT has no kid and the JWKS has 2 ML-DSA-65 keys (expected exactly 1)",
    });
  });

  it("treats a kid that matches only a non-ML-DSA-65 key as unknown", async () => {
    const { privateKey } = await generateTestKeyPair();
    const rsaKey = { kty: "RSA", kid: "test-key-1", n: "abc", e: "AQAB" };
    const token = await signJwt(idClaims(), privateKey);
    expect(
      await rejection(
        verifyIdTokenWithJwks(token, { keys: [rsaKey] } as never, { issuer: ISSUER, audience: "https://app.example", nowSec: NOW }),
      ),
    ).toEqual({ code: "unknown_kid", message: 'ML-DSA-65 signing key "test-key-1" not found in JWKS' });
  });
});

describe("verifyIdToken (standalone) and fetchJwks", () => {
  it("fetches the JWKS from jwksUri and refetches once on an unknown kid", async () => {
    const oldKey = await generateTestKeyPair("old");
    const newKey = await generateTestKeyPair("new");
    const fetched: string[] = [];
    let current = [oldKey.publicJwk];
    const fetchImpl: typeof fetch = async (input) => {
      fetched.push(requestUrl(input));
      return json({ keys: current });
    };
    const options = {
      issuer: ISSUER,
      audience: "https://app.example",
      jwksUri: `${ISSUER}/keys`,
      fetch: fetchImpl,
      nowSec: NOW,
    };

    const first = await signJwt(idClaims(), oldKey.privateKey, "old");
    expect((await verifyIdToken(first, options)).sub).toBe("usr_1");

    current = [newKey.publicJwk];
    const rotated = await signJwt(idClaims({ sub: "usr_2" }), newKey.privateKey, "new");
    expect((await verifyIdToken(rotated, options)).sub).toBe("usr_2");
    expect(fetched).toEqual([`${ISSUER}/keys`, `${ISSUER}/keys`]);
  });

  it("caches per URI until the TTL expires or forceRefresh is set", async () => {
    let calls = 0;
    const fetchImpl: typeof fetch = async () => json({ keys: [{ kid: `k${++calls}` }] });
    const cache = new Map<string, JwksCacheEntry>();
    const uri = "https://idp.example/jwks";
    await fetchJwks(uri, { fetch: fetchImpl, cache });
    const cached = await fetchJwks(uri, { fetch: fetchImpl, cache });
    const refreshed = await fetchJwks(uri, { fetch: fetchImpl, cache, forceRefresh: true });
    expect(cached.keys).toEqual([{ kid: "k1" }]);
    expect(refreshed.keys).toEqual([{ kid: "k2" }]);
  });

  it("rejects a JWKS response without a keys array", async () => {
    const fetchImpl: typeof fetch = async () => json({ nope: true });
    expect(await rejection(fetchJwks("https://idp.example/bad", { fetch: fetchImpl, cache: new Map() }))).toEqual({
      code: "jwks_failed",
      message: "JWKS document has no keys array",
    });
  });
});

describe("claimsToUser", () => {
  it("maps access-token claims for an agent the same way as ID-token claims", () => {
    expect(
      claimsToUser({
        iss: ISSUER,
        sub: "agt_cli_1",
        aud: "https://app.example/mcp",
        exp: NOW,
        iat: NOW,
        client_id: "cli_1",
        actor_type: "agent",
        role: "admin",
        permissions: ["agent:run"],
        org_id: "org_1",
        org_name: "Acme",
        scope: "mcp:read",
      }),
    ).toEqual({
      sub: "agt_cli_1",
      role: "admin",
      roles: ["admin"],
      permissions: ["agent:run"],
      appRole: "member",
      isAdmin: false,
      waitlisted: false,
      orgId: "org_1",
      orgName: "Acme",
      act: null,
    });
  });

  it("takes isAdmin only from app_role, never from an org role", () => {
    const base = { iss: ISSUER, aud: "https://app.example", exp: NOW, iat: NOW };
    const orgCreator = claimsToUser({
      ...base,
      sub: "usr_creator",
      app_role: "member",
      role: "admin",
      roles: ["admin"],
      org_id: "org_1",
      org_name: "Acme",
    });
    expect([orgCreator.role, orgCreator.appRole, orgCreator.isAdmin]).toEqual(["admin", "member", false]);

    const appAdminInOrg = claimsToUser({
      ...base,
      sub: "usr_owner",
      app_role: "admin",
      role: "member",
      org_id: "org_1",
    });
    expect([appAdminInOrg.role, appAdminInOrg.appRole, appAdminInOrg.isAdmin]).toEqual([
      "member",
      "admin",
      true,
    ]);

    const withoutAppRole = claimsToUser({ ...base, sub: "usr_old", role: "admin" });
    expect([withoutAppRole.appRole, withoutAppRole.isAdmin]).toEqual(["member", false]);
  });
});

describe("base64UrlDecode", () => {
  it("returns bytes backed by a plain ArrayBuffer usable as a WebCrypto BufferSource", async () => {
    const bytes = base64UrlDecode("aGVsbG8");
    expect(bytes.buffer).toBeInstanceOf(ArrayBuffer);
    const digest = await crypto.subtle.digest("SHA-256", bytes);
    expect(digest.byteLength).toBe(32);
  });
});
