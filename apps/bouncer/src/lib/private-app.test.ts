import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { beforeEach, describe, expect, it } from "vitest";
import { type TestEnv, installTestEnv } from "@/do/testing/harness";
import { REGISTRY_DO_NAME } from "@/do/types";
import { forgetAppManifest } from "./app-manifest";
import { authenticateAppToken } from "./app-token";
import { base64UrlDecode, base64UrlEncode } from "./crypto";
import { createStaticOAuthClient } from "./oauth-clients";
import { exchangeClientCredentials, resolveOidcClient } from "./oidc";
import { sealPolicy } from "./policy-seal";
import { PRIVATE_APP_PATH, registerPrivateApp } from "./private-app";
import { derivePrivateClientId } from "./private-app-core";

const ISSUER = "https://bouncer.semistrict.com";
const LOCAL = "http://localhost:8787";
const KID = "pq_test";
const encoder = new TextEncoder();

let t: TestEnv;

beforeEach(() => {
  t = installTestEnv();
});

interface Key {
  publicKey: Uint8Array;
  secretKey: Uint8Array;
}

/**
 * A key no other test used: lib/ caches apps and documents per isolate by client_id, so reusing a
 * key across tests (each with a fresh registry) would read another test's app.
 */
let nextKeyByte = 1;
function key(): Key {
  return ml_dsa65.keygen(new Uint8Array(32).fill(nextKeyByte++));
}

function jws(secret: Uint8Array, kid: string, payload: Record<string, unknown>): string {
  const segment = (value: unknown) => base64UrlEncode(encoder.encode(JSON.stringify(value)));
  const input = `${segment({ alg: "ML-DSA-65", typ: "JWT", kid })}.${segment(payload)}`;
  return `${input}.${base64UrlEncode(ml_dsa65.sign(encoder.encode(input), secret))}`;
}

function claims(clientId: string, aud: string, extra: Record<string, unknown> = {}) {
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
async function sealed(clientId: string, policy: Record<string, unknown>) {
  const kem = await t.REGISTRY.getByName(REGISTRY_DO_NAME).ensureEncryptionKey();
  return sealPolicy({
    clientId,
    plaintext: JSON.stringify({ v: 1, ...policy }),
    kid: kem.kid,
    publicKey: base64UrlDecode(kem.publicKey),
  });
}

async function document(origin: string, k: Key, policy?: Record<string, unknown>, sealFor?: string) {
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

async function register(origin: string, k: Key, policy?: Record<string, unknown>) {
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

describe("private app registration", () => {
  it("registers an app by its origin and key, and resolves it as unverified", async () => {
    const k = key();
    const registered = await register(LOCAL, k, { name: "Flamingo" });
    expect(registered).toEqual({
      client_id: await derivePrivateClientId(LOCAL, k.publicKey),
      origin: LOCAL,
    });

    const client = await resolveOidcClient(registered.client_id, `${LOCAL}/callback`);
    expect(client).toMatchObject({
      clientId: registered.client_id,
      clientKind: "private",
      origin: LOCAL,
      unverified: true,
      claimedName: "Flamingo",
      displayName: `Flamingo (unverified app at ${LOCAL})`,
      publicClient: false,
    });
    expect(client.app.clientId).toBe(registered.client_id);
  });

  it("keeps two keys on one origin as two apps", async () => {
    const a = await register(LOCAL, key());
    const b = await register(LOCAL, key());
    expect(a.client_id).not.toBe(b.client_id);
    const [appA, appB] = await Promise.all([
      resolveOidcClient(a.client_id, `${LOCAL}/cb`),
      resolveOidcClient(b.client_id, `${LOCAL}/cb`),
    ]);
    expect(appA.app.id).not.toBe(appB.app.id);
  });

  it("works for a non-loopback origin, plain http included", async () => {
    const registered = await register("http://10.0.0.5:8080", key());
    const client = await resolveOidcClient(registered.client_id, "http://10.0.0.5:8080/auth/callback");
    expect(client.origin).toBe("http://10.0.0.5:8080");
  });

  it("refuses redirects off the registered origin, and loopback ones unless native clients are on", async () => {
    const plain = await register(LOCAL, key());
    await expect(resolveOidcClient(plain.client_id, "http://localhost:9999/cb")).rejects.toMatchObject({
      errorCode: "invalid_request",
    });
    await expect(resolveOidcClient(plain.client_id, "https://evil.example/cb")).rejects.toMatchObject({
      errorCode: "invalid_request",
    });
    await expect(resolveOidcClient(plain.client_id, "http://127.0.0.1:5000/cb")).rejects.toMatchObject({
      errorCode: "invalid_request",
    });

    const native = await register("http://10.0.0.5:8080", key(), { native_clients: true });
    const client = await resolveOidcClient(native.client_id, "http://127.0.0.1:5000/cb");
    expect(client.publicClient).toBe(true);
  });

  it("never treats a URL as a private app's resource, even on the origin it claims", async () => {
    const registered = await register(LOCAL, key());
    await expect(
      resolveOidcClient(registered.client_id, `${LOCAL}/cb`, `${LOCAL}/api`),
    ).rejects.toMatchObject({ errorCode: "invalid_target" });
  });

  it("re-registers to change the policy", async () => {
    const k = key();
    const { client_id } = await register(LOCAL, k, { name: "Old" });
    await register(LOCAL, k, { name: "New" });
    expect((await resolveOidcClient(client_id, `${LOCAL}/cb`)).claimedName).toBe("New");
  });

  it("lets a recovering instance fill a gap, never replace a document registered since", async () => {
    const k = key();
    const { client_id } = await register(LOCAL, k, { name: "Current" });
    const stale = await document(LOCAL, k, { name: "Stale" });
    await registerPrivateApp({
      issuer: ISSUER,
      clientId: null,
      onlyIfAbsent: true,
      clientAssertion: jws(
        k.secretKey,
        KID,
        claims(stale.clientId, `${ISSUER}${PRIVATE_APP_PATH}`, { bouncer_json: stale.bouncer_json }),
      ),
    });
    expect((await resolveOidcClient(client_id, `${LOCAL}/cb`)).claimedName).toBe("Current");
  });

  it("keeps a disabled app as its tombstone: it cannot be deleted", async () => {
    const k = key();
    const { client_id } = await register(LOCAL, k);
    const registry = t.REGISTRY.getByName(REGISTRY_DO_NAME);
    const appId = (await registry.getCanonicalAppId(client_id))!;
    await t.APP_DO.getByName(appId).disablePrivateApp();
    await expect(registry.deleteApp(appId)).rejects.toThrow("cannot be deleted");
    expect(await registry.getCanonicalAppId(client_id)).toBe(appId);
  });

  it("keeps the tombstone when the app is disabled while a deletion is under way", async () => {
    const { client_id } = await register(LOCAL, key());
    const registry = t.REGISTRY.getByName(REGISTRY_DO_NAME);
    const appId = (await registry.getCanonicalAppId(client_id))!;
    const appDo = t.APP_DO.getByName(appId);
    await appDo.registerOrgRef({
      orgId: "org_interleaved",
      name: "Org",
      slug: "org",
      domains: [],
      autoJoinDomains: false,
      createdAt: 1,
    });
    // The superadmin disables the app while deletion awaits the app's organizations.
    t.ORG_DO.getByName("org_interleaved").destroy = async () => {
      await appDo.disablePrivateApp();
      return { org: null, at: 0 };
    };
    await expect(registry.deleteApp(appId)).rejects.toThrow("cannot be deleted");
    expect(await appDo.isPrivateAppDisabled()).toBe(true);
    expect(await registry.getCanonicalAppId(client_id)).toBe(appId);
  });

  it("refuses a replayed assertion", async () => {
    const k = key();
    const doc = await document(LOCAL, k);
    const assertion = jws(
      k.secretKey,
      KID,
      claims(doc.clientId, `${ISSUER}${PRIVATE_APP_PATH}`, { bouncer_json: doc.bouncer_json }),
    );
    await registerPrivateApp({ issuer: ISSUER, clientId: null, clientAssertion: assertion });
    await expect(
      registerPrivateApp({ issuer: ISSUER, clientId: null, clientAssertion: assertion }),
    ).rejects.toMatchObject({ errorCode: "invalid_client", status: 401 });
  });

  it("refuses an assertion for the token endpoint, another client_id, kid or key", async () => {
    const k = key();
    const other = key();
    const doc = await document(LOCAL, k);
    const registerWith = (assertion: string, clientId: string | null = null) =>
      registerPrivateApp({ issuer: ISSUER, clientId, clientAssertion: assertion });
    const body = { bouncer_json: doc.bouncer_json };

    // Addressed to the token endpoint.
    await expect(
      registerWith(jws(k.secretKey, KID, claims(doc.clientId, `${ISSUER}/oauth/token`, body))),
    ).rejects.toMatchObject({ errorCode: "invalid_client" });
    // iss/sub not the client_id the document derives.
    const otherId = await derivePrivateClientId(LOCAL, other.publicKey);
    await expect(
      registerWith(jws(k.secretKey, KID, claims(otherId, `${ISSUER}${PRIVATE_APP_PATH}`, body))),
    ).rejects.toMatchObject({ errorCode: "invalid_client" });
    // Form client_id that disagrees.
    await expect(
      registerWith(jws(k.secretKey, KID, claims(doc.clientId, `${ISSUER}${PRIVATE_APP_PATH}`, body)), otherId),
    ).rejects.toMatchObject({ errorCode: "invalid_client" });
    // Another kid.
    await expect(
      registerWith(jws(k.secretKey, "pq_other", claims(doc.clientId, `${ISSUER}${PRIVATE_APP_PATH}`, body))),
    ).rejects.toMatchObject({ errorCode: "invalid_client" });
    // Signed by a key that is not the document's.
    await expect(
      registerWith(jws(other.secretKey, KID, claims(doc.clientId, `${ISSUER}${PRIVATE_APP_PATH}`, body))),
    ).rejects.toMatchObject({ errorCode: "invalid_client" });
    expect(
      await t.REGISTRY.getByName(REGISTRY_DO_NAME).getCanonicalAppId(doc.clientId),
    ).toBeNull();
  });

  it("refuses documents it cannot take as they are", async () => {
    const k = key();
    const tryDoc = async (bouncerJson: Record<string, unknown>, clientId: string) =>
      registerPrivateApp({
        issuer: ISSUER,
        clientId: null,
        clientAssertion: jws(
          k.secretKey,
          KID,
          claims(clientId, `${ISSUER}${PRIVATE_APP_PATH}`, { bouncer_json: bouncerJson }),
        ),
      });
    const good = await document(LOCAL, k);

    // A policy sealed to the origin (a public app's binding) does not open for the client_id.
    const sealedToOrigin = await document(LOCAL, k, { name: "X" }, LOCAL);
    await expect(tryDoc(sealedToOrigin.bouncer_json, sealedToOrigin.clientId)).rejects.toMatchObject({
      errorCode: "invalid_request",
    });
    // Two keys: the key is the identity, so there is exactly one.
    const keys = good.bouncer_json.keys;
    await expect(
      tryDoc({ ...good.bouncer_json, keys: [...keys, { ...keys[0], kid: "pq_two" }] }, good.clientId),
    ).rejects.toMatchObject({ errorCode: "invalid_request" });
    // Bouncer's own origin, and anything that is not an exact http(s) origin.
    for (const origin of [ISSUER, `${LOCAL}/app`, "ftp://localhost", "localhost:8787"]) {
      await expect(tryDoc({ ...good.bouncer_json, origin }, good.clientId)).rejects.toMatchObject({
        errorCode: "invalid_request",
      });
    }
  });

  it("authenticates the registered app at the token endpoint and issues its app token", async () => {
    const k = key();
    const { client_id } = await register(LOCAL, k);
    const token = await exchangeClientCredentials({
      request: new Request(`${ISSUER}/oauth/token`, { method: "POST" }),
      clientAuth: {
        clientId: client_id,
        clientSecret: null,
        clientAssertion: jws(k.secretKey, KID, claims(client_id, `${ISSUER}/oauth/token`)),
        authMethod: "private_key_jwt",
      },
    });
    expect(token.access_token.startsWith("bapp_")).toBe(true);
    expect((await authenticateAppToken(token.access_token)).client_id).toBe(client_id);
  });

  it("refuses an unregistered private client_id without creating anything", async () => {
    const clientId = await derivePrivateClientId(LOCAL, key().publicKey);
    await expect(resolveOidcClient(clientId, `${LOCAL}/cb`)).rejects.toMatchObject({
      errorCode: "invalid_client",
    });
    expect(await t.REGISTRY.getByName(REGISTRY_DO_NAME).getCanonicalAppId(clientId)).toBeNull();
  });

  it("refuses everything for a disabled app, re-registration included", async () => {
    const k = key();
    const { client_id } = await register(LOCAL, k);
    const appId = await t.REGISTRY.getByName(REGISTRY_DO_NAME).getCanonicalAppId(client_id);
    await t.APP_DO.getByName(appId!).disablePrivateApp();
    await forgetAppManifest(client_id);

    await expect(resolveOidcClient(client_id, `${LOCAL}/cb`)).rejects.toMatchObject({
      errorCode: "invalid_client",
    });
    await expect(register(LOCAL, k)).rejects.toMatchObject({ errorCode: "invalid_client" });
  });

  it("tells an unregistered private app so at the token endpoint, so its SDK registers again", async () => {
    const k = key();
    const clientId = await derivePrivateClientId(LOCAL, k.publicKey);
    await expect(
      exchangeClientCredentials({
        request: new Request(`${ISSUER}/oauth/token`, { method: "POST" }),
        clientAuth: {
          clientId,
          clientSecret: null,
          clientAssertion: jws(k.secretKey, KID, claims(clientId, `${ISSUER}/oauth/token`)),
          authMethod: "private_key_jwt",
        },
      }),
    ).rejects.toMatchObject({ errorCode: "invalid_client", reason: "private_app_not_registered" });
  });

  it("refuses an oversized document, and one with a second key of another algorithm", async () => {
    const k = key();
    const good = await document(LOCAL, k);
    const tryDoc = (bouncerJson: Record<string, unknown>) =>
      registerPrivateApp({
        issuer: ISSUER,
        clientId: null,
        clientAssertion: jws(
          k.secretKey,
          KID,
          claims(good.clientId, `${ISSUER}${PRIVATE_APP_PATH}`, { bouncer_json: bouncerJson }),
        ),
      });
    await expect(tryDoc({ ...good.bouncer_json, padding: "x".repeat(70 * 1024) })).rejects.toMatchObject({
      errorCode: "invalid_request",
    });
    await expect(
      tryDoc({
        ...good.bouncer_json,
        keys: [...good.bouncer_json.keys, { kid: "rsa", alg: "RS256", public_key: "AAAA" }],
      }),
    ).rejects.toMatchObject({ errorCode: "invalid_request" });
  });
});

describe("static clients of a private app", () => {
  async function staticClientOf(origin: string, k: Key) {
    const { client_id } = await register(origin, k, { name: "Flamingo" });
    const appId = (await t.REGISTRY.getByName(REGISTRY_DO_NAME).getCanonicalAppId(client_id))!;
    const { client } = await createStaticOAuthClient({
      appId,
      clientName: "Flamingo Desktop",
      grantTypes: ["authorization_code", "refresh_token"],
      redirectUris: ["http://127.0.0.1:5000/cb"],
    });
    return { appClientId: client_id, appId, staticId: client.clientId };
  }

  it("are shown as clients of the unverified app, and sign users in to it", async () => {
    const { appClientId, staticId } = await staticClientOf(LOCAL, key());
    const client = await resolveOidcClient(staticId, "http://127.0.0.1:5000/cb");
    expect(client).toMatchObject({
      unverified: true,
      origin: LOCAL,
      claimedName: "Flamingo Desktop",
      displayName: `Flamingo Desktop (client of Flamingo (unverified app at ${LOCAL}))`,
    });
    expect(client.app.clientId).toBe(appClientId);
  });

  it("take no resource, not even a public app's", async () => {
    const { staticId } = await staticClientOf(LOCAL, key());
    await expect(
      resolveOidcClient(staticId, "http://127.0.0.1:5000/cb", "https://flamingo.semistrict.com/mcp"),
    ).rejects.toMatchObject({ errorCode: "invalid_target" });
  });

  it("stop with their app when it is disabled", async () => {
    const { appClientId, appId, staticId } = await staticClientOf(LOCAL, key());
    await t.APP_DO.getByName(appId).disablePrivateApp();
    await forgetAppManifest(appClientId);
    await expect(resolveOidcClient(staticId, "http://127.0.0.1:5000/cb")).rejects.toMatchObject({
      errorCode: "invalid_client",
    });
  });
});
