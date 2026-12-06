import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  BouncerClient,
  BouncerError,
  base64UrlDecode,
  createBouncerClientCache,
  derivePrivateClientId,
  generateOriginKeyPair,
  isPrivateClientId,
} from "../src/index.js";
import { WebSealer } from "../src/web-seal.js";
import {
  type FakeRoute,
  decodeVerifiedJws,
  fakeBouncer,
  fixtureKemJwk,
  fixtureKemKeyPair,
  formOf,
  isolatedClient,
  json,
  openPolicy,
} from "./helpers.js";

const ISSUER = "https://bouncer.example.com";

/** docs/testdata/private-app-v1.json: the derivation every implementation must reproduce. */
const vector = JSON.parse(
  readFileSync(new URL("../../../docs/testdata/private-app-v1.json", import.meta.url), "utf8"),
) as { cases: Array<{ origin: string; seed: string; public_key: string; client_id: string }> };
const [LOCAL] = vector.cases;

async function rejection(promise: Promise<unknown>): Promise<{ code: string; message: string }> {
  try {
    await promise;
  } catch (err) {
    if (err instanceof BouncerError) return { code: err.code, message: err.message };
    throw err;
  }
  throw new Error("expected a rejection");
}

function configError(run: () => unknown): string {
  try {
    run();
  } catch (err) {
    if (err instanceof BouncerError && err.code === "invalid_config") return err.message;
    throw err;
  }
  throw new Error("expected invalid_config");
}

/** A fake Bouncer that takes private app registrations and serves its JWKS. */
function privateBouncer(extra: Record<string, FakeRoute> = {}) {
  return fakeBouncer(ISSUER, {
    "GET /.well-known/jwks.json": () => json({ keys: [fixtureKemJwk] }),
    "POST /oauth/private-app": (req) => {
      const form = formOf(req);
      return json({ client_id: form.client_id, origin: LOCAL.origin });
    },
    ...extra,
  });
}

describe("private app client_id", () => {
  it("derives every client_id of the cross-language vector, from the key's seed as the SDK does", async () => {
    for (const c of vector.cases) {
      const pair = await generateOriginKeyPair({ seed: c.seed });
      expect(pair.publicKey).toBe(c.public_key);
      expect(await derivePrivateClientId(c.origin, base64UrlDecode(c.public_key))).toBe(c.client_id);
      const client = isolatedClient({
        issuer: ISSUER,
        origin: c.origin,
        originKey: { seed: c.seed },
        privateApp: true,
        insecureHttp: true,
      });
      expect(await client.getClientId()).toBe(c.client_id);
      expect(isPrivateClientId(c.client_id)).toBe(true);
    }
  });

  it("is the origin for a public app", async () => {
    const client = isolatedClient({ issuer: ISSUER, origin: "https://app.example.com" });
    expect(client.privateApp).toBe(false);
    expect(await client.getClientId()).toBe("https://app.example.com");
  });
});

describe("public or private", () => {
  it("is public for https on port 443 and private for anything else, unless set", () => {
    const mode = (origin: string, extra: { privateApp?: boolean; insecureHttp?: boolean } = {}) =>
      isolatedClient({ issuer: ISSUER, origin, ...extra }).privateApp;
    expect(mode("https://app.example.com")).toBe(false);
    expect(mode("http://localhost:8787")).toBe(true);
    expect(mode("http://127.0.0.1:3000")).toBe(true);
    expect(mode("https://app.example.com:8443")).toBe(true);
    expect(mode("http://10.0.0.5:8080", { insecureHttp: true })).toBe(true);
    expect(mode("https://box.tail1234.ts.net", { privateApp: true })).toBe(true);
    // The public path on loopback, against a Bouncer in development mode.
    expect(mode("http://localhost:8787", { privateApp: false })).toBe(false);
  });

  it("refuses plain http off loopback unless insecureHttp is set", () => {
    expect(configError(() => isolatedClient({ issuer: ISSUER, origin: "http://10.0.0.5:8080" }))).toContain(
      "insecureHttp: true",
    );
    const lan = vector.cases[1];
    expect(
      configError(() =>
        isolatedClient({ issuer: ISSUER, origin: lan.origin, originKey: { seed: lan.seed }, clientId: lan.client_id }),
      ),
    ).toContain("insecureHttp: true");
  });

  it("lets a keyless CLI with a pinned clientId use a LAN app without insecureHttp: it never talks to it", async () => {
    const lan = vector.cases[1];
    const cli = isolatedClient({ issuer: ISSUER, origin: lan.origin, clientId: lan.client_id });
    expect(cli.privateApp).toBe(true);
    expect(await cli.getClientId()).toBe(lan.client_id);
  });

  it("refuses a public app on an origin Bouncer could never fetch, and a misplaced clientId", () => {
    configError(() =>
      isolatedClient({ issuer: ISSUER, origin: "https://app.example.com:8443", privateApp: false }),
    );
    configError(() =>
      isolatedClient({ issuer: ISSUER, origin: "https://app.example.com", clientId: LOCAL.client_id }),
    );
    configError(() => isolatedClient({ issuer: ISSUER, origin: LOCAL.origin, clientId: "my-client" }));
  });

  it("refuses a clientId that is not the one its origin and key give", async () => {
    const other = vector.cases[1];
    const client = isolatedClient({
      issuer: ISSUER,
      origin: LOCAL.origin,
      originKey: { seed: LOCAL.seed },
      clientId: other.client_id,
    });
    expect((await rejection(client.getClientId())).code).toBe("invalid_config");
  });
});

describe("private app registration", () => {
  it("registers once, before the first authorization URL, with its document signed by its key", async () => {
    const { fetchImpl, requests } = privateBouncer();
    const client = isolatedClient({
      issuer: ISSUER,
      origin: LOCAL.origin,
      originKey: { seed: LOCAL.seed },
      redirectUri: `${LOCAL.origin}/callback`,
      name: "Flamingo",
      fetch: fetchImpl,
    });

    const [first] = await Promise.all([client.createAuthorizationUrl(), client.createAuthorizationUrl()]);
    await client.createAuthorizationUrl();
    expect(new URL(first.url).searchParams.get("client_id")).toBe(LOCAL.client_id);

    const registrations = requests.filter((r) => r.url === `${ISSUER}/oauth/private-app`);
    expect(registrations).toHaveLength(1);
    const form = formOf(registrations[0]);
    expect(form.client_id).toBe(LOCAL.client_id);
    expect(form.client_assertion_type).toBe("urn:ietf:params:oauth:client-assertion-type:jwt-bearer");
    const { signed, payload } = decodeVerifiedJws(form.client_assertion, LOCAL.public_key);
    expect(signed).toBe(true);
    expect(payload).toMatchObject({
      iss: LOCAL.client_id,
      sub: LOCAL.client_id,
      aud: `${ISSUER}/oauth/private-app`,
      bouncer_json: {
        origin: LOCAL.origin,
        keys: [{ alg: "ML-DSA-65", public_key: LOCAL.public_key }],
      },
    });
    // The policy is sealed to the client_id: it opens for it, and not for the origin.
    const sealed = payload.bouncer_json.policy;
    expect(JSON.parse(await openPolicy(sealed, LOCAL.client_id, fixtureKemKeyPair.secretKey))).toEqual({
      v: 1,
      name: "Flamingo",
    });
    await expect(openPolicy(sealed, LOCAL.origin, fixtureKemKeyPair.secretKey)).rejects.toThrow();
  });

  it("registers before serving its bouncer.json, which a native client reads first", async () => {
    const { fetchImpl, requests } = privateBouncer();
    const client = isolatedClient({ issuer: ISSUER, origin: LOCAL.origin, originKey: { seed: LOCAL.seed }, fetch: fetchImpl });
    const res = await client.handleWellKnownRequest(new Request(`${LOCAL.origin}/.well-known/bouncer.json`));
    expect(res?.status).toBe(200);
    expect(requests.filter((r) => r.url === `${ISSUER}/oauth/private-app`)).toHaveLength(1);
  });

  it("registers again and retries once when Bouncer says it is not registered, and only then", async () => {
    const unregistered = json(
      {
        error: "invalid_client",
        error_description: "private app is not registered",
        error_reason: "private_app_not_registered",
      },
      401,
    );
    const { fetchImpl, requests } = privateBouncer({
      "POST /oauth/token": (_req, call) =>
        call === 1
          ? unregistered
          : call === 3
            ? json({ error: "invalid_client", error_description: "bad assertion" }, 401)
            : json({ access_token: `bapp_${call}`, token_type: "Bearer", expires_in: 1 }),
    });
    const client = isolatedClient({ issuer: ISSUER, origin: LOCAL.origin, originKey: { seed: LOCAL.seed }, fetch: fetchImpl });

    // Registered once up front, then again after Bouncer forgot it; the retry succeeds.
    expect(await client.getAppToken()).toBe("bapp_2");
    const registrationForms = () =>
      requests.filter((r) => r.url === `${ISSUER}/oauth/private-app`).map(formOf);
    const registrations = () => registrationForms().length;
    expect(registrations()).toBe(2);
    // The recovery only fills a gap: Bouncer keeps any document registered since.
    expect(registrationForms().map((f) => f.recover)).toEqual([undefined, "1"]);
    const tokenForms = requests.filter((r) => r.url === `${ISSUER}/oauth/token`).map(formOf);
    expect(tokenForms.map((f) => f.client_id)).toEqual([LOCAL.client_id, LOCAL.client_id]);
    // A fresh assertion on the retry.
    expect(tokenForms[0].client_assertion).not.toBe(tokenForms[1].client_assertion);
    expect(decodeVerifiedJws(tokenForms[1].client_assertion, LOCAL.public_key).payload).toMatchObject({
      iss: LOCAL.client_id,
      aud: `${ISSUER}/oauth/token`,
    });

    // Any other failure is just a failure: no re-registration of this instance's policy.
    expect((await rejection(client.refresh({ refreshToken: "brt_x" }))).code).toBe("invalid_client");
    expect(registrations()).toBe(2);
  });

  it("registers again when a device login start finds it unregistered", async () => {
    const { fetchImpl, requests } = privateBouncer({
      "POST /oauth/device_authorization": (_req, call) =>
        call === 1
          ? json({ error: "invalid_client", error_description: "x", error_reason: "private_app_not_registered" }, 401)
          : json({ device_code: "dc", user_code: "ABCD-EFGH", verification_uri: `${ISSUER}/device`, expires_in: 600 }),
    });
    const client = isolatedClient({ issuer: ISSUER, origin: LOCAL.origin, originKey: { seed: LOCAL.seed }, fetch: fetchImpl });
    expect((await client.startDeviceLogin()).user_code).toBe("ABCD-EFGH");
    expect(requests.filter((r) => r.url === `${ISSUER}/oauth/private-app`)).toHaveLength(2);
  });

  it("shares one registration between clients built per request on one cache", async () => {
    const { fetchImpl, requests } = privateBouncer();
    const cache = createBouncerClientCache();
    const clients = Array.from(
      { length: 5 },
      () => new BouncerClient({ cache, issuer: ISSUER, origin: LOCAL.origin, originKey: { seed: LOCAL.seed }, fetch: fetchImpl }),
    );
    await Promise.all(clients.map((c) => c.ensureRegistered()));
    expect(requests.filter((r) => r.url === `${ISSUER}/oauth/private-app`)).toHaveLength(1);
  });

  it("recovers a lost registration on a keyed device poll, before the approval is used", async () => {
    const { fetchImpl, requests } = privateBouncer({
      "POST /oauth/token": (_req, call) =>
        call === 1
          ? json({ error: "invalid_client", error_description: "x", error_reason: "private_app_not_registered" }, 401)
          : json({ error: "authorization_pending" }, 400),
    });
    const client = isolatedClient({ issuer: ISSUER, origin: LOCAL.origin, originKey: { seed: LOCAL.seed }, fetch: fetchImpl });
    expect(await client.pollDeviceLoginOnce({ deviceCode: "dc" })).toMatchObject({ status: "pending" });
    expect(requests.filter((r) => r.url === `${ISSUER}/oauth/private-app`).map(formOf).map((f) => f.recover)).toEqual([
      "1",
    ]);
  });

  it("registers a renamed key's document, though its client_id stays the same", async () => {
    const { fetchImpl, requests } = privateBouncer();
    const cache = createBouncerClientCache();
    const make = (kid: string) =>
      new BouncerClient({ cache, issuer: ISSUER, origin: LOCAL.origin, originKey: { seed: LOCAL.seed, kid }, fetch: fetchImpl });
    await make("pq_one").ensureRegistered();
    await make("pq_one").ensureRegistered();
    await make("pq_two").ensureRegistered();
    const kids = requests
      .filter((r) => r.url === `${ISSUER}/oauth/private-app`)
      .map((r) => decodeVerifiedJws(formOf(r).client_assertion, LOCAL.public_key).payload.bouncer_json.keys[0].kid);
    expect(kids).toEqual(["pq_one", "pq_two"]);
  });

  it("lets a keyless native client learn its client_id from the app's own bouncer.json", async () => {
    const app = isolatedClient({ issuer: ISSUER, origin: LOCAL.origin, originKey: { seed: LOCAL.seed }, fetch: privateBouncer().fetchImpl });
    const { fetchImpl: bouncerFetch, requests } = privateBouncer({
      "POST /oauth/device_authorization": () =>
        json({ device_code: "dc", user_code: "ABCD-EFGH", verification_uri: `${ISSUER}/device`, expires_in: 600 }),
    });
    const fetchImpl: typeof fetch = async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url.startsWith(LOCAL.origin)) {
        return (await app.handleWellKnownRequest(new Request(url))) ?? new Response(null, { status: 404 });
      }
      return bouncerFetch(input, init);
    };
    const cli = isolatedClient({ issuer: ISSUER, origin: LOCAL.origin, fetch: fetchImpl });
    expect(await cli.getClientId()).toBe(LOCAL.client_id);
    await cli.startDeviceLogin();
    const device = requests.find((r) => r.url === `${ISSUER}/oauth/device_authorization`);
    expect(formOf(device!).client_id).toBe(LOCAL.client_id);
    // A native client has no key: it never registers anything.
    expect(requests.filter((r) => r.url === `${ISSUER}/oauth/private-app`)).toHaveLength(0);
  });
});

describe("a private app's audience", () => {
  it("is only its client_id", async () => {
    const client = isolatedClient({ issuer: ISSUER, origin: LOCAL.origin, originKey: { seed: LOCAL.seed } });
    expect(
      (await rejection(client.verifyAccessToken("bat_x", { resource: `${LOCAL.origin}/api` }))).code,
    ).toBe("invalid_config");
    expect((await rejection(client.introspectToken("bat_x", { resource: LOCAL.origin }))).code).toBe(
      "invalid_config",
    );
    expect(() => client.getProtectedResourceMetadata({ resource: `${LOCAL.origin}/mcp` })).toThrow(BouncerError);
  });

  it("introspects for its client_id by default", async () => {
    const { fetchImpl, requests } = privateBouncer({
      "POST /oauth/token": () => json({ access_token: "bapp_1", token_type: "Bearer", expires_in: 600 }),
      "POST /oauth/introspect": () => json({ active: false }),
    });
    const client = isolatedClient({ issuer: ISSUER, origin: LOCAL.origin, originKey: { seed: LOCAL.seed }, fetch: fetchImpl });
    expect(await client.introspectToken("bat_x")).toEqual({ active: false });
    const introspection = requests.find((r) => r.url === `${ISSUER}/oauth/introspect`);
    expect(formOf(introspection!).resource).toBe(LOCAL.client_id);
  });
});

describe("web sessions", () => {
  it("seal a private app's values under its client_id, never under the origin a public app would use", async () => {
    const { fetchImpl } = privateBouncer();
    const client = isolatedClient({
      issuer: ISSUER,
      origin: LOCAL.origin,
      originKey: { seed: LOCAL.seed },
      fetch: fetchImpl,
    });
    const res = await client.handleRequest(new Request(`${LOCAL.origin}/auth/login`));
    const cookie = res?.headers.get("Set-Cookie") ?? "";
    const sealed = cookie.split(";")[0].split("=").slice(1).join("=");
    const seed = base64UrlDecode(LOCAL.seed.slice(4));
    const now = Math.floor(Date.now() / 1000);
    expect(await new WebSealer(seed, Promise.resolve(LOCAL.client_id)).open("state", sealed, now)).not.toBeNull();
    expect(await new WebSealer(seed, Promise.resolve(LOCAL.origin)).open("state", sealed, now)).toBeNull();
  });
});
