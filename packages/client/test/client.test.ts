import { afterEach, describe, expect, it, vi } from "vitest";
import {
  BouncerClient,
  BouncerError,
  createBouncerClientCache,
  fetchJwks,
  generateOriginKeyPair,
  verifyAccessToken,
  verifyAccessTokenWithJwks,
  verifyIdTokenWithJwks,
} from "../src/index.js";
import {
  type FakeRoute,
  type RecordedRequest,
  decodeVerifiedJws,
  fakeBouncer,
  formOf,
  generateTestKeyPair,
  isolatedClient,
  json,
  signJwt,
} from "./helpers.js";

const ISSUER = "https://bouncer.test";
const ORIGIN = "https://myapp.example.com";
const SEED = new Uint8Array(32).fill(7);
const ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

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

/** A Bouncer signing key and a token endpoint that answers every grant with a signed ID token. */
async function signingBouncer(extraRoutes: Record<string, FakeRoute> = {}) {
  const { publicJwk, privateKey } = await generateTestKeyPair();
  const tokenResponse = async (role: string, refreshToken: string) => {
    const now = Math.floor(Date.now() / 1000);
    const idToken = await signJwt(
      { iss: ISSUER, sub: "usr_pairwise_123", aud: ORIGIN, iat: now, exp: now + 3600, app_role: role, role },
      privateKey,
    );
    return json({
      access_token: "at_123",
      token_type: "Bearer",
      expires_in: 3600,
      scope: "openid offline_access",
      id_token: idToken,
      refresh_token: refreshToken,
    });
  };
  return fakeBouncer(ISSUER, {
    "GET /.well-known/jwks.json": () => json({ keys: [publicJwk] }),
    "POST /oauth/token": (req) => {
      const grant = formOf(req).grant_type;
      return grant === "refresh_token" ? tokenResponse("member", "rt_rotated") : tokenResponse("admin", "rt_initial");
    },
    ...extraRoutes,
  });
}

function tokenRequests(requests: RecordedRequest[]): Record<string, string>[] {
  return requests.filter((r) => r.url === `${ISSUER}/oauth/token`).map(formOf);
}

afterEach(() => {
  vi.useRealTimers();
});

describe("BouncerClient configuration", () => {
  it("accepts https origins, and loopback http origins as private apps", () => {
    expect(isolatedClient({ origin: "https://app.example" }).origin).toBe("https://app.example");
    expect(isolatedClient({ origin: "http://localhost:8787" }).origin).toBe("http://localhost:8787");
    expect(isolatedClient({ origin: "http://127.0.0.1:5173" }).origin).toBe("http://127.0.0.1:5173");
  });

  it("rejects plain http on a network without insecureHttp, a public app off port 443, and paths", () => {
    expect(() => isolatedClient({ origin: "http://app.example" })).toThrow(
      '"http://app.example" is plain http on a network',
    );
    expect(() => isolatedClient({ origin: "https://app.example:8443", privateApp: false })).toThrow(
      'A public app\'s origin must be https on port 443, got "https://app.example:8443"',
    );
    expect(() => isolatedClient({ origin: "https://app.example/" })).toThrow(
      'origin must be an exact http(s) origin without path or trailing slash (e.g. "https://app.example")',
    );
    expect(() => isolatedClient({ origin: "ftp://app.example" })).toThrow("exact http(s) origin");
  });

  it("rejects a minAge outside 1-120", () => {
    expect(() => isolatedClient({ origin: ORIGIN, minAge: 0 })).toThrow(
      "minAge must be an integer between 1 and 120",
    );
  });

  it("builds the policy plaintext from only the non-default settings", () => {
    const client = isolatedClient({
      origin: ORIGIN,
      waitlist: false,
      waitlistMode: "app",
      orgs: true,
      defaultRole: "viewer",
      multipleRoles: true,
      roles: { viewer: ["posts:read"] },
      requestName: true,
      requestUsername: true,
      minAge: 18,
      admins: [],
    });
    expect(client.policy).toEqual({
      v: 1,
      waitlist_mode: "app",
      orgs: true,
      auto_domain_orgs: true,
      default_role: "viewer",
      multiple_roles: true,
      roles: { viewer: ["posts:read"] },
      request_name: true,
      request_username: true,
      min_age: 18,
    });
    expect(Object.isFrozen(client.policy.roles)).toBe(true);
  });

  it("turns auto domain orgs on with orgs unless the app opts out", () => {
    expect(isolatedClient({ origin: ORIGIN, orgs: true }).policy).toEqual({
      v: 1,
      orgs: true,
      auto_domain_orgs: true,
    });
    expect(isolatedClient({ origin: ORIGIN, orgs: true, autoDomainOrgs: false }).policy).toEqual({
      v: 1,
      orgs: true,
    });
    expect(isolatedClient({ origin: ORIGIN }).policy).toEqual({ v: 1 });
    expect(() => isolatedClient({ origin: ORIGIN, autoDomainOrgs: true })).toThrow(
      "autoDomainOrgs needs orgs: true",
    );
  });
});

describe("sign-in", () => {
  it("builds a PKCE authorization URL without any network call", async () => {
    const client = isolatedClient({
      issuer: ISSUER,
      origin: ORIGIN,
      redirectUri: `${ORIGIN}/callback`,
      admins: ["admin@example.com"],
      offlineAccess: true,
      fetch: async () => {
        throw new Error("no network expected");
      },
    });

    const auth = await client.createAuthorizationUrl({ organizationId: "org_1", state: "st_1" });
    const url = new URL(auth.url);
    expect(`${url.origin}${url.pathname}`).toBe(`${ISSUER}/oauth/authorize`);
    expect(Object.fromEntries(url.searchParams)).toEqual({
      response_type: "code",
      client_id: ORIGIN,
      redirect_uri: `${ORIGIN}/callback`,
      scope: "openid offline_access",
      state: "st_1",
      code_challenge: auth.codeChallenge,
      code_challenge_method: "S256",
      organization_id: "org_1",
    });
    expect(Object.keys(auth).sort()).toEqual(["codeChallenge", "codeVerifier", "state", "url"]);
  });

  it("authenticates the web app's code exchange and refresh with a client assertion", async () => {
    vi.useFakeTimers({ now: new Date("2026-12-05T12:00:00Z"), toFake: ["Date"] });
    const pair = await generateOriginKeyPair({ seed: SEED });
    const { fetchImpl, requests } = await signingBouncer();
    const client = isolatedClient({
      issuer: ISSUER,
      origin: ORIGIN,
      redirectUri: `${ORIGIN}/cb`,
      originKey: { seed: SEED },
      minAge: 18,
      fetch: fetchImpl,
    });

    const auth = await client.exchangeCode({ code: "c1", codeVerifier: "v1" });
    // No client-side minAge re-check: the policy reaches Bouncer only from the app's origin.
    expect(auth.user).toEqual({
      sub: "usr_pairwise_123",
      role: "admin",
      roles: ["admin"],
      permissions: [],
      appRole: "admin",
      isAdmin: true,
      waitlisted: false,
      act: null,
    });
    expect(auth.refreshToken).toBe("rt_initial");

    const refreshed = await client.refresh({ refreshToken: "rt_initial", organizationId: "org_2" });
    expect(refreshed.user.role).toBe("member");
    expect(refreshed.refreshToken).toBe("rt_rotated");

    const [exchange, refresh] = tokenRequests(requests);
    expect(exchange).toEqual({
      grant_type: "authorization_code",
      code: "c1",
      redirect_uri: `${ORIGIN}/cb`,
      code_verifier: "v1",
      client_id: ORIGIN,
      client_assertion_type: ASSERTION_TYPE,
      client_assertion: expect.any(String),
    });
    expect(refresh).toEqual({
      grant_type: "refresh_token",
      refresh_token: "rt_initial",
      organization_id: "org_2",
      client_id: ORIGIN,
      client_assertion_type: ASSERTION_TYPE,
      client_assertion: expect.any(String),
    });
    const iat = Date.parse("2026-12-05T12:00:00Z") / 1000;
    for (const form of [exchange, refresh]) {
      expect(decodeVerifiedJws(form.client_assertion, pair.publicKey)).toEqual({
        signed: true,
        header: { alg: "ML-DSA-65", typ: "JWT", kid: pair.kid },
        payload: {
          iss: ORIGIN,
          sub: ORIGIN,
          aud: `${ISSUER}/oauth/token`,
          iat,
          exp: iat + 60,
          jti: expect.any(String),
        },
      });
    }
  });

  it("sends a native client's code exchange, refresh, and device login with PKCE / client_id only", async () => {
    const { fetchImpl, requests } = await signingBouncer({
      "POST /oauth/device_authorization": () =>
        json({
          device_code: "dev_123",
          user_code: "ABCD-EFGH",
          verification_uri: `${ISSUER}/device`,
          expires_in: 600,
          interval: 1,
        }),
    });
    const client = isolatedClient({ issuer: ISSUER, origin: ORIGIN, fetch: fetchImpl });
    const redirectUri = "http://127.0.0.1:43123/callback";

    const auth = await client.exchangeCode({ code: "c1", codeVerifier: "v1", redirectUri });
    expect(auth.user.sub).toBe("usr_pairwise_123");
    await client.refresh({ refreshToken: "rt_initial" });
    const device = await client.startDeviceLogin();
    const approved = await client.pollDeviceLoginOnce({ deviceCode: device.device_code });
    expect(approved).toMatchObject({ status: "approved", result: { user: { sub: "usr_pairwise_123" } } });

    expect(formOf(requests.find((r) => r.url === `${ISSUER}/oauth/device_authorization`)!)).toEqual({
      client_id: ORIGIN,
      scope: "openid offline_access",
    });
    await client.startDeviceLogin({ returnUri: "myapp://signed-in", deviceName: "My App for macOS" });
    expect(formOf(requests.filter((r) => r.url === `${ISSUER}/oauth/device_authorization`)[1]!)).toEqual({
      client_id: ORIGIN,
      scope: "openid offline_access",
      device_name: "My App for macOS",
      return_uri: "myapp://signed-in",
    });
    expect(tokenRequests(requests)).toEqual([
      {
        grant_type: "authorization_code",
        code: "c1",
        redirect_uri: redirectUri,
        code_verifier: "v1",
        client_id: ORIGIN,
      },
      { grant_type: "refresh_token", refresh_token: "rt_initial", client_id: ORIGIN },
      {
        grant_type: "urn:ietf:params:oauth:grant-type:device_code",
        device_code: "dev_123",
        client_id: ORIGIN,
      },
    ]);
  });

  it("polls device login until approved", async () => {
    let deviceAttempts = 0;
    const { publicJwk, privateKey } = await generateTestKeyPair();
    const { fetchImpl } = fakeBouncer(ISSUER, {
      "GET /.well-known/jwks.json": () => json({ keys: [publicJwk] }),
      "POST /oauth/token": async () => {
        if (++deviceAttempts === 1) return json({ error: "authorization_pending" }, 400);
        const now = Math.floor(Date.now() / 1000);
        const idToken = await signJwt(
          { iss: ISSUER, sub: "usr_device", aud: ORIGIN, iat: now, exp: now + 600, role: "member" },
          privateKey,
        );
        return json({ access_token: "at", id_token: idToken, token_type: "Bearer", expires_in: 600, scope: "openid" });
      },
    });
    const client = isolatedClient({ issuer: ISSUER, origin: ORIGIN, fetch: fetchImpl });
    const auth = await client.pollDeviceLogin({ deviceCode: "dev_123", intervalSec: 0.01 });
    expect(deviceAttempts).toBe(2);
    expect(auth.user.sub).toBe("usr_device");
  });
});

describe("app token", () => {
  function appTokenBouncer(tokenRoute: FakeRoute, extraRoutes: Record<string, FakeRoute> = {}) {
    return fakeBouncer(ISSUER, { "POST /oauth/token": tokenRoute, ...extraRoutes });
  }

  it("requests a client_credentials token with an assertion and shares one request between concurrent callers", async () => {
    const pair = await generateOriginKeyPair({ seed: SEED });
    const { fetchImpl, requests } = appTokenBouncer((_req, call) =>
      json({ access_token: `bapp_${call}`, token_type: "Bearer", expires_in: 600 }),
    );
    const client = isolatedClient({ issuer: ISSUER, origin: ORIGIN, originKey: { seed: SEED }, fetch: fetchImpl });

    expect(await Promise.all([client.getAppToken(), client.getAppToken()])).toEqual(["bapp_1", "bapp_1"]);
    expect(await client.getAppToken()).toBe("bapp_1");

    const forms = tokenRequests(requests);
    expect(forms).toEqual([
      {
        grant_type: "client_credentials",
        client_id: ORIGIN,
        client_assertion_type: ASSERTION_TYPE,
        client_assertion: expect.any(String),
      },
    ]);
    expect(decodeVerifiedJws(forms[0].client_assertion, pair.publicKey).signed).toBe(true);
  });

  it("reuses the token until a minute before it expires", async () => {
    vi.useFakeTimers({ now: new Date("2026-12-05T12:00:00Z"), toFake: ["Date"] });
    const { fetchImpl } = appTokenBouncer((_req, call) =>
      json({ access_token: `bapp_${call}`, token_type: "Bearer", expires_in: 600 }),
    );
    const client = isolatedClient({ issuer: ISSUER, origin: ORIGIN, originKey: { seed: SEED }, fetch: fetchImpl });

    expect(await client.getAppToken()).toBe("bapp_1");
    vi.setSystemTime(new Date("2026-12-05T12:08:59Z"));
    expect(await client.getAppToken()).toBe("bapp_1");
    vi.setSystemTime(new Date("2026-12-05T12:09:00Z"));
    expect(await client.getAppToken()).toBe("bapp_2");
  });

  it("does not cache a failed token request", async () => {
    const { fetchImpl } = appTokenBouncer((_req, call) =>
      call === 1
        ? json({ error: "invalid_client", error_description: "kid not published" }, 401)
        : json({ access_token: "bapp_ok", token_type: "Bearer", expires_in: 600 }),
    );
    const client = isolatedClient({ issuer: ISSUER, origin: ORIGIN, originKey: { seed: SEED }, fetch: fetchImpl });

    expect(await rejection(client.getAppToken())).toEqual({
      code: "invalid_client",
      message: "kid not published",
    });
    expect(await client.getAppToken()).toBe("bapp_ok");
  });

  it("is only available to the web app", async () => {
    const client = isolatedClient({ issuer: ISSUER, origin: ORIGIN });
    expect(await rejection(client.getAppToken())).toEqual({
      code: "invalid_config",
      message: "getAppToken needs originKey (the origin's ML-DSA-65 seed), which only the web app holds",
    });
    expect(await rejection(client.listOrgs())).toEqual({
      code: "invalid_config",
      message: "getAppToken needs originKey (the origin's ML-DSA-65 seed), which only the web app holds",
    });
  });
});

describe("management API", () => {
  const org = {
    object: "organization",
    id: "org_2",
    name: "Beta Corp",
    slug: "beta-corp",
    domains: ["beta.test"],
    auto_join_domains: true,
    metadata: {},
    created_at: 1,
    updated_at: 1,
    membership: null,
  };

  function managedBouncer(routes: Record<string, FakeRoute>) {
    return fakeBouncer(ISSUER, {
      "POST /oauth/token": (_req, call) =>
        json({ access_token: `bapp_${call}`, token_type: "Bearer", expires_in: 600 }),
      ...routes,
    });
  }

  function apiCalls(requests: RecordedRequest[]) {
    return requests
      .filter((r) => r.url.startsWith(`${ISSUER}/api/`))
      .map((r) => ({
        call: `${r.method} ${r.url.slice(ISSUER.length)}`,
        authorization: r.headers.get("Authorization"),
        actSub: r.headers.get("Bouncer-Act-Sub"),
        body: r.body,
      }));
  }

  it("calls each wrapper with the app token, as the app or as the acting user", async () => {
    const { fetchImpl, requests } = managedBouncer({
      "POST /api/v1/orgs": () => json(org, 201),
      "GET /api/v1/orgs/org%202/members": () => json({ data: [] }),
      "POST /api/v1/orgs/org_2/roles": () => json({ object: "role", slug: "org-billing" }, 201),
      "GET /api/v1/orgs/org_2/clients": () => json({ data: [] }),
      "DELETE /api/v1/clients/cli_1": () => json({ deleted: true, client_id: "cli_1" }),
    });
    const client = isolatedClient({ issuer: ISSUER, origin: ORIGIN, originKey: { seed: SEED }, fetch: fetchImpl });

    expect(await client.createOrg({ name: "Beta Corp", domains: ["beta.test"] })).toEqual(org);
    expect(await client.listOrgMembers("org 2", { actSub: "usr_alice" })).toEqual([]);
    expect(
      await client.upsertOrgRole("org_2", { slug: "org-billing", permissions: ["billing:read"] }, { actSub: "usr_alice" }),
    ).toEqual({ object: "role", slug: "org-billing" });
    expect(await client.listClients("org_2")).toEqual([]);
    expect(await client.deleteClient("cli_1")).toEqual({ deleted: true, client_id: "cli_1" });

    expect(apiCalls(requests)).toEqual([
      {
        call: "POST /api/v1/orgs",
        authorization: "Bearer bapp_1",
        actSub: null,
        body: '{"name":"Beta Corp","domains":["beta.test"]}',
      },
      { call: "GET /api/v1/orgs/org%202/members", authorization: "Bearer bapp_1", actSub: "usr_alice", body: "" },
      {
        call: "POST /api/v1/orgs/org_2/roles",
        authorization: "Bearer bapp_1",
        actSub: "usr_alice",
        body: '{"slug":"org-billing","permissions":["billing:read"]}',
      },
      { call: "GET /api/v1/orgs/org_2/clients", authorization: "Bearer bapp_1", actSub: null, body: "" },
      { call: "DELETE /api/v1/clients/cli_1", authorization: "Bearer bapp_1", actSub: null, body: "" },
    ]);
    expect(tokenRequests(requests)).toHaveLength(1);
  });

  it("rejects a blank actSub instead of acting as the app", async () => {
    const { fetchImpl, requests } = managedBouncer({});
    const client = isolatedClient({ issuer: ISSUER, origin: ORIGIN, originKey: { seed: SEED }, fetch: fetchImpl });

    for (const actSub of ["", "   "]) {
      await expect(client.listOrgs({ actSub })).rejects.toMatchObject({
        code: "invalid_request",
        message: "actSub must be a non-empty pairwise sub",
      });
    }
    expect(requests).toEqual([]);
  });

  it("retries once with a fresh app token after a 401", async () => {
    const { fetchImpl, requests } = managedBouncer({
      "GET /api/v1/orgs": (req) =>
        req.headers.get("Authorization") === "Bearer bapp_1"
          ? json({ error: "invalid_token" }, 401)
          : json({ data: [] }),
    });
    const client = isolatedClient({ issuer: ISSUER, origin: ORIGIN, originKey: { seed: SEED }, fetch: fetchImpl });

    expect(await client.listOrgs({ actSub: "usr_alice" })).toEqual([]);
    expect(await client.getAppToken()).toBe("bapp_2");
    expect(apiCalls(requests)).toEqual([
      { call: "GET /api/v1/orgs", authorization: "Bearer bapp_1", actSub: "usr_alice", body: "" },
      { call: "GET /api/v1/orgs", authorization: "Bearer bapp_2", actSub: "usr_alice", body: "" },
    ]);
  });

  it("gives up after the retry is rejected too", async () => {
    const { fetchImpl, requests } = managedBouncer({
      "GET /api/v1/orgs/org_1": () => json({ error: "invalid_token", error_description: "kid revoked" }, 401),
    });
    const client = isolatedClient({ issuer: ISSUER, origin: ORIGIN, originKey: { seed: SEED }, fetch: fetchImpl });

    expect(await rejection(client.getOrg("org_1"))).toEqual({ code: "invalid_token", message: "kid revoked" });
    expect(apiCalls(requests).map((c) => c.authorization)).toEqual(["Bearer bapp_1", "Bearer bapp_2"]);
  });

  it("reports a failed call with the API's error", async () => {
    const { fetchImpl } = managedBouncer({
      "DELETE /api/v1/orgs/org_1": () => json({}, 500),
    });
    const client = isolatedClient({ issuer: ISSUER, origin: ORIGIN, originKey: { seed: SEED }, fetch: fetchImpl });
    expect(await rejection(client.deleteOrg("org_1"))).toEqual({
      code: "api_error",
      message: "Bouncer API DELETE /api/v1/orgs/org_1 failed (500)",
    });
  });
});

describe("isolate-wide cache", () => {
  it("shares discovery, JWKS, and the app token across clients rebuilt from the same config", async () => {
    const { publicJwk, privateKey } = await generateTestKeyPair("shared-cache-key");
    // A fresh issuer, so the isolate-wide default cache starts empty for it.
    const issuer = `https://shared-cache-${crypto.randomUUID()}.test`;
    const { fetchImpl, requests } = fakeBouncer(issuer, {
      "GET /.well-known/jwks.json": () => json({ keys: [publicJwk] }),
      "GET /.well-known/openid-configuration": () => json({ issuer }),
      "POST /oauth/token": (_req, call) =>
        json({ access_token: `bapp_${call}`, token_type: "Bearer", expires_in: 600 }),
    });
    const config = { issuer, origin: ORIGIN, originKey: { seed: SEED }, fetch: fetchImpl };
    const now = Math.floor(Date.now() / 1000);
    const idToken = await signJwt(
      { iss: issuer, sub: "usr_1", aud: ORIGIN, iat: now, exp: now + 3600 },
      privateKey,
      "shared-cache-key",
    );

    for (let i = 0; i < 3; i++) {
      const client = new BouncerClient(config);
      expect((await client.verifyIdToken(idToken)).sub).toBe("usr_1");
      expect(await client.getDiscovery()).toEqual({ issuer });
      expect(await client.getAppToken()).toBe("bapp_1");
    }
    expect(requests.map((r) => `${r.method} ${r.url}`)).toEqual([
      `GET ${issuer}/.well-known/jwks.json`,
      `GET ${issuer}/.well-known/openid-configuration`,
      `POST ${issuer}/oauth/token`,
    ]);

    // Another origin key gets its own app token; a client with its own cache shares nothing.
    requests.length = 0;
    expect(await new BouncerClient({ ...config, originKey: { seed: new Uint8Array(32).fill(8) } }).getAppToken()).toBe(
      "bapp_2",
    );
    expect(await new BouncerClient({ ...config, cache: createBouncerClientCache() }).getAppToken()).toBe("bapp_3");
    expect(requests.map((r) => `${r.method} ${r.url}`)).toEqual([
      `POST ${issuer}/oauth/token`,
      `POST ${issuer}/oauth/token`,
    ]);
  });

  it("freezes shared JWKS and discovery documents and keeps at most 256 JWKS URIs", async () => {
    const { publicJwk } = await generateTestKeyPair("frozen-key");
    const issuer = `https://frozen-${crypto.randomUUID()}.test`;
    const mockFetch: typeof fetch = async (input) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      return json(url.endsWith("/openid-configuration") ? { issuer } : { keys: [publicJwk] });
    };
    const shared = new BouncerClient({ issuer, origin: "https://frozen.example", fetch: mockFetch });
    const jwks = await shared.getJwks();
    expect(() => jwks.keys.push({ ...publicJwk, kid: "planted" })).toThrow(TypeError);
    expect(() => {
      (jwks.keys[0] as { pub?: string }).pub = "planted";
    }).toThrow(TypeError);
    const discovery = await shared.getDiscovery();
    expect(() => {
      (discovery as { issuer: string }).issuer = "https://planted.test";
    }).toThrow(TypeError);
    // Another client for the same issuer gets the untouched documents.
    const other = new BouncerClient({ issuer, origin: "https://other.example", fetch: mockFetch });
    expect((await other.getJwks()).keys).toEqual([publicJwk]);
    expect(await other.getDiscovery()).toEqual({ issuer });

    const cache = new Map();
    for (let n = 0; n <= 256; n++) {
      await fetchJwks(`https://jwks${n}.test/.well-known/jwks.json`, { fetch: mockFetch, cache });
    }
    expect(cache.size).toBe(256);
    expect(cache.has("https://jwks0.test/.well-known/jwks.json")).toBe(false);
    expect(cache.has("https://jwks256.test/.well-known/jwks.json")).toBe(true);
  });
});

describe("token verification", () => {
  it("rejects invalid signatures in verifyIdTokenWithJwks", async () => {
    const kp1 = await generateTestKeyPair();
    const kp2 = await generateTestKeyPair();
    const now = Math.floor(Date.now() / 1000);
    const jwt = await signJwt(
      { iss: ISSUER, sub: "usr_1", aud: "https://app.test", iat: now, exp: now + 300, role: "member" },
      kp1.privateKey,
    );
    expect(
      await rejection(
        verifyIdTokenWithJwks(jwt, { keys: [kp2.publicJwk] }, { issuer: ISSUER, audience: "https://app.test" }),
      ),
    ).toEqual({ code: "invalid_signature", message: "ID token signature verification failed" });
  });

  it("verifies ML-DSA-65 at+jwt access tokens for user & agent actors, enforces resource/audience, typ, and requiredScopes", async () => {
    const { publicJwk, privateKey } = await generateTestKeyPair();
    const nowSec = Math.floor(Date.now() / 1000);
    const resource = "https://flamingo.semistrict.com/mcp";

    const userAccessToken = await signJwt(
      {
        iss: ISSUER,
        sub: "usr_pairwise_flamingo_1",
        aud: resource,
        client_id: "dcr_claude_code",
        scope: "openid offline_access mcp:read mcp:write",
        iat: nowSec,
        exp: nowSec + 3600,
        actor_type: "user",
        role: "admin",
        org_id: "org_acme_1234",
        preferred_username: "ada",
      },
      privateKey,
      "test-key-1",
      "at+jwt",
    );
    const agentAccessToken = await signJwt(
      {
        iss: ISSUER,
        sub: "agt_cli_pi_durable",
        aud: resource,
        client_id: "cli_pi_durable",
        scope: "mcp:read",
        iat: nowSec,
        exp: nowSec + 3600,
        actor_type: "agent",
        role: "member",
        agent_kind: "pi-durable",
      },
      privateKey,
      "test-key-1",
      "at+jwt",
    );
    // An ID token (typ: "JWT") must be rejected by verifyAccessToken to prevent token confusion.
    const idToken = await signJwt(
      {
        iss: ISSUER,
        sub: "usr_pairwise_flamingo_1",
        aud: resource,
        client_id: "https://flamingo.semistrict.com",
        scope: "openid mcp:read",
        iat: nowSec,
        exp: nowSec + 3600,
        role: "admin",
      },
      privateKey,
    );

    const { fetchImpl, requests } = fakeBouncer(ISSUER, {
      "GET /.well-known/jwks.json": () => json({ keys: [publicJwk] }),
    });

    const userClaims = await verifyAccessTokenWithJwks(userAccessToken, { keys: [publicJwk] }, {
      issuer: ISSUER,
      resource,
      requiredScopes: ["mcp:read", "mcp:write"],
    });
    expect(userClaims).toMatchObject({ sub: "usr_pairwise_flamingo_1", actor_type: "user", org_id: "org_acme_1234" });

    const client = isolatedClient({ issuer: ISSUER, origin: "https://flamingo.semistrict.com", fetch: fetchImpl });
    const agentClaims = await client.verifyAccessToken(agentAccessToken, { resource, requiredScopes: ["mcp:read"] });
    expect(agentClaims).toMatchObject({ sub: "agt_cli_pi_durable", actor_type: "agent", agent_kind: "pi-durable" });
    expect(requests).toHaveLength(1);

    const standaloneClaims = await verifyAccessToken(userAccessToken, {
      issuer: ISSUER,
      audience: resource,
      requiredScopes: ["mcp:read"],
      fetch: fetchImpl,
      jwksCacheTtlMs: 0,
    });
    expect(standaloneClaims.client_id).toBe("dcr_claude_code");

    expect(
      await rejection(client.verifyAccessToken(agentAccessToken, { resource, requiredScopes: ["mcp:read", "mcp:write"] })),
    ).toEqual({ code: "insufficient_scope", message: "Access token is missing required scope(s): mcp:write" });
    expect(
      await rejection(client.verifyAccessToken(userAccessToken, { resource: "https://other.semistrict.com/mcp" })),
    ).toEqual({
      code: "invalid_audience",
      message: "Access token audience mismatch: expected one of [https://other.semistrict.com/mcp]",
    });
    expect(await rejection(client.verifyAccessToken(idToken, { resource }))).toEqual({
      code: "invalid_token",
      message: 'Invalid access token typ "JWT" (expected "at+jwt")',
    });
  });
});

describe("logout", () => {
  it("builds RP-Initiated Logout URLs and revokes tokens via logout()", async () => {
    const { fetchImpl, requests } = fakeBouncer(ISSUER, {
      "POST /oauth/revoke": () => json({ revoked: true }),
    });
    const client = isolatedClient({ issuer: ISSUER, origin: ORIGIN, fetch: fetchImpl });

    const url = new URL(
      await client.createLogoutUrl({
        postLogoutRedirectUri: `${ORIGIN}/signed-out`,
        idTokenHint: "id.jwt.hint",
        state: "bye_1",
      }),
    );
    expect(`${url.origin}${url.pathname}`).toBe(`${ISSUER}/oauth/logout`);
    expect(Object.fromEntries(url.searchParams)).toEqual({
      client_id: ORIGIN,
      post_logout_redirect_uri: `${ORIGIN}/signed-out`,
      id_token_hint: "id.jwt.hint",
      state: "bye_1",
    });

    const res = await client.logout({
      refreshToken: "rt_123",
      accessToken: "at_456",
      postLogoutRedirectUri: `${ORIGIN}/`,
    });
    expect(requests.map((r) => formOf(r).token).sort()).toEqual(["at_456", "rt_123"]);
    expect(res.url).toBe(
      `${ISSUER}/oauth/logout?client_id=${encodeURIComponent(ORIGIN)}&post_logout_redirect_uri=${encodeURIComponent(`${ORIGIN}/`)}`,
    );
  });
});
