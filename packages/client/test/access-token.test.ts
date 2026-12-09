import { describe, expect, it } from "vitest";
import {
  BouncerClient,
  BouncerError,
  introspectToken,
  isJwtAccessToken,
  isOpaqueAccessToken,
  isShortAccessToken,
  normalizeShortAccessToken,
  verifyAccessToken,
} from "../src/index.js";
import {
  type RecordedRequest,
  fakeBouncer,
  formOf,
  generateTestKeyPair,
  isolatedClient,
  json,
  requestUrl,
  signJwt,
} from "./helpers.js";

const ISSUER = "https://bouncer.test";
const ORIGIN = "https://app.example";
const RESOURCE = `${ORIGIN}/mcp`;
const OPAQUE = "bat_q2VQ8vY0m6dJrFj3s9zN1xKpLwT4uHcB7eGiOaRyS5k";
const SEED = new Uint8Array(32).fill(5);

const claims = {
  iss: ISSUER,
  sub: "usr_abc",
  aud: RESOURCE,
  client_id: "dcr_client",
  scope: "openid mcp:read",
  iat: Math.floor(Date.now() / 1000),
  exp: Math.floor(Date.now() / 1000) + 3_600,
  jti: "at_xyz",
  actor_type: "user" as const,
  app_role: "member" as const,
  role: "admin",
  roles: ["admin"],
  permissions: ["mcp:read"],
};

/**
 * A fake Bouncer whose `/oauth/introspect` is active only for `activeFor` and app token
 * `bapp__<n>`, minting app tokens `bapp__1`, `bapp__2`, ... on `/oauth/token`.
 */
function fakeIntrospection(
  activeFor: string,
  options: {
    activeBody?: Record<string, unknown>;
    /** Introspection calls (1-based) answered with this status instead. */
    failCall?: { call: number; status: number };
  } = {},
) {
  const activeBody = options.activeBody ?? { active: true, token_type: "Bearer", ...claims };
  return fakeBouncer(ISSUER, {
    "POST /oauth/token": (_req, call) =>
      json({ access_token: `bapp__${call}`, token_type: "Bearer", expires_in: 600 }),
    "POST /oauth/introspect": (req, call) => {
      if (options.failCall?.call === call) {
        return json({ error: "invalid_client", error_description: "app token rejected" }, options.failCall.status);
      }
      const form = formOf(req);
      return json(form.resource === activeFor && form.token === OPAQUE ? activeBody : { active: false });
    },
  });
}

const introspections = (requests: RecordedRequest[]) =>
  requests
    .filter((r) => r.url === `${ISSUER}/oauth/introspect`)
    .map((r) => ({ auth: r.headers.get("Authorization"), resource: formOf(r).resource }));

function webApp(fetchImpl: typeof fetch) {
  return isolatedClient({ issuer: ISSUER, origin: ORIGIN, originKey: { seed: SEED }, fetch: fetchImpl });
}

describe("isJwtAccessToken & short opaque token helpers", () => {
  it("tells JWTs from opaque bat_ and 12-char Crockford Base32 tokens", () => {
    expect(isJwtAccessToken("aGVhZGVy.cGF5bG9hZA.c2ln")).toBe(true);
    expect(isJwtAccessToken(OPAQUE)).toBe(false);
    expect(isJwtAccessToken("7K3M9P2Q4R8V")).toBe(false);

    expect(normalizeShortAccessToken("7K3M9P2Q4R8V")).toBe("7K3M9P2Q4R8V");
    expect(normalizeShortAccessToken(" 7k3m-9p2q 4r8v\n")).toBe("7K3M9P2Q4R8V");
    expect(normalizeShortAccessToken("7k3m-iLo0-4r8v")).toBe("7K3M11004R8V");
    expect(normalizeShortAccessToken("7K3M9P2Q4R8U")).toBeNull();
    expect(normalizeShortAccessToken("7K3M9P2Q4R8")).toBeNull();
    expect(normalizeShortAccessToken("7K3M9P2Q4R8VX")).toBeNull();
    expect(normalizeShortAccessToken("7K3M9P2Q4R8\u0131")).toBeNull();
    expect(normalizeShortAccessToken("7K3M9P2Q4R8\u212a")).toBeNull();
    expect(normalizeShortAccessToken(OPAQUE)).toBeNull();

    expect(isShortAccessToken("7k3m-9p2q-4r8v")).toBe(true);
    expect(isShortAccessToken(OPAQUE)).toBe(false);
    expect(isShortAccessToken("7K3M9P2Q4R8U")).toBe(false);

    expect(isOpaqueAccessToken(OPAQUE)).toBe(true);
    expect(isOpaqueAccessToken("7k3m-9p2q-4r8v")).toBe(true);
    expect(isOpaqueAccessToken("aGVhZGVy.cGF5bG9hZA.c2ln")).toBe(false);
    expect(isOpaqueAccessToken("bapp_xyz.abc")).toBe(false);
    expect(isOpaqueAccessToken("bat_")).toBe(false);
  });

  it("canonicalizes 12-char Crockford Base32 tokens during introspectToken and verifyAccessToken", async () => {
    const SHORT = "7K3M11004R8V";
    const { fetchImpl, requests } = fakeBouncer(ISSUER, {
      "POST /oauth/token": () => json({ access_token: "bapp__1", token_type: "Bearer", expires_in: 600 }),
      "POST /oauth/introspect": (req) => {
        const form = formOf(req);
        return json(
          form.resource === RESOURCE && form.token === SHORT
            ? { active: true, token_type: "Bearer", ...claims }
            : { active: false },
        );
      },
    });

    const client = webApp(fetchImpl);
    expect(await client.introspectToken("7k3m-iLo0-4r8v", { resource: RESOURCE })).toEqual({
      active: true,
      token_type: "Bearer",
      ...claims,
    });
    expect(await client.verifyAccessToken("7k3m-iLo0-4r8v", { resource: RESOURCE })).toEqual(claims);
    expect(
      await verifyAccessToken(" 7k3m iLo0 4r8v ", {
        issuer: ISSUER,
        resource: RESOURCE,
        appToken: "bapp__1",
        fetch: fetchImpl,
      }),
    ).toEqual(claims);
    expect(
      requests
        .filter((r) => r.url === `${ISSUER}/oauth/introspect`)
        .map((r) => formOf(r).token),
    ).toEqual([SHORT, SHORT, SHORT]);

    // Malformed tokens fail fast without calling /oauth/introspect.
    const countBefore = requests.length;
    await expect(client.verifyAccessToken("7K3M9P2Q4R8U", { resource: RESOURCE })).rejects.toMatchObject({
      code: "invalid_token",
      status: 401,
    });
    expect(requests.length).toBe(countBefore);
  });
});

describe("introspectToken", () => {
  it("POSTs token and resource to /oauth/introspect with the app token and returns the response", async () => {
    const { fetchImpl, requests } = fakeIntrospection(RESOURCE);
    expect(
      await introspectToken(OPAQUE, { issuer: ISSUER, resource: RESOURCE, appToken: "bapp_", fetch: fetchImpl }),
    ).toEqual({ active: true, token_type: "Bearer", ...claims });
    expect(requests.map((r) => [r.url, r.headers.get("Authorization"), formOf(r)])).toEqual([
      [`${ISSUER}/oauth/introspect`, "Bearer bapp_", { token: OPAQUE, resource: RESOURCE }],
    ]);
  });

  it("surfaces HTTP errors as BouncerError", async () => {
    const { fetchImpl } = fakeIntrospection(RESOURCE, { failCall: { call: 1, status: 429 } });
    await expect(
      introspectToken(OPAQUE, { issuer: ISSUER, resource: RESOURCE, appToken: "bapp_", fetch: fetchImpl }),
    ).rejects.toMatchObject({ code: "invalid_client", status: 429 });
  });
});

describe("standalone verifyAccessToken with opaque tokens", () => {
  it("introspects with the given app token, returning the claims alone", async () => {
    const { fetchImpl, requests } = fakeIntrospection(RESOURCE);
    expect(
      await verifyAccessToken(OPAQUE, {
        issuer: ISSUER,
        resource: RESOURCE,
        requiredScopes: ["mcp:read"],
        appToken: async () => "bapp_",
        fetch: fetchImpl,
      }),
    ).toEqual(claims);
    expect(introspections(requests)).toEqual([{ auth: "Bearer bapp_", resource: RESOURCE }]);
  });

  it("needs an app token for opaque tokens", async () => {
    await expect(verifyAccessToken(OPAQUE, { issuer: ISSUER, resource: RESOURCE })).rejects.toMatchObject({
      code: "invalid_config",
    });
  });

  it("tries each accepted audience until one is active", async () => {
    const { fetchImpl, requests } = fakeIntrospection(RESOURCE);
    expect(
      await verifyAccessToken(OPAQUE, {
        issuer: ISSUER,
        audience: [ORIGIN, RESOURCE],
        appToken: "bapp_",
        fetch: fetchImpl,
      }),
    ).toEqual(claims);
    expect(introspections(requests).map((c) => c.resource)).toEqual([ORIGIN, RESOURCE]);
  });

  it("rejects a token that is not active for the resource", async () => {
    const { fetchImpl } = fakeIntrospection("https://app.example/other");
    const err = await verifyAccessToken(OPAQUE, {
      issuer: ISSUER,
      resource: RESOURCE,
      appToken: "bapp_",
      fetch: fetchImpl,
    }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(BouncerError);
    expect(err).toMatchObject({ code: "invalid_token", status: 401 });
  });

  it("enforces required scopes on introspected claims", async () => {
    const { fetchImpl } = fakeIntrospection(RESOURCE);
    await expect(
      verifyAccessToken(OPAQUE, {
        issuer: ISSUER,
        resource: RESOURCE,
        requiredScopes: ["mcp:write"],
        appToken: "bapp_",
        fetch: fetchImpl,
      }),
    ).rejects.toMatchObject({ code: "insufficient_scope", status: 403 });
  });

  it("applies the JWT claim checks to introspection results", async () => {
    const cases: Array<[Record<string, unknown>, string]> = [
      [{ active: true, ...claims, iss: "https://evil.test" }, "invalid_issuer"],
      [{ active: true, ...claims, aud: "https://other.example/mcp" }, "invalid_audience"],
      [{ active: true, ...claims, exp: Math.floor(Date.now() / 1000) - 600 }, "token_expired"],
      [{ active: true, ...claims, sub: "" }, "invalid_token"],
    ];
    for (const [activeBody, code] of cases) {
      const { fetchImpl } = fakeIntrospection(RESOURCE, { activeBody });
      await expect(
        verifyAccessToken(OPAQUE, { issuer: ISSUER, resource: RESOURCE, appToken: "bapp_", fetch: fetchImpl }),
      ).rejects.toMatchObject({ code });
    }
    // Only a literal `active: true` counts
    const { fetchImpl } = fakeIntrospection(RESOURCE, { activeBody: { ...claims, active: "true" } });
    await expect(
      verifyAccessToken(OPAQUE, { issuer: ISSUER, resource: RESOURCE, appToken: "bapp_", fetch: fetchImpl }),
    ).rejects.toMatchObject({ code: "invalid_token" });
  });

  it("still verifies JWT access tokens offline, without introspection or an app token", async () => {
    const { publicJwk, privateKey } = await generateTestKeyPair();
    const jwt = await signJwt(claims, privateKey, "test-key-1", "at+jwt");
    const verified = await verifyAccessToken(jwt, {
      issuer: ISSUER,
      resource: RESOURCE,
      jwks: { keys: [publicJwk] },
      fetch: async (input) => {
        throw new Error(`Unexpected fetch: ${requestUrl(input)}`);
      },
    });
    expect(verified.sub).toBe("usr_abc");
    expect(verified.app_role).toBe("member");
  });
});

describe("BouncerClient.verifyAccessToken with opaque tokens", () => {
  it("defaults the audience to its origin and introspects with its own app token", async () => {
    const agentClaims = { ...claims, aud: ORIGIN, client_id: "cli_agent", actor_type: "agent" };
    const { fetchImpl, requests } = fakeIntrospection(ORIGIN, { activeBody: { active: true, ...agentClaims } });
    const client = webApp(fetchImpl);
    expect(await client.verifyAccessToken(OPAQUE)).toEqual(agentClaims);
    expect(await client.introspectToken(OPAQUE, { resource: RESOURCE })).toEqual({ active: false });
    expect(introspections(requests)).toEqual([
      { auth: "Bearer bapp__1", resource: ORIGIN },
      { auth: "Bearer bapp__1", resource: RESOURCE },
    ]);
  });

  it("retries once with a fresh app token when Bouncer rejects the cached one", async () => {
    const { fetchImpl, requests } = fakeIntrospection(RESOURCE, { failCall: { call: 1, status: 401 } });
    const client = webApp(fetchImpl);
    expect(await client.verifyAccessToken(OPAQUE, { resource: RESOURCE })).toEqual(claims);
    expect(introspections(requests).map((c) => c.auth)).toEqual(["Bearer bapp__1", "Bearer bapp__2"]);
  });

  it("needs the origin key, which only the web app holds", async () => {
    const { fetchImpl } = fakeIntrospection(RESOURCE);
    const native = isolatedClient({ issuer: ISSUER, origin: ORIGIN, fetch: fetchImpl });
    await expect(native.verifyAccessToken(OPAQUE, { resource: RESOURCE })).rejects.toMatchObject({
      code: "invalid_config",
    });
  });
});

describe("getClientCredentialsToken", () => {
  it("returns claims for an opaque token only when it can introspect it", async () => {
    const token = (fetchImpl: typeof fetch): typeof fetch => async (input, init) =>
      requestUrl(input) === `${ISSUER}/oauth/token` && String(init?.body).includes("client_secret")
        ? json({ access_token: OPAQUE, token_type: "Bearer", expires_in: 3600, scope: "mcp:read" })
        : fetchImpl(input, init);

    const { fetchImpl } = fakeIntrospection(RESOURCE);
    const params = {
      clientId: "cli_agent",
      clientSecret: "secret",
      resource: RESOURCE,
      authMethod: "client_secret_post" as const,
    };
    expect((await webApp(token(fetchImpl)).getClientCredentialsToken(params)).claims).toEqual(claims);

    const agent = isolatedClient({ issuer: ISSUER, origin: ORIGIN, fetch: token(fetchImpl) });
    const result = await agent.getClientCredentialsToken(params);
    expect(result.accessToken).toBe(OPAQUE);
    expect(result.claims).toBeUndefined();
  });
});

describe("accessTokenFormat", () => {
  it("is sealed into the policy only when it opts out of opaque tokens", () => {
    expect(new BouncerClient({ issuer: ISSUER, origin: ORIGIN, accessTokenFormat: "jwt" }).policy).toEqual({
      v: 1,
      access_token_format: "jwt",
    });
    expect(new BouncerClient({ issuer: ISSUER, origin: ORIGIN, accessTokenFormat: "opaque" }).policy).toEqual({
      v: 1,
    });
  });

  it("rejects unknown formats", () => {
    expect(
      () => new BouncerClient({ issuer: ISSUER, origin: ORIGIN, accessTokenFormat: "paseto" as "jwt" }),
    ).toThrow('accessTokenFormat must be "opaque" or "jwt"');
  });
});
