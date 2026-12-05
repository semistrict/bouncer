import { describe, expect, it } from "vitest";
import {
  BouncerClient,
  BouncerError,
  introspectToken,
  isJwtAccessToken,
  verifyAccessToken,
  verifyAccessTokenWithJwks,
} from "../src/index.js";
import { generateTestKeyPair, json, requestUrl, signJwt } from "./helpers.js";

const ISSUER = "https://bouncer.test";
const ORIGIN = "https://app.example";
const RESOURCE = `${ORIGIN}/mcp`;
const OPAQUE = "bat_q2VQ8vY0m6dJrFj3s9zN1xKpLwT4uHcB7eGiOaRyS5k";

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
  role: "admin",
  roles: ["admin"],
  permissions: ["mcp:read"],
};

/** A fake `/oauth/introspect` that is active only for `activeFor`, recording each call's form. */
function fakeIntrospection(
  activeFor: string,
  status = 200,
  activeBody: Record<string, unknown> = { active: true, token_type: "Bearer", ...claims },
) {
  const calls: Array<{ url: string; form: URLSearchParams }> = [];
  const fetchImpl: typeof fetch = async (input, init) => {
    const url = requestUrl(input);
    const form = new URLSearchParams(String(init?.body ?? ""));
    calls.push({ url, form });
    if (url === `${ISSUER}/oauth/config`) return json({ config_id: "cfg_own_12345678" });
    if (url !== `${ISSUER}/oauth/introspect`) throw new Error(`Unexpected fetch: ${url}`);
    if (status !== 200) return json({ error: "too_many_requests", error_description: "slow down" }, status);
    return json(
      form.get("resource") === activeFor && form.get("token") === OPAQUE ? activeBody : { active: false },
    );
  };
  return { calls, fetchImpl };
}

describe("isJwtAccessToken", () => {
  it("tells JWTs from opaque bat_ tokens", () => {
    expect(isJwtAccessToken("aGVhZGVy.cGF5bG9hZA.c2ln")).toBe(true);
    expect(isJwtAccessToken(OPAQUE)).toBe(false);
  });
});

describe("introspectToken", () => {
  it("POSTs token and resource to /oauth/introspect and returns the response", async () => {
    const { calls, fetchImpl } = fakeIntrospection(RESOURCE);
    expect(await introspectToken(OPAQUE, { issuer: ISSUER, resource: RESOURCE, fetch: fetchImpl })).toEqual({
      active: true,
      token_type: "Bearer",
      ...claims,
    });
    expect(calls.map((c) => [c.url, c.form.get("token"), c.form.get("resource")])).toEqual([
      [`${ISSUER}/oauth/introspect`, OPAQUE, RESOURCE],
    ]);
  });

  it("surfaces HTTP errors as BouncerError", async () => {
    const { fetchImpl } = fakeIntrospection(RESOURCE, 429);
    await expect(
      introspectToken(OPAQUE, { issuer: ISSUER, resource: RESOURCE, fetch: fetchImpl }),
    ).rejects.toMatchObject({ code: "too_many_requests", status: 429 });
  });
});

describe("verifyAccessToken with opaque tokens", () => {
  it("introspects instead of verifying a signature, returning the claims alone", async () => {
    const { fetchImpl } = fakeIntrospection(RESOURCE);
    expect(
      await verifyAccessToken(OPAQUE, {
        issuer: ISSUER,
        resource: RESOURCE,
        requiredScopes: ["mcp:read"],
        fetch: fetchImpl,
      }),
    ).toEqual(claims);
  });

  it("tries each accepted audience until one is active", async () => {
    const { calls, fetchImpl } = fakeIntrospection(RESOURCE);
    expect(
      await verifyAccessToken(OPAQUE, { issuer: ISSUER, audience: [ORIGIN, RESOURCE], fetch: fetchImpl }),
    ).toEqual(claims);
    expect(calls.map((c) => c.form.get("resource"))).toEqual([ORIGIN, RESOURCE]);
  });

  it("rejects a token that is not active for the resource", async () => {
    const { fetchImpl } = fakeIntrospection("https://other.example/mcp");
    const err = await verifyAccessToken(OPAQUE, {
      issuer: ISSUER,
      resource: RESOURCE,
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
        fetch: fetchImpl,
      }),
    ).rejects.toMatchObject({ code: "insufficient_scope", status: 403 });
  });

  it("BouncerClient defaults the audience to its origin and uses its fetch", async () => {
    const agentClaims = { ...claims, aud: ORIGIN, client_id: "cli_agent" };
    const { calls, fetchImpl } = fakeIntrospection(ORIGIN, 200, { active: true, ...agentClaims });
    const client = new BouncerClient({ issuer: ISSUER, origin: ORIGIN, fetch: fetchImpl });
    expect(await client.verifyAccessToken(OPAQUE)).toEqual(agentClaims);
    expect(await client.introspectToken(OPAQUE, { resource: RESOURCE })).toEqual({ active: false });
    expect(calls.map((c) => c.form.get("resource"))).toEqual([ORIGIN, RESOURCE]);
  });

  it("BouncerClient accepts tokens issued to its own origin only under its own config_id", async () => {
    const own = { ...claims, aud: ORIGIN, client_id: ORIGIN, config_id: "cfg_own_12345678" };
    const ownClient = new BouncerClient({
      issuer: ISSUER,
      origin: ORIGIN,
      fetch: fakeIntrospection(ORIGIN, 200, { active: true, ...own }).fetchImpl,
    });
    expect(await ownClient.verifyAccessToken(OPAQUE)).toEqual(own);

    // Anyone can register a config for an origin and get tokens issued under it
    for (const forged of [{ ...own, config_id: "cfg_attacker_123" }, { ...own, config_id: undefined }]) {
      const client = new BouncerClient({
        issuer: ISSUER,
        origin: ORIGIN,
        fetch: fakeIntrospection(ORIGIN, 200, { active: true, ...forged }).fetchImpl,
      });
      await expect(client.verifyAccessToken(OPAQUE)).rejects.toMatchObject({
        code: "config_mismatch",
      });
    }
  });

  it("BouncerClient enforces its own config_id even when expectedConfigId is passed", async () => {
    const other = { ...claims, aud: ORIGIN, client_id: ORIGIN, config_id: "cfg_other_1234567" };
    const client = new BouncerClient({
      issuer: ISSUER,
      origin: ORIGIN,
      fetch: fakeIntrospection(ORIGIN, 200, { active: true, ...other }).fetchImpl,
    });
    await expect(
      client.verifyAccessToken(OPAQUE, { expectedConfigId: "cfg_other_1234567" }),
    ).rejects.toMatchObject({ code: "config_mismatch" });
  });

  it("standalone verifyAccessToken fails closed on same-origin tokens without expectedConfigId", async () => {
    const own = { ...claims, aud: RESOURCE, client_id: ORIGIN, config_id: "cfg_own_12345678" };
    const { fetchImpl } = fakeIntrospection(RESOURCE, 200, { active: true, ...own });
    await expect(
      verifyAccessToken(OPAQUE, { issuer: ISSUER, resource: RESOURCE, fetch: fetchImpl }),
    ).rejects.toMatchObject({ code: "invalid_config" });
    expect(
      await verifyAccessToken(OPAQUE, {
        issuer: ISSUER,
        resource: RESOURCE,
        expectedConfigId: "cfg_own_12345678",
        fetch: fetchImpl,
      }),
    ).toEqual(own);
    await expect(
      verifyAccessToken(OPAQUE, {
        issuer: ISSUER,
        resource: RESOURCE,
        expectedConfigId: "cfg_attacker_123",
        fetch: fetchImpl,
      }),
    ).rejects.toMatchObject({ code: "config_mismatch" });
  });

  it("applies the JWT claim checks to introspection results", async () => {
    const cases: Array<[Record<string, unknown>, string]> = [
      [{ active: true, ...claims, iss: "https://evil.test" }, "invalid_issuer"],
      [{ active: true, ...claims, aud: "https://other.example/mcp" }, "invalid_audience"],
      [{ active: true, ...claims, exp: Math.floor(Date.now() / 1000) - 600 }, "token_expired"],
      [{ active: true, ...claims, sub: "" }, "invalid_token"],
    ];
    for (const [body, code] of cases) {
      const { fetchImpl } = fakeIntrospection(RESOURCE, 200, body);
      await expect(
        verifyAccessToken(OPAQUE, { issuer: ISSUER, resource: RESOURCE, fetch: fetchImpl }),
      ).rejects.toMatchObject({ code });
    }
    // Only a literal `active: true` counts
    const { fetchImpl } = fakeIntrospection(RESOURCE, 200, { ...claims, active: "true" });
    await expect(
      verifyAccessToken(OPAQUE, { issuer: ISSUER, resource: RESOURCE, fetch: fetchImpl }),
    ).rejects.toMatchObject({ code: "invalid_token" });
  });

  it("still verifies JWT access tokens offline, without introspection", async () => {
    const { publicJwk, privateKey } = await generateTestKeyPair();
    const jwt = await signJwt(
      { ...claims, exp: Math.floor(Date.now() / 1000) + 600, iat: Math.floor(Date.now() / 1000) },
      privateKey,
      "test-key-1",
      "at+jwt",
    );
    const verified = await verifyAccessToken(jwt, {
      issuer: ISSUER,
      resource: RESOURCE,
      jwks: { keys: [publicJwk] },
      fetch: async (input) => {
        throw new Error(`Unexpected fetch: ${requestUrl(input)}`);
      },
    });
    expect(verified.sub).toBe("usr_abc");
  });
});

describe("verifyAccessTokenWithJwks same-origin binding", () => {
  it("refuses same-origin client JWTs without a config to bind them to", async () => {
    const { publicJwk, privateKey } = await generateTestKeyPair();
    const jwt = await signJwt(
      { ...claims, aud: RESOURCE, client_id: ORIGIN, config_id: "cfg_attacker_123" },
      privateKey,
      "test-key-1",
      "at+jwt",
    );
    const jwks = { keys: [publicJwk] };
    await expect(
      verifyAccessTokenWithJwks(jwt, jwks, { issuer: ISSUER, resource: RESOURCE }),
    ).rejects.toMatchObject({ code: "invalid_config" });
    await expect(
      verifyAccessTokenWithJwks(jwt, jwks, {
        issuer: ISSUER,
        resource: RESOURCE,
        ownConfigId: async () => "cfg_own_12345678",
      }),
    ).rejects.toMatchObject({ code: "config_mismatch" });
    expect(
      (
        await verifyAccessTokenWithJwks(jwt, jwks, {
          issuer: ISSUER,
          resource: RESOURCE,
          expectedConfigId: "cfg_attacker_123",
        })
      ).config_id,
    ).toBe("cfg_attacker_123");
  });
});

describe("accessTokenFormat", () => {
  it("publishes access_token_format in protected resource metadata when set", async () => {
    const client = new BouncerClient({ issuer: ISSUER, origin: ORIGIN, accessTokenFormat: "jwt" });
    const prm = await client.getProtectedResourceMetadata({ resource: RESOURCE, includeConfigId: false });
    expect(prm.bouncer).toEqual({
      origin: ORIGIN,
      orgs: false,
      waitlist: false,
      waitlist_mode: "bouncer",
      default_role: "member",
      multiple_roles: false,
      access_token_format: "jwt",
    });
  });

  it("rejects unknown formats", () => {
    expect(
      () => new BouncerClient({ issuer: ISSUER, origin: ORIGIN, accessTokenFormat: "paseto" as "jwt" }),
    ).toThrow('accessTokenFormat must be "opaque" or "jwt"');
  });
});
