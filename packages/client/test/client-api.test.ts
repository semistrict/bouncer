import { afterEach, describe, expect, it } from "vitest";
import { BouncerError } from "../src/index.js";
import { fakeBouncer, formOf, generateTestKeyPair, isolatedClient, json, signJwt } from "./helpers.js";

const ISSUER = "https://bouncer.test";
const ORIGIN = "https://app.example";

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

async function signedIdToken() {
  const { publicJwk, privateKey } = await generateTestKeyPair();
  const nowSec = Math.floor(Date.now() / 1000);
  const idToken = await signJwt(
    { iss: ISSUER, sub: "usr_1", aud: ORIGIN, exp: nowSec + 600, iat: nowSec, role: "member" },
    privateKey,
  );
  return { idToken, jwks: { keys: [publicJwk] }, privateKey };
}

describe("getClientCredentialsToken", () => {
  it("sends form-encoded Basic credentials and verifies the token against the resource", async () => {
    const { jwks, privateKey } = await signedIdToken();
    const nowSec = Math.floor(Date.now() / 1000);
    const accessToken = await signJwt(
      {
        iss: ISSUER,
        sub: "agt_cli_1",
        aud: "https://app.example/mcp",
        client_id: "cli_1",
        actor_type: "agent",
        role: "member",
        scope: "mcp:read",
        exp: nowSec + 600,
        iat: nowSec,
      },
      privateKey,
      "test-key-1",
      "at+jwt",
    );
    const { fetchImpl, requests } = fakeBouncer(ISSUER, {
      "GET /.well-known/jwks.json": () => json(jwks),
      "POST /oauth/token": () =>
        json({ access_token: accessToken, token_type: "Bearer", expires_in: 600, scope: "mcp:read" }),
    });
    const client = isolatedClient({ issuer: ISSUER, origin: ORIGIN, fetch: fetchImpl });

    const result = await client.getClientCredentialsToken({
      clientId: "cli_1",
      clientSecret: "bcs_a b+c",
      resource: "https://app.example/mcp",
      scope: ["mcp:read"],
    });

    const tokenRequest = requests.find((r) => r.url === `${ISSUER}/oauth/token`)!;
    expect(tokenRequest.headers.get("Authorization")).toBe(`Basic ${btoa("cli_1:bcs_a+b%2Bc")}`);
    expect(formOf(tokenRequest)).toEqual({
      grant_type: "client_credentials",
      resource: "https://app.example/mcp",
      scope: "mcp:read",
    });
    expect(result.accessToken).toBe(accessToken);
    expect(result.scope).toBe("mcp:read");
    expect(result.claims?.sub).toBe("agt_cli_1");
  });

  it("sends credentials in the body with client_secret_post and skips verification without a resource", async () => {
    const { fetchImpl, requests } = fakeBouncer(ISSUER, {
      "POST /oauth/token": () => json({ access_token: "opaque", token_type: "Bearer", expires_in: 600, scope: "a b" }),
    });
    const client = isolatedClient({ issuer: ISSUER, origin: ORIGIN, fetch: fetchImpl });
    const result = await client.getClientCredentialsToken({
      clientId: "cli_1",
      clientSecret: "bcs_x",
      authMethod: "client_secret_post",
    });
    expect(requests[0].headers.get("Authorization")).toBeNull();
    expect(formOf(requests[0])).toEqual({
      grant_type: "client_credentials",
      client_id: "cli_1",
      client_secret: "bcs_x",
    });
    expect(result).toEqual({ accessToken: "opaque", tokenType: "Bearer", expiresIn: 600, scope: "a b" });
  });
});

describe("device login", () => {
  it("fills RFC 8628 optional fields and rejects incomplete responses", async () => {
    const ok = fakeBouncer(ISSUER, {
      "POST /oauth/device_authorization": () =>
        json({ device_code: "dc", user_code: "ABCD-EFGH", verification_uri: `${ISSUER}/device`, expires_in: 600 }),
    });
    const client = isolatedClient({ issuer: ISSUER, origin: ORIGIN, fetch: ok.fetchImpl });
    expect(await client.startDeviceLogin()).toEqual({
      device_code: "dc",
      user_code: "ABCD-EFGH",
      verification_uri: `${ISSUER}/device`,
      verification_uri_complete: `${ISSUER}/device?user_code=ABCD-EFGH`,
      expires_in: 600,
      interval: 5,
    });

    const bad = fakeBouncer(ISSUER, { "POST /oauth/device_authorization": () => json({ user_code: "X" }) });
    const badClient = isolatedClient({ issuer: ISSUER, origin: ORIGIN, fetch: bad.fetchImpl });
    expect(await rejection(badClient.startDeviceLogin())).toEqual({
      code: "device_authorization_failed",
      message: "Device authorization response is missing device_code, user_code, verification_uri, or expires_in",
    });
  });

  it("polls once: pending, slow_down raises the interval by 5s, then approved", async () => {
    const { idToken, jwks } = await signedIdToken();
    const { fetchImpl } = fakeBouncer(ISSUER, {
      "GET /.well-known/jwks.json": () => json(jwks),
      "POST /oauth/token": (_req, call) =>
        call === 1
          ? json({ error: "authorization_pending" }, 400)
          : call === 2
            ? json({ error: "slow_down" }, 400)
            : json({ access_token: "at", id_token: idToken, token_type: "Bearer", expires_in: 600, scope: "openid" }),
    });
    const client = isolatedClient({ issuer: ISSUER, origin: ORIGIN, fetch: fetchImpl });

    expect(await client.pollDeviceLoginOnce({ deviceCode: "dc" })).toEqual({
      status: "pending",
      intervalSec: 5,
      slowDown: false,
    });
    expect(await client.pollDeviceLoginOnce({ deviceCode: "dc", intervalSec: 5 })).toEqual({
      status: "pending",
      intervalSec: 10,
      slowDown: true,
    });
    const approved = await client.pollDeviceLoginOnce({ deviceCode: "dc", intervalSec: 10 });
    expect(approved).toMatchObject({ status: "approved", result: { user: { sub: "usr_1" } } });
  });

  it("turns a token response without id_token into a BouncerError", async () => {
    const { fetchImpl } = fakeBouncer(ISSUER, {
      "POST /oauth/token": () => json({ access_token: "at", token_type: "Bearer", expires_in: 600, scope: "openid" }),
    });
    const client = isolatedClient({ issuer: ISSUER, origin: ORIGIN, fetch: fetchImpl });
    expect(await rejection(client.pollDeviceLoginOnce({ deviceCode: "dc" }))).toEqual({
      code: "invalid_token_response",
      message: "Token response has no id_token",
    });
  });
});

describe("published documents and config", () => {
  it("builds RFC 9728 protected resource metadata naming Bouncer", () => {
    const client = isolatedClient({ issuer: ISSUER, origin: ORIGIN });
    expect(
      client.getProtectedResourceMetadata({ resource: `${ORIGIN}/mcp`, scopesSupported: ["mcp:read"] }),
    ).toEqual({
      resource: `${ORIGIN}/mcp`,
      authorization_servers: [ISSUER],
      scopes_supported: ["mcp:read"],
      bearer_methods_supported: ["header"],
    });
  });

  it("round-trips a structured-cloneable config without fetch", () => {
    const seed = new Uint8Array(32).fill(1);
    const client = isolatedClient({
      issuer: ISSUER,
      origin: ORIGIN,
      admins: ["a@example.com"],
      originKey: { seed },
      fetch: async () => json({}),
    });
    const config = client.toConfig();
    expect(structuredClone(config)).toEqual({
      issuer: ISSUER,
      origin: ORIGIN,
      admins: ["a@example.com"],
      originKey: { seed },
    });
    expect(isolatedClient(config).toConfig()).toEqual(config);
  });
});

describe("fetch resolution", () => {
  const realFetch = globalThis.fetch;
  afterEach(() => {
    globalThis.fetch = realFetch;
  });

  it("uses the global fetch at call time, not construction time", async () => {
    const client = isolatedClient({ issuer: ISSUER, origin: ORIGIN });
    const { fetchImpl } = fakeBouncer(ISSUER, {
      "GET /.well-known/openid-configuration": () => json({ issuer: ISSUER }),
    });
    globalThis.fetch = fetchImpl;
    expect(await client.getDiscovery()).toEqual({ issuer: ISSUER });
  });
});
