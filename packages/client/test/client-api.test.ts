import { afterEach, describe, expect, it } from "vitest";
import {
  BouncerClient,
  BouncerError,
  decodeBase64UrlJson,
  generateOriginKeyPair,
  signAppAuthToken,
} from "../src/index.js";
import { generateTestKeyPair, json, requestUrl, signJwt } from "./helpers.js";

const ISSUER = "https://bouncer.test";
const ORIGIN = "https://app.example";
const CONFIG_ID = "cfg_test_1";

interface Recorded {
  url: string;
  headers: Record<string, string>;
  body: string;
}

/** A fake Bouncer: `/oauth/config` and the JWKS are built in; `token` answers `/oauth/token`. */
function fakeBouncer(handlers: {
  jwks?: unknown;
  token?: (body: URLSearchParams, call: number) => Response;
  deviceAuthorization?: () => Response;
}) {
  const requests: Recorded[] = [];
  let tokenCalls = 0;
  const fetchImpl: typeof fetch = async (input, init) => {
    const url = requestUrl(input);
    const body = String(init?.body ?? "");
    requests.push({ url, headers: { ...(init?.headers as Record<string, string>) }, body });
    if (url === `${ISSUER}/oauth/config`) return json({ config_id: CONFIG_ID });
    if (url === `${ISSUER}/.well-known/jwks.json`) return json(handlers.jwks ?? { keys: [] });
    if (url === `${ISSUER}/oauth/token` && handlers.token) {
      return handlers.token(new URLSearchParams(body), ++tokenCalls);
    }
    if (url === `${ISSUER}/oauth/device_authorization` && handlers.deviceAuthorization) {
      return handlers.deviceAuthorization();
    }
    throw new Error(`Unexpected fetch: ${url}`);
  };
  return { fetchImpl, requests };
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

async function signedIdToken(overrides: Record<string, unknown> = {}) {
  const { publicJwk, privateKey } = await generateTestKeyPair();
  const nowSec = Math.floor(Date.now() / 1000);
  const idToken = await signJwt(
    {
      iss: ISSUER,
      sub: "usr_1",
      aud: ORIGIN,
      exp: nowSec + 600,
      iat: nowSec,
      role: "member",
      config_id: CONFIG_ID,
      ...overrides,
    },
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
    const { fetchImpl, requests } = fakeBouncer({
      jwks,
      token: () => json({ access_token: accessToken, token_type: "Bearer", expires_in: 600, scope: "mcp:read" }),
    });
    const client = new BouncerClient({ issuer: ISSUER, origin: ORIGIN, fetch: fetchImpl });

    const result = await client.getClientCredentialsToken({
      clientId: "cli_1",
      clientSecret: "bcs_a b+c",
      resource: "https://app.example/mcp",
      scope: ["mcp:read"],
    });

    const tokenRequest = requests.find((r) => r.url === `${ISSUER}/oauth/token`)!;
    expect(tokenRequest.headers.Authorization).toBe(`Basic ${btoa("cli_1:bcs_a+b%2Bc")}`);
    expect(Object.fromEntries(new URLSearchParams(tokenRequest.body))).toEqual({
      grant_type: "client_credentials",
      resource: "https://app.example/mcp",
      scope: "mcp:read",
    });
    expect(result.accessToken).toBe(accessToken);
    expect(result.scope).toBe("mcp:read");
    expect(result.claims?.sub).toBe("agt_cli_1");
  });

  it("sends credentials in the body with client_secret_post and skips verification without a resource", async () => {
    const { fetchImpl, requests } = fakeBouncer({
      token: () => json({ access_token: "opaque", token_type: "Bearer", expires_in: 600, scope: "a b" }),
    });
    const client = new BouncerClient({ issuer: ISSUER, origin: ORIGIN, fetch: fetchImpl });
    const result = await client.getClientCredentialsToken({
      clientId: "cli_1",
      clientSecret: "bcs_x",
      authMethod: "client_secret_post",
    });
    const tokenRequest = requests.find((r) => r.url === `${ISSUER}/oauth/token`)!;
    expect(tokenRequest.headers.Authorization).toBeUndefined();
    expect(Object.fromEntries(new URLSearchParams(tokenRequest.body))).toEqual({
      grant_type: "client_credentials",
      client_id: "cli_1",
      client_secret: "bcs_x",
    });
    expect(result).toEqual({ accessToken: "opaque", tokenType: "Bearer", expiresIn: 600, scope: "a b" });
  });
});

describe("device login", () => {
  it("fills RFC 8628 optional fields and rejects incomplete responses", async () => {
    const ok = fakeBouncer({
      deviceAuthorization: () =>
        json({ device_code: "dc", user_code: "ABCD-EFGH", verification_uri: `${ISSUER}/device`, expires_in: 600 }),
    });
    const client = new BouncerClient({ issuer: ISSUER, origin: ORIGIN, fetch: ok.fetchImpl });
    expect(await client.startDeviceLogin()).toEqual({
      device_code: "dc",
      user_code: "ABCD-EFGH",
      verification_uri: `${ISSUER}/device`,
      verification_uri_complete: `${ISSUER}/device?user_code=ABCD-EFGH`,
      expires_in: 600,
      interval: 5,
    });

    const bad = fakeBouncer({ deviceAuthorization: () => json({ user_code: "X" }) });
    const badClient = new BouncerClient({ issuer: ISSUER, origin: ORIGIN, fetch: bad.fetchImpl });
    expect(await rejection(badClient.startDeviceLogin())).toEqual({
      code: "device_authorization_failed",
      message: "Device authorization response is missing device_code, user_code, verification_uri, or expires_in",
    });
  });

  it("polls once: pending, slow_down raises the interval by 5s, then approved", async () => {
    const { idToken, jwks } = await signedIdToken();
    const { fetchImpl } = fakeBouncer({
      jwks,
      token: (_body, call) =>
        call === 1
          ? json({ error: "authorization_pending" }, 400)
          : call === 2
            ? json({ error: "slow_down" }, 400)
            : json({ access_token: "at", id_token: idToken, token_type: "Bearer", expires_in: 600, scope: "openid" }),
    });
    const client = new BouncerClient({ issuer: ISSUER, origin: ORIGIN, fetch: fetchImpl });

    expect(await client.pollDeviceLoginOnce({ deviceCode: "dc" })).toEqual({ status: "pending", intervalSec: 5 });
    expect(await client.pollDeviceLoginOnce({ deviceCode: "dc", intervalSec: 5 })).toEqual({
      status: "pending",
      intervalSec: 10,
    });
    const approved = await client.pollDeviceLoginOnce({ deviceCode: "dc", intervalSec: 10 });
    expect(approved.status).toBe("approved");
    expect(approved.status === "approved" && approved.result.user.sub).toBe("usr_1");
  });

  it("turns a token response without id_token into a BouncerError", async () => {
    const { fetchImpl } = fakeBouncer({
      token: () => json({ access_token: "at", token_type: "Bearer", expires_in: 600, scope: "openid" }),
    });
    const client = new BouncerClient({ issuer: ISSUER, origin: ORIGIN, fetch: fetchImpl });
    expect(await rejection(client.pollDeviceLoginOnce({ deviceCode: "dc" }))).toEqual({
      code: "invalid_token_response",
      message: "Token response has no id_token",
    });
  });
});

describe("published documents and config", () => {
  it("includes requested claims and min_age in bouncer.json", async () => {
    const client = new BouncerClient({
      issuer: ISSUER,
      origin: ORIGIN,
      requestName: true,
      requestUsername: true,
      minAge: 18,
    });
    expect(await client.getWellKnownBouncerJson()).toEqual({
      origin: ORIGIN,
      orgs: false,
      waitlist: false,
      waitlist_mode: "bouncer",
      default_role: "member",
      multiple_roles: false,
      request_name: true,
      request_username: true,
      min_age: 18,
      keys: [],
    });
  });

  it("builds RFC 9728 protected resource metadata with the config_id and policy", async () => {
    const { fetchImpl } = fakeBouncer({});
    const client = new BouncerClient({
      issuer: ISSUER,
      origin: ORIGIN,
      waitlist: true,
      waitlistMode: "app",
      fetch: fetchImpl,
    });
    expect(
      await client.getProtectedResourceMetadata({ resource: `${ORIGIN}/mcp`, scopesSupported: ["mcp:read"] }),
    ).toEqual({
      resource: `${ORIGIN}/mcp`,
      authorization_servers: [ISSUER],
      scopes_supported: ["mcp:read"],
      bearer_methods_supported: ["header"],
      bouncer: {
        config_id: CONFIG_ID,
        origin: ORIGIN,
        orgs: false,
        waitlist: true,
        waitlist_mode: "app",
        default_role: "member",
        multiple_roles: false,
      },
    });
  });

  it("builds protected resource metadata with origin keys and no network call when config_id is skipped", async () => {
    const pair = await generateOriginKeyPair({ seed: new Uint8Array(32).fill(5) });
    const client = new BouncerClient({
      issuer: ISSUER,
      origin: ORIGIN,
      originKey: { seed: pair.seed },
      fetch: async (input) => {
        throw new Error(`Unexpected fetch: ${requestUrl(input)}`);
      },
    });
    expect(
      await client.getProtectedResourceMetadata({
        resource: `${ORIGIN}/mcp`,
        includeConfigId: false,
        requirePqAppAuth: true,
      }),
    ).toEqual({
      resource: `${ORIGIN}/mcp`,
      authorization_servers: [ISSUER],
      bearer_methods_supported: ["header"],
      bouncer: {
        origin: ORIGIN,
        orgs: false,
        waitlist: false,
        waitlist_mode: "bouncer",
        default_role: "member",
        multiple_roles: false,
        require_pq_app_auth: true,
        keys: [pair.wellKnownKey],
      },
    });
  });

  it("round-trips a structured-cloneable config without fetch", () => {
    const seed = new Uint8Array(32).fill(1);
    const client = new BouncerClient({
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
    expect(new BouncerClient(config).toConfig()).toEqual(config);
  });
});

describe("fetch resolution", () => {
  const realFetch = globalThis.fetch;
  afterEach(() => {
    globalThis.fetch = realFetch;
  });

  it("uses the global fetch at call time, not construction time", async () => {
    const client = new BouncerClient({ issuer: ISSUER, origin: ORIGIN });
    const { fetchImpl } = fakeBouncer({});
    globalThis.fetch = fetchImpl;
    expect(await client.getConfigId()).toBe(CONFIG_ID);
  });
});

describe("origin keys", () => {
  it("derives kid from the seed when omitted", async () => {
    const pair = await generateOriginKeyPair({ seed: new Uint8Array(32).fill(3) });
    const token = await signAppAuthToken({
      origin: ORIGIN,
      issuer: ISSUER,
      originKey: { seed: pair.seed },
      method: "GET",
      url: `${ISSUER}/api/v1/orgs`,
    });
    const header = decodeBase64UrlJson<{ kid: string }>(token.split(".")[0]);
    expect(header.kid).toBe(pair.kid);
    expect(pair.kid).toMatch(/^pq_[A-Za-z0-9_-]{12}$/);
  });

  it("still requires kid with a raw secretKey", async () => {
    const pair = await generateOriginKeyPair();
    expect(
      await rejection(
        signAppAuthToken({
          origin: ORIGIN,
          originKey: { secretKey: pair.secretKey },
          method: "GET",
          url: `${ISSUER}/x`,
        }),
      ),
    ).toEqual({
      code: "invalid_config",
      message: "originKey.kid is required with a raw secretKey (it can only be derived from a seed)",
    });
  });
});
