import { beforeEach, describe, expect, it, vi } from "vitest";
import { installTestEnv } from "@/do/testing/harness";
import { DEFAULT_APP_POLICY } from "./app-policy";
import { getAppForOrigin } from "./apps";
import { sha256Base64Url } from "./crypto";
import { getRegistryStub } from "./db";
import { createStaticOAuthClient } from "./oauth-clients";
import {
  exchangeAuthorizationCode,
  exchangeRefreshToken,
  issueAuthorizationCode,
  resolveOidcClient,
  startDeviceAuthorization,
} from "./oidc";

vi.mock("./app-manifest", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./app-manifest")>();
  const load = async (clientId: string) => ({ clientId, origin: clientId, keys: [], policy: DEFAULT_APP_POLICY });
  return { ...actual, loadAppManifest: vi.fn(load), tryLoadAppManifest: vi.fn(load) };
});

const DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code";
const VERIFIER = "a-pkce-code-verifier-of-enough-length-for-s256-0123456789";
const request = new Request("https://bouncer.semistrict.com/oauth/token", { method: "POST" });

let origin: string;
let originCounter = 0;

/** A static client of `origin`'s app, limited to `mcp:read` and the `/mcp-read` resource. */
async function limitedClient() {
  const app = await getAppForOrigin(origin);
  const { client, clientSecret } = await createStaticOAuthClient({
    appId: app.id,
    clientName: "Limited integration",
    grantTypes: ["authorization_code", "refresh_token", DEVICE_GRANT],
    redirectUris: [`${origin}/callback`],
    scopes: ["mcp:read"],
    allowedResources: [`${origin}/mcp-read`],
  });
  return {
    redirectUri: `${origin}/callback`,
    clientAuth: {
      clientId: client.clientId,
      clientSecret,
      clientAssertion: null,
      authMethod: "client_secret_post" as const,
    },
  };
}

/** An authorization code the limited client obtained without naming a resource. */
async function codeWithoutResource(client: Awaited<ReturnType<typeof limitedClient>>) {
  const user = await getRegistryStub().upsertUserByEmail("ada@example.test", {
    defaultName: "Ada",
    touchLogin: false,
  });
  return issueAuthorizationCode({
    client: await resolveOidcClient(client.clientAuth.clientId, client.redirectUri),
    user,
    redirectUri: client.redirectUri,
    scope: "openid offline_access",
    nonce: null,
    codeChallenge: await sha256Base64Url(VERIFIER),
    authTimeSec: Math.floor(Date.now() / 1000),
    shareName: false,
  });
}

beforeEach(() => {
  installTestEnv();
  // A fresh origin per test: lib/apps caches apps per client_id in the isolate.
  origin = `https://limits-${++originCounter}.example`;
});

describe("a static client's scopes in the device flow", () => {
  it("refuses a scope the client was not given", async () => {
    const { clientAuth } = await limitedClient();
    await expect(
      startDeviceAuthorization({ request, clientAuth, scope: "openid mcp:write" }),
    ).rejects.toMatchObject({ errorCode: "invalid_scope" });
  });

  it("starts with the scopes it was given", async () => {
    const { clientAuth } = await limitedClient();
    await expect(
      startDeviceAuthorization({ request, clientAuth, scope: "openid offline_access mcp:read" }),
    ).resolves.toMatchObject({ device_code: expect.any(String) });
  });
});

describe("a static client's allowed_resources after authorization", () => {
  it("refuses a resource outside them at code exchange", async () => {
    const client = await limitedClient();
    const code = await codeWithoutResource(client);
    await expect(
      exchangeAuthorizationCode({
        request,
        code,
        redirectUri: client.redirectUri,
        codeVerifier: VERIFIER,
        resource: `${origin}/mcp-admin`,
        clientAuth: client.clientAuth,
      }),
    ).rejects.toMatchObject({ errorCode: "invalid_target" });
  });

  it("refuses a resource outside them at refresh, and accepts one inside them", async () => {
    const client = await limitedClient();
    const code = await codeWithoutResource(client);
    const tokens = await exchangeAuthorizationCode({
      request,
      code,
      redirectUri: client.redirectUri,
      codeVerifier: VERIFIER,
      clientAuth: client.clientAuth,
    });
    expect(tokens.refresh_token).toEqual(expect.any(String));

    await expect(
      exchangeRefreshToken({
        request,
        refreshToken: tokens.refresh_token!,
        resource: `${origin}/mcp-admin`,
        clientAuth: client.clientAuth,
      }),
    ).rejects.toMatchObject({ errorCode: "invalid_target" });

    const narrowed = await exchangeRefreshToken({
      request,
      refreshToken: tokens.refresh_token!,
      resource: `${origin}/mcp-read`,
      clientAuth: client.clientAuth,
    });
    expect(narrowed.access_token).toEqual(expect.any(String));
  });
});
