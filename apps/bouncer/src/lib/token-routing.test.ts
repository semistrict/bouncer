import { beforeEach, describe, expect, it, vi } from "vitest";
import { type TestEnv, installTestEnv } from "@/do/testing/harness";
import { REGISTRY_DO_NAME, type RefreshTokenRecord } from "@/do/types";
import { sha256Base64Url } from "./crypto";
import { AUTH_CODE_TTL_MS, exchangeAuthorizationCode, exchangeRefreshToken, revokeToken } from "./oidc";
import { mintUserToken } from "./routed-token";

const request = new Request("https://bouncer.semistrict.com/oauth/token", { method: "POST" });
const clientAuth = { clientId: null, clientSecret: null, clientAssertion: null, authMethod: "none" as const };
const NOW = Date.now();

let t: TestEnv;

beforeEach(() => {
  t = installTestEnv();
});

function refreshRecord(tokenHash: string): Omit<RefreshTokenRecord, "rotatedAt"> {
  return {
    tokenHash,
    clientId: "https://app.example.com",
    appId: "app_1",
    orgId: null,
    resource: null,
    publicClient: false,
    nameConsent: false,
    authTime: Math.floor(NOW / 1000),
    familyId: tokenHash,
    scope: "openid offline_access",
    expiresAt: NOW + 3_600_000,
    createdAt: NOW,
    device: null,
    impersonationId: null,
    temporaryAccountId: null,
  };
}

/** Counts every RegistryDO access from here on (the routing key is derived before). */
async function watchRegistry() {
  await mintUserToken("refresh", "u_warm");
  return vi.spyOn(t.REGISTRY, "getByName");
}

describe("refresh tokens route to their UserDO", () => {
  it("revokes a routed refresh token's family without touching RegistryDO", async () => {
    const raw = await mintUserToken("refresh", "u_1");
    const hash = await sha256Base64Url(raw);
    const user = t.USER_DO.getByName("u_1");
    await user.createRefreshToken(refreshRecord(hash));
    await user.createRefreshToken({ ...refreshRecord("successor"), familyId: hash });
    const registry = await watchRegistry();

    await revokeToken(raw);

    expect(await user.getRefreshToken(hash)).toBeNull();
    expect(await user.getRefreshToken("successor")).toBeNull();
    expect(registry).not.toHaveBeenCalled();
  });

  it("still revokes a token minted before routing, found through the legacy index", async () => {
    const raw = "x3vZ0q9Jm2LkQe7RtYp1WnSa5DfGhUiOcVbXzA8sKl4E-_Ab";
    const hash = await sha256Base64Url(raw);
    const user = t.USER_DO.getByName("u_legacy");
    await user.createRefreshToken(refreshRecord(hash));
    t.REGISTRY.sql(
      REGISTRY_DO_NAME,
      "INSERT INTO refresh_token_index (token_hash, user_id, client_id, app_id, expires_at) VALUES (?, ?, ?, ?, ?)",
      hash,
      "u_legacy",
      "https://app.example.com",
      "app_1",
      NOW + 3_600_000,
    );

    await revokeToken(raw);

    expect(await user.getRefreshToken(hash)).toBeNull();
  });

  it("refuses a tampered routed refresh token without any index lookup", async () => {
    const raw = await mintUserToken("refresh", "u_1");
    await t.USER_DO.getByName("u_1").createRefreshToken(refreshRecord(await sha256Base64Url(raw)));
    const registry = await watchRegistry();
    const tampered = `brt_A${raw.slice(5)}`;

    await expect(exchangeRefreshToken({ request, refreshToken: tampered, clientAuth })).rejects.toMatchObject({
      errorCode: "invalid_grant",
      errorDescription: "Refresh token is invalid or expired",
    });
    expect(registry).not.toHaveBeenCalled();
  });
});

describe("authorization codes route to their UserDO", () => {
  async function storedCode(userId: string, overrides: { expiresAt?: number } = {}) {
    const raw = await mintUserToken("code", userId);
    const codeHash = await sha256Base64Url(raw);
    await t.USER_DO.getByName(userId).createAuthCode({
      codeHash,
      clientId: "https://app.example.com",
      appId: "app_1",
      orgId: null,
      resource: null,
      redirectUri: "https://app.example.com/callback",
      scope: "openid",
      nonce: null,
      codeChallenge: "challenge",
      authTime: Math.floor(NOW / 1000),
      shareName: false,
      impersonationId: null,
      expiresAt: overrides.expiresAt ?? Date.now() + AUTH_CODE_TTL_MS,
    });
    return { raw, codeHash };
  }

  const exchange = (code: string, redirectUri = "https://app.example.com/callback") =>
    exchangeAuthorizationCode({ request, code, redirectUri, codeVerifier: "v".repeat(43), clientAuth });

  it("are refused before client authentication when unknown, used, expired or misdirected, without touching RegistryDO", async () => {
    const used = await storedCode("u_1");
    await t.USER_DO.getByName("u_1").consumeAuthCode(used.codeHash);
    const live = await storedCode("u_1");
    const unknown = await mintUserToken("code", "u_1");
    // Issued last: issuing a code prunes the user's expired ones.
    const expired = await storedCode("u_1", { expiresAt: Date.now() - 1 });
    const registry = await watchRegistry();

    await expect(exchange("not-a-routed-code")).rejects.toMatchObject({
      errorCode: "invalid_grant",
      errorDescription: "Authorization code is invalid",
    });
    await expect(exchange(unknown)).rejects.toMatchObject({
      errorCode: "invalid_grant",
      errorDescription: "Authorization code is invalid",
    });
    await expect(exchange(used.raw)).rejects.toMatchObject({
      errorCode: "invalid_grant",
      errorDescription: "Authorization code has already been used",
    });
    await expect(exchange(expired.raw)).rejects.toMatchObject({
      errorCode: "invalid_grant",
      errorDescription: "Authorization code has expired",
    });
    await expect(exchange(live.raw, "https://app.example.com/elsewhere")).rejects.toMatchObject({
      errorCode: "invalid_grant",
      errorDescription: "redirect_uri does not match authorization code",
    });
    // A code routes to its own user only: the same secret under another user's seal is unknown.
    const foreign = await mintUserToken("code", "u_2");
    await expect(exchange(`${foreign.split(".")[0]}.${live.raw.split(".")[1]}`)).rejects.toMatchObject({
      errorCode: "invalid_grant",
      errorDescription: "Authorization code is invalid",
    });
    expect(registry).not.toHaveBeenCalled();
  });
});
