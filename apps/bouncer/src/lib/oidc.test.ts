import { beforeEach, describe, expect, it } from "vitest";
import { type TestEnv, installTestEnv } from "@/do/testing/harness";
import { REGISTRY_DO_NAME } from "@/do/types";
import { getAppForOrigin } from "./apps";
import { createStaticOAuthClient } from "./oauth-clients";
import { exchangeClientCredentials } from "./oidc";

const ORIGIN = "https://app.example.com";
const request = new Request("https://bouncer.semistrict.com/oauth/token", { method: "POST" });

let t: TestEnv;

beforeEach(() => {
  t = installTestEnv();
});

/** A per-policy app row from before bouncer.json (never canonical), with its AppDO. */
async function legacyApp(id: string) {
  t.REGISTRY.sql(
    REGISTRY_DO_NAME,
    "INSERT INTO apps_index (id, origin, policy_hash, name, allow_remember_me, owner_user_id, created_at, updated_at) VALUES (?, ?, ?, ?, 1, ?, 1, 1)",
    id,
    ORIGIN,
    `hash_${id}`,
    "app.example.com",
    "u_owner",
  );
  await t.APP_DO.getByName(id).init({
    id,
    clientId: ORIGIN,
    origin: ORIGIN,
    name: "app.example.com",
    allowRememberMe: true,
    ownerUserId: "u_owner",
    createdAt: 1,
    updatedAt: 1,
  });
}

async function agentOf(appId: string) {
  const { client, clientSecret } = await createStaticOAuthClient({
    appId,
    clientName: "Retired agent",
    grantTypes: ["client_credentials"],
    role: "admin",
  });
  return {
    clientId: client.clientId,
    clientSecret,
    clientAssertion: null,
    authMethod: "client_secret_post" as const,
  };
}

describe("client_credentials for static agents", () => {
  it("refuses an agent registered on a retired per-policy app of the origin", async () => {
    await legacyApp("app_retired");
    const canonical = await getAppForOrigin(ORIGIN);
    expect(canonical.id).not.toBe("app_retired");

    await expect(
      exchangeClientCredentials({ request, clientAuth: await agentOf("app_retired") }),
    ).rejects.toMatchObject({
      errorCode: "invalid_client",
      errorDescription:
        "This client was registered before the app's /.well-known/bouncer.json — register it again",
      status: 401,
    });
  });

  it("refuses it even when the origin has no canonical app yet, without creating one", async () => {
    await legacyApp("app_retired");
    await expect(
      exchangeClientCredentials({ request, clientAuth: await agentOf("app_retired") }),
    ).rejects.toMatchObject({ errorCode: "invalid_client", status: 401 });
    expect(await t.REGISTRY.getByName(REGISTRY_DO_NAME).getCanonicalAppId(ORIGIN)).toBeNull();
  });
});
