import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import {
  BouncerClient, CLIENT_ASSERTION_TYPE, generateOriginKeyPair, signClientAssertion, verifyWorkloadToken,
} from "../../../../packages/client/src/index";
import { installTestEnv } from "@/do/testing/harness";
import { getAppForOrigin } from "./apps";
import { getOrgStub } from "./db";
import { getPublishedJwks } from "./issuer-keys";
import { workloadResponse } from "./workload";

const issuer = "https://bouncer.semistrict.com";
const origin = "https://hotbed.semistrict.com";
const resource = "https://d7.semistrict.com/api/v1";
const organizationId = "org_hotbed";
const params = { resource, organizationId };
const endpoint = issuer + "/oauth/workload";
let serving: BouncerClient;
let caller: BouncerClient;
let originKey: Awaited<ReturnType<typeof generateOriginKeyPair>>;
let lastForm: string;

function client(key: typeof originKey, extra: typeof originKey[] = [], orgs = true) {
  return new BouncerClient({
    issuer, origin, originKey: key, orgs,
    additionalOriginPublicKeys: extra.map((k) => k.wellKnownKey),
    fetch: async (input, init) => {
      if (input === issuer + "/.well-known/jwks.json") return Response.json(await getPublishedJwks());
      if (input !== endpoint) throw new Error("Unexpected SDK request");
      expect(init?.credentials).toBe("omit");
      lastForm = String(init?.body);
      const response = await workloadResponse(new Request(input, init));
      expect(response.headers.get("Cache-Control")).toBe("no-store");
      if (response.ok) {
        expect(Object.keys(await response.clone().json() as object).sort()).toEqual(["access_token", "expires_in", "token_type"]);
      }
      return response;
    },
  });
}

beforeAll(async () => {
  installTestEnv();
  originKey = await generateOriginKeyPair();
  caller = client(originKey);
  const app = await getAppForOrigin(origin);
  const foreign = await getAppForOrigin("https://other.example");
  for (const id of [organizationId, "org_foreign", "org_temp", "org_deleted"]) {
    await getOrgStub(id).init({
      id, appId: id === "org_foreign" ? foreign.id : app.id, name: id, slug: id, metadata: {},
      domains: [], autoJoinDomains: false, createdAt: Date.now(),
      temporaryAccountId: id === "org_temp" ? "tmp_test" : null,
    });
  }
  await getOrgStub("org_deleted").destroy();
});
beforeEach(() => {
  serving = caller;
  vi.stubGlobal("fetch", async (input: string) => {
    if (input !== origin + "/.well-known/bouncer.json") throw new Error("Unexpected manifest URL");
    return serving.handleWellKnownRequest(new Request(input));
  });
});
afterEach(() => { vi.unstubAllGlobals(); });

describe("workload exchange from SDK through live app and org checks", () => {
  it("issues only a short-lived organization identity and consumes the assertion once", async () => {
    const { accessToken, expiresIn } = await caller.getWorkloadToken(params);
    expect(expiresIn).toBe(120);
    const claims = await verifyWorkloadToken(accessToken, {
      issuer, resource, clientId: origin, jwks: await getPublishedJwks(),
    });
    expect(claims).toMatchObject({ org_id: organizationId, actor_type: "workload", client_id: origin });
    expect(claims.exp - claims.iat).toBe(120);
    const replay = await workloadResponse(new Request(endpoint, { method: "POST", body: new URLSearchParams(lastForm) }));
    expect(replay.status).toBe(401);
    expect(await replay.json()).toMatchObject({ error: "invalid_client" });
    expect((await caller.getWorkloadToken(params)).accessToken).not.toBe(accessToken);
  });

  it.each(["org_foreign", "org_temp", "org_deleted", "org_missing"])("denies %s", async (id) => {
    await expect(caller.getWorkloadToken({ resource, organizationId: id }))
      .rejects.toMatchObject({ status: 403, code: "access_denied" });
  });

  it("requires the exact configured client, resource and workload assertion audience", async () => {
    await expect(caller.getWorkloadToken({ ...params, resource: resource + "/" }))
      .rejects.toMatchObject({ code: "invalid_target" });
    for (const clientId of [origin, "https://other.example"]) {
      const body = new URLSearchParams({
        client_id: clientId, client_assertion_type: CLIENT_ASSERTION_TYPE,
        client_assertion: await signClientAssertion({ issuer, clientId, originKey }),
      });
      expect((await workloadResponse(new Request(endpoint, { method: "POST", body }))).status).toBe(401);
    }
  });

  it("rejects unsigned overrides and a changed signed org", async () => {
    await caller.getWorkloadToken(params);
    const form = new URLSearchParams(lastForm);
    const post = () => workloadResponse(new Request(endpoint, { method: "POST", body: form }));
    form.set("organization_id", "org_foreign");
    expect((await post()).status).toBe(400);
    form.delete("organization_id");
    const parts = form.get("client_assertion")!.split(".");
    const claims = JSON.parse(Buffer.from(parts[1], "base64url").toString());
    parts[1] = Buffer.from(JSON.stringify({ ...claims, organization_id: "org_foreign" })).toString("base64url");
    form.set("client_assertion", parts.join("."));
    expect(await (await post()).json()).toMatchObject({ error_description: "client_assertion signature is invalid" });
  });

  it("reads current policy and key overlap, then rejects a retired key despite a warm cache", async () => {
    serving = client(originKey, [], false);
    await expect(caller.getWorkloadToken(params)).rejects.toMatchObject({ code: "access_denied" });
    const next = await generateOriginKeyPair();
    serving = client(next, [originKey]);
    await caller.getWorkloadToken(params);
    await serving.getWorkloadToken(params);
    serving = client(next);
    await expect(caller.getWorkloadToken(params)).rejects.toMatchObject({ code: "invalid_client" });
    await serving.getWorkloadToken(params);
  });

  it("fails closed on a live manifest outage", async () => {
    await caller.getWorkloadToken(params);
    vi.stubGlobal("fetch", async () => new Response(null, { status: 503 }));
    await expect(caller.getWorkloadToken(params)).rejects.toMatchObject({ status: 503 });
  });
});
