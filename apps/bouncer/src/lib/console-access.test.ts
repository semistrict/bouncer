import { beforeEach, describe, expect, it, vi } from "vitest";
import type { AppRecord } from "@/do";
import { type TestEnv, installTestEnv } from "@/do/testing/harness";
import { DEV_SUPERADMIN_EMAIL as SUPERADMIN } from "./dev-superadmin";
import { REGISTRY_DO_NAME } from "@/do/types";
import { type AppPolicy, DEFAULT_APP_POLICY } from "./app-policy";
import { getAppForOrigin } from "./apps";
import { authorizeAppAdmin, authorizeAppOrgAdmin } from "./console-access";

/** The policy every app's (mocked) bouncer.json carries. */
const manifest = vi.hoisted(() => ({ policy: null as AppPolicy | null }));

vi.mock("./app-manifest", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./app-manifest")>();
  const load = async (clientId: string) => ({
    clientId,
    origin: clientId,
    keys: [],
    policy: manifest.policy!,
  });
  return { ...actual, loadAppManifest: vi.fn(load), tryLoadAppManifest: vi.fn(load) };
});

const ADMIN = "alice@acme.test";
const ORG_ADMIN = "carol@partner.test";

let t: TestEnv;
let app: AppRecord;
let originCounter = 0;

beforeEach(async () => {
  t = installTestEnv();
  manifest.policy = { ...DEFAULT_APP_POLICY, orgs: true, admins: [ADMIN] };
  // A fresh origin per test: lib/apps caches apps per client_id in the isolate.
  app = await getAppForOrigin(`https://suite-${++originCounter}.example`);
});

async function orgOf(appId: string) {
  const id = `org_t${Math.random().toString(36).slice(2, 12)}`;
  return (await t.ORG_DO.getByName(id).init({
    id,
    appId,
    name: "Carol Co",
    slug: "carol-co",
    metadata: {},
    createdAt: Date.now(),
    domains: [],
    autoJoinDomains: false,
  }))!;
}

/** A per-policy app row from before bouncer.json for the same origin, with its AppDO. */
async function legacyRowOf(origin: string): Promise<string> {
  const id = `app_legacy${originCounter}`;
  t.REGISTRY.sql(
    REGISTRY_DO_NAME,
    "INSERT INTO apps_index (id, origin, policy_hash, name, allow_remember_me, owner_user_id, created_at, updated_at) VALUES (?, ?, ?, ?, 1, ?, 1, 1)",
    id,
    origin,
    `hash_${id}`,
    "legacy",
    "u_owner",
  );
  await t.APP_DO.getByName(id).init({
    id,
    clientId: origin,
    origin,
    name: "legacy",
    allowRememberMe: true,
    ownerUserId: "u_owner",
    createdAt: 1,
    updatedAt: 1,
  });
  return id;
}

describe("console access", () => {
  it("lets the policy's admins and the superadmin manage the app and its orgs", async () => {
    const org = await orgOf(app.id);
    for (const email of [ADMIN, SUPERADMIN]) {
      await expect(authorizeAppAdmin(app.id, email)).resolves.toMatchObject({ app: { id: app.id } });
      await expect(authorizeAppOrgAdmin(app.id, org.id, email)).resolves.toMatchObject({
        org: { id: org.id },
      });
    }
  });

  it("refuses anyone else, an org's own admin included", async () => {
    const org = await orgOf(app.id);
    await expect(authorizeAppAdmin(app.id, ORG_ADMIN)).rejects.toThrow(/^Forbidden/);
    await expect(authorizeAppOrgAdmin(app.id, org.id, ORG_ADMIN)).rejects.toThrow(/^Forbidden/);
  });

  it("refuses an org of another app, even to that app's admins", async () => {
    const other = await getAppForOrigin(`https://other-${originCounter}.example`);
    const foreign = await orgOf(other.id);
    await expect(authorizeAppOrgAdmin(app.id, foreign.id, ADMIN)).rejects.toThrow(
      "Organization not found",
    );
    await expect(authorizeAppOrgAdmin(app.id, "org_missing", SUPERADMIN)).rejects.toThrow(
      "Organization not found",
    );
  });

  it("opens a row from before bouncer.json to the superadmin alone", async () => {
    const legacyId = await legacyRowOf(app.origin);
    const legacyOrg = await orgOf(legacyId);
    await expect(authorizeAppAdmin(legacyId, ADMIN)).rejects.toThrow("App not found");
    await expect(authorizeAppOrgAdmin(legacyId, legacyOrg.id, ADMIN)).rejects.toThrow("App not found");
    await expect(authorizeAppAdmin(legacyId, SUPERADMIN)).resolves.toMatchObject({
      app: { id: legacyId },
    });
  });

  it("refuses an app that does not exist", async () => {
    await expect(authorizeAppAdmin("app_missing", SUPERADMIN)).rejects.toThrow("App not found");
  });
});
