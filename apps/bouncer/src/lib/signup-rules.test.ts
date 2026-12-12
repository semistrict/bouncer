import { beforeEach, describe, expect, it, vi } from "vitest";
import type { AppRecord } from "@/do";
import { installTestEnv } from "@/do/testing/harness";
import { DEFAULT_APP_POLICY, type AppPolicy } from "./app-policy";
import { evaluateAccess, getAppForOrigin } from "./apps";
import { upsertUserByEmail } from "./auth";
import { getAppStub, getMembershipStub, getOrgMembershipStub, getOrgStub, getRegistryStub } from "./db";
import { planOrgSelection, previewUserOrgs, resolveOrgClaimsForToken } from "./orgs";
import { listSignupTargets, planSignInAccess, saveSignupRule } from "./signup-rules";

let app: AppRecord;
let policy: AppPolicy;
let user: { id: string; email: string };
let seq = 0;
const orgId = "org_shared";
const domain = "staff.example.test";

vi.mock("./app-manifest", async (importOriginal) => ({
  ...await importOriginal<typeof import("./app-manifest")>(),
  loadAppManifest: async () => ({ policy }),
}));

async function createOrg(id: string, appId = app.id, temporary = false) {
  await getOrgStub(id).init({
    id, appId, name: "Threads", slug: "threads", domains: [], autoJoinDomains: false,
    metadata: {}, createdAt: Date.now(),
    temporaryAccountId: temporary ? "tmp_test" : null,
  });
}

function rule() {
  return { appId: app.id, orgId, domain: " @STAFF.example.TEST ", role: "viewer", enabled: true };
}

const membership = () => getOrgMembershipStub(app.id, orgId, user.email);
const appMembership = () => getMembershipStub(app.id, user.email);

async function plan() {
  const access = await planSignInAccess(app, policy, user);
  expect(access).toMatchObject({ allowed: true, passthroughWaitlisted: false, role: "member" });
  return planOrgSelection({
    app, policy, user, requestedOrgId: null, choice: null, viaSignupRule: access.viaSignupRule,
  });
}

beforeEach(async () => {
  installTestEnv();
  policy = {
    ...DEFAULT_APP_POLICY, orgs: true, waitlist: true, autoDomainOrgs: true,
    defaultRole: "operator", roles: { viewer: ["threads:read"], operator: ["threads:write"] },
  };
  app = await getAppForOrigin(`https://threads-${++seq}.example`);
  user = await upsertUserByEmail(`alice@${domain}`);
  await createOrg(orgId);
});

describe("organization signup rules", () => {
  it("previews without backfill and admits a verified user only on approval, once, with the selected permissions", async () => {
    await evaluateAccess(app, policy, user);
    await saveSignupRule(rule());
    expect(await getRegistryStub().listOrgSignupRules()).toEqual([
      { rule: { ...rule(), domain, id: expect.any(String) }, orgName: "Threads" },
    ]);
    expect(await getAppStub(app.id).listOrgBackfills()).toEqual([]);
    expect(await previewUserOrgs(app, policy, user)).toEqual([
      { id: orgId, name: "Threads", roles: ["viewer"], kind: "joins", ownDomain: null },
    ]);
    const first = await plan();
    expect(await membership().getOrgMembership()).toBeNull();
    expect((await appMembership().get())?.status).toBe("waitlisted");
    expect(await Promise.all([first.commit(), first.commit()])).toEqual([orgId, orgId]);
    expect(await evaluateAccess(app, policy, user)).toMatchObject({ status: "approved", role: "member" });
    expect(await resolveOrgClaimsForToken(app, policy, user.email, orgId)).toMatchObject({
      orgId, role: "viewer", roles: ["viewer"], permissions: ["threads:read"],
    });
    expect(await getOrgStub(orgId).memberCount()).toBe(1);
    expect(await getAppStub(app.id).listOrgRefs()).toHaveLength(1);
  });

  it("keeps the waitlist for other apps, subdomains, lookalikes, unverified addresses and denied users", async () => {
    await saveSignupRule(rule());
    const other = await getAppForOrigin(`https://other-${seq}.example`);
    expect((await planSignInAccess(other, policy, user)).allowed).toBe(false);
    for (const email of [`bob@eu.${domain}`, `eve@not${domain}`, "bob@example.test"]) {
      expect((await planSignInAccess(app, policy, await upsertUserByEmail(email))).allowed).toBe(false);
    }
    for (const unverified of [{ id: "usr_missing", email: `bob@${domain}` }, { ...user, email: `eve@${domain}` }]) {
      expect((await planSignInAccess(app, policy, unverified)).allowed).toBe(false);
    }
    expect((await evaluateAccess(app, policy, user)).status).toBe("waitlisted");
    await appMembership().setStatus("denied");
    expect(await planSignInAccess(app, policy, user)).toMatchObject({ allowed: false, status: "denied" });
    expect(await getOrgStub(orgId).memberCount()).toBe(0);
  });

  it("validates app, org, domain and role, including custom roles, and rejects conflicting assignments", async () => {
    await createOrg("org_foreign", (await getAppForOrigin(`https://foreign-${seq}.example`)).id);
    await createOrg("org_temp", app.id, true);
    await createOrg("org_other");
    await getOrgStub("org_other").upsertCustomRole({
      slug: "org-observer", name: "Observer", permissions: ["threads:read"], description: null,
    });
    const targets = await listSignupTargets(app.id);
    expect(targets.map(t => t.id).sort()).toEqual(["org_other", orgId]);
    expect(targets.find(t => t.id === "org_other")?.roles).toContainEqual({
      slug: "org-observer", name: "Observer", type: "organization", permissions: ["threads:read"],
    });
    for (const patch of [
      { appId: "missing" }, { orgId: "org_foreign" }, { orgId: "org_temp" }, { orgId: "missing" },
      { role: "org-observer" }, { role: "missing" }, { domain: "co.uk" }, { domain: "*.example.test" },
    ]) {
      await expect(saveSignupRule({ ...rule(), ...patch })).rejects.toThrow();
    }
    await saveSignupRule({ ...rule(), orgId: "org_other", role: "org-observer" });
    await expect(saveSignupRule({ ...rule(), domain, orgId: "org_other" })).rejects.toThrow(/existing rule/);
    policy.orgs = false;
    await expect(saveSignupRule(rule())).rejects.toThrow(/organizations/);
    expect((await planSignInAccess(app, policy, user)).allowed).toBe(false);
    policy.orgs = true;
    await getOrgStub("org_other").deleteCustomRole("org-observer", policy.defaultRole);
    expect((await planSignInAccess(app, policy, user)).allowed).toBe(false);
    await getOrgStub("org_other").destroy();
    expect(await getRegistryStub().listOrgSignupRules()).toEqual([]);
  });

  it("respects a disable or removed policy role between preview and commit, even with app-mode waitlisting", async () => {
    policy.waitlistMode = "app";
    await saveSignupRule(rule());
    const approval = await plan();
    const [{ rule: saved }] = await getRegistryStub().listOrgSignupRules();
    await getRegistryStub().disableOrgSignupRule(saved.id);
    await expect(approval.commit()).rejects.toThrow(/no longer available/);
    expect(await planSignInAccess(app, policy, user)).toMatchObject({
      allowed: false, passthroughWaitlisted: true,
    });
    await saveSignupRule(saved);
    const retry = await plan();
    delete policy.roles.viewer;
    await expect(retry.commit()).rejects.toThrow(/no longer available/);
    expect((await appMembership().get())?.status).toBe("waitlisted");
    expect(await membership().getOrgMembership()).toBeNull();
  });

  it("does not grant membership when an admin denies access during consent", async () => {
    await saveSignupRule(rule());
    const approval = await plan();
    await appMembership().setStatus("denied");
    await expect(approval.commit()).rejects.toThrow(/no longer available/);
    expect(await membership().getOrgMembership()).toBeNull();
    expect((await appMembership().get())?.status).toBe("denied");
  });

  it("wins over default auto-join but respects explicit assignments and removal across edits", async () => {
    await getOrgStub(orgId).updateConfig({ domains: [domain], autoJoinDomains: true });
    await saveSignupRule(rule());
    await (await plan()).commit();
    expect((await membership().getOrgMembership())?.roles).toEqual(["viewer"]);
    const explicit = await membership().upsertOrgMembership({
      appId: app.id, orgId, email: user.email, userId: user.id, status: "active",
      roles: ["operator"], customAttributes: { team: "A" },
    });
    const [{ rule: saved }] = await getRegistryStub().listOrgSignupRules();
    await saveSignupRule({ ...saved, role: "admin" });
    await (await plan()).commit();
    expect(await membership().getOrgMembership()).toEqual(explicit);
    await membership().removeOrgMembership();
    expect(await previewUserOrgs(app, policy, user)).toEqual([]);
    expect(await (await plan()).commit()).toBeNull();
    expect(await membership().getOrgMembership()).toBeNull();
  });

  it.each(["inactive", "pending"] as const)("keeps %s members out of the org and app", async (status) => {
    await saveSignupRule(rule());
    await membership().upsertOrgMembership({
      appId: app.id, orgId, email: user.email, userId: user.id, status, roles: ["operator"],
    });
    expect((await planSignInAccess(app, policy, user)).allowed).toBe(false);
    policy.waitlist = false;
    expect(await (await plan()).commit()).toBeNull();
    expect(await membership().getOrgMembership()).toMatchObject({ status, roles: ["operator"] });
  });
});
