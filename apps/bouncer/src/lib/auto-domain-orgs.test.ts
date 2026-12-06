import { beforeEach, describe, expect, it } from "vitest";
import type { AppRecord } from "@/do";
import { type TestEnv, installTestEnv } from "@/do/testing/harness";
import { orgMembershipDoKey } from "@/do/types";
import { type AppPolicy, DEFAULT_APP_POLICY } from "./app-policy";
import {
  AUTO_DOMAIN_ORG_CHOICE,
  OrgSelectionError,
  listUserOrgsInApp,
  previewUserOrgs,
  planOrgSelection,
  provisionUserOrgs,
  serializeOrg,
} from "./orgs";

const APP_ID = "app_auto";
const APP: AppRecord = {
  id: APP_ID,
  clientId: "https://flamingo.example",
  origin: "https://flamingo.example",
  name: "Flamingo",
  allowRememberMe: true,
  ownerUserId: "usr_owner",
  createdAt: 1,
  updatedAt: 1,
};
const POLICY: AppPolicy = {
  ...DEFAULT_APP_POLICY,
  orgs: true,
  autoDomainOrgs: true,
  defaultRole: "viewer",
};

const alice = { id: "usr_alice", email: "alice@langchain.dev" };
const bob = { id: "usr_bob", email: "bob@langchain.dev" };
const carol = { id: "usr_carol", email: "carol@langchain.dev" };
const gina = { id: "usr_gina", email: "gina@gmail.com" };

let t: TestEnv;

beforeEach(async () => {
  t = installTestEnv();
  await t.APP_DO.getByName(APP_ID).init(APP);
});

function claims() {
  return t.APP_DO.sql(APP_ID, "SELECT * FROM domain_orgs");
}

async function membership(orgId: string, email: string) {
  return t.MEMBERSHIP_DO.getByName(orgMembershipDoKey(APP_ID, orgId, email)).getOrgMembership();
}

async function activeOrgIds(user: { id: string }) {
  return (await listUserOrgsInApp(APP, POLICY, user.id, true)).map((s) => s.org.id);
}

/** Checks and commits an approval's org choice (see `planOrgSelection`). */
async function selectOrg(params: Omit<Parameters<typeof planOrgSelection>[0], "app" | "policy">) {
  return (await planOrgSelection({ app: APP, policy: POLICY, ...params })).commit();
}

/** An org the app created through the management API. */
async function appOrg(input: { domains: string[]; autoJoinDomains: boolean }) {
  const id = `org_app${Math.random().toString(36).slice(2, 12)}`;
  const org = await t.ORG_DO.getByName(id).init({
    id,
    appId: APP_ID,
    name: "Configured",
    slug: "configured",
    metadata: {},
    createdAt: Date.now(),
    ...input,
  });
  return org!;
}

describe("auto domain orgs: one org per work domain", () => {
  it("makes the first user of a domain the admin of a new, generically named org; later users join with the default role", async () => {
    const { domainOrgId } = await provisionUserOrgs(APP, POLICY, alice);
    expect(domainOrgId).toMatch(/^org_/);
    const org = await t.ORG_DO.getByName(domainOrgId!).getConfig();
    expect(org).toMatchObject({
      appId: APP_ID,
      name: "Team",
      slug: "team",
      domains: [],
      autoJoinDomains: true,
      autoDomain: "langchain.dev",
    });
    expect(await membership(domainOrgId!, alice.email)).toMatchObject({
      status: "active",
      roles: ["admin"],
      userId: alice.id,
    });

    expect((await provisionUserOrgs(APP, POLICY, bob)).domainOrgId).toBe(domainOrgId);
    expect(await membership(domainOrgId!, bob.email)).toMatchObject({
      status: "active",
      roles: ["viewer"],
    });
    expect(await activeOrgIds(alice)).toEqual([domainOrgId]);
    expect(await activeOrgIds(bob)).toEqual([domainOrgId]);
    expect(claims()).toHaveLength(1);
  });

  it("creates exactly one org and one admin when first sign-ins race", async () => {
    const results = await Promise.all([
      provisionUserOrgs(APP, POLICY, alice),
      provisionUserOrgs(APP, POLICY, bob),
      provisionUserOrgs(APP, POLICY, carol),
      provisionUserOrgs(APP, POLICY, alice),
    ]);
    const ids = new Set(results.map((r) => r.domainOrgId));
    expect(ids.size).toBe(1);
    const [orgId] = [...ids];
    expect(t.APP_DO.sql(APP_ID, "SELECT org_id FROM org_refs")).toEqual([{ org_id: orgId }]);

    const members = await t.ORG_DO.getByName(orgId!).listMembers();
    expect(members).toHaveLength(3);
    expect(members.filter((m) => m.roles.includes("admin")).map((m) => m.email)).toEqual([
      alice.email,
    ]);
  });

  it("never gives consumer mail users an org", async () => {
    expect(await provisionUserOrgs(APP, POLICY, gina)).toEqual({ domainOrgId: null });
    expect(claims()).toHaveLength(0);
    expect(await activeOrgIds(gina)).toEqual([]);
  });

  it("creates nothing without auto_domain_orgs, or without orgs", async () => {
    expect(await provisionUserOrgs(APP, { ...POLICY, autoDomainOrgs: false }, alice)).toEqual({
      domainOrgId: null,
    });
    expect(await provisionUserOrgs(APP, { ...POLICY, orgs: false }, alice)).toEqual({
      domainOrgId: null,
    });
    expect(claims()).toHaveLength(0);
  });

  it("leaves a domain that an org the app configured lists alone, even with auto-join off", async () => {
    const configured = await appOrg({ domains: ["langchain.dev"], autoJoinDomains: false });
    expect(await provisionUserOrgs(APP, POLICY, alice)).toEqual({ domainOrgId: null });
    expect(claims()).toHaveLength(0);
    expect(await membership(configured.id, alice.email)).toBeNull();
  });

  it("runs ordinary auto-join for an org the app configured with the domain, and creates no other", async () => {
    const configured = await appOrg({ domains: ["langchain.dev"], autoJoinDomains: true });
    expect(await provisionUserOrgs(APP, POLICY, alice)).toEqual({ domainOrgId: null });
    expect(await activeOrgIds(alice)).toEqual([configured.id]);
    expect(await membership(configured.id, alice.email)).toMatchObject({ roles: ["viewer"] });
  });

  it("never reactivates or changes an existing membership", async () => {
    const { domainOrgId } = await provisionUserOrgs(APP, POLICY, alice);
    await provisionUserOrgs(APP, POLICY, bob);
    const bobs = t.MEMBERSHIP_DO.getByName(orgMembershipDoKey(APP_ID, domainOrgId!, bob.email));
    await bobs.updateOrgMembership({ status: "inactive" });

    await provisionUserOrgs(APP, POLICY, bob);
    expect(await bobs.getOrgMembership()).toMatchObject({ status: "inactive", roles: ["viewer"] });
    expect(await activeOrgIds(bob)).toEqual([]);
  });

  it("stops joining people to existing auto orgs once the app opts out, but keeps configured domains", async () => {
    const { domainOrgId } = await provisionUserOrgs(APP, POLICY, alice);
    const configured = await appOrg({ domains: ["langchain.dev"], autoJoinDomains: true });
    const optedOut = { ...POLICY, autoDomainOrgs: false };

    await provisionUserOrgs(APP, optedOut, bob);
    expect(await membership(domainOrgId!, bob.email)).toBeNull();
    expect(await activeOrgIds(bob)).toEqual([configured.id]);
  });
});

describe("auto domain orgs: interrupted and racing work", () => {
  it("lets a later sign-in finish a claim whose creator's request died, with the creator as admin", async () => {
    t.APP_DO.sql(
      APP_ID,
      "INSERT INTO domain_orgs (domain, org_id, creator_user_id, creator_email, created_at, completed_at) VALUES (?, ?, ?, ?, ?, NULL)",
      "langchain.dev",
      "org_halfdone0001",
      alice.id,
      alice.email,
      Date.now(),
    );
    expect((await provisionUserOrgs(APP, POLICY, bob)).domainOrgId).toBe("org_halfdone0001");
    expect(await membership("org_halfdone0001", alice.email)).toMatchObject({ roles: ["admin"] });
    expect(await membership("org_halfdone0001", bob.email)).toMatchObject({ roles: ["viewer"] });
    expect(claims()[0].completed_at).not.toBeNull();
  });

  it("repairs the indexes an interrupted completion left out", async () => {
    const { domainOrgId } = await provisionUserOrgs(APP, POLICY, alice);
    // The app's org ref, the registry's org index and Alice's pointer were lost.
    t.APP_DO.sql(APP_ID, "DELETE FROM org_refs");
    t.REGISTRY.sql("global", "DELETE FROM org_index");
    t.USER_DO.sql(alice.id, "DELETE FROM org_refs");
    t.APP_DO.sql(APP_ID, "UPDATE domain_orgs SET completed_at = NULL");

    await provisionUserOrgs(APP, POLICY, bob);
    expect(t.APP_DO.sql(APP_ID, "SELECT org_id FROM org_refs")).toEqual([{ org_id: domainOrgId }]);
    expect(await t.REGISTRY.getByName("global").lookupOrgApp(domainOrgId!)).toMatchObject({
      appId: APP_ID,
    });
    expect(await activeOrgIds(alice)).toEqual([domainOrgId]);
  });

  it("repairs a later member's lost pointers at their next approval, without touching the membership", async () => {
    const { domainOrgId } = await provisionUserOrgs(APP, POLICY, alice);
    await provisionUserOrgs(APP, POLICY, bob);
    t.USER_DO.sql(bob.id, "DELETE FROM org_refs");
    expect(await activeOrgIds(bob)).toEqual([]);

    await provisionUserOrgs(APP, POLICY, bob);
    expect(await activeOrgIds(bob)).toEqual([domainOrgId]);
    expect(await membership(domainOrgId!, bob.email)).toMatchObject({ roles: ["viewer"] });
  });

  it("never restores a founder an admin removed, even if the claim is completed again", async () => {
    const { domainOrgId } = await provisionUserOrgs(APP, POLICY, alice);
    await t.MEMBERSHIP_DO.getByName(
      orgMembershipDoKey(APP_ID, domainOrgId!, alice.email),
    ).removeOrgMembership();
    t.APP_DO.sql(APP_ID, "UPDATE domain_orgs SET completed_at = NULL");

    await provisionUserOrgs(APP, POLICY, bob);
    expect(await membership(domainOrgId!, alice.email)).toBeNull();
    expect(await membership(domainOrgId!, bob.email)).toMatchObject({ roles: ["viewer"] });
  });

  it("releases the domain when its org is deleted: the next user creates a new org", async () => {
    const first = await provisionUserOrgs(APP, POLICY, alice);
    await t.ORG_DO.getByName(first.domainOrgId!).destroy();
    expect(claims()).toHaveLength(0);
    expect(await activeOrgIds(alice)).toEqual([]);

    const second = await provisionUserOrgs(APP, POLICY, bob);
    expect(second.domainOrgId).not.toBe(first.domainOrgId);
    expect(await membership(second.domainOrgId!, bob.email)).toMatchObject({ roles: ["admin"] });
  });

  it("never brings a deleted org back: a late completion drops its claim instead", async () => {
    t.APP_DO.sql(
      APP_ID,
      "INSERT INTO domain_orgs (domain, org_id, creator_user_id, creator_email, created_at, completed_at) VALUES (?, ?, ?, ?, ?, NULL)",
      "langchain.dev",
      "org_deletedearly",
      alice.id,
      alice.email,
      Date.now(),
    );
    await t.ORG_DO.getByName("org_deletedearly").destroy();

    expect(await provisionUserOrgs(APP, POLICY, bob)).toEqual({ domainOrgId: null });
    expect(await t.ORG_DO.getByName("org_deletedearly").getConfig()).toBeNull();
    expect(claims()).toHaveLength(0);
    // The next sign-in claims the domain afresh.
    expect((await provisionUserOrgs(APP, POLICY, bob)).domainOrgId).not.toBeNull();
  });

  it("counts a founder grant that met an existing membership as made", async () => {
    // An admin gave Alice a membership in the org before her completion reached the founder step.
    t.APP_DO.sql(
      APP_ID,
      "INSERT INTO domain_orgs (domain, org_id, creator_user_id, creator_email, created_at, completed_at) VALUES (?, ?, ?, ?, ?, NULL)",
      "langchain.dev",
      "org_premember01",
      alice.id,
      alice.email,
      Date.now(),
    );
    const alices = t.MEMBERSHIP_DO.getByName(orgMembershipDoKey(APP_ID, "org_premember01", alice.email));
    await alices.ensureOrgMembership({
      appId: APP_ID,
      orgId: "org_premember01",
      email: alice.email,
      userId: alice.id,
      status: "active",
      roles: ["viewer"],
    });
    await provisionUserOrgs(APP, POLICY, bob);
    expect(await alices.getOrgMembership()).toMatchObject({ roles: ["viewer"] });

    await alices.removeOrgMembership();
    t.APP_DO.sql(APP_ID, "UPDATE domain_orgs SET completed_at = NULL");
    await provisionUserOrgs(APP, POLICY, carol);
    expect(await alices.getOrgMembership()).toBeNull();
  });

  it("releases a claim whose org was deleted but whose cleanup never released it", async () => {
    const first = await provisionUserOrgs(APP, POLICY, alice);
    // The deletion dropped the org and stopped before it reached the app's indexes.
    t.ORG_DO.sql(first.domainOrgId!, "DELETE FROM org_config");
    t.ORG_DO.sql(
      first.domainOrgId!,
      "INSERT INTO org_meta (key, value) VALUES ('deleted_at', ?)",
      JSON.stringify({ org: { id: first.domainOrgId, appId: APP_ID }, at: Date.now() }),
    );
    // The picker says what approving does: a new org, with Bob as its admin (Alice's old
    // membership row, which the cleanup never reached, does not hide it).
    const preview = [
      { id: AUTO_DOMAIN_ORG_CHOICE, name: "Team", roles: ["admin"], ownDomain: "langchain.dev", kind: "creates" },
    ];
    expect(await previewUserOrgs(APP, POLICY, bob)).toEqual(preview);
    expect(await previewUserOrgs(APP, POLICY, alice)).toEqual(preview);

    const second = await provisionUserOrgs(APP, POLICY, bob);
    expect(second.domainOrgId).not.toBe(first.domainOrgId);
    expect(await membership(second.domainOrgId!, bob.email)).toMatchObject({ roles: ["admin"] });
    expect(t.APP_DO.sql(APP_ID, "SELECT org_id FROM org_refs")).toEqual([{ org_id: second.domainOrgId }]);
  });

  it("reports a deletion that lands while init registers the org, and leaves no index behind", async () => {
    const org = t.ORG_DO.getByName("org_racedelete1");
    const init = org.init({
      id: "org_racedelete1",
      appId: APP_ID,
      name: "Team",
      slug: "team",
      domains: [],
      autoJoinDomains: true,
      autoDomain: "langchain.dev",
      metadata: {},
      createdAt: Date.now(),
    });
    await org.destroy();
    expect(await init).toBeNull();
    expect(t.APP_DO.sql(APP_ID, "SELECT org_id FROM org_refs")).toEqual([]);
    expect(await t.REGISTRY.getByName("global").lookupOrgApp("org_racedelete1")).toBeNull();
  });

  it("makes a deleted org unusable at once, before its cleanup finishes", async () => {
    const { domainOrgId } = await provisionUserOrgs(APP, POLICY, alice);
    const org = t.ORG_DO.getByName(domainOrgId!);
    const cleanup = org.destroy();
    expect(await org.getConfig()).toBeNull();
    await cleanup;
    // A second destroy (a retried cleanup) is harmless.
    await org.destroy();
  });

  it("claims nothing while the app is being torn down, and tears down every claimed org", async () => {
    const { domainOrgId } = await provisionUserOrgs(APP, POLICY, alice);
    const teardown = t.APP_DO.getByName(APP_ID).destroy();
    expect(
      await t.APP_DO.getByName(APP_ID).ensureDomainOrg({
        domain: "acme.dev",
        creator: { userId: bob.id, email: "bob@acme.dev" },
        org: { name: "Team", slug: "team" },
      }),
    ).toBeNull();
    await teardown;
    expect(claims()).toHaveLength(0);
    expect(await t.ORG_DO.getByName(domainOrgId!).getConfig()).toBeNull();
  });
});

describe("auto domain orgs: preview and selection", () => {
  it("previews the org a first user would create without writing anything", async () => {
    const preview = await previewUserOrgs(APP, POLICY, alice);
    expect(preview).toEqual([
      {
        id: AUTO_DOMAIN_ORG_CHOICE,
        name: "Team",
        roles: ["admin"],
        ownDomain: "langchain.dev",
        kind: "creates",
      },
    ]);
    expect(claims()).toHaveLength(0);
  });

  it("previews an existing auto org as one to join, and a member's as theirs", async () => {
    const { domainOrgId } = await provisionUserOrgs(APP, POLICY, alice);
    expect(await previewUserOrgs(APP, POLICY, bob)).toEqual([
      { id: domainOrgId, name: "Team", roles: ["viewer"], ownDomain: "langchain.dev", kind: "joins" },
    ]);
    expect(await previewUserOrgs(APP, POLICY, alice)).toEqual([
      { id: domainOrgId, name: "Team", roles: ["admin"], ownDomain: "langchain.dev", kind: "member" },
    ]);
    expect(await membership(domainOrgId!, bob.email)).toBeNull();
  });

  it("previews an interrupted claim as the org approving finishes", async () => {
    t.APP_DO.sql(
      APP_ID,
      "INSERT INTO domain_orgs (domain, org_id, creator_user_id, creator_email, created_at, completed_at) VALUES (?, ?, ?, ?, ?, NULL)",
      "langchain.dev",
      "org_interrupted",
      alice.id,
      alice.email,
      Date.now(),
    );
    expect(await previewUserOrgs(APP, POLICY, alice)).toEqual([
      { id: AUTO_DOMAIN_ORG_CHOICE, name: "Team", roles: ["admin"], ownDomain: "langchain.dev", kind: "creates" },
    ]);
    expect(await previewUserOrgs(APP, POLICY, bob)).toEqual([
      { id: AUTO_DOMAIN_ORG_CHOICE, name: "Team", roles: ["viewer"], ownDomain: "langchain.dev", kind: "joins" },
    ]);
    expect(await selectOrg({ user: bob, requestedOrgId: null, choice: AUTO_DOMAIN_ORG_CHOICE })).toBe(
      "org_interrupted",
    );
  });

  it("offers an auto org whose admin turned auto-join off to nobody new, but still to the founder it owes", async () => {
    const { domainOrgId } = await provisionUserOrgs(APP, POLICY, alice);
    await t.ORG_DO.getByName(domainOrgId!).updateConfig({ autoJoinDomains: false });
    expect(await previewUserOrgs(APP, POLICY, bob)).toEqual([]);
    expect(await selectOrg({ user: bob, requestedOrgId: null, choice: null })).toBeNull();
    expect(await membership(domainOrgId!, bob.email)).toBeNull();

    // An unfinished claim still owes its founder the admin grant.
    await t.MEMBERSHIP_DO.getByName(orgMembershipDoKey(APP_ID, domainOrgId!, alice.email)).removeOrgMembership();
    t.MEMBERSHIP_DO.sql(orgMembershipDoKey(APP_ID, domainOrgId!, alice.email), "DELETE FROM membership_grants");
    t.APP_DO.sql(APP_ID, "UPDATE domain_orgs SET completed_at = NULL");
    expect(await previewUserOrgs(APP, POLICY, alice)).toEqual([
      { id: domainOrgId, name: "Team", roles: ["admin"], ownDomain: "langchain.dev", kind: "joins" },
    ]);
    expect(await selectOrg({ user: alice, requestedOrgId: null, choice: null })).toBe(domainOrgId);
    expect(await membership(domainOrgId!, alice.email)).toMatchObject({ roles: ["admin"] });
  });

  it("follows the org's own config, not the app's index, when an update reached only the org", async () => {
    const configured = await appOrg({ domains: ["langchain.dev"], autoJoinDomains: true });
    // Auto-join turned off in the org; the app's index of it was never updated.
    t.ORG_DO.sql(configured.id, "UPDATE org_config SET auto_join_domains = 0");
    expect(await previewUserOrgs(APP, POLICY, alice)).toEqual([]);
    await provisionUserOrgs(APP, POLICY, alice);
    expect(await membership(configured.id, alice.email)).toBeNull();
  });

  it("previews an inactive membership as nothing to join, even when the user's pointer to it is lost", async () => {
    const { domainOrgId } = await provisionUserOrgs(APP, POLICY, alice);
    await provisionUserOrgs(APP, POLICY, bob);
    await t.MEMBERSHIP_DO.getByName(orgMembershipDoKey(APP_ID, domainOrgId!, bob.email)).updateOrgMembership({
      status: "inactive",
    });
    t.USER_DO.sql(bob.id, "DELETE FROM org_refs");
    expect(await previewUserOrgs(APP, POLICY, bob)).toEqual([]);
    expect(await selectOrg({ user: bob, requestedOrgId: null, choice: null })).toBeNull();
  });

  it("selects the only org, creating it on approval", async () => {
    const orgId = await selectOrg({
      user: alice,
      requestedOrgId: null,
      choice: null,
    });
    expect(orgId).toMatch(/^org_/);
    expect(await activeOrgIds(alice)).toEqual([orgId]);
  });

  it("resolves the auto_domain choice to the domain's org, whoever created it", async () => {
    const configured = await appOrg({ domains: ["other.example"], autoJoinDomains: false });
    await t.MEMBERSHIP_DO.getByName(orgMembershipDoKey(APP_ID, configured.id, bob.email)).ensureOrgMembership({
      appId: APP_ID,
      orgId: configured.id,
      email: bob.email,
      userId: bob.id,
      status: "active",
      roles: ["viewer"],
    });
    // Bob previewed "create", but Alice signed in first.
    const { domainOrgId } = await provisionUserOrgs(APP, POLICY, alice);
    const chosen = await selectOrg({
      user: bob,
      requestedOrgId: null,
      choice: AUTO_DOMAIN_ORG_CHOICE,
    });
    expect(chosen).toBe(domainOrgId);
    expect(await membership(domainOrgId!, bob.email)).toMatchObject({ roles: ["viewer"] });
  });

  it("refuses several orgs without a choice, before granting anything", async () => {
    const configured = await appOrg({ domains: ["other.example"], autoJoinDomains: false });
    await t.MEMBERSHIP_DO.getByName(orgMembershipDoKey(APP_ID, configured.id, alice.email)).ensureOrgMembership({
      appId: APP_ID,
      orgId: configured.id,
      email: alice.email,
      userId: alice.id,
      status: "active",
      roles: ["viewer"],
    });
    await expect(
      selectOrg({
      user: alice, requestedOrgId: null, choice: null }),
    ).rejects.toThrow(new OrgSelectionError("Please choose an organization to continue."));
    expect(claims()).toHaveLength(0);
  });

  it("refuses a requested org the user cannot reach, before granting anything", async () => {
    const elsewhere = await appOrg({ domains: [], autoJoinDomains: false });
    await expect(
      selectOrg({
      user: alice,
        requestedOrgId: elsewhere.id,
        choice: null,
      }),
    ).rejects.toThrow("You are not an active member of the requested organization.");
    expect(claims()).toHaveLength(0);
  });

  it("refuses a choice that no longer resolves", async () => {
    await expect(
      selectOrg({
      user: gina,
        requestedOrgId: null,
        choice: AUTO_DOMAIN_ORG_CHOICE,
      }),
    ).rejects.toThrow("That organization is no longer available. Choose an organization again.");
  });
});

describe("auto domain orgs: what apps see", () => {
  it("never serializes the org's domain", async () => {
    const { domainOrgId } = await provisionUserOrgs(APP, POLICY, alice);
    const org = await t.ORG_DO.getByName(domainOrgId!).getConfig();
    const serialized = serializeOrg(org!);
    expect(serialized).toMatchObject({ name: "Team", slug: "team", domains: [], auto_domain_org: true });
    expect(JSON.stringify(serialized)).not.toContain("langchain");
  });
});
