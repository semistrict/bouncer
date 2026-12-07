import { beforeEach, describe, expect, it, vi } from "vitest";
import type { AppRecord } from "@/do";
import { type TestEnv, installTestEnv } from "@/do/testing/harness";
import { membershipDoKey, orgMembershipDoKey } from "@/do/types";
import { type AppPolicy, DEFAULT_APP_POLICY } from "./app-policy";
import { evaluateAccess, getAppForOrigin } from "./apps";
import { sha256Base64Url } from "./crypto";
import { ORG_BACKFILL_PAGE_SIZE, checkOrgAutoJoinPage, type OrgAutoJoinCheck } from "./org-backfill";
import { exchangeRefreshToken } from "./oidc";
import { listUserOrgsInApp, provisionUserOrgs } from "./orgs";
import { mintUserToken } from "./routed-token";

/** The policy the app's (mocked) bouncer.json carries, and a switch to make loading it fail. */
const manifest = vi.hoisted(() => ({
  policy: null as AppPolicy | null,
  fail: false,
  /** When set, loading waits for it (a page held in flight). */
  gate: null as Promise<void> | null,
}));

vi.mock("./app-manifest", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./app-manifest")>();
  return {
    ...actual,
    loadAppManifest: vi.fn(async (clientId: string) => {
      if (manifest.gate) await manifest.gate;
      if (manifest.fail) throw new actual.AppManifestError("bouncer.json unreachable");
      return { clientId, origin: clientId, keys: [], policy: manifest.policy! };
    }),
  };
});

const POLICY: AppPolicy = {
  ...DEFAULT_APP_POLICY,
  orgs: true,
  autoDomainOrgs: true,
  defaultRole: "viewer",
  nativeClients: true,
};

let t: TestEnv;
let app: AppRecord;
let originCounter = 0;

beforeEach(async () => {
  t = installTestEnv();
  manifest.policy = POLICY;
  manifest.fail = false;
  manifest.gate = null;
  // A fresh origin per test: lib/apps caches apps per client_id in the isolate.
  app = await getAppForOrigin(`https://flamingo-${++originCounter}.example`);
});

interface TestUser {
  id: string;
  email: string;
}

function user(name: string, domain = "langchain.dev"): TestUser {
  return { id: `usr_${name}`, email: `${name}@${domain}` };
}

/** A user who signed in to the app (an account, and the app membership sign-in records). */
async function signedIn(u: TestUser, policy: AppPolicy = POLICY): Promise<TestUser> {
  await t.USER_DO.getByName(u.id).upsertProfile({ id: u.id, email: u.email });
  await evaluateAccess(app, policy, u);
  return u;
}

async function setAppStatus(u: TestUser, status: "approved" | "waitlisted" | "denied") {
  await t.MEMBERSHIP_DO.getByName(membershipDoKey(app.id, u.email)).setStatus(status);
}

function orgMembership(orgId: string, u: TestUser) {
  return t.MEMBERSHIP_DO.getByName(orgMembershipDoKey(app.id, orgId, u.email)).getOrgMembership();
}

/** An org the app created through the management API. */
async function appOrg(input: { domains: string[]; autoJoinDomains: boolean; name?: string }) {
  const id = `org_t${Math.random().toString(36).slice(2, 12)}`;
  const org = await t.ORG_DO.getByName(id).init({
    id,
    appId: app.id,
    name: input.name ?? "Configured",
    slug: "configured",
    metadata: {},
    createdAt: Date.now(),
    domains: input.domains,
    autoJoinDomains: input.autoJoinDomains,
  });
  return org!;
}

function jobs() {
  return t.APP_DO.sql(app.id, "SELECT * FROM org_backfills ORDER BY org_id");
}

/** Fires the AppDO's alarm until no job is due (failing jobs wait for their backoff). */
async function runBackfills(): Promise<void> {
  for (let i = 0; i < 100; i++) {
    const due = t.APP_DO.sql(app.id, "SELECT 1 FROM org_backfills WHERE run_after <= ?", Date.now());
    if (due.length === 0 || (await t.APP_DO.alarmAt(app.id)) === null) return;
    await t.APP_DO.fireAlarm(app.id);
  }
  throw new Error("backfill did not settle");
}

describe("auto-join backfill", () => {
  it("takes in a configured org's earlier approved members, and nobody else", async () => {
    const alice = await signedIn(user("alice"));
    const bob = await signedIn(user("bob"));
    const carol = await signedIn(user("carol"), { ...POLICY, waitlist: true });
    const dan = await signedIn(user("dan"));
    await setAppStatus(dan, "denied");
    const erin = await signedIn(user("erin", "eng.langchain.dev"));
    const gina = await signedIn(user("gina", "gmail.com"));
    // Approved by an admin before they had an account.
    const frank = user("frank");
    await t.MEMBERSHIP_DO.getByName(membershipDoKey(app.id, frank.email)).inviteOrApprove({
      appId: app.id,
      email: frank.email,
      userId: null,
    });

    const org = await appOrg({ domains: ["langchain.dev"], autoJoinDomains: false });
    // An admin deactivated bob earlier: the backfill keeps that.
    await t.MEMBERSHIP_DO.getByName(orgMembershipDoKey(app.id, org.id, bob.email)).upsertOrgMembership({
      appId: app.id,
      orgId: org.id,
      email: bob.email,
      userId: bob.id,
      status: "inactive",
      roles: ["viewer"],
    });
    expect(jobs()).toHaveLength(0);

    // PATCH auto_join_domains: true.
    await t.ORG_DO.getByName(org.id).updateConfig({ autoJoinDomains: true });
    expect(jobs()).toMatchObject([{ org_id: org.id, after_email: null }]);
    expect(await t.APP_DO.alarmAt(app.id)).not.toBeNull();
    await runBackfills();

    expect(await orgMembership(org.id, alice)).toMatchObject({
      status: "active",
      roles: ["viewer"],
      userId: alice.id,
    });
    expect(await orgMembership(org.id, bob)).toMatchObject({ status: "inactive" });
    for (const u of [carol, dan, erin, gina, frank]) {
      expect(await orgMembership(org.id, u)).toBeNull();
    }
    expect((await listUserOrgsInApp(app, POLICY, alice.id, true)).map((s) => s.org.id)).toEqual([
      org.id,
    ]);
    expect(jobs()).toHaveLength(0);
    expect(await t.APP_DO.alarmAt(app.id)).toBeNull();
  });

  it("is requested by creating an org with domains, adding a domain or turning auto-join on, never by a rename", async () => {
    const created = await appOrg({ domains: ["langchain.dev"], autoJoinDomains: true });
    expect(jobs().map((j) => j.org_id)).toEqual([created.id]);
    await runBackfills();

    const orgStub = t.ORG_DO.getByName(created.id);
    await orgStub.updateConfig({ name: "langchain", metadata: { a: 1 } });
    expect(jobs()).toHaveLength(0);
    await orgStub.updateConfig({ domains: ["langchain.dev"] });
    expect(jobs()).toHaveLength(0);

    await orgStub.updateConfig({ domains: ["langchain.com", "langchain.dev"] });
    expect(jobs()).toHaveLength(1);
    await runBackfills();

    await orgStub.updateConfig({ autoJoinDomains: false });
    expect(jobs()).toHaveLength(0);
    await orgStub.updateConfig({ autoJoinDomains: true });
    expect(jobs()).toHaveLength(1);

    // An org without auto-join is never backfilled.
    await appOrg({ domains: ["acme.com"], autoJoinDomains: false });
    expect(jobs()).toHaveLength(1);
  });

  it("is idempotent, and never overwrites a membership an admin changed", async () => {
    const alice = await signedIn(user("alice"));
    const org = await appOrg({ domains: ["langchain.dev"], autoJoinDomains: true });
    await runBackfills();
    const membership = t.MEMBERSHIP_DO.getByName(orgMembershipDoKey(app.id, org.id, alice.email));
    await membership.updateOrgMembership({ roles: ["admin"] });

    await t.APP_DO.getByName(app.id).requestOrgBackfill(org.id);
    await runBackfills();
    expect(await membership.getOrgMembership()).toMatchObject({ status: "active", roles: ["admin"] });
    expect(await t.ORG_DO.getByName(org.id).listMembers()).toHaveLength(1);
  });

  it("joins the domain's earlier members to its auto domain org once the founder grant is made", async () => {
    const bob = await signedIn(user("bob"));
    const carol = await signedIn(user("carol"));
    const alice = await signedIn(user("alice"));

    const { domainOrgId } = await provisionUserOrgs(app, POLICY, alice);
    expect(jobs().map((j) => j.org_id)).toEqual([domainOrgId]);
    await runBackfills();

    expect(await orgMembership(domainOrgId!, alice)).toMatchObject({ roles: ["admin"] });
    expect(await orgMembership(domainOrgId!, bob)).toMatchObject({ status: "active", roles: ["viewer"] });
    expect(await orgMembership(domainOrgId!, carol)).toMatchObject({ status: "active", roles: ["viewer"] });
  });

  it("does not run for an incomplete claim, so the founder stays admin", async () => {
    const alice = await signedIn(user("alice"));
    const bob = await signedIn(user("bob"));
    // A first sign-in interrupted after creating the org, before the founder grant.
    const orgId = "org_interrupted";
    t.APP_DO.sql(
      app.id,
      "INSERT INTO domain_orgs (domain, org_id, creator_user_id, creator_email, created_at, completed_at) VALUES (?, ?, ?, ?, ?, NULL)",
      "langchain.dev",
      orgId,
      alice.id,
      alice.email,
      Date.now(),
    );
    await t.ORG_DO.getByName(orgId).init({
      id: orgId,
      appId: app.id,
      name: "Team",
      slug: "team",
      domains: [],
      autoJoinDomains: true,
      autoDomain: "langchain.dev",
      metadata: {},
      createdAt: Date.now(),
    });
    expect(jobs()).toHaveLength(1); // its first registration asked
    await runBackfills();
    expect(jobs()).toHaveLength(0);
    expect(await orgMembership(orgId, alice)).toBeNull();
    expect(await orgMembership(orgId, bob)).toBeNull();

    // Bob's sign-in completes the claim (alice is its founder) and requests the backfill.
    await provisionUserOrgs(app, POLICY, bob);
    await runBackfills();
    expect(await orgMembership(orgId, alice)).toMatchObject({ roles: ["admin"] });
    expect(await orgMembership(orgId, bob)).toMatchObject({ roles: ["viewer"] });
  });

  it("backfills configured domains whatever the policy's orgs flag, as sign-in through an org-bound client joins them", async () => {
    manifest.policy = { ...POLICY, orgs: false, autoDomainOrgs: false };
    const alice = await signedIn(user("alice"), manifest.policy);
    const org = await appOrg({ domains: ["langchain.dev"], autoJoinDomains: true });
    await runBackfills();
    expect(await orgMembership(org.id, alice)).toMatchObject({ status: "active", roles: ["viewer"] });
  });

  it("checks auto domain eligibility at every page", async () => {
    await signedIn(user("bob"));
    const alice = await signedIn(user("alice"));
    const { domainOrgId } = await provisionUserOrgs(app, POLICY, alice);
    manifest.policy = { ...POLICY, autoDomainOrgs: false };
    await runBackfills();
    expect(await orgMembership(domainOrgId!, user("bob"))).toBeNull();
    expect(jobs()).toHaveLength(0);
  });

  it("pages through large domains and resumes from its cursor", async () => {
    const members = [];
    const count = ORG_BACKFILL_PAGE_SIZE + 5;
    for (let i = 0; i < count; i++) members.push(await signedIn(user(`m${String(i).padStart(3, "0")}`)));
    const org = await appOrg({ domains: ["langchain.dev"], autoJoinDomains: true });

    await t.APP_DO.fireAlarm(app.id);
    const lastOfPage = members[ORG_BACKFILL_PAGE_SIZE - 1].email;
    expect(jobs()).toMatchObject([{ after_email: lastOfPage, failures: 0 }]);
    expect(await t.ORG_DO.getByName(org.id).listMembers()).toHaveLength(ORG_BACKFILL_PAGE_SIZE);
    expect(await orgMembership(org.id, members[ORG_BACKFILL_PAGE_SIZE])).toBeNull();

    await runBackfills();
    expect(await t.ORG_DO.getByName(org.id).listMembers()).toHaveLength(count);
    expect(await t.ORG_DO.getByName(org.id).memberCount()).toBe(count);
    expect(jobs()).toHaveLength(0);
  });

  it("restarts when requested while a page runs: the newer request wins", async () => {
    await signedIn(user("alice"));
    const org = await appOrg({ domains: ["langchain.dev"], autoJoinDomains: true });
    let release!: () => void;
    manifest.gate = new Promise((resolve) => {
      release = resolve;
    });
    const page = t.APP_DO.fireAlarm(app.id);
    await new Promise((r) => setTimeout(r, 0));
    await t.APP_DO.getByName(app.id).requestOrgBackfill(org.id);
    manifest.gate = null;
    release();
    await page;
    // The finished page did not delete the restarted job.
    expect(jobs()).toMatchObject([{ org_id: org.id, generation: 2, after_email: null }]);
  });

  it("keeps a failing job with backoff, never dropping it, and finishes once loading works", async () => {
    const alice = await signedIn(user("alice"));
    const org = await appOrg({ domains: ["langchain.dev"], autoJoinDomains: true });
    manifest.fail = true;
    const errors = vi.spyOn(console, "error").mockImplementation(() => {});
    for (let i = 1; i <= 30; i++) {
      t.APP_DO.sql(app.id, "UPDATE org_backfills SET run_after = 0");
      await t.APP_DO.fireAlarm(app.id);
      const [job] = jobs();
      expect(job).toMatchObject({ failures: i });
      expect(Number(job.run_after)).toBeGreaterThan(Date.now());
      expect(Number(job.run_after)).toBeLessThanOrEqual(Date.now() + 3_600_000);
    }
    errors.mockRestore();
    expect(await t.APP_DO.alarmAt(app.id)).not.toBeNull();

    manifest.fail = false;
    t.APP_DO.sql(app.id, "UPDATE org_backfills SET run_after = 0");
    await runBackfills();
    expect(await orgMembership(org.id, alice)).toMatchObject({ status: "active" });
  });

  it("stops when the org is deleted or stops auto-joining", async () => {
    const alice = await signedIn(user("alice"));
    const deleted = await appOrg({ domains: ["langchain.dev"], autoJoinDomains: true });
    await t.ORG_DO.getByName(deleted.id).destroy();
    expect(jobs()).toHaveLength(0);

    const turnedOff = await appOrg({ domains: ["langchain.dev"], autoJoinDomains: true });
    // The org changed, but the app's index has not heard yet.
    t.ORG_DO.sql(turnedOff.id, "UPDATE org_config SET auto_join_domains = 0");
    await runBackfills();
    expect(await orgMembership(turnedOff.id, alice)).toBeNull();
    expect(await orgMembership(deleted.id, alice)).toBeNull();
    expect(jobs()).toHaveLength(0);
  });

  it("drops the jobs of a disabled private app and takes no new ones", async () => {
    await signedIn(user("alice"));
    const org = await appOrg({ domains: ["langchain.dev"], autoJoinDomains: true });
    const appStub = t.APP_DO.getByName(app.id);
    await appStub.disablePrivateApp();
    expect(jobs()).toHaveLength(0);
    expect(await t.APP_DO.alarmAt(app.id)).toBeNull();
    await appStub.requestOrgBackfill(org.id);
    expect(jobs()).toHaveLength(0);
  });

  it("fills the member index's domain for every sign-in", async () => {
    await signedIn(user("Alice.X", "LangChain.dev"));
    expect(t.APP_DO.sql(app.id, "SELECT email, email_domain FROM member_refs")).toEqual([
      { email: "alice.x@langchain.dev", email_domain: "langchain.dev" },
    ]);
  });
});

describe("auto-join check", () => {
  async function check(orgId: string): Promise<{ total: OrgAutoJoinCheck; pages: number }> {
    let after: string | null = null;
    let pages = 0;
    const total: OrgAutoJoinCheck = {
      candidates: 0,
      active: 0,
      kept: 0,
      missing: 0,
      excluded: { not_approved: 0, no_account: 0, email_changed: 0 },
    };
    do {
      const page = await checkOrgAutoJoinPage(app, POLICY, orgId, after);
      pages++;
      total.candidates += page.counts.candidates;
      total.active += page.counts.active;
      total.kept += page.counts.kept;
      total.missing += page.counts.missing;
      total.excluded.not_approved += page.counts.excluded.not_approved;
      total.excluded.no_account += page.counts.excluded.no_account;
      total.excluded.email_changed += page.counts.excluded.email_changed;
      after = page.next;
    } while (after !== null);
    return { total, pages };
  }

  it("counts what the backfill would do, page by page, and finds nothing missing after it", async () => {
    for (let i = 0; i < 60; i++) await signedIn(user(`m${String(i).padStart(3, "0")}`));
    const waitlisted = await signedIn(user("w"), { ...POLICY, waitlist: true });
    const org = await appOrg({ domains: ["langchain.dev"], autoJoinDomains: false });
    await t.MEMBERSHIP_DO.getByName(orgMembershipDoKey(app.id, org.id, "m000@langchain.dev")).upsertOrgMembership({
      appId: app.id,
      orgId: org.id,
      email: "m000@langchain.dev",
      userId: "usr_m000",
      status: "inactive",
      roles: ["viewer"],
    });
    t.ORG_DO.sql(org.id, "UPDATE org_config SET auto_join_domains = 1");

    const before = await check(org.id);
    expect(before.pages).toBe(2);
    expect(before.total).toEqual({
      candidates: 61,
      active: 0,
      kept: 1,
      missing: 59,
      excluded: { not_approved: 1, no_account: 0, email_changed: 0 },
    });
    expect(await orgMembership(org.id, waitlisted)).toBeNull(); // read only

    await t.APP_DO.getByName(app.id).requestOrgBackfill(org.id);
    await runBackfills();
    expect((await check(org.id)).total).toMatchObject({ active: 59, kept: 1, missing: 0 });
  });
});

describe("refresh selects the sole org", () => {
  const clientAuth = { clientId: null, clientSecret: null, clientAssertion: null, authMethod: "none" as const };
  const request = new Request("https://bouncer.semistrict.com/oauth/token", { method: "POST" });

  /** An org-less refresh family of a native client, as a sign-in before the org existed left it. */
  async function refreshToken(u: TestUser, orgId: string | null = null): Promise<string> {
    const raw = await mintUserToken("refresh", u.id);
    const hash = await sha256Base64Url(raw);
    const now = Date.now();
    await t.USER_DO.getByName(u.id).createRefreshToken({
      tokenHash: hash,
      clientId: app.clientId,
      appId: app.id,
      orgId,
      resource: null,
      publicClient: true,
      nameConsent: false,
      authTime: Math.floor(now / 1000),
      familyId: hash,
      scope: "openid offline_access",
      expiresAt: now + 3_600_000,
      createdAt: now,
      device: null,
      impersonationId: null,
    });
    return raw;
  }

  async function refresh(u: TestUser, raw: string, organizationId?: string) {
    const res = await exchangeRefreshToken({ request, refreshToken: raw, organizationId, clientAuth });
    const claims = JSON.parse(Buffer.from(res.id_token!.split(".")[1], "base64url").toString()) as {
      org_id?: string;
      role: string;
    };
    const rotated = await t.USER_DO.getByName(u.id).getRefreshToken(
      await sha256Base64Url(res.refresh_token!),
    );
    return { claims, rotated, raw: res.refresh_token! };
  }

  it("moves an org-less session into the user's only org and stores it", async () => {
    const alice = await signedIn(user("alice"));
    const raw = await refreshToken(alice);
    const org = await appOrg({ domains: ["langchain.dev"], autoJoinDomains: true });
    await runBackfills();

    const first = await refresh(alice, raw);
    expect(first.claims).toMatchObject({ org_id: org.id, role: "viewer" });
    expect(first.rotated?.orgId).toBe(org.id);

    // Later refreshes keep it, even once the user has a second org.
    const second = await appOrg({ domains: ["langchain.dev"], autoJoinDomains: true });
    await runBackfills();
    expect(await orgMembership(second.id, alice)).toMatchObject({ status: "active" });
    expect((await refresh(alice, first.raw)).claims.org_id).toBe(org.id);
  });

  it("stays org-less with no org, and with several (that needs a choice)", async () => {
    const alice = await signedIn(user("alice"));
    const none = await refresh(alice, await refreshToken(alice));
    expect(none.claims.org_id).toBeUndefined();
    expect(none.rotated?.orgId).toBeNull();

    await appOrg({ domains: ["langchain.dev"], autoJoinDomains: true });
    await appOrg({ domains: ["langchain.dev"], autoJoinDomains: true });
    await runBackfills();
    const several = await refresh(alice, none.raw);
    expect(several.claims.org_id).toBeUndefined();
    expect(several.rotated?.orgId).toBeNull();
  });

  it("grants nothing at refresh: an org the user has not joined is not joined", async () => {
    const alice = await signedIn(user("alice"));
    const raw = await refreshToken(alice);
    const org = await appOrg({ domains: ["langchain.dev"], autoJoinDomains: true }); // backfill not run
    const res = await refresh(alice, raw);
    expect(res.claims.org_id).toBeUndefined();
    expect(await orgMembership(org.id, alice)).toBeNull();
  });

  it("leaves an explicit organization_id and a stored org alone", async () => {
    const alice = await signedIn(user("alice"));
    const configured = await appOrg({ domains: ["langchain.dev"], autoJoinDomains: true });
    const other = await appOrg({ domains: [], autoJoinDomains: false });
    await runBackfills();
    await t.MEMBERSHIP_DO.getByName(orgMembershipDoKey(app.id, other.id, alice.email)).upsertOrgMembership({
      appId: app.id,
      orgId: other.id,
      email: alice.email,
      userId: alice.id,
      status: "active",
      roles: ["admin"],
    });
    expect((await refresh(alice, await refreshToken(alice), other.id)).claims.org_id).toBe(other.id);
    expect((await refresh(alice, await refreshToken(alice, configured.id))).claims.org_id).toBe(
      configured.id,
    );
  });

  it("does not select an org for a waitlisted user of an app that returns them waitlisted", async () => {
    manifest.policy = { ...POLICY, waitlist: true, waitlistMode: "app" };
    const alice = await signedIn(user("alice"), manifest.policy);
    // An org membership from an invitation, before the app put them on its waitlist.
    const org = await appOrg({ domains: [], autoJoinDomains: false });
    await t.MEMBERSHIP_DO.getByName(orgMembershipDoKey(app.id, org.id, alice.email)).upsertOrgMembership({
      appId: app.id,
      orgId: org.id,
      email: alice.email,
      userId: alice.id,
      status: "active",
      roles: ["viewer"],
    });
    const res = await exchangeRefreshToken({ request, refreshToken: await refreshToken(alice), clientAuth });
    const claims = JSON.parse(Buffer.from(res.id_token!.split(".")[1], "base64url").toString());
    expect(claims).toMatchObject({ waitlisted: true });
    expect(claims.org_id).toBeUndefined();
  });

  it("still refuses a replayed token and revokes its family", async () => {
    const alice = await signedIn(user("alice"));
    const raw = await refreshToken(alice);
    const org = await appOrg({ domains: ["langchain.dev"], autoJoinDomains: true });
    await runBackfills();
    const first = await refresh(alice, raw);
    expect(first.claims.org_id).toBe(org.id);

    // Past the rotation overlap.
    vi.useFakeTimers({ now: Date.now() + 60_000, toFake: ["Date"] });
    try {
      await expect(
        exchangeRefreshToken({ request, refreshToken: raw, clientAuth }),
      ).rejects.toMatchObject({ errorCode: "invalid_grant" });
      expect(await t.USER_DO.getByName(alice.id).getRefreshToken(await sha256Base64Url(first.raw))).toBeNull();
    } finally {
      vi.useRealTimers();
    }
  });
});
