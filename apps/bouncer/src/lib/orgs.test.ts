import { beforeEach, describe, expect, it, vi } from "vitest";
import {
  type AppRecord,
  type MembershipStatus,
  type SigningKeyRecord,
  membershipDoKey,
  usernameClaimDoKey,
} from "@/do";
import { type TestEnv, installTestEnv } from "@/do/testing/harness";
import { DEFAULT_APP_POLICY, type AppPolicy } from "./app-policy";
import { computePairwiseSub } from "./crypto";
import { getMembershipStub, getOrgMembershipStub, getOrgStub } from "./db";
import { discloseMemberProfile, serializeOrgMembers } from "./orgs";

const APP_ID = "app_1";
const ORG_ID = "org_1";
const app = { id: APP_ID, clientId: "https://app.example.com" } as AppRecord;
const signingKey = { pairwiseSecret: "pairwise-secret" } as SigningKeyRecord;

type PolicyFlags = Partial<
  Pick<AppPolicy, "requestUsername" | "requestName" | "waitlist" | "waitlistMode" | "admins">
>;

function policy(flags: PolicyFlags): AppPolicy {
  return { ...DEFAULT_APP_POLICY, orgs: true, ...flags };
}

describe("discloseMemberProfile", () => {
  // Whether a member is an app admin reads the superadmin from the Worker env.
  beforeEach(() => {
    installTestEnv();
  });

  const stored =(status: MembershipStatus | null, username: string | null, sharedName: string | null) => ({
    email: "ada@example.test",
    status,
    username,
    sharedName,
  });
  const both = stored("approved", "ada_01", "Ada Lovelace");
  const blank = { username: null, name: null };
  type Profile = { username: string | null; name: string | null };

  it.each<[PolicyFlags, ReturnType<typeof stored> | null, Profile]>([
    // [policy flags, stored, expected]
    [{}, both, blank],
    [{ requestUsername: true }, both, { username: "ada_01", name: null }],
    [{ requestName: true }, both, { username: null, name: "Ada Lovelace" }],
    [{ requestUsername: true, requestName: true }, both, { username: "ada_01", name: "Ada Lovelace" }],
    [{ requestUsername: true, requestName: true }, stored("approved", null, null), blank],
    [{ requestUsername: true, requestName: true }, stored("approved", "ada_01", null), { username: "ada_01", name: null }],
    [{ requestUsername: true, requestName: true }, stored("approved", null, "Ada Lovelace"), { username: null, name: "Ada Lovelace" }],
    [{ requestUsername: true, requestName: true }, null, blank],
  ])("%o with %o discloses %o", (flags, disclosure, expected) => {
    expect(discloseMemberProfile(policy(flags), disclosure)).toEqual(expected);
  });

  it.each<[MembershipStatus | null, PolicyFlags, boolean]>([
    // [membership status, policy flags, disclosed?]
    ["approved", {}, true],
    ["denied", {}, false],
    [null, {}, false],
    ["waitlisted", {}, true], // no waitlist: the next mint approves them
    ["waitlisted", { waitlist: true }, false],
    ["waitlisted", { waitlist: true, waitlistMode: "app" }, true],
    ["denied", { admins: ["ada@example.test"] }, true], // admins are always let in
  ])("a %s member under %o is disclosed: %s", (status, flags, disclosed) => {
    expect(
      discloseMemberProfile(
        policy({ requestUsername: true, requestName: true, ...flags }),
        stored(status, "ada_01", "Ada Lovelace"),
      ),
    ).toEqual(disclosed ? { username: "ada_01", name: "Ada Lovelace" } : blank);
  });
});

describe("serializeOrgMembers", () => {
  let t: TestEnv;

  beforeEach(() => {
    t = installTestEnv();
  });

  async function addOrgMember(email: string, userId: string | null) {
    await getOrgMembershipStub(APP_ID, ORG_ID, email).upsertOrgMembership({
      appId: APP_ID,
      orgId: ORG_ID,
      email,
      userId,
      status: "active",
      roles: ["member"],
    });
  }

  /** Signs `userId` into the app as `email`, recording their app membership. */
  async function signIn(email: string, userId: string, username?: string) {
    await getMembershipStub(APP_ID, email).evaluateAccess({
      appId: APP_ID,
      email,
      userId,
      accessMode: "open",
      isAppAdmin: false,
    });
    if (username) {
      expect(
        await getMembershipStub(APP_ID, email).setUsername({ appId: APP_ID, email, userId, username }),
      ).toMatchObject({ ok: true });
    }
  }

  /** A token minted for `userId` against `membershipId` (default: their current one). */
  async function mint(email: string, userId: string, sharedName: string | null, membershipId?: string) {
    const sub = await computePairwiseSub(signingKey.pairwiseSecret, app.clientId, userId);
    const id = membershipId ?? (await getMembershipStub(APP_ID, email).get())!.id;
    await t.APP_DO.getByName(APP_ID).recordSubjects([
      {
        sub,
        userId,
        ...(sharedName ? { sharedName: { email, membershipId: id, name: sharedName } } : {}),
      },
    ]);
  }

  async function list(flags: PolicyFlags) {
    const members = await getOrgStub(ORG_ID).listMembers();
    const out = await serializeOrgMembers({ app, policy: policy(flags), signingKey }, members, {});
    return Object.fromEntries(
      members.map((m, i) => [m.email, { username: out[i].username, name: out[i].name }]),
    );
  }

  const all = { requestUsername: true, requestName: true };
  const blank = { username: null, name: null };

  beforeEach(async () => {
    // Ada: username and a shared name. Bob: username only. Cara: neither. Dan: invited, not signed up.
    await signIn("ada@example.test", "u_ada", "ada_01");
    await mint("ada@example.test", "u_ada", "Ada Lovelace");
    await signIn("bob@example.test", "u_bob", "bob_02");
    await mint("bob@example.test", "u_bob", null);
    await signIn("cara@example.test", "u_cara");
    await addOrgMember("ada@example.test", "u_ada");
    await addOrgMember("bob@example.test", "u_bob");
    await addOrgMember("cara@example.test", "u_cara");
    await addOrgMember("dan@example.test", null);
  });

  it("discloses usernames and shared names only as the policy requests them", async () => {
    expect(await list({})).toEqual({
      "ada@example.test": blank,
      "bob@example.test": blank,
      "cara@example.test": blank,
      "dan@example.test": blank,
    });
    expect(await list({ requestUsername: true })).toEqual({
      "ada@example.test": { username: "ada_01", name: null },
      "bob@example.test": { username: "bob_02", name: null },
      "cara@example.test": blank,
      "dan@example.test": blank,
    });
    expect(await list({ requestName: true })).toEqual({
      "ada@example.test": { username: null, name: "Ada Lovelace" },
      "bob@example.test": blank,
      "cara@example.test": blank,
      "dan@example.test": blank,
    });
    expect(await list(all)).toEqual({
      "ada@example.test": { username: "ada_01", name: "Ada Lovelace" },
      "bob@example.test": { username: "bob_02", name: null },
      "cara@example.test": blank,
      "dan@example.test": blank,
    });
  });

  it("never discloses anything but the pairwise sub, username and name", async () => {
    const members = await getOrgStub(ORG_ID).listMembers();
    const out = await serializeOrgMembers({ app, policy: policy(all), signingKey }, members, {});
    expect(JSON.stringify(out)).not.toContain("@example.test");
    expect(JSON.stringify(out)).not.toContain("u_ada");
  });

  it("keeps the last shared name when a later token carries none, and takes a renamed one", async () => {
    await mint("ada@example.test", "u_ada", null);
    expect((await list(all))["ada@example.test"].name).toBe("Ada Lovelace");
    await mint("ada@example.test", "u_ada", "Augusta Lovelace");
    expect((await list(all))["ada@example.test"].name).toBe("Augusta Lovelace");
  });

  it("discloses nothing of a member the app denied, and again once approved", async () => {
    await getMembershipStub(APP_ID, "ada@example.test").setStatus("denied");
    expect((await list(all))["ada@example.test"]).toEqual(blank);
    await getMembershipStub(APP_ID, "ada@example.test").setStatus("approved");
    expect((await list(all))["ada@example.test"]).toEqual({ username: "ada_01", name: "Ada Lovelace" });
  });

  it("keeps a denial that lands while a username is being claimed", async () => {
    await signIn("dan@example.test", "u_dan");
    await getOrgMembershipStub(APP_ID, ORG_ID, "dan@example.test").linkOrgUserId("u_dan");
    const dan = getMembershipStub(APP_ID, "dan@example.test");
    const claim = t.MEMBERSHIP_DO.getByName(usernameClaimDoKey(APP_ID, "dan_04"));
    const claimUsername = claim.claimUsername.bind(claim);
    vi.spyOn(claim, "claimUsername").mockImplementationOnce(async (input) => {
      await dan.setStatus("denied");
      return claimUsername(input);
    });
    await dan.setUsername({ appId: APP_ID, email: "dan@example.test", userId: "u_dan", username: "dan_04" });
    expect((await list(all))["dan@example.test"]).toEqual(blank);
  });

  it("ignores a mirror older than the one it holds", async () => {
    const ada = (await getMembershipStub(APP_ID, "ada@example.test").get())!;
    await getMembershipStub(APP_ID, "ada@example.test").setStatus("denied");
    // The approved mirror, sent before the denial, arrives after it
    await t.APP_DO.getByName(APP_ID).registerMemberRef({
      email: ada.email,
      membershipKey: membershipDoKey(APP_ID, "ada@example.test"),
      userId: ada.userId,
      membership: { ...ada, updatedAt: ada.updatedAt - 1 },
    });
    expect((await list(all))["ada@example.test"]).toEqual(blank);
  });

  it("re-mirrors a ref that a membership on pre-mirror code rewrote during a deploy", async () => {
    await getMembershipStub(APP_ID, "ada@example.test").setStatus("denied");
    // The pre-mirror payload: no membership. The ref is read from the membership next time.
    await t.APP_DO.getByName(APP_ID).registerMemberRef({
      email: "ada@example.test",
      membershipKey: membershipDoKey(APP_ID, "ada@example.test"),
      userId: "u_ada",
    });
    expect((await list(all))["ada@example.test"]).toEqual(blank);
    await getMembershipStub(APP_ID, "ada@example.test").setStatus("approved");
    expect((await list(all))["ada@example.test"]).toEqual({ username: "ada_01", name: "Ada Lovelace" });
  });

  it("drops the shared name when pre-mirror code hands the email to another account", async () => {
    // A membership on pre-mirror code links the email to a new account (no membership in the payload)
    t.MEMBERSHIP_DO.sql(membershipDoKey(APP_ID, "ada@example.test"), "UPDATE membership SET user_id = 'u_ada2'");
    await t.APP_DO.getByName(APP_ID).registerMemberRef({
      email: "ada@example.test",
      membershipKey: membershipDoKey(APP_ID, "ada@example.test"),
      userId: "u_ada2",
    });
    await getOrgMembershipStub(APP_ID, ORG_ID, "ada@example.test").linkOrgUserId("u_ada2");
    expect((await list(all))["ada@example.test"]).toEqual({ username: "ada_01", name: null });
  });

  it("forgets the username and name of a member removed from the app", async () => {
    await getMembershipStub(APP_ID, "ada@example.test").remove();
    expect((await list(all))["ada@example.test"]).toEqual(blank);
  });

  it("does not give a re-created membership the name an earlier membership's mint shares", async () => {
    const before = (await getMembershipStub(APP_ID, "ada@example.test").get())!.id;
    await getMembershipStub(APP_ID, "ada@example.test").remove();
    await signIn("ada@example.test", "u_ada");
    expect((await list(all))["ada@example.test"]).toEqual(blank);
    // A mint that checked access against the removed membership lands late
    await mint("ada@example.test", "u_ada", "Ada Lovelace", before);
    expect((await list(all))["ada@example.test"]).toEqual(blank);
  });

  it("does not disclose a previous account's name when another account signs in under the email", async () => {
    // Ada's account is gone; a new account signs in with the same email and joins the org.
    await signIn("ada@example.test", "u_ada2");
    expect((await list(all))["ada@example.test"]).toEqual(blank); // the org still names u_ada
    await getOrgMembershipStub(APP_ID, ORG_ID, "ada@example.test").linkOrgUserId("u_ada2");
    // The username belongs to the email's membership (as in u_ada2's ID token); the name does not.
    expect((await list(all))["ada@example.test"]).toEqual({ username: "ada_01", name: null });
  });

  it("mirrors memberships recorded before the mirror once, saving progress when a read fails", async () => {
    // Legacy refs mirrored nothing but the user, which could be stale.
    t.APP_DO.sql(
      APP_ID,
      "UPDATE member_refs SET user_id = 'u_stale', membership_id = NULL, membership_updated_at = NULL, status = NULL, username = NULL, synced = 0",
    );
    const bobMembership = getMembershipStub(APP_ID, "bob@example.test");
    const get = vi.spyOn(bobMembership, "get").mockRejectedValueOnce(new Error("overloaded"));
    await expect(list({ requestUsername: true })).rejects.toThrow("overloaded");
    expect(
      t.APP_DO.sql(APP_ID, "SELECT email, synced FROM member_refs ORDER BY email"),
    ).toEqual([
      { email: "ada@example.test", synced: 1 },
      { email: "bob@example.test", synced: 0 },
      { email: "cara@example.test", synced: 1 },
    ]);

    expect(await list({ requestUsername: true })).toMatchObject({
      "ada@example.test": { username: "ada_01" },
      "bob@example.test": { username: "bob_02" },
      "cara@example.test": { username: null },
    });
    expect(get).toHaveBeenCalledTimes(2);
    await list({ requestUsername: true });
    expect(get).toHaveBeenCalledTimes(2);
  });
});
