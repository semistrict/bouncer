import { beforeEach, describe, expect, it } from "vitest";
import type { AppRecord, SigningKeyRecord } from "@/do";
import { type TestEnv, installTestEnv } from "@/do/testing/harness";
import { DEFAULT_APP_POLICY, type AppPolicy } from "./app-policy";
import { computePairwiseSub } from "./crypto";
import { getMembershipStub, getOrgMembershipStub, getOrgStub } from "./db";
import { discloseMemberProfile, serializeOrgMembers } from "./orgs";

const APP_ID = "app_1";
const ORG_ID = "org_1";
const app = { id: APP_ID, clientId: "https://app.example.com" } as AppRecord;
const signingKey = { pairwiseSecret: "pairwise-secret" } as SigningKeyRecord;

function policy(flags: Partial<Pick<AppPolicy, "requestUsername" | "requestName">>): AppPolicy {
  return { ...DEFAULT_APP_POLICY, orgs: true, ...flags };
}

describe("discloseMemberProfile", () => {
  const both = { username: "ada_01", sharedName: "Ada Lovelace" };
  const none = { username: null, sharedName: null };

  it.each([
    // [requestUsername, requestName, stored, expected]
    [false, false, both, { username: null, name: null }],
    [true, false, both, { username: "ada_01", name: null }],
    [false, true, both, { username: null, name: "Ada Lovelace" }],
    [true, true, both, { username: "ada_01", name: "Ada Lovelace" }],
    [true, true, none, { username: null, name: null }],
    [true, true, { username: "ada_01", sharedName: null }, { username: "ada_01", name: null }],
    [true, true, { username: null, sharedName: "Ada Lovelace" }, { username: null, name: "Ada Lovelace" }],
    [true, true, null, { username: null, name: null }],
  ])(
    "requestUsername=%s requestName=%s discloses only what is requested and set",
    (requestUsername, requestName, stored, expected) => {
      expect(discloseMemberProfile({ requestUsername, requestName }, stored)).toEqual(expected);
    },
  );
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

  async function signUp(email: string, userId: string, username?: string) {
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

  async function shareName(email: string, userId: string, sharedName: string | null) {
    const sub = await computePairwiseSub(signingKey.pairwiseSecret, app.clientId, userId);
    await t.APP_DO.getByName(APP_ID).recordTokenIssued({ sub, userId, email, sharedName });
  }

  async function list(flags: Parameters<typeof policy>[0]) {
    const members = await getOrgStub(ORG_ID).listMembers();
    const out = await serializeOrgMembers({ app, policy: policy(flags), signingKey }, members, {});
    return Object.fromEntries(
      members.map((m, i) => [m.email, { username: out[i].username, name: out[i].name }]),
    );
  }

  beforeEach(async () => {
    // Ada: username and a shared name. Bob: username only. Cara: neither. Dan: invited, not signed up.
    await signUp("ada@example.test", "u_ada", "ada_01");
    await shareName("ada@example.test", "u_ada", "Ada Lovelace");
    await signUp("bob@example.test", "u_bob", "bob_02");
    await shareName("bob@example.test", "u_bob", null);
    await signUp("cara@example.test", "u_cara");
    await addOrgMember("ada@example.test", "u_ada");
    await addOrgMember("bob@example.test", "u_bob");
    await addOrgMember("cara@example.test", "u_cara");
    await addOrgMember("dan@example.test", null);
  });

  it("discloses usernames and shared names only as the policy requests them", async () => {
    const blank = { username: null, name: null };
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
    expect(await list({ requestUsername: true, requestName: true })).toEqual({
      "ada@example.test": { username: "ada_01", name: "Ada Lovelace" },
      "bob@example.test": { username: "bob_02", name: null },
      "cara@example.test": blank,
      "dan@example.test": blank,
    });
  });

  it("never discloses anything but the pairwise sub, username and name", async () => {
    const members = await getOrgStub(ORG_ID).listMembers();
    const out = await serializeOrgMembers(
      { app, policy: policy({ requestUsername: true, requestName: true }), signingKey },
      members,
      {},
    );
    expect(JSON.stringify(out)).not.toContain("@example.test");
    expect(JSON.stringify(out)).not.toContain("u_ada");
  });

  it("keeps the last shared name when a later token carries none, and takes a renamed one", async () => {
    await shareName("ada@example.test", "u_ada", null);
    expect((await list({ requestName: true }))["ada@example.test"].name).toBe("Ada Lovelace");
    await shareName("ada@example.test", "u_ada", "Augusta Lovelace");
    expect((await list({ requestName: true }))["ada@example.test"].name).toBe("Augusta Lovelace");
  });

  it("does not disclose an app membership of the same email that belongs to another account", async () => {
    t.APP_DO.sql(APP_ID, "UPDATE member_refs SET user_id = 'u_other' WHERE email = ?", "ada@example.test");
    expect((await list({ requestUsername: true, requestName: true }))["ada@example.test"]).toEqual({
      username: null,
      name: null,
    });
  });

  it("forgets the username and name of a member removed from the app", async () => {
    await getMembershipStub(APP_ID, "ada@example.test").remove();
    expect((await list({ requestUsername: true, requestName: true }))["ada@example.test"]).toEqual({
      username: null,
      name: null,
    });
  });

  it("reads usernames recorded before they were mirrored from the membership, once", async () => {
    t.APP_DO.sql(APP_ID, "UPDATE member_refs SET username = NULL, username_synced = 0");
    expect(await list({ requestUsername: true })).toMatchObject({
      "ada@example.test": { username: "ada_01" },
      "bob@example.test": { username: "bob_02" },
      "cara@example.test": { username: null },
    });
    expect(
      t.APP_DO.sql(APP_ID, "SELECT email, username, username_synced FROM member_refs ORDER BY email"),
    ).toEqual([
      { email: "ada@example.test", username: "ada_01", username_synced: 1 },
      { email: "bob@example.test", username: "bob_02", username_synced: 1 },
      { email: "cara@example.test", username: null, username_synced: 1 },
    ]);
  });
});
