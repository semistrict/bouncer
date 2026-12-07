import { beforeEach, describe, expect, it, vi } from "vitest";
import { installTestEnv, type TestEnv } from "@/do/testing/harness";
import { DEFAULT_APP_POLICY } from "./app-policy";
import { getAppForOrigin } from "./apps";
import { createOrgInvitation } from "./orgs";

const mail = vi.hoisted(() => ({ fail: false, sent: [] as string[] }));

vi.mock("./email", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./email")>();
  return {
    ...actual,
    sendOrgInvitationEmail: vi.fn(async (params: { to: string }) => {
      if (mail.fail) throw new Error("mail provider rejected the send");
      mail.sent.push(params.to);
    }),
  };
});

let t: TestEnv;
let counter = 0;

beforeEach(() => {
  t = installTestEnv();
  mail.fail = false;
  mail.sent = [];
});

async function invite(sendEmail: boolean) {
  const app = await getAppForOrigin(`https://invites-${++counter}.example`);
  const policy = { ...DEFAULT_APP_POLICY, orgs: true };
  const orgId = `org_inv${counter}`;
  const org = (await t.ORG_DO.getByName(orgId).init({
    id: orgId,
    appId: app.id,
    name: "Carol Co",
    slug: "carol-co",
    metadata: {},
    createdAt: Date.now(),
    domains: [],
    autoJoinDomains: false,
  }))!;
  const result = await createOrgInvitation({
    app,
    policy,
    org,
    customRoles: {},
    issuer: "https://bouncer.example",
    request: new Request("https://bouncer.example/api"),
    actor: { type: "user", id: "usr_alice", email: "alice@acme.test", label: "alice@acme.test" },
    email: "eve@partner.test",
    sendEmail,
    invitedByUserId: "usr_alice",
  });
  return { result, invitations: await t.ORG_DO.getByName(orgId).listInvitations() };
}

describe("createOrgInvitation", () => {
  it("reports a failed email instead of throwing: the invitation stands, with its link", async () => {
    mail.fail = true;
    const { result, invitations } = await invite(true);
    expect(result.emailSent).toBe(false);
    expect(result.acceptUrl).toMatch(/^https:\/\/bouncer\.example\/invite\?token=/);
    expect(invitations.map((i) => [i.id, i.state])).toEqual([[result.invitation.id, "pending"]]);
  });

  it("says the email went out, or that none was asked for", async () => {
    expect((await invite(true)).result.emailSent).toBe(true);
    expect(mail.sent).toEqual(["eve@partner.test"]);
    expect((await invite(false)).result.emailSent).toBe(false);
    expect(mail.sent).toEqual(["eve@partner.test"]);
  });
});

describe("OrgDO.listConsoleInvitations", () => {
  it("keeps every open invitation, however old, beside the latest others", async () => {
    const orgId = "org_console";
    const org = t.ORG_DO.getByName(orgId);
    await org.init({
      id: orgId,
      appId: "app_x",
      name: "Carol Co",
      slug: "carol-co",
      metadata: {},
      createdAt: 1,
      domains: [],
      autoJoinDomains: false,
    });
    const add = async (id: string, createdAt: number, expiresAt = Date.now() + 86_400_000) => {
      await org.createInvitation({
        id,
        tokenHash: `hash_${id}`,
        email: `${id}@partner.test`,
        roleSlugs: ["member"],
        invitedByUserId: null,
        expiresAt,
      });
      t.ORG_DO.sql(orgId, "UPDATE org_invitations SET created_at = ? WHERE id = ?", createdAt, id);
    };
    await add("old_open", 1_000);
    await add("old_expired", 1_500, Date.now() - 1);
    for (let i = 0; i < 22; i++) {
      await add(`revoked_${i}`, 2_000 + i);
      await org.revokeInvitation(`revoked_${i}`);
    }

    const { invitations, more } = await org.listConsoleInvitations(20);
    expect(more).toBe(true);
    expect(invitations.map((i) => i.id)).toEqual([
      ...Array.from({ length: 20 }, (_, k) => `revoked_${21 - k}`),
      "old_open",
    ]);
    expect(invitations.at(-1)!.state).toBe("pending");

    expect((await org.listConsoleInvitations(30)).more).toBe(false);
  });
});
