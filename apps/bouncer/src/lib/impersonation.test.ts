import { beforeEach, describe, expect, it, vi } from "vitest";
import type { AppRecord, UserProfileRecord } from "@/do";
import { TEST_SUPERADMIN_EMAIL as SUPERADMIN, installTestEnv } from "@/do/testing/harness";
import { ISSUER, type Key, assertedClientAuth, key, register } from "@/do/testing/private-apps";
import { introspectAccessToken } from "./access-tokens";
import type { AppPolicy } from "./app-policy";
import { evaluateAccess } from "./apps";
import { upsertUserByEmail } from "./auth";
import { avatarClaim, avatarClaims } from "./avatar";
import { createSession } from "./sessions";
import { base64UrlDecode, computePairwiseSub, sha256Base64Url } from "./crypto";
import { getAppStub, getMembershipStub, getOrgMembershipStub, getOrgStub, getUserStub } from "./db";
import { IMPERSONATION_TOKEN_TTL_SEC, IMPERSONATION_TTL_MS, type SessionAuthMethod } from "./impersonation-core";
import { beginImpersonation, endAuditId, recordNameDecision } from "./impersonation";
import { getSigningKey } from "./issuer-keys";
import {
  OAuthError,
  exchangeAuthorizationCode,
  exchangeRefreshToken,
  issueAuthorizationCode,
  resolveOidcClient,
  resolveUserInfoFromAccessToken,
  revokeToken,
} from "./oidc";

interface AuditEntry {
  id?: string;
  action: string;
  actor: { type: string };
  metadata?: Record<string, unknown>;
}

const audit = vi.hoisted(() => ({ entries: [] as AuditEntry[], failNext: false }));
// Only impersonation's own audit writes are captured; the rest of the module is the real one.
vi.mock("./audit", async (importOriginal) => ({
  ...(await importOriginal<typeof import("./audit")>()),
  recordAuditLog: async (input: AuditEntry) => {
    if (audit.failNext) {
      audit.failNext = false;
      return null;
    }
    // Idempotent by id, as the audit log is.
    if (!input.id || !audit.entries.some((e) => e.id === input.id)) audit.entries.push(input);
    return { id: input.id ?? "aud_x" };
  },
}));

const LOCAL = "http://localhost:8787";
const REDIRECT = `${LOCAL}/auth/callback`;
const VERIFIER = "v".repeat(43);
const request = new Request(`${ISSUER}/oauth/token`, { method: "POST" });
const BASE_POLICY = { impersonation_supported: true, admins: ["admin@example.com"], orgs: true, request_name: true };

beforeEach(() => {
  installTestEnv();
  audit.entries.length = 0;
  audit.failNext = false;
});

interface World {
  k: Key;
  clientId: string;
  app: AppRecord;
  policy: AppPolicy;
  admin: UserProfileRecord;
  adminSession: string;
  target: UserProfileRecord;
}

async function profile(email: string): Promise<UserProfileRecord> {
  const user = await upsertUserByEmail(email);
  return (await getUserStub(user.id).getProfile())!;
}

async function session(user: UserProfileRecord, authMethod: SessionAuthMethod = "email_code"): Promise<string> {
  const auth = await upsertUserByEmail(user.email);
  return (await createSession({ user: auth, rememberMe: false, authMethod })).session.id;
}

async function subOf(app: AppRecord, user: UserProfileRecord): Promise<string> {
  return computePairwiseSub((await getSigningKey()).pairwiseSecret, app.clientId, user.id);
}

/** Makes `user` someone who signed in to the app themselves, as a code exchange records it. */
async function signIn(w: Pick<World, "app" | "policy">, user: UserProfileRecord, shareName = false) {
  await recordNameDecision(
    w.app,
    user,
    shareName && user.firstName && user.lastName ? { givenName: user.firstName, familyName: user.lastName } : null,
  );
  await getAppStub(w.app.id).recordSubjects([{ sub: await subOf(w.app, user), userId: user.id, signedIn: true }]);
  await evaluateAccess(w.app, w.policy, user);
}

async function world(policyOverrides: Record<string, unknown> = {}): Promise<World> {
  const k = key();
  const { client_id: clientId } = await register(LOCAL, k, { ...BASE_POLICY, ...policyOverrides });
  const { app, policy } = await resolveOidcClient(clientId, REDIRECT);
  const admin = await profile("admin@example.com");
  const created = await profile("target@example.com");
  const target = (await getUserStub(created.id).updateProfileDetails({ firstName: "Tess", lastName: "Target" }))!;
  await signIn({ app, policy }, target, true);
  return { k, clientId, app, policy, admin, adminSession: await session(admin), target };
}

let orgSeq = 0;
async function createOrg(w: World, name: string, member?: UserProfileRecord, roles = ["member"]): Promise<string> {
  const orgId = `org_test${String(++orgSeq).padStart(8, "0")}`;
  await getOrgStub(orgId).init({
    id: orgId,
    appId: w.app.id,
    name,
    slug: name.toLowerCase(),
    domains: [],
    autoJoinDomains: false,
    autoDomain: null,
    metadata: {},
    createdAt: 1,
  });
  if (member) await setOrgMembership(w, orgId, member, "active", roles);
  return orgId;
}

async function setOrgMembership(
  w: World,
  orgId: string,
  member: UserProfileRecord,
  status: "active" | "inactive",
  roles = ["member"],
) {
  await getOrgMembershipStub(w.app.id, orgId, member.email).upsertOrgMembership({
    appId: w.app.id,
    orgId,
    email: member.email,
    userId: member.id,
    status,
    roles,
  });
}

/** An impersonation code, issued as Bouncer's page issues it. */
async function impersonationCode(w: World, subject: UserProfileRecord, impersonationId: string, orgId: string | null) {
  return issueAuthorizationCode({
    client: await resolveOidcClient(w.clientId, REDIRECT),
    user: { id: subject.id },
    orgId,
    redirectUri: REDIRECT,
    scope: "openid offline_access",
    nonce: "n1",
    codeChallenge: await sha256Base64Url(VERIFIER),
    authTimeSec: Math.floor(Date.now() / 1000),
    shareName: false,
    impersonationId,
  });
}

function start(w: World, options: { kind?: "user" | "org"; orgId?: string | null; subject?: UserProfileRecord } = {}) {
  const kind = options.kind ?? "user";
  return beginImpersonation({
    app: w.app,
    policy: w.policy,
    kind,
    actor: w.admin,
    actorSessionId: w.adminSession,
    subject: kind === "org" ? w.admin : (options.subject ?? w.target),
    orgId: options.orgId ?? null,
    request,
  });
}

/** Starts an impersonation as the admin and redeems its code as the SDK does. */
async function impersonate(w: World, options: Parameters<typeof start>[1] = {}) {
  const live = await start(w, options);
  const code = await impersonationCode(w, live.subject, live.record.id, live.record.orgId);
  const tokens = await exchangeAuthorizationCode({
    request,
    code,
    redirectUri: REDIRECT,
    codeVerifier: VERIFIER,
    clientAuth: assertedClientAuth(w.clientId, w.k),
  });
  return { live, tokens };
}

function payload(jwt: string): Record<string, unknown> {
  return JSON.parse(new TextDecoder().decode(base64UrlDecode(jwt.split(".")[1])));
}

const refresh = (w: World, refreshToken: string, extra: { organizationId?: string; resource?: string } = {}) =>
  exchangeRefreshToken({ request, refreshToken, clientAuth: assertedClientAuth(w.clientId, w.k), ...extra });

const introspect = (w: World, token: string) =>
  introspectAccessToken({ request, token, resource: w.clientId, caller: { clientId: w.clientId, appId: w.app.id } });

const ends = () => audit.entries.filter((e) => e.action === "impersonation.ended");

describe("impersonated tokens", () => {
  it("carry the target's claims, act, app_role member, and a ten-minute expiry", async () => {
    const w = await world();
    const { tokens, live } = await impersonate(w);
    const id = payload(tokens.id_token!);
    expect(id).toMatchObject({
      sub: await subOf(w.app, w.target),
      act: { sub: await subOf(w.app, w.admin), app_role: "admin" },
      app_role: "member",
      role: "member",
      name: "Tess Target",
      nonce: "n1",
    });
    expect(id.org_id).toBeUndefined();
    expect((id.exp as number) - (id.iat as number)).toBe(IMPERSONATION_TOKEN_TTL_SEC);
    expect(tokens.expires_in).toBe(IMPERSONATION_TOKEN_TTL_SEC);
    expect(live.record.expiresAt - live.record.startedAt).toBe(IMPERSONATION_TTL_MS);
    expect(audit.entries.map((e) => e.action)).toEqual(["impersonation.started"]);
    expect(audit.entries[0].metadata).toMatchObject({ kind: "user", actor_role: "app_admin" });
    expect(await introspect(w, tokens.access_token)).toMatchObject({ active: true, act: { app_role: "admin" } });
  });

  it("carry the target's exact org claims in one of their orgs", async () => {
    const w = await world();
    const orgId = await createOrg(w, "Acme", w.target, ["admin"]);
    const { tokens } = await impersonate(w, { orgId });
    expect(payload(tokens.id_token!)).toMatchObject({
      org_id: orgId,
      org_name: "Acme",
      role: "admin",
      roles: ["admin"],
      app_role: "member",
    });
  });

  it("let an admin enter an org they are not a member of, as its admin, with act on their own sub", async () => {
    const w = await world();
    const orgId = await createOrg(w, "Beta");
    const { tokens } = await impersonate(w, { kind: "org", orgId });
    const adminSub = await subOf(w.app, w.admin);
    expect(payload(tokens.id_token!)).toMatchObject({
      sub: adminSub,
      act: { sub: adminSub, app_role: "admin" },
      org_id: orgId,
      role: "admin",
      roles: ["admin"],
      app_role: "member",
    });
  });

  it("carry names only with the target's latest own decision", async () => {
    const w = await world();
    const sub = await subOf(w.app, w.target);
    const decide = (sharedName: { givenName: string; familyName: string } | null, decidedAt: number) =>
      getAppStub(w.app.id).recordNameDecision({ sub, userId: w.target.id, sharedName, decidedAt });
    await decide(null, Date.now() + 1000);
    // An older decision never overrides a newer one.
    await decide({ givenName: "Tess", familyName: "Target" }, Date.now());
    const { tokens } = await impersonate(w);
    expect(payload(tokens.id_token!).name).toBeUndefined();
  });

  it("carry the name the target approved for this app, whatever their profile or grants say later", async () => {
    const w = await world();
    // Another app's consent renamed the profile, then a grant of this app approved earlier is
    // exchanged: neither changes what this app was shared.
    await getUserStub(w.target.id).updateProfileDetails({ firstName: "Other", lastName: "Name" });
    const code = await issueAuthorizationCode({
      client: await resolveOidcClient(w.clientId, REDIRECT),
      user: { id: w.target.id },
      redirectUri: REDIRECT,
      scope: "openid",
      nonce: null,
      codeChallenge: await sha256Base64Url(VERIFIER),
      authTimeSec: Math.floor(Date.now() / 1000),
      shareName: true,
    });
    await exchangeAuthorizationCode({
      request,
      code,
      redirectUri: REDIRECT,
      codeVerifier: VERIFIER,
      clientAuth: assertedClientAuth(w.clientId, w.k),
    });
    const { tokens } = await impersonate(w);
    expect(payload(tokens.id_token!)).toMatchObject({ given_name: "Tess", family_name: "Target", name: "Tess Target" });
  });

  it("refresh only within the impersonation, never switching org or gaining a resource", async () => {
    const w = await world();
    const orgId = await createOrg(w, "Acme", w.target);
    const { tokens, live } = await impersonate(w, { orgId });
    const refreshed = await refresh(w, tokens.refresh_token!);
    expect(payload(refreshed.id_token!).act).toBeDefined();
    const record = await getUserStub(w.target.id).getRefreshToken(await sha256Base64Url(refreshed.refresh_token!));
    expect(record).toMatchObject({ expiresAt: live.record.expiresAt, impersonationId: live.record.id });

    await expect(refresh(w, refreshed.refresh_token!, { organizationId: "org_otherxxxxx" })).rejects.toMatchObject({
      errorCode: "invalid_request",
    });
    await expect(refresh(w, refreshed.refresh_token!, { resource: `${LOCAL}/mcp` })).rejects.toMatchObject({
      errorCode: "invalid_target",
    });
  });

  it("are redeemed only with the app's client assertion, and never for a resource", async () => {
    const w = await world();
    const live = await start(w);
    await expect(
      exchangeAuthorizationCode({
        request,
        code: await impersonationCode(w, w.target, live.record.id, null),
        redirectUri: REDIRECT,
        codeVerifier: VERIFIER,
        resource: w.clientId,
        clientAuth: assertedClientAuth(w.clientId, w.k),
      }),
    ).rejects.toMatchObject({ errorCode: "invalid_target" });
    await expect(
      exchangeAuthorizationCode({
        request,
        code: await impersonationCode(w, w.target, live.record.id, null),
        redirectUri: REDIRECT,
        codeVerifier: VERIFIER,
        clientAuth: { clientId: w.clientId, clientSecret: null, clientAssertion: null, authMethod: "none" },
      }),
    ).rejects.toBeInstanceOf(OAuthError);
  });
});

describe("who may impersonate whom", () => {
  it("refuses when the policy does not opt in", async () => {
    const w = await world({ impersonation_supported: false });
    await expect(start(w)).rejects.toMatchObject({ reason: "impersonation_disabled" });
  });

  it("refuses non-admins, admins as targets, and targets who never signed in themselves", async () => {
    const w = await world();
    const member = await profile("member@example.com");
    await signIn(w, member);
    await expect(start({ ...w, admin: member, adminSession: await session(member) })).rejects.toMatchObject({
      reason: "actor_not_admin",
    });

    const superadmin = await profile(SUPERADMIN);
    await signIn(w, superadmin);
    await expect(start(w, { subject: superadmin })).rejects.toMatchObject({ reason: "target_is_admin" });

    const stranger = await profile("stranger@example.com");
    await expect(start(w, { subject: stranger })).rejects.toMatchObject({ reason: "target_not_signed_in" });
  });

  it("lets the superadmin impersonate in any app that opted in", async () => {
    const w = await world({ admins: [] });
    const superadmin = await profile(SUPERADMIN);
    const { tokens } = await impersonate({ ...w, admin: superadmin, adminSession: await session(superadmin) });
    expect(payload(tokens.id_token!).act).toMatchObject({ app_role: "admin" });
    expect(audit.entries[0].metadata).toMatchObject({ actor_role: "superadmin" });
  });

  it("never offers the personal workspace to a target a sign-in would put in an organization", async () => {
    // A work-domain user with no org yet: signing in now would create their auto domain org.
    const w = await world({ auto_domain_orgs: true });
    await expect(start(w)).rejects.toMatchObject({ reason: "workspace_not_selectable" });
  });

  it("offers the personal workspace only to a target without orgs, and only their own orgs", async () => {
    const w = await world();
    await createOrg(w, "Acme", w.target);
    await expect(start(w)).rejects.toMatchObject({ reason: "workspace_not_selectable" });
    await expect(start(w, { orgId: await createOrg(w, "Gamma") })).rejects.toMatchObject({ reason: "target_not_in_org" });
  });

  it("reads the target's membership without changing it: a removed user stays removed", async () => {
    const w = await world();
    const { tokens } = await impersonate(w);
    await getMembershipStub(w.app.id, w.target.email).remove();
    await expect(refresh(w, tokens.refresh_token!)).rejects.toMatchObject({ errorCode: "invalid_grant" });
    await expect(start(w)).rejects.toMatchObject({ reason: "target_not_allowed" });
    expect(await getMembershipStub(w.app.id, w.target.email).get()).toBeNull();
  });

  it("refuses to start when the audit log cannot record it", async () => {
    const w = await world();
    audit.failNext = true;
    await expect(start(w)).rejects.toThrow(/audit log/);
    expect(await getAppStub(w.app.id).listLiveImpersonations()).toEqual([]);
  });
});

describe("ending an impersonation", () => {
  it("stops when its refresh token is revoked, records the end once, and its tokens die", async () => {
    const w = await world();
    const { tokens, live } = await impersonate(w);
    await revokeToken(tokens.refresh_token!);
    await expect(refresh(w, tokens.refresh_token!)).rejects.toBeInstanceOf(OAuthError);
    expect(await resolveUserInfoFromAccessToken(tokens.access_token)).toBeNull();
    expect((await introspect(w, tokens.access_token)).active).toBe(false);
    expect(ends()).toHaveLength(1);
    expect(ends()[0]).toMatchObject({ id: endAuditId(live.record.id), actor: { type: "user" }, metadata: { reason: "stopped" } });
  });

  it("ends when the actor's Bouncer session ends", async () => {
    const w = await world();
    const { tokens } = await impersonate(w);
    await getUserStub(w.admin.id).revokeSession(w.adminSession);
    await expect(refresh(w, tokens.refresh_token!)).rejects.toMatchObject({ errorCode: "invalid_grant" });
    expect(ends().at(-1)).toMatchObject({ actor: { type: "system" }, metadata: { reason: "actor_signed_out" } });
  });

  it("ends when the app drops the admin, and its tokens stop introspecting when the app turns it off", async () => {
    const w = await world();
    const { tokens } = await impersonate(w);
    await register(LOCAL, w.k, { ...BASE_POLICY, admins: [] });
    await expect(refresh(w, tokens.refresh_token!)).rejects.toMatchObject({ errorCode: "invalid_grant" });
    expect(ends().at(-1)).toMatchObject({ metadata: { reason: "actor_not_admin" } });

    const w2 = await world();
    const second = await impersonate(w2);
    await register(LOCAL, w2.k, { ...BASE_POLICY, impersonation_supported: false });
    expect((await introspect(w2, second.tokens.access_token)).active).toBe(false);
    expect(ends().at(-1)).toMatchObject({ metadata: { reason: "impersonation_disabled" } });
  });

  it("ends when the target leaves the org it is in", async () => {
    const w = await world();
    const orgId = await createOrg(w, "Acme", w.target);
    const { tokens } = await impersonate(w, { orgId });
    await setOrgMembership(w, orgId, w.target, "inactive");
    await expect(refresh(w, tokens.refresh_token!)).rejects.toMatchObject({ errorCode: "invalid_grant" });
    expect(ends().at(-1)).toMatchObject({ metadata: { reason: "target_not_in_org" } });
  });

  it("ends when refresh-token reuse revokes its family", async () => {
    const w = await world();
    const { tokens, live } = await impersonate(w);
    await refresh(w, tokens.refresh_token!);
    vi.useFakeTimers({ now: Date.now() + 60_000, toFake: ["Date"] });
    try {
      await expect(refresh(w, tokens.refresh_token!)).rejects.toMatchObject({ errorCode: "invalid_grant" });
    } finally {
      vi.useRealTimers();
    }
    expect((await getAppStub(w.app.id).getImpersonation(live.record.id))?.endedAt).not.toBeNull();
    expect((await introspect(w, tokens.access_token)).active).toBe(false);
  });

  it("is replaced by the actor's next impersonation in the app", async () => {
    const w = await world();
    const first = await impersonate(w);
    const other = await profile("other@example.com");
    await signIn(w, other);
    await impersonate(w, { subject: other });
    await expect(refresh(w, first.tokens.refresh_token!)).rejects.toMatchObject({ errorCode: "invalid_grant" });
    expect(ends().find((e) => e.metadata?.reason === "replaced")).toBeDefined();
    expect(await getAppStub(w.app.id).listLiveImpersonations()).toHaveLength(1);
  });

  it("retries an end event that could not be written, and writes it once", async () => {
    const w = await world();
    const { tokens, live } = await impersonate(w);
    audit.failNext = true;
    await revokeToken(tokens.refresh_token!);
    expect(ends()).toHaveLength(0);
    expect((await getAppStub(w.app.id).getImpersonation(live.record.id))?.endAuditedAt).toBeNull();
    // A refused refresh of its family finishes it, and later touches never write it twice.
    await expect(refresh(w, tokens.refresh_token!)).rejects.toBeInstanceOf(OAuthError);
    expect(audit.entries.filter((e) => e.id === endAuditId(live.record.id))).toHaveLength(1);
    await start(w);
    expect(audit.entries.filter((e) => e.id === endAuditId(live.record.id))).toHaveLength(1);
    expect((await getAppStub(w.app.id).getImpersonation(live.record.id))?.endAuditedAt).not.toBeNull();
  });

  it("serves userinfo with act while live", async () => {
    const w = await world();
    const { tokens } = await impersonate(w);
    expect(await resolveUserInfoFromAccessToken(tokens.access_token)).toMatchObject({
      sub: await subOf(w.app, w.target),
      app_role: "member",
      act: { app_role: "admin" },
    });
  });

  it("carries the target's own avatar, their pick included", async () => {
    const w = await world();
    await getMembershipStub(w.app.id, w.target.email).setAvatarChoice({ userId: w.target.id, style: "critter", variant: 5 });
    const { tokens } = await impersonate(w);
    const expected = await avatarClaim({
      config: w.policy.avatar,
      subject: await subOf(w.app, w.target),
      choice: { style: "critter", variant: 5 },
      pairwiseSecret: (await getSigningKey()).pairwiseSecret,
    });
    const claims = avatarClaims(ISSUER, expected);
    expect(payload(tokens.id_token!)).toMatchObject(claims);
    expect(await resolveUserInfoFromAccessToken(tokens.access_token)).toMatchObject(claims);
    expect(await introspect(w, tokens.access_token)).toMatchObject(claims);
  });
});
