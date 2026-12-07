import { beforeEach, describe, expect, it, vi } from "vitest";
import type { AppRecord, UserProfileRecord } from "@/do";
import { installTestEnv } from "@/do/testing/harness";
import { ISSUER, assertedClientAuth, key, register } from "@/do/testing/private-apps";
import { introspectAccessToken } from "./access-tokens";
import { evaluateAccess } from "./apps";
import { upsertUserByEmail } from "./auth";
import { solvePowChallenge } from "./bot-guard-core";
import { base64UrlDecode, sha256Base64Url } from "./crypto";
import {
  getAppStub,
  getEnv,
  getMembershipStub,
  getOrgMembershipStub,
  getOrgStub,
  getRegistryStub,
  getUserStub,
} from "./db";
import { beginImpersonation } from "./impersonation";
import {
  OAuthError,
  buildDiscoveryDocument,
  exchangeAuthorizationCode,
  exchangeClientCredentials,
  exchangeRefreshToken,
  issueAuthorizationCode,
  resolveOidcClient,
  resolveUserInfoFromAccessToken,
} from "./oidc";
import {
  ApiError,
  authenticateApiRequest,
  listUserOrgsInApp,
  resolveOrgClaimsForToken,
} from "./orgs";
import { createSession } from "./sessions";
import {
  cleanupExpiredTemporaryAccount,
  executeTemporaryAccountClaim,
  finalizeTemporaryAccountClaim,
  issueTemporaryChallenge,
  provisionTemporaryAccount,
} from "./temporary-accounts";

interface AuditEntry {
  id?: string;
  action: string;
  category: string;
  orgId?: string | null;
  metadata?: Record<string, unknown>;
}

const audit = vi.hoisted(() => ({ entries: [] as AuditEntry[] }));
vi.mock("./audit", async (importOriginal) => ({
  ...(await importOriginal<typeof import("./audit")>()),
  recordAuditLog: async (input: AuditEntry) => {
    if (!input.id || !audit.entries.some((e) => e.id === input.id)) {
      audit.entries.push(input);
    }
    return { id: input.id ?? "aud_temp" };
  },
}));

const LOCAL = "http://localhost:8787";
const REDIRECT = `${LOCAL}/auth/callback`;

function req(path = "/oauth/temporary", ip = "203.0.113.10"): Request {
  return new Request(`${ISSUER}${path}`, {
    method: "POST",
    headers: { "cf-connecting-ip": ip },
  });
}

async function createHuman(email: string, dob?: string): Promise<UserProfileRecord> {
  const user = await upsertUserByEmail(email);
  if (dob) {
    await getUserStub(user.id).updateProfileDetails({ dateOfBirth: dob });
  }
  return (await getUserStub(user.id).getProfile())!;
}

async function registerApp(policyOverrides: Record<string, unknown> = {}) {
  const k = key();
  const { client_id: clientId } = await register(LOCAL, k, {
    native_clients: true,
    temporary_accounts: true,
    orgs: true,
    ...policyOverrides,
  });
  const { app, policy } = await resolveOidcClient(clientId, REDIRECT);
  return { k, clientId, app, policy };
}

async function provisionWithPow(
  clientId: string,
  options: {
    ip?: string;
    scope?: string;
    resource?: string | null;
    workspaceName?: string;
    agentName?: string;
    returnUri?: string;
  } = {},
) {
  const ip = options.ip ?? "203.0.113.10";
  const challenge = await issueTemporaryChallenge(req("/oauth/temporary/challenge", ip), clientId);
  const solution = await solvePowChallenge(challenge.salt, challenge.difficulty);
  return provisionTemporaryAccount({
    request: req("/oauth/temporary", ip),
    clientId,
    challenge: challenge.challenge,
    solution,
    scope: options.scope ?? "openid offline_access",
    resource: options.resource ?? null,
    workspaceName: options.workspaceName,
    agentName: options.agentName,
    returnUri: options.returnUri,
  });
}

function tokenFromClaimUrl(claimUrl: string): string {
  return new URL(claimUrl).searchParams.get("token") ?? "";
}

function decodeJwtPayload(jwt: string): Record<string, unknown> {
  return JSON.parse(new TextDecoder().decode(base64UrlDecode(jwt.split(".")[1])));
}

function publicClientAuth(clientId: string) {
  return {
    clientId,
    clientSecret: null,
    clientAssertion: null,
    authMethod: "none" as const,
  };
}

beforeEach(() => {
  installTestEnv();
  const env = getEnv();
  env.DEV_MODE = "true";
  env.TEMP_ACCOUNT_POW_BITS = "6";
  audit.entries.length = 0;
});

describe("temporary accounts", () => {
  it("advertises temporary endpoints and claims in OIDC discovery", () => {
    const doc = buildDiscoveryDocument(ISSUER);
    expect(doc.temporary_account_challenge_endpoint).toBe(`${ISSUER}/oauth/temporary/challenge`);
    expect(doc.temporary_account_endpoint).toBe(`${ISSUER}/oauth/temporary`);
    expect(doc.claims_supported).toContain("temporary");
    expect(doc.claims_supported).toContain("temporary_expires_at");
  });

  it("refuses provisioning when temporary_accounts is disabled in policy", async () => {
    const { clientId } = await registerApp({ temporary_accounts: false });
    await expect(issueTemporaryChallenge(req("/oauth/temporary/challenge"), clientId)).rejects.toMatchObject({
      errorCode: "unauthorized_client",
      status: 403,
    });
  });

  it("enforces PoW solution, IP binding, client_id binding, and single-use nonce consumption", async () => {
    const appA = await registerApp();
    const appB = await registerApp();
    const challenge = await issueTemporaryChallenge(
      req("/oauth/temporary/challenge", "203.0.113.20"),
      appA.clientId,
    );
    const solution = await solvePowChallenge(challenge.salt, challenge.difficulty);

    // Wrong IP rejected without burning nonce.
    await expect(
      provisionTemporaryAccount({
        request: req("/oauth/temporary", "198.51.100.5"),
        clientId: appA.clientId,
        challenge: challenge.challenge,
        solution,
      }),
    ).rejects.toMatchObject({ errorCode: "invalid_grant" });

    // Wrong client_id rejected without burning nonce.
    await expect(
      provisionTemporaryAccount({
        request: req("/oauth/temporary", "203.0.113.20"),
        clientId: appB.clientId,
        challenge: challenge.challenge,
        solution,
      }),
    ).rejects.toMatchObject({ errorCode: "invalid_grant" });

    // Correct client_id & IP succeeds once.
    const ok = await provisionTemporaryAccount({
      request: req("/oauth/temporary", "203.0.113.20"),
      clientId: appA.clientId,
      challenge: challenge.challenge,
      solution,
    });
    expect(ok.temporary).toBe(true);
    expect(ok.org_id).toMatch(/^org_/);

    // Replay of the exact same challenge is rejected.
    await expect(
      provisionTemporaryAccount({
        request: req("/oauth/temporary", "203.0.113.20"),
        clientId: appA.clientId,
        challenge: challenge.challenge,
        solution,
      }),
    ).rejects.toMatchObject({ errorCode: "invalid_grant" });
  });

  it("provisions org-mode temporary workspace, transitions live on claim, and supports existing users", async () => {
    const { clientId, app, policy } = await registerApp({
      orgs: true,
      device_return_uris: ["myapp://claimed"],
    });
    const temp = await provisionWithPow(clientId, {
      workspaceName: "Agent Draft",
      agentName: "Flamingo CLI",
      returnUri: "myapp://claimed",
    });

    expect(temp.temporary).toBe(true);
    expect(temp.org_id).toMatch(/^org_/);
    expect(temp.access_token).toMatch(/^bat_/);
    expect(temp.id_token).toBeTruthy();
    expect(temp.refresh_token).toMatch(/^brt_/);

    const idPayload = decodeJwtPayload(temp.id_token!);
    expect(idPayload.temporary).toBe(true);
    expect(idPayload.temporary_expires_at).toBe(temp.temporary_expires_at);
    expect(idPayload.app_role).toBe("member");
    expect(idPayload.role).toBe("admin");
    expect(idPayload.org_id).toBe(temp.org_id);
    expect(idPayload.client_auth).toBe("none");

    // Introspection and UserInfo report temporary: true while unclaimed.
    const beforeIntrospect = await introspectAccessToken({
      request: req("/oauth/introspect"),
      token: temp.access_token,
      resource: clientId,
      caller: { clientId, appId: app.id },
    });
    expect(beforeIntrospect).toMatchObject({
      active: true,
      temporary: true,
      temporary_expires_at: temp.temporary_expires_at,
      org_id: temp.org_id,
      org_name: "Agent Draft",
      role: "admin",
      app_role: "member",
    });

    const beforeUserInfo = await resolveUserInfoFromAccessToken(temp.access_token);
    expect(beforeUserInfo).toMatchObject({
      temporary: true,
      temporary_expires_at: temp.temporary_expires_at,
      org_id: temp.org_id,
      role: "admin",
      app_role: "member",
    });

    // Claim by an existing user (who already has another org in this app) without revoking agent tokens.
    const human = await createHuman("owner@example.com");
    const claimRes = await executeTemporaryAccountClaim({
      request: req("/claim"),
      rawToken: tokenFromClaimUrl(temp.claim_url),
      user: human,
      workspaceName: "Production Workspace",
      revokeAgentTokens: false,
    });
    expect(claimRes).toMatchObject({
      status: "claimed",
      mode: "org",
      orgId: temp.org_id,
      workspaceName: "Production Workspace",
      returnUri: "myapp://claimed",
      agentTokensRevoked: false,
    });

    // Human is now an active org admin on the exact same org_id (zero data migration).
    const humanOrgs = await listUserOrgsInApp(app, policy, human.id, true);
    expect(humanOrgs.map((o) => o.org.id)).toContain(temp.org_id);
    expect(humanOrgs[0].org.name).toBe("Production Workspace");
    expect(humanOrgs[0].org.temporaryAccountId).toBeNull();
    expect(humanOrgs[0].membership.roles).toContain("admin");

    // Live introspection & UserInfo immediately drop temporary & temporary_expires_at and show renamed org.
    const afterIntrospect = await introspectAccessToken({
      request: req("/oauth/introspect"),
      token: temp.access_token,
      resource: clientId,
      caller: { clientId, appId: app.id },
    });
    expect(afterIntrospect.active).toBe(true);
    if (afterIntrospect.active) {
      expect(afterIntrospect.temporary).toBeUndefined();
      expect(afterIntrospect.temporary_expires_at).toBeUndefined();
      expect(afterIntrospect.org_id).toBe(temp.org_id);
      expect(afterIntrospect.org_name).toBe("Production Workspace");
      expect(afterIntrospect.app_role).toBe("member");
    }

    const afterUserInfo = await resolveUserInfoFromAccessToken(temp.access_token);
    expect(afterUserInfo?.temporary).toBeUndefined();
    expect(afterUserInfo?.temporary_expires_at).toBeUndefined();
    expect(afterUserInfo?.org_name).toBe("Production Workspace");

    // Agent refresh rotates into non-temporary tokens, and refuses switching to another org.
    await expect(
      exchangeRefreshToken({
        request: req("/oauth/token"),
        refreshToken: temp.refresh_token!,
        organizationId: "org_other123456",
        clientAuth: publicClientAuth(clientId),
      }),
    ).rejects.toMatchObject({ errorCode: "access_denied", status: 403 });

    const refreshed = await exchangeRefreshToken({
      request: req("/oauth/token"),
      refreshToken: temp.refresh_token!,
      clientAuth: publicClientAuth(clientId),
    });
    const refreshedId = decodeJwtPayload(refreshed.id_token!);
    expect(refreshedId.temporary).toBeUndefined();
    expect(refreshedId.temporary_expires_at).toBeUndefined();
    expect(refreshedId.org_id).toBe(temp.org_id);
    expect(refreshedId.org_name).toBe("Production Workspace");

    // Second claim attempt fails cleanly.
    const secondClaim = await executeTemporaryAccountClaim({
      request: req("/claim"),
      rawToken: tokenFromClaimUrl(temp.claim_url),
      user: await createHuman("second@example.com"),
    });
    expect(secondClaim.status).toBe("already_claimed");
  });

  it("revokes agent access immediately when revokeAgentTokens is true on org claim", async () => {
    const { clientId, app } = await registerApp({ orgs: true });
    const temp = await provisionWithPow(clientId);
    const human = await createHuman("revoker@example.com");

    const claim = await executeTemporaryAccountClaim({
      request: req("/claim"),
      rawToken: tokenFromClaimUrl(temp.claim_url),
      user: human,
      revokeAgentTokens: true,
    });
    expect(claim).toMatchObject({ status: "claimed", agentTokensRevoked: true });

    const intro = await introspectAccessToken({
      request: req("/oauth/introspect"),
      token: temp.access_token,
      resource: clientId,
      caller: { clientId, appId: app.id },
    });
    expect(intro).toEqual({ active: false });
    expect(await resolveUserInfoFromAccessToken(temp.access_token)).toBeNull();
    await expect(
      exchangeRefreshToken({
        request: req("/oauth/token"),
        refreshToken: temp.refresh_token!,
        clientAuth: publicClientAuth(clientId),
      }),
    ).rejects.toBeInstanceOf(OAuthError);
  });

  it("personal mode (orgs: false) issues opaque-only tokens, adopts sub on claim, and blocks existing users", async () => {
    const { clientId, app, policy, k } = await registerApp({
      orgs: false,
      access_token_format: "jwt", // Must still issue opaque-only while unclaimed in personal mode!
    });

    const temp = await provisionWithPow(clientId);
    expect(temp.org_id).toBeUndefined();
    expect(temp.id_token).toBeUndefined();
    expect(temp.access_token).toMatch(/^bat_/);

    const beforeIntro = await introspectAccessToken({
      request: req("/oauth/introspect"),
      token: temp.access_token,
      resource: clientId,
      caller: { clientId, appId: app.id },
    });
    expect(beforeIntro.active).toBe(true);
    const tempSub = beforeIntro.active ? beforeIntro.sub : "";
    expect(tempSub).toMatch(/^usr_/);

    // A user who already signed in to the app cannot claim a personal temporary account.
    const existingHuman = await createHuman("existing@example.com");
    await getAppStub(app.id).ensureUserSubjectSeed(existingHuman.id);
    const blocked = await executeTemporaryAccountClaim({
      request: req("/claim"),
      rawToken: tokenFromClaimUrl(temp.claim_url),
      user: existingHuman,
    });
    expect(blocked).toMatchObject({ status: "already_has_account" });

    // A fresh user with no prior identity adopts the exact temporary sub.
    const freshHuman = await createHuman("fresh@example.com");
    const claimed = await executeTemporaryAccountClaim({
      request: req("/claim"),
      rawToken: tokenFromClaimUrl(temp.claim_url),
      user: freshHuman,
    });
    expect(claimed).toMatchObject({
      status: "claimed",
      mode: "personal",
      agentTokensRevoked: true,
    });

    // Agent tokens are immediately dead after personal claim.
    expect(
      await introspectAccessToken({
        request: req("/oauth/introspect"),
        token: temp.access_token,
        resource: clientId,
        caller: { clientId, appId: app.id },
      }),
    ).toEqual({ active: false });
    await expect(
      exchangeRefreshToken({
        request: req("/oauth/token"),
        refreshToken: temp.refresh_token!,
        clientAuth: publicClientAuth(clientId),
      }),
    ).rejects.toBeInstanceOf(OAuthError);

    // When freshHuman subsequently signs in via OAuth, they receive the EXACT same pairwise `sub`!
    const verifier = "v".repeat(43);
    const code = await issueAuthorizationCode({
      client: await resolveOidcClient(clientId, REDIRECT),
      user: { id: freshHuman.id },
      redirectUri: REDIRECT,
      scope: "openid",
      nonce: null,
      codeChallenge: await sha256Base64Url(verifier),
      authTimeSec: Math.floor(Date.now() / 1000),
      shareName: false,
    });
    const tokens = await exchangeAuthorizationCode({
      request: req("/oauth/token"),
      code,
      redirectUri: REDIRECT,
      codeVerifier: verifier,
      clientAuth: assertedClientAuth(clientId, k),
    });
    const claimedLoginPayload = decodeJwtPayload(tokens.id_token!);
    expect(claimedLoginPayload.sub).toBe(tempSub);
    expect(claimedLoginPayload.temporary).toBeUndefined();
    expect(policy.orgs).toBe(false);
  });

  it("enforces waitlist (both bouncer and app modes) and min_age on claim", async () => {
    const { clientId, app, policy } = await registerApp({
      orgs: true,
      waitlist: true,
      waitlist_mode: "app",
      min_age: 18,
      admins: ["admin@example.com"],
    });
    const temp = await provisionWithPow(clientId);

    // Underage user is blocked even before waitlist approval.
    const teen = await createHuman("teen@example.com", "2020-01-01");
    const ageBlocked = await executeTemporaryAccountClaim({
      request: req("/claim"),
      rawToken: tokenFromClaimUrl(temp.claim_url),
      user: teen,
    });
    expect(ageBlocked).toMatchObject({ status: "age_restricted", minAge: 18 });

    // Adult waitlisted user is blocked even under waitlist_mode: "app".
    const queued = await createHuman("queued@example.com", "1990-01-01");
    const waitlistBlocked = await executeTemporaryAccountClaim({
      request: req("/claim"),
      rawToken: tokenFromClaimUrl(temp.claim_url),
      user: queued,
    });
    expect(waitlistBlocked).toMatchObject({ status: "waitlisted" });

    // Once approved, the same user can claim.
    await evaluateAccess(app, policy, queued);
    await getMembershipStub(app.id, queued.email).setStatus("approved");
    const ok = await executeTemporaryAccountClaim({
      request: req("/claim"),
      rawToken: tokenFromClaimUrl(temp.claim_url),
      user: queued,
    });
    expect(ok).toMatchObject({ status: "claimed", orgId: temp.org_id });
  });

  it("blocks temporary principals from impersonation and cleans up expired accounts", async () => {
    const { clientId, app, policy } = await registerApp({
      orgs: true,
      impersonation_supported: true,
      admins: ["admin@example.com"],
    });
    const temp = await provisionWithPow(clientId);
    const index = await getRegistryStub().getTemporaryClaimIndex(
      await sha256Base64Url(tokenFromClaimUrl(temp.claim_url)),
    );
    const ta = await getAppStub(app.id).getTemporaryAccount(index!.tempAccountId);
    expect(ta).not.toBeNull();

    const admin = await createHuman("admin@example.com");
    const adminAuth = await upsertUserByEmail(admin.email);
    const adminSess = await createSession({ user: adminAuth, rememberMe: false, authMethod: "email_code" });
    const tempProfile = (await getUserStub(ta!.tempUserId).getProfile())!;

    await expect(
      beginImpersonation({
        app,
        policy,
        kind: "user",
        actor: admin,
        actorSessionId: adminSess.session.id,
        subject: tempProfile,
        orgId: temp.org_id!,
        request: req("/impersonate"),
      }),
    ).rejects.toThrow("target_not_allowed");

    // Mark expired & run cleanup: org and temp user are destroyed, introspection goes inactive.
    await getAppStub(app.id).markTemporaryAccountExpired(ta!.id);
    await cleanupExpiredTemporaryAccount(app, ta!);

    expect(await getOrgStub(temp.org_id!).getConfig()).toBeNull();
    expect(await getUserStub(ta!.tempUserId).getProfile()).toBeNull();
    expect(await resolveOrgClaimsForToken(app, policy, ta!.tempEmail, temp.org_id!)).toBeNull();
    expect(
      await introspectAccessToken({
        request: req("/oauth/introspect"),
        token: temp.access_token,
        resource: clientId,
        caller: { clientId, appId: app.id },
      }),
    ).toEqual({ active: false });
    expect(audit.entries.some((e) => e.action === "temporary_account.expired")).toBe(true);
  });

  it("handles deleted temp org gracefully without false success on claim", async () => {
    const { clientId } = await registerApp({ orgs: true });
    const temp = await provisionWithPow(clientId);
    await getOrgStub(temp.org_id!).destroy();

    const human = await createHuman("late@example.com");
    const res = await executeTemporaryAccountClaim({
      request: req("/claim"),
      rawToken: tokenFromClaimUrl(temp.claim_url),
      user: human,
    });
    expect(res.status).toBe("expired");
  });

  it("enforces live membership check even when claim finalization is pending", async () => {
    const { clientId, app } = await registerApp({ orgs: true });
    const temp = await provisionWithPow(clientId);
    const index = await getRegistryStub().getTemporaryClaimIndex(
      await sha256Base64Url(tokenFromClaimUrl(temp.claim_url)),
    );
    const ta = (await getAppStub(app.id).getTemporaryAccount(index!.tempAccountId))!;
    const human = await createHuman("pendingfin@example.com");

    // Commit claim in AppDO WITHOUT running finalization yet.
    const committed = await getAppStub(app.id).commitOrgTemporaryAccountClaim({
      id: ta.id,
      claimTokenHash: ta.claimTokenHash,
      userId: human.id,
      email: human.email,
      workspaceName: "Renamed",
      revokeAgentTokens: false,
    });
    expect(committed.ok).toBe(true);

    // Remove the temporary agent's org membership BEFORE finalization finishes.
    await getOrgMembershipStub(app.id, ta.orgId!, ta.tempEmail).removeOrgMembership();

    // Introspection MUST immediately reject (never serve stale org-admin claims).
    expect(
      await introspectAccessToken({
        request: req("/oauth/introspect"),
        token: temp.access_token,
        resource: clientId,
        caller: { clientId, appId: app.id },
      }),
    ).toEqual({ active: false });
    expect(await resolveUserInfoFromAccessToken(temp.access_token)).toBeNull();

    // And finalization still completes cleanly for the human owner.
    if (committed.ok) {
      const fin = await finalizeTemporaryAccountClaim(app, committed.account);
      expect(fin).toEqual({ ok: true, deleted: false });
    }
  });

  it("rejects Bouncer-Act-Sub for temporary principals on the management API", async () => {
    const { clientId, k } = await registerApp({ orgs: true });
    const temp = await provisionWithPow(clientId);
    const idPayload = decodeJwtPayload(temp.id_token!);
    const tempSub = String(idPayload.sub);

    const appTokenRes = await exchangeClientCredentials({
      request: req("/oauth/token"),
      clientAuth: assertedClientAuth(clientId, k),
    });
    const apiReq = new Request(`${ISSUER}/api/v1/orgs`, {
      method: "GET",
      headers: {
        Authorization: `Bearer ${appTokenRes.access_token}`,
        "Bouncer-Act-Sub": tempSub,
      },
    });
    await expect(authenticateApiRequest(apiReq)).rejects.toBeInstanceOf(ApiError);
  });

  it("allows an approved user whose only prior legacy entry was waitlisted in bouncer mode to claim a personal temporary account, even when approved before backfill", async () => {
    const { clientId, app, policy } = await registerApp({
      orgs: false,
      waitlist: true,
      waitlist_mode: "bouncer",
    });
    const human = await createHuman("waitlisted-then-approved@example.com");
    // User hit waitlist in bouncer mode (so no subject was ever issued to the app).
    const initialAccess = await evaluateAccess(app, policy, human);
    expect(initialAccess.status).toBe("waitlisted");
    // Admin approves them BEFORE backfill runs.
    await getMembershipStub(app.id, human.email).setStatus("approved");
    // Backfill runs afterward; it must NOT reserve a subject they never received.
    const appStub = getAppStub(app.id);
    await appStub.completeSubjectBackfill(
      [{ userId: human.id, sub: "usr_unused_waitlisted" }],
      { reserveWaitlisted: false },
    );

    const temp = await provisionWithPow(clientId);
    const claim = await executeTemporaryAccountClaim({
      request: req("/claim"),
      rawToken: tokenFromClaimUrl(temp.claim_url),
      user: human,
    });
    expect(claim).toMatchObject({ status: "claimed", mode: "personal" });
  });

  it("enforces authoritative AppDO clock on claim commit and preserves temporary rows if AppDO.destroy remote cleanup fails", async () => {
    const { clientId, app } = await registerApp({ orgs: true });
    const temp = await provisionWithPow(clientId);
    const index = await getRegistryStub().getTemporaryClaimIndex(
      await sha256Base64Url(tokenFromClaimUrl(temp.claim_url)),
    );
    const ta = (await getAppStub(app.id).getTemporaryAccount(index!.tempAccountId))!;
    const human = await createHuman("clock-and-destroy@example.com");

    // Advance clock past expiry: commitOrgTemporaryAccountClaim reads Date.now() authoritatively.
    const nowSpy = vi.spyOn(Date, "now").mockReturnValue(ta.expiresAt + 1000);
    try {
      const lateCommit = await getAppStub(app.id).commitOrgTemporaryAccountClaim({
        id: ta.id,
        claimTokenHash: ta.claimTokenHash,
        userId: human.id,
        email: human.email,
        workspaceName: null,
        revokeAgentTokens: false,
      });
      expect(lateCommit).toEqual({ ok: false, reason: "expired" });
    } finally {
      nowSpy.mockRestore();
    }

    // Simulate transient failure in UserDO.destroyTemporaryUser during AppDO.destroy:
    // destroy() MUST throw and retain the temporary account row so retry can finish cleanup.
    const tempUserStub = getUserStub(ta.tempUserId);
    const destroySpy = vi
      .spyOn(tempUserStub, "destroyTemporaryUser")
      .mockRejectedValueOnce(new Error("transient user DO outage"));
    await expect(getAppStub(app.id).destroy()).rejects.toThrow("transient user DO outage");
    expect(await getAppStub(app.id).getTemporaryAccount(ta.id)).not.toBeNull();

    // Retry succeeds cleanly and deletes all temporary state.
    destroySpy.mockRestore();
    await getAppStub(app.id).destroy();
    expect(await getAppStub(app.id).getTemporaryAccount(ta.id)).toBeNull();
    expect(await getUserStub(ta.tempUserId).getProfile()).toBeNull();
  });
});
