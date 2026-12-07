import { createServerFn } from "@tanstack/react-start";
import { getRequest } from "@tanstack/react-start/server";
import { z } from "zod";
import type { AppRecord, UserProfileRecord } from "@/do";
import { AppManifestError, loadAppManifestFresh } from "./app-manifest";
import { queryGlobalAuditLogs } from "./audit";
import type { AppPolicy } from "./app-policy";
import { getAppPolicyOrDefault, isAppAdmin } from "./apps";
import { clientContext } from "./accounts-core";
import { BrowserAccounts, getConsoleAccount } from "./accounts";
import type { AuthSession, AuthUser } from "./sessions";
import { getAppStub, getOrgStub, getUserStub } from "./db";
import {
  IMPERSONATION_REFUSAL_MESSAGES,
  IMPERSONATION_SCOPE,
  impersonationRequestError,
  type ImpersonationKind,
  isEncryptedAppOrigin,
  isFreshEmailProof,
} from "./impersonation-core";
import {
  ImpersonationRefused,
  beginImpersonation,
  endImpersonation,
  personalWorkspaceSelectable,
  settlePendingEnds,
} from "./impersonation";
import {
  OAuthError,
  type ResolvedClient,
  buildRedirectUrl,
  issueAuthorizationCode,
  resolveOidcClient,
  validateAuthorizeRequest,
} from "./oidc";
import { listUserOrgsInApp } from "./orgs";
import { isUnencryptedOrigin, privateClientFingerprint } from "./private-app-core";
import { RateLimitError, enforceAuthorizeRateLimits } from "./rate-limit";

/**
 * Server functions of admin impersonation (docs/impersonation-design.md): Bouncer's `/impersonate`
 * page, where an admin picks whom to act as and confirms, and the console's view of an app's
 * impersonations.
 */

/** How many members the picker lists at once. */
const PICKER_LIMIT = 50;

const impersonateInputSchema = z.object({
  client_id: z.string().default(""),
  redirect_uri: z.string().default(""),
  response_type: z.string().default("code"),
  scope: z.string().default(""),
  state: z.string().optional(),
  nonce: z.string().optional(),
  code_challenge: z.string().optional(),
  code_challenge_method: z.string().optional(),
  /** The user to act as (their pairwise sub for the app), if the app chose one. */
  target_sub: z.string().max(200).optional(),
  /** The organization to act in, if the app chose one. */
  organization_id: z.string().max(80).optional(),
  /** Never allowed: taken only to refuse it (an impersonation's only audience is the app). */
  resource: z.string().optional(),
  /** The signed-in account the page showed as the actor (its user id). */
  account: z.string().max(64).optional(),
});

/** The admin acting: the account the app uses in this browser, or exactly the one the page showed. */
function actingAccount(request: Request, data: ImpersonateInput) {
  return BrowserAccounts.fromRequest(request).forPage(clientContext(data.client_id), data.account);
}

type ImpersonateInput = z.infer<typeof impersonateInputSchema>;

/** A request Bouncer cannot serve: shown on the page as is (to the admin, never the target). */
class ImpersonationRequestError extends Error {
  constructor(
    public readonly code: string,
    message: string,
  ) {
    super(message);
    this.name = "ImpersonationRequestError";
  }
}

/**
 * The app an impersonation request names, validated like an authorization request and narrowed to
 * what impersonation allows: the app itself (never a CIMD, dynamic or static client), redirecting
 * to its own origin (never a native loopback redirect), with PKCE and no resource.
 */
async function resolveImpersonationClient(request: Request, data: ImpersonateInput): Promise<ResolvedClient> {
  const malformed = impersonationRequestError(data);
  if (malformed) throw new ImpersonationRequestError(malformed.code, malformed.message);
  try {
    await enforceAuthorizeRateLimits(request, { clientId: data.client_id, redirectUri: data.redirect_uri });
    const client = await resolveOidcClient(data.client_id, data.redirect_uri, null);
    validateAuthorizeRequest(
      {
        clientId: data.client_id,
        redirectUri: data.redirect_uri,
        responseType: data.response_type || "code",
        scope: IMPERSONATION_SCOPE,
        state: data.state ?? null,
        nonce: data.nonce ?? null,
        codeChallenge: data.code_challenge ?? null,
        codeChallengeMethod: data.code_challenge_method ?? null,
        prompt: null,
        loginHint: null,
        maxAge: null,
      },
      client,
    );
    if ((client.clientKind !== "origin" && client.clientKind !== "private") || client.publicClient) {
      throw new ImpersonationRequestError(
        "unauthorized_client",
        "Only an app itself, on its own origin, can start an impersonation.",
      );
    }
    return client;
  } catch (err) {
    if (err instanceof OAuthError) throw new ImpersonationRequestError(err.errorCode, err.errorDescription);
    if (err instanceof RateLimitError) throw new ImpersonationRequestError("rate_limit_exceeded", err.message);
    throw err;
  }
}

function toProfile(user: AuthUser): UserProfileRecord {
  return {
    id: user.id,
    email: user.email,
    name: user.name,
    firstName: user.firstName,
    lastName: user.lastName,
    dateOfBirth: user.dateOfBirth,
    createdAt: user.createdAt,
    lastLoginAt: user.lastLoginAt,
  };
}

/** The user behind a sub the app chose, if they are a user of it at all. */
async function profileOfSub(app: AppRecord, sub: string): Promise<UserProfileRecord | null> {
  const standing = await getAppStub(app.id).getSubject(sub);
  return standing ? getUserStub(standing.userId).getProfile() : null;
}

/** The users with an active membership in `orgId`, an org of `app` (none when it is not one). */
async function activeOrgMemberIds(app: AppRecord, orgId: string): Promise<Set<string>> {
  const orgStub = getOrgStub(orgId);
  const org = await orgStub.getConfig();
  if (!org || org.appId !== app.id) return new Set();
  const members = await orgStub.listMembers();
  return new Set(members.filter((m) => m.status === "active" && m.userId).map((m) => m.userId!));
}

/** What the picker offers for one user: where they can be acted as. */
async function workspacesOf(app: AppRecord, policy: AppPolicy, user: UserProfileRecord) {
  const [orgs, personal] = await Promise.all([
    listUserOrgsInApp(app, policy, user.id, true),
    // Only when the user could use the app without an org themselves (docs/impersonation-design.md).
    personalWorkspaceSelectable(app, policy, user),
  ]);
  return {
    orgs: orgs.map((o) => ({ id: o.org.id, name: o.org.name, roles: [...o.membership.roles] })),
    personal,
  };
}

export const getImpersonationContextFn = createServerFn({ method: "POST" })
  .validator(impersonateInputSchema.extend({ query: z.string().max(200).optional() }))
  .handler(async ({ data }) => {
    const request = getRequest();
    let client: ResolvedClient;
    try {
      client = await resolveImpersonationClient(request, data);
    } catch (err) {
      if (err instanceof ImpersonationRequestError) {
        return { valid: false as const, error: err.code, errorDescription: err.message };
      }
      throw err;
    }
    const { app, policy } = client;
    const party = {
      name: client.displayName,
      claimedName: client.claimedName,
      origin: client.origin,
      unverified: client.unverified,
      fingerprint: client.clientKind === "private" ? privateClientFingerprint(client.clientId) : null,
      unencrypted: isUnencryptedOrigin(client.origin),
    };
    const refuse = (message: string) => ({
      valid: false as const,
      error: "access_denied",
      errorDescription: message,
    });
    if (!policy.impersonationSupported) return refuse(IMPERSONATION_REFUSAL_MESSAGES.impersonation_disabled);
    if (!isEncryptedAppOrigin(app.origin)) return refuse(IMPERSONATION_REFUSAL_MESSAGES.insecure_origin);

    const current = await actingAccount(request, data);
    const base = { valid: true as const, appId: app.id, party, origin: client.origin };
    if (!current || !isFreshEmailProof(current.session, Date.now())) {
      // Nothing about the app's users is shown before a fresh email proof.
      return { ...base, actor: current ? { email: current.user.email } : null, needsReauth: true as const };
    }
    const actor = current.user;
    if (!isAppAdmin(policy, actor.email)) return refuse(IMPERSONATION_REFUSAL_MESSAGES.actor_not_admin);

    const appStub = getAppStub(app.id);
    const requestedOrgId = data.organization_id ?? null;
    const [members, orgRefs, orgMembers] = await Promise.all([
      appStub.listSignedInMembers(),
      appStub.listOrgRefs(),
      // With an organization asked for, only its active members are offered.
      requestedOrgId ? activeOrgMemberIds(app, requestedOrgId) : Promise.resolve(null),
    ]);
    const query = data.query?.trim().toLowerCase() ?? "";
    const candidates = members
      .filter((m) => m.userId !== actor.id && !isAppAdmin(policy, m.email))
      .filter((m) => orgMembers === null || orgMembers.has(m.userId))
      .filter((m) => !query || m.email.includes(query))
      .slice(0, PICKER_LIMIT)
      .map((m) => ({ sub: m.sub, email: m.email }));

    let target: { sub: string; email: string; workspaces: Awaited<ReturnType<typeof workspacesOf>> } | null = null;
    if (data.target_sub) {
      const profile = await profileOfSub(app, data.target_sub);
      if (!profile) return refuse(IMPERSONATION_REFUSAL_MESSAGES.target_not_signed_in);
      target = { sub: data.target_sub, email: profile.email, workspaces: await workspacesOf(app, policy, profile) };
    }

    return {
      ...base,
      actor: { id: actor.id, email: actor.email, isSuperadmin: actor.isSuperadmin },
      needsReauth: false as const,
      orgsEnabled: policy.orgs,
      requestedOrgId,
      target,
      candidates,
      orgs: orgRefs.map((o) => ({ id: o.orgId, name: o.name })),
    };
  });

/** The workspaces the picker offers for a user chosen on the page (by sub). */
export const getImpersonationTargetFn = createServerFn({ method: "POST" })
  .validator(impersonateInputSchema.extend({ target_sub: z.string().min(1).max(200) }))
  .handler(async ({ data }) => {
    const request = getRequest();
    const client = await resolveImpersonationClient(request, data);
    const current = await actingAccount(request, data);
    if (!current || !isFreshEmailProof(current.session, Date.now())) throw new Error("Sign in again first.");
    if (!client.policy.impersonationSupported || !isAppAdmin(client.policy, current.user.email)) {
      throw new Error(IMPERSONATION_REFUSAL_MESSAGES.actor_not_admin);
    }
    const profile = await profileOfSub(client.app, data.target_sub);
    if (!profile) throw new Error(IMPERSONATION_REFUSAL_MESSAGES.target_not_signed_in);
    return { sub: data.target_sub, email: profile.email, workspaces: await workspacesOf(client.app, client.policy, profile) };
  });

export const approveImpersonationFn = createServerFn({ method: "POST" })
  .validator(
    impersonateInputSchema.extend({
      kind: z.enum(["user", "org"]),
      /** The org to act in (`user`: one of the target's, or none; `org`: the one to enter). */
      org_id: z.string().max(80).nullable(),
    }),
  )
  .handler(async ({ data }) => {
    const request = getRequest();
    const current = await actingAccount(request, data);
    // Checked on this POST itself: the page having rendered proves nothing.
    if (!current || !isFreshEmailProof(current.session, Date.now())) {
      return { status: "reauth" as const };
    }
    const client = await resolveImpersonationClient(request, data);
    let policy: AppPolicy;
    try {
      // From the source, never a cache: an opt-out or admin removal before this click wins.
      policy = (await loadAppManifestFresh(client.app.clientId)).policy;
    } catch (err) {
      if (err instanceof AppManifestError) return { status: "refused" as const, message: err.message };
      throw err;
    }

    const kind: ImpersonationKind = data.kind;
    const actor = toProfile(current.user);
    let subject: UserProfileRecord | null = actor;
    if (kind === "user") {
      subject = data.target_sub ? await profileOfSub(client.app, data.target_sub) : null;
      if (!subject) {
        return { status: "refused" as const, message: IMPERSONATION_REFUSAL_MESSAGES.target_not_signed_in };
      }
    } else if (!data.org_id) {
      return { status: "refused" as const, message: IMPERSONATION_REFUSAL_MESSAGES.org_not_found };
    }

    let live;
    try {
      live = await beginImpersonation({
        app: client.app,
        policy,
        kind,
        actor,
        actorSessionId: current.session.id,
        subject,
        orgId: data.org_id,
        request,
      });
    } catch (err) {
      if (err instanceof ImpersonationRefused) {
        return { status: "refused" as const, message: IMPERSONATION_REFUSAL_MESSAGES[err.reason] };
      }
      throw err;
    }

    const code = await issueAuthorizationCode({
      client,
      user: { id: subject.id },
      orgId: live.record.orgId,
      redirectUri: data.redirect_uri,
      scope: IMPERSONATION_SCOPE,
      nonce: data.nonce ?? null,
      codeChallenge: data.code_challenge!,
      // The actor's own fresh authentication.
      authTimeSec: Math.floor(current.session.createdAt / 1000),
      shareName: false,
      impersonationId: live.record.id,
    });
    return {
      status: "redirect" as const,
      redirectUrl: buildRedirectUrl(data.redirect_uri, { code, state: data.state ?? null }),
    };
  });

// --- Console ---

async function requireImpersonationAdmin(appId: string): Promise<{
  app: AppRecord;
  user: AuthUser;
  session: AuthSession;
}> {
  const current = await getConsoleAccount(getRequest());
  if (!current) throw new Error("Unauthorized");
  const app = await getAppStub(appId).getConfig();
  if (!app) throw new Error("App not found");
  if (!isAppAdmin(await getAppPolicyOrDefault(app), current.user.email)) {
    throw new Error("Forbidden: only an admin of this app or superadmin can see its impersonations");
  }
  return { app, ...current };
}

/** The app's impersonations, newest first, for its admins in the console (emails included). */
export const listAppImpersonationsFn = createServerFn({ method: "GET" })
  .validator(z.object({ appId: z.string().min(1) }))
  .handler(async ({ data }) => {
    const { app } = await requireImpersonationAdmin(data.appId);
    // Finishes ends whose audit event is still owed.
    await settlePendingEnds(app);
    // Live ones from their own query: the history is capped, and a live one may be older than it.
    const [live, recent] = await Promise.all([
      getAppStub(app.id).listLiveImpersonations(),
      getAppStub(app.id).listImpersonations(),
    ]);
    const liveIds = new Set(live.map((r) => r.id));
    const rows = [...live, ...recent.filter((r) => !liveIds.has(r.id))];
    const now = Date.now();
    const orgNames = new Map<string, string>();
    await Promise.all(
      [...new Set(rows.map((r) => r.orgId).filter((id): id is string => Boolean(id)))].map(async (orgId) => {
        const org = await getOrgStub(orgId).getConfig();
        if (org) orgNames.set(orgId, org.name);
      }),
    );
    return rows.map((r) => ({
      id: r.id,
      kind: r.kind,
      actorEmail: r.actorEmail,
      subjectEmail: r.subjectEmail,
      orgId: r.orgId,
      orgName: r.orgId ? (orgNames.get(r.orgId) ?? null) : null,
      startedAt: r.startedAt,
      expiresAt: r.expiresAt,
      endedAt: r.endedAt,
      endReason: r.endReason,
      live: r.endedAt === null && r.expiresAt > now,
    }));
  });

/** Ends one live impersonation of the app, or all of them (`impersonationId` absent). */
export const endAppImpersonationsFn = createServerFn({ method: "POST" })
  .validator(z.object({ appId: z.string().min(1), impersonationId: z.string().min(1).optional() }))
  .handler(async ({ data }) => {
    const { app, user } = await requireImpersonationAdmin(data.appId);
    const live = await getAppStub(app.id).listLiveImpersonations();
    const ending = data.impersonationId ? live.filter((r) => r.id === data.impersonationId) : live;
    await Promise.all(
      ending.map((r) =>
        endImpersonation({
          app,
          impersonationId: r.id,
          reason: "ended_by_admin",
          endedByUserId: user.id,
          request: getRequest(),
        }),
      ),
    );
    return { ended: ending.length };
  });

// --- The impersonated user's own view ---

/** How many of their impersonations a user sees on their home page. */
const NOTICE_LIMIT = 50;

/**
 * Every time an admin acted as the signed-in user, newest first, for their Bouncer home page: the
 * app, when it started and ended, and whether an app admin or Bouncer's administrator did it. Never
 * who (the app's own audit log has that): every actor field stays on the server.
 */
export const listMyImpersonationsFn = createServerFn({ method: "GET" }).handler(async () => {
  const current = await getConsoleAccount(getRequest());
  if (!current) throw new Error("Unauthorized");
  const { items } = await queryGlobalAuditLogs({
    category: "impersonation",
    targetType: "user",
    targetId: current.user.id,
    limit: NOTICE_LIMIT * 2,
  });
  const byId = new Map<
    string,
    { id: string; appName: string; byBouncerAdmin: boolean; startedAt: number | null; endedAt: number | null; expiresAt: number | null }
  >();
  for (const entry of items) {
    const id = typeof entry.metadata.impersonation_id === "string" ? entry.metadata.impersonation_id : null;
    if (!id) continue;
    const notice = byId.get(id) ?? {
      id,
      appName: entry.appName ?? entry.appOrigin ?? "an app",
      byBouncerAdmin: false,
      startedAt: null,
      endedAt: null,
      expiresAt: null,
    };
    if (entry.action === "impersonation.started") {
      notice.startedAt = entry.createdAt;
      notice.byBouncerAdmin = entry.metadata.actor_role === "superadmin";
      notice.expiresAt = typeof entry.metadata.expires_at === "number" ? entry.metadata.expires_at : null;
    } else if (entry.action === "impersonation.ended") {
      // The recorded end, which a retried event can carry hours after it was written.
      notice.endedAt = typeof entry.metadata.ended_at === "number" ? entry.metadata.ended_at : entry.createdAt;
    }
    byId.set(id, notice);
  }
  const now = Date.now();
  return [...byId.values()]
    .filter((n) => n.startedAt !== null)
    .slice(0, NOTICE_LIMIT)
    .map((n) => ({
      ...n,
      // One that ran out its time records no end: it ended at its deadline.
      endedAt: n.endedAt ?? (n.expiresAt !== null && n.expiresAt <= now ? n.expiresAt : null),
      live: n.endedAt === null && n.expiresAt !== null && n.expiresAt > now,
    }));
});
