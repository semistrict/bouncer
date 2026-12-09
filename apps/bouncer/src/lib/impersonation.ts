import type {
  ActorClaim,
  AppRecord,
  ImpersonationRecord,
  MembershipRecord,
  SharedName,
  UserProfileRecord,
} from "@/do";
import { meetsMinAge } from "./age";
import type { AppPolicy } from "./app-policy";
import { ensureAppPairwiseSub, isAppAdmin } from "./apps";
import { recordAuditLog } from "./audit";
import { type AvatarClaim, avatarChoiceOf, avatarClaim } from "./avatar";
import { randomId } from "./crypto";
import { getAppStub, getMembershipStub, getOrgStub, getUserStub, isSuperadminEmail } from "./db";
import {
  IMPERSONATION_TTL_MS,
  type ImpersonationEndReason,
  type ImpersonationFacts,
  type ImpersonationKind,
  type ImpersonationRefusal,
  impersonationRefusal,
  isEncryptedAppOrigin,
} from "./impersonation-core";
import { getSigningKey } from "./issuer-keys";
import { isExpiredTemporaryOrg, previewUserOrgs, resolveOrgClaimsForToken } from "./orgs";
import { resolvePermissionsForRoles } from "./policy";
import { isTemporaryUserId } from "./temporary-account-core";

/**
 * Admin impersonation (docs/impersonation-design.md): an app admin, or Bouncer's superadmin, acting
 * as one of the app's users (`user`), or entering one of its organizations as themselves (`org`).
 * Its live state is an AppDO row; every grant and token of one is checked against it, and against
 * the rules of lib/impersonation-core.ts, wherever Bouncer answers for it. Starts and ends go to the
 * audit log.
 */

/** The claims an impersonated grant carries besides the protocol ones (`iss`, `sub`, `aud`, …). */
export interface ImpersonatedClaims {
  /** Always `member`: admin rights belong to `act` alone. */
  app_role: "member";
  role: string;
  roles: string[];
  permissions: string[];
  org_id?: string;
  org_name?: string;
  given_name?: string;
  family_name?: string;
  name?: string;
  preferred_username?: string;
  age_verified?: true;
  min_age_verified?: number;
  act: ActorClaim;
  /** The subject's avatar in the app, with their own pick there (lib/avatar.ts). */
  avatar: AvatarClaim;
}

/** A live impersonation, checked: what its grants and tokens may carry right now. */
export interface LiveImpersonation {
  record: ImpersonationRecord;
  /** Whose tokens it mints: the target, or the actor for an org entry. */
  subject: UserProfileRecord;
  /** The subject's pairwise sub for the app. */
  sub: string;
  claims: ImpersonatedClaims;
}

/** An impersonation that may not start, or has ended; `reason` says why (never shown to the target). */
export class ImpersonationRefused extends Error {
  constructor(public readonly reason: ImpersonationRefusal) {
    super(`Impersonation refused: ${reason}`);
    this.name = "ImpersonationRefused";
  }
}

/**
 * Whether `user` could use the app without an organization themselves: the app has no `orgs`, or a
 * sign-in now would land them in none. That is the same read-only preview as `/authorize` makes,
 * so orgs they would join or create (auto-join, auto domain orgs) count too.
 */
export async function personalWorkspaceSelectable(
  app: AppRecord,
  policy: AppPolicy,
  user: Pick<UserProfileRecord, "id" | "email">,
): Promise<boolean> {
  return !policy.orgs || (await previewUserOrgs(app, policy, user)).length === 0;
}

/**
 * Records, at an approval, whether the user shared their name with `app` and which (the names as
 * approved, not as their profile may read later): what an impersonation of them may carry.
 */
export async function recordNameDecision(
  app: AppRecord,
  user: Pick<UserProfileRecord, "id">,
  sharedName: SharedName | null,
): Promise<void> {
  const sub = await ensureAppPairwiseSub(app, user.id, (await getSigningKey()).pairwiseSecret);
  await getAppStub(app.id).recordNameDecision({ sub, userId: user.id, sharedName, decidedAt: Date.now() });
}

/** The facts of an impersonation, and its claims when the facts allow it. */
async function evaluate(params: {
  app: AppRecord;
  policy: AppPolicy;
  kind: ImpersonationKind;
  actor: UserProfileRecord;
  actorSessionId: string;
  subject: UserProfileRecord;
  orgId: string | null;
}): Promise<{ refusal: ImpersonationRefusal; claims?: undefined } | { refusal: null; claims: ImpersonatedClaims; sub: string }> {
  const { app, policy, kind, actor, subject, orgId } = params;
  // Temporary accounts can never impersonate anyone or be impersonated.
  if (isTemporaryUserId(actor.id)) return { refusal: "actor_not_admin" };
  if (isTemporaryUserId(subject.id)) return { refusal: "target_not_allowed" };
  const signingKey = await getSigningKey();
  const appStub = getAppStub(app.id);
  const [actorSub, sub, sessionLive, org] = await Promise.all([
    ensureAppPairwiseSub(app, actor.id, signingKey.pairwiseSecret),
    ensureAppPairwiseSub(app, subject.id, signingKey.pairwiseSecret),
    getUserStub(actor.id).isSessionLive(params.actorSessionId),
    orgId ? getOrgStub(orgId).getConfig() : Promise.resolve(null),
  ]);
  // The subject's own standing with the app: whether they signed in, and their name decision.
  const standing = await appStub.getSubject(sub);
  const orgExists = org !== null && org.appId === app.id && !isExpiredTemporaryOrg(org);
  const meetsAge = (who: UserProfileRecord) => !policy.minAge || meetsMinAge(who.dateOfBirth ?? null, policy.minAge);

  const facts: ImpersonationFacts = {
    impersonationSupported: policy.impersonationSupported,
    encryptedOrigin: isEncryptedAppOrigin(app.origin),
    actor: {
      userId: actor.id,
      isAppAdmin: isAppAdmin(policy, actor.email),
      meetsMinAge: meetsAge(actor),
      sessionLive,
    },
    kind,
    org: orgId ? { exists: orgExists, targetActiveMember: false } : null,
  };

  let orgClaims: Awaited<ReturnType<typeof resolveOrgClaimsForToken>> = null;
  let userMembership: MembershipRecord | null = null;
  if (kind === "user") {
    const signedIn = standing !== null && standing.userId === subject.id && standing.signedInAt !== null;
    // Read only: their membership as it stands, approved (an admin removing or denying them, or
    // waitlisting them, is never undone by checking whether they may be impersonated).
    userMembership = signedIn ? await getMembershipStub(app.id, subject.email).get() : null;
    const allowed = userMembership?.status === "approved" && meetsAge(subject);
    const [claimsInOrg, personalSelectable] = await Promise.all([
      orgId && orgExists ? resolveOrgClaimsForToken(app, policy, subject.email, orgId) : Promise.resolve(null),
      orgId ? Promise.resolve(false) : personalWorkspaceSelectable(app, policy, subject),
    ]);
    orgClaims = claimsInOrg;
    facts.target = {
      userId: subject.id,
      isAppAdmin: isAppAdmin(policy, subject.email),
      signedIn,
      allowed,
      personalSelectable,
    };
    if (facts.org) facts.org.targetActiveMember = orgClaims !== null;
  }

  const refusal = impersonationRefusal(facts);
  if (refusal) return { refusal };

  const claims: Omit<ImpersonatedClaims, "avatar"> = {
    app_role: "member",
    role: "member",
    roles: ["member"],
    permissions: [],
    act: { sub: actorSub, app_role: "admin" },
  };
  if (kind === "org" && org) {
    // An admin entering an org as themselves holds its admin role there, and nothing app-wide.
    claims.role = "admin";
    claims.roles = ["admin"];
    claims.permissions = resolvePermissionsForRoles(["admin"], policy.roles, await getOrgStub(org.id).getCustomRolesMap());
    claims.org_id = org.id;
    claims.org_name = org.name;
  } else if (orgClaims) {
    claims.role = orgClaims.role;
    claims.roles = orgClaims.roles;
    claims.permissions = orgClaims.permissions;
    claims.org_id = orgClaims.orgId;
    claims.org_name = orgClaims.orgName;
  } else {
    claims.permissions = resolvePermissionsForRoles(["member"], policy.roles);
  }
  // Names only with the subject's own latest decision to share them with this app.
  const shared = standing?.userId === subject.id ? standing.sharedName : null;
  if (policy.requestName && shared) {
    // The names as the subject shared them with this app, never their current profile.
    claims.given_name = shared.givenName;
    claims.family_name = shared.familyName;
    claims.name = `${shared.givenName} ${shared.familyName}`;
  }
  // The subject's app membership: read above for a user, and once here for an org entry.
  const subjectMembership =
    kind === "user" ? userMembership : await getMembershipStub(app.id, subject.email).get();
  if (policy.requestUsername) {
    const username = subjectMembership?.username?.trim();
    if (username) claims.preferred_username = username;
  }
  if (policy.minAge) {
    claims.age_verified = true;
    claims.min_age_verified = policy.minAge;
  }
  const avatar = await avatarClaim({
    config: policy.avatar,
    subject: sub,
    choice: avatarChoiceOf(subjectMembership),
    pairwiseSecret: signingKey.pairwiseSecret,
  });
  return { refusal: null, claims: { ...claims, avatar }, sub };
}

async function requireProfile(userId: string): Promise<UserProfileRecord | null> {
  return getUserStub(userId).getProfile();
}

// --- Audit ---

function auditApp(app: AppRecord) {
  return { id: app.id, name: app.name, origin: app.origin };
}

async function auditTarget(record: Pick<ImpersonationRecord, "kind" | "subjectUserId" | "subjectEmail" | "orgId">) {
  if (record.kind === "user") return { type: "user", id: record.subjectUserId, label: record.subjectEmail };
  const org = record.orgId ? await getOrgStub(record.orgId).getConfig() : null;
  return { type: "org", id: record.orgId, label: org?.name ?? record.orgId };
}

/** The audit id of an impersonation's end: written once however often the end is retried. */
export function endAuditId(impersonationId: string): string {
  return `aud_imp_end_${impersonationId}`;
}

/**
 * Finishes an ended impersonation: revokes its refresh family and writes its end event, then marks
 * it audited. Safe to repeat: a failed audit write leaves it owed, and a later touch retries it.
 */
async function settleEnded(app: AppRecord, record: ImpersonationRecord, request?: Request): Promise<void> {
  if (record.familyId) await getUserStub(record.subjectUserId).revokeRefreshFamilyById(record.familyId);
  const endedBy = record.endedByUserId ? await requireProfile(record.endedByUserId) : null;
  const written = await recordAuditLog({
    id: endAuditId(record.id),
    action: "impersonation.ended",
    category: "impersonation",
    app: auditApp(app),
    actor: endedBy
      ? { type: "user", id: endedBy.id, email: endedBy.email, label: endedBy.email }
      : { type: "system", label: "Bouncer" },
    target: await auditTarget(record),
    orgId: record.orgId,
    request: request ?? null,
    // When it ended, not when this (possibly retried) event is written.
    metadata: { impersonation_id: record.id, reason: record.endReason ?? "revoked", ended_at: record.endedAt },
  });
  if (written) await getAppStub(app.id).markImpersonationEndAudited(record.id);
}

/** Ends an impersonation (if it is not already) and finishes whatever its end still owes. */
export async function endImpersonation(params: {
  app: AppRecord;
  impersonationId: string;
  reason: ImpersonationEndReason;
  /** Who ended it, or null for Bouncer. */
  endedByUserId: string | null;
  request?: Request;
}): Promise<void> {
  const ended = await getAppStub(params.app.id).endImpersonation(
    params.impersonationId,
    params.reason,
    params.endedByUserId,
  );
  if (ended) await settleEnded(params.app, ended, params.request);
}

/**
 * Called when a refresh of an impersonation's family is refused (revoked, expired): ends the
 * impersonation if nothing has yet, and finishes an end whose audit event is still owed.
 */
export async function settleRefusedImpersonation(appId: string, impersonationId: string): Promise<void> {
  const app = await getAppStub(appId).getConfig();
  const record = app ? await getAppStub(appId).getImpersonation(impersonationId) : null;
  if (!app || !record) return;
  if (record.endedAt === null) {
    // Its family is gone (revoked, or past its end): a live row would only wait for its deadline.
    if (record.expiresAt > Date.now()) {
      await endImpersonation({ app, impersonationId, reason: "revoked", endedByUserId: null });
    }
  } else if (record.endAuditedAt === null) {
    await settleEnded(app, record);
  }
}

/** Retries every end event of the app still owed (the console's list, a new start). */
export async function settlePendingEnds(app: AppRecord): Promise<void> {
  const owed = await getAppStub(app.id).listUnauditedEndedImpersonations();
  await Promise.all(owed.map((record) => settleEnded(app, record)));
}

// --- Liveness ---

/** Maps a refusal of a live impersonation to how it ends. */
function endReasonFor(refusal: ImpersonationRefusal): ImpersonationEndReason {
  switch (refusal) {
    case "insecure_origin":
    case "target_is_actor":
    case "expired":
      return "revoked";
    default:
      return refusal;
  }
}

/**
 * The impersonation `impersonationId`, still live and allowed (docs/impersonation-design.md, "Is
 * it live?"), with the claims its grants carry now. Anything else ends it (when it has not ended
 * already) and throws {@link ImpersonationRefused}. `familyId` is the refresh family a refresh
 * presents, which must be the impersonation's own and still live.
 */
export async function requireLiveImpersonation(params: {
  app: AppRecord;
  policy: AppPolicy;
  impersonationId: string;
  familyId?: string | null;
  request?: Request;
}): Promise<LiveImpersonation> {
  const { app, impersonationId } = params;
  const record = await getAppStub(app.id).getImpersonation(impersonationId);
  if (!record) throw new ImpersonationRefused("revoked");
  if (record.endedAt !== null) {
    if (record.endAuditedAt === null) await settleEnded(app, record, params.request);
    throw new ImpersonationRefused("revoked");
  }
  // Natural expiry ends nothing: the start's `expires_at` says when.
  if (record.expiresAt <= Date.now()) throw new ImpersonationRefused("expired");

  const end = async (refusal: ImpersonationRefusal): Promise<never> => {
    await endImpersonation({ app, impersonationId, reason: endReasonFor(refusal), endedByUserId: null, request: params.request });
    throw new ImpersonationRefused(refusal);
  };
  if (params.familyId !== undefined && params.familyId !== null) {
    const ownFamily = record.familyId === params.familyId;
    if (!ownFamily || !(await getUserStub(record.subjectUserId).isRefreshFamilyLive(params.familyId))) {
      return end("revoked");
    }
  } else if (record.familyId && !(await getUserStub(record.subjectUserId).isRefreshFamilyLive(record.familyId))) {
    return end("revoked");
  }

  const [actor, subject] = await Promise.all([
    requireProfile(record.actorUserId),
    requireProfile(record.subjectUserId),
  ]);
  if (!actor) return end("actor_not_admin");
  if (!subject) return end("target_not_allowed");
  const evaluated = await evaluate({
    app,
    policy: params.policy,
    kind: record.kind,
    actor,
    actorSessionId: record.actorSessionId,
    subject,
    orgId: record.orgId,
  });
  if (evaluated.refusal) return end(evaluated.refusal);
  return { record, subject, sub: evaluated.sub, claims: evaluated.claims };
}

/**
 * Binds an impersonation to the refresh family its code exchange started, ending every other live
 * impersonation of the same actor in the app (at most one is live per actor and app). Throws
 * {@link ImpersonationRefused} (after revoking the new family) when it can no longer be activated.
 */
export async function activateImpersonation(params: {
  app: AppRecord;
  live: LiveImpersonation;
  familyId: string;
  request?: Request;
}): Promise<void> {
  const replaced = await getAppStub(params.app.id).activateImpersonation(params.live.record.id, params.familyId);
  if (replaced === null) {
    await getUserStub(params.live.subject.id).revokeRefreshFamilyById(params.familyId);
    throw new ImpersonationRefused("revoked");
  }
  await Promise.all(replaced.map((record) => settleEnded(params.app, record, params.request)));
}

// --- Start ---

/**
 * Starts an impersonation the actor confirmed at Bouncer (the caller checked their fresh email
 * proof and read the policy fresh): checks it, writes its row and its audit start, and returns it.
 * Refuses with {@link ImpersonationRefused}; a failed audit write refuses it too (and ends the row,
 * owing nothing: it never started).
 */
export async function beginImpersonation(params: {
  app: AppRecord;
  policy: AppPolicy;
  kind: ImpersonationKind;
  actor: UserProfileRecord;
  actorSessionId: string;
  subject: UserProfileRecord;
  orgId: string | null;
  request: Request;
}): Promise<LiveImpersonation> {
  const { app, policy, kind, actor, subject, orgId } = params;
  await settlePendingEnds(app);
  const evaluated = await evaluate({ app, policy, kind, actor, actorSessionId: params.actorSessionId, subject, orgId });
  if (evaluated.refusal) throw new ImpersonationRefused(evaluated.refusal);

  const now = Date.now();
  const appStub = getAppStub(app.id);
  const record = await appStub.createImpersonation({
    id: randomId("imp_", 16),
    kind,
    actorUserId: actor.id,
    actorEmail: actor.email,
    actorSessionId: params.actorSessionId,
    subjectUserId: subject.id,
    subjectEmail: subject.email,
    orgId,
    startedAt: now,
    expiresAt: now + IMPERSONATION_TTL_MS,
  });
  const written = await recordAuditLog({
    action: "impersonation.started",
    category: "impersonation",
    app: auditApp(app),
    actor: { type: "user", id: actor.id, email: actor.email, label: actor.email },
    target: await auditTarget(record),
    orgId,
    request: params.request,
    metadata: {
      impersonation_id: record.id,
      kind,
      actor_role: isSuperadminEmail(actor.email) ? "superadmin" : "app_admin",
      expires_at: record.expiresAt,
    },
  });
  if (!written) {
    // Never started: nothing to audit for its end.
    await appStub.endImpersonation(record.id, "revoked", null);
    await appStub.markImpersonationEndAudited(record.id);
    throw new Error("Could not record the impersonation in the audit log; nothing was started. Try again.");
  }
  return { record, subject, sub: evaluated.sub, claims: evaluated.claims };
}
