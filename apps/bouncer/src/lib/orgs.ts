import type {
  AppRecord,
  MemberDisclosure,
  OrgCustomRoleRecord,
  OrgInvitationRecord,
  OrgMembershipRecord,
  OrgRecord,
  SigningKeyRecord,
  UserProfileRecord,
} from "@/do";
import type { AppPolicy } from "./app-policy";
import { authenticateAppToken, isAppTokenRejection, readBearerToken } from "./app-token";
import { appDisplayName, ensureAppPairwiseSubs, evaluateAccess, getAppPolicy, isAppAdmin, isPrivateApp } from "./apps";
import { type AuditActorInput, recordAuditLog } from "./audit";
import { meetsMinAge } from "./age";
import { computePairwiseSub, randomId, randomToken, sha256Base64Url } from "./crypto";
import { isTemporaryUserId } from "./temporary-account-core";
import { autoDomainOrgDomain, workEmailDomain } from "./consumer-email-domains";
import { sendOrgInvitationEmail } from "./email";
import { emailDomain, isValidEmail, normalizeEmail, normalizeEmailDomain } from "./email-address";
import { parseActSubHeader } from "./grant-rules";
import {
  getAppStub,
  getOrgMembershipStub,
  getOrgStub,
  getUserStub,
} from "./db";
import { getSigningKey } from "./issuer-keys";
import {
  BUILTIN_ADMIN_PERMISSIONS,
  normalizeRoleSlug,
  resolvePermissionsForRoles,
} from "./policy";
import {
  RATE_LIMITS,
  RateLimitError,
  enforceIpRateLimit,
  enforcePrivateAppEmailBudget,
  rateLimitJsonResponse,
} from "./rate-limit";

/** Header naming the user (by their pairwise `sub`) a management API call acts for. */
export const ACT_SUB_HEADER = "Bouncer-Act-Sub";

export class ApiError extends Error {
  constructor(
    public readonly code: string,
    message: string,
    public readonly status = 400,
  ) {
    super(message);
    this.name = "ApiError";
  }
}

export interface ApiAuthContext {
  app: AppRecord;
  policy: AppPolicy;
  signingKey: SigningKeyRecord;
  /** The user named by `Bouncer-Act-Sub`, or null when the call runs as the app itself. */
  user: UserProfileRecord | null;
  /** The app itself, or an acting user who administers the app. */
  isAppAdmin: boolean;
}

export interface ResolvedOrgClaims {
  orgId: string;
  orgName: string;
  role: string;
  roles: string[];
  permissions: string[];
}

export function sanitizeMetadataMap(input: unknown): Record<string, string | number | boolean | null> {
  if (!input || typeof input !== "object" || Array.isArray(input)) return {};
  const out: Record<string, string | number | boolean | null> = {};
  for (const [k, v] of Object.entries(input as Record<string, unknown>)) {
    if (v === null || typeof v === "string" || typeof v === "number" || typeof v === "boolean") {
      out[k] = v;
    }
  }
  return out;
}

export function slugifyOrgName(name: string): string {
  const slug = name
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 48);
  return slug || "org";
}

export function normalizeDomains(domains?: string[]): string[] {
  if (!domains) return [];
  const out = new Set<string>();
  for (const raw of domains) {
    if (!raw.trim()) continue;
    const domain = normalizeEmailDomain(raw);
    if (!domain) {
      throw new ApiError("invalid_request", `Invalid domain: "${raw}"`, 400);
    }
    out.add(domain);
  }
  if (out.size > 20) {
    throw new ApiError("invalid_request", "At most 20 domains per organization", 400);
  }
  return Array.from(out).sort();
}

export function maskEmailHint(email: string): string {
  const [local, domain] = email.split("@");
  if (!local || !domain) return "***";
  const prefix = local.slice(0, Math.min(2, local.length));
  return `${prefix}***@${domain}`;
}

/**
 * Authenticates a management API call: `Authorization: Bearer <app token>` (from
 * `client_credentials` with the app's client assertion), optionally acting for a user named
 * by `Bouncer-Act-Sub: <pairwise sub>`.
 */
export async function authenticateApiRequest(request: Request): Promise<ApiAuthContext> {
  await enforceIpRateLimit(request, RATE_LIMITS.managementApiIp);

  const rawToken = readBearerToken(request);
  if (!rawToken) {
    throw new ApiError(
      "unauthorized",
      "Missing Authorization: Bearer <app token> (get one from POST /oauth/token with grant_type=client_credentials and your client assertion)",
      401,
    );
  }

  let claims;
  try {
    claims = await authenticateAppToken(rawToken);
  } catch (err) {
    if (isAppTokenRejection(err)) {
      throw new ApiError("unauthorized", err.message, 401);
    }
    throw err;
  }

  const [app, signingKey] = await Promise.all([
    getAppStub(claims.app).getConfig(),
    getSigningKey(),
  ]);
  if (!app || app.clientId !== claims.client_id) {
    throw new ApiError("unauthorized", "App not found", 401);
  }
  const policy = await getAppPolicy(app);

  // Only an absent header means "as the app": a present-but-blank one (an app that lost its
  // user's sub) must not silently escalate to app-wide authority.
  const actor = parseActSubHeader(request.headers.get(ACT_SUB_HEADER));
  if (actor.as === "app") {
    return { app, policy, signingKey, user: null, isAppAdmin: true };
  }

  const userId =
    actor.as === "user" ? await resolveActingUserId(app, policy, signingKey, actor.sub) : null;
  if (userId && isTemporaryUserId(userId)) {
    throw new ApiError("forbidden", "Temporary accounts cannot use the management API", 403);
  }
  const user = userId ? await getUserStub(userId).getProfile() : null;
  if (!user) {
    throw new ApiError(
      "invalid_act_sub",
      `${ACT_SUB_HEADER} names a sub Bouncer has not issued to this app`,
      403,
    );
  }
  if (policy.minAge && !meetsMinAge(user.dateOfBirth, policy.minAge)) {
    throw new ApiError(
      "forbidden",
      `The acting user does not meet this app's minimum age (${policy.minAge})`,
      403,
    );
  }
  const access = await evaluateAccess(app, policy, user);
  if (!access.allowed) {
    throw new ApiError(
      "forbidden",
      access.status === "waitlisted"
        ? "The acting user is waitlisted for this app"
        : "The acting user is denied access to this app",
      403,
    );
  }
  return { app, policy, signingKey, user, isAppAdmin: isAppAdmin(policy, user.email) };
}

/**
 * The user behind a pairwise `sub` issued to `app`. Subjects are recorded as tokens are minted;
 * subjects issued before that index existed are recovered by a one-time backfill from the app's
 * members, the first time an unknown sub is asked for.
 */
async function resolveActingUserId(
  app: AppRecord,
  policy: AppPolicy,
  signingKey: SigningKeyRecord,
  sub: string,
): Promise<string | null> {
  const appStub = getAppStub(app.id);
  const known = await appStub.resolveSubject(sub);
  if (known) return known;
  // Private apps came after the index: every sub they were issued is in it.
  if (isPrivateApp(app)) return null;

  const candidates = await appStub.subjectBackfillCandidates();
  if (candidates === null) return null;
  const entries = await Promise.all(
    candidates.map(async (userId) => ({
      userId,
      sub: await computePairwiseSub(signingKey.pairwiseSecret, app.clientId, userId),
    })),
  );
  await appStub.completeSubjectBackfill(entries, {
    reserveWaitlisted: policy.waitlistMode === "app",
  });
  return entries.find((e) => e.sub === sub)?.userId ?? null;
}

/** What an auto domain organization is called until its admin renames it (it never names its domain). */
export const AUTO_DOMAIN_ORG_NAME = "Team";
export const AUTO_DOMAIN_ORG_SLUG = "team";

/** The org picker's choice for the auto domain organization, before it exists. */
export const AUTO_DOMAIN_ORG_CHOICE = "auto_domain";

/**
 * The domain `email` gets an auto domain organization for in this app, decided afresh at every
 * sign-in: null unless the policy has `orgs` and `auto_domain_orgs` and the domain is a work domain
 * (lib/consumer-email-domains.ts).
 */
export function eligibleAutoDomain(policy: AppPolicy, email: string): string | null {
  return policy.orgs && policy.autoDomainOrgs ? autoDomainOrgDomain(email) : null;
}

/**
 * Grants a user the organizations they get by email domain, at the approval of a sign-in that is
 * allowed (never when a page loads): the auto domain organization of their work domain, created
 * with them as admin if they are first, and an active membership with the policy's default role in
 * every org they join automatically. Existing memberships, `inactive` included, are never changed.
 * Returns the id of their domain's auto domain organization, if there is one.
 */
export async function provisionUserOrgs(
  app: AppRecord,
  policy: AppPolicy,
  user: { id: string; email: string },
): Promise<{ domainOrgId: string | null }> {
  const domain = emailDomain(user.email);
  if (!domain) return { domainOrgId: null };
  const autoDomain = eligibleAutoDomain(policy, user.email);
  const domainOrgId = autoDomain ? await ensureDomainOrg(app, autoDomain, user) : null;

  // The app's index only finds candidates: each org's own config decides.
  const matchingOrgs = await getAppStub(app.id).findAutoJoinOrgs(domain, autoDomain !== null);
  await Promise.all(
    matchingOrgs.map((orgRef) => joinOrgAutomatically(app, policy, user, orgRef.orgId)),
  );
  return { domainOrgId };
}

/**
 * Gives `user` an active membership with the policy's default role in `orgId` if the org, as it
 * stands (read from the org itself, not the app's index: an update that reached the org but not the
 * index, say auto-join turned off, must not let anyone in), takes in their domain automatically.
 * Created only when absent: an existing membership, `inactive` included, is kept as it is. The
 * caller has decided the user may join (an allowed sign-in, or an approved app member).
 */
export async function joinOrgAutomatically(
  app: AppRecord,
  policy: AppPolicy,
  user: { id: string; email: string },
  orgId: string,
): Promise<void> {
  const domain = emailDomain(user.email);
  const org = await getOrgStub(orgId).getConfig();
  if (!domain || !joinsAutomatically(org, app, domain, eligibleAutoDomain(policy, user.email))) return;
  await getOrgMembershipStub(app.id, orgId, user.email).ensureOrgMembership({
    appId: app.id,
    orgId,
    email: user.email,
    userId: user.id,
    status: "active",
    roles: [policy.defaultRole],
  });
}

/**
 * The email domains `org` takes in automatically under `policy`, exactly what
 * {@link joinsAutomatically} accepts at sign-in: its `domains` while auto-join is on (whatever the
 * policy's `orgs`: a resource or org-bound client signs users into orgs too), plus its own auto
 * domain while that is eligible. Empty for an org of another app or a deleted org.
 */
export function autoJoinDomainsOf(
  app: AppRecord,
  policy: AppPolicy,
  org: OrgRecord | null,
): string[] {
  if (!org || org.appId !== app.id || !org.autoJoinDomains) return [];
  const domains = new Set(org.domains);
  const autoDomain = org.autoDomain;
  if (autoDomain && policy.orgs && policy.autoDomainOrgs && workEmailDomain(autoDomain) === autoDomain) {
    domains.add(autoDomain);
  }
  return [...domains];
}


/**
 * Whether `org`, as it stands (not the app's index of it), takes users of `domain` in automatically:
 * auto-join on, and `domain` in its `domains`, or its own auto domain while that is eligible.
 */
function joinsAutomatically(
  org: OrgRecord | null,
  app: AppRecord,
  domain: string,
  autoDomain: string | null,
): org is OrgRecord {
  return Boolean(
    org &&
      org.appId === app.id &&
      org.autoJoinDomains &&
      (org.domains.includes(domain) || (autoDomain !== null && org.autoDomain === autoDomain)),
  );
}

/**
 * The app's auto domain organization for `domain` (see `AppDO.ensureDomainOrg`). A claim left on a
 * deleted org, whose cleanup was interrupted before it released the claim, is released here and the
 * domain claimed afresh.
 */
async function ensureDomainOrg(
  app: AppRecord,
  domain: string,
  user: { id: string; email: string },
): Promise<string | null> {
  const appStub = getAppStub(app.id);
  for (let attempt = 0; attempt < 2; attempt++) {
    const claimed = await appStub.ensureDomainOrg({
      domain,
      creator: { userId: user.id, email: user.email },
      org: { name: AUTO_DOMAIN_ORG_NAME, slug: AUTO_DOMAIN_ORG_SLUG },
    });
    if (!claimed) return null;
    const orgStub = getOrgStub(claimed.orgId);
    if (await orgStub.getConfig()) return claimed.orgId;
    await orgStub.destroy();
    await appStub.removeOrgRef(claimed.orgId);
  }
  return null;
}

/** An entry of the org picker on `/authorize` and `/device`. */
export interface PickerOrg {
  /** The org's id, or {@link AUTO_DOMAIN_ORG_CHOICE} for an auto domain org not created yet. */
  id: string;
  name: string;
  roles: string[];
  /**
   * Shown to the signed-in user only (never to the app): their own email domain, for the org that
   * holds it ("your acme.com organization"), or null.
   */
  ownDomain: string | null;
  /** Already a member; not yet, and approving joins it; or approving creates it (auto domain org). */
  kind: "member" | "joins" | "creates";
}

/**
 * The orgs a sign-in would end up with, read only, for the picker: the user's active orgs, the
 * orgs approving would join automatically, and the auto domain organization approving would create
 * (or finish creating, after an interrupted first sign-in).
 */
export async function previewUserOrgs(
  app: AppRecord,
  policy: AppPolicy,
  user: { id: string; email: string },
): Promise<PickerOrg[]> {
  const domain = emailDomain(user.email);
  const autoDomain = eligibleAutoDomain(policy, user.email);
  const appStub = getAppStub(app.id);
  const [memberships, matchingOrgs, domainState] = await Promise.all([
    listUserOrgsInApp(app, policy, user.id, true),
    domain ? appStub.findAutoJoinOrgs(domain, autoDomain !== null) : Promise.resolve([]),
    autoDomain ? appStub.describeDomain(autoDomain) : Promise.resolve(null),
  ]);
  const claim = domainState?.claim ?? null;
  const ownDomainOf = (org: OrgRecord) =>
    autoDomain !== null && org.autoDomain === autoDomain ? autoDomain : null;

  const entries: PickerOrg[] = memberships.map((m) => ({
    id: m.org.id,
    name: m.org.name,
    roles: [...m.membership.roles],
    ownDomain: ownDomainOf(m.org),
    kind: "member",
  }));

  // The orgs approving would join (or create): each candidate's membership is read where it lives,
  // not from the user's pointers, which an interrupted write may have left out.
  const listed = new Set(entries.map((e) => e.id));
  const candidates = new Set(matchingOrgs.map((ref) => ref.orgId));
  if (claim) candidates.add(claim.orgId);
  const found = await Promise.all(
    [...candidates]
      .filter((orgId) => !listed.has(orgId))
      .map(async (orgId) => {
        const orgStub = getOrgStub(orgId);
        const [org, deleted, membership] = await Promise.all([
          orgStub.getConfig(),
          orgStub.deletedOrg(),
          getOrgMembershipStub(app.id, orgId, user.email).getOrgMembership(),
        ]);
        return { orgId, org: org?.appId === app.id ? org : null, deleted: deleted !== null, membership };
      }),
  );
  /** The auto domain org approving will create: this user is its founder. */
  const creates = (): PickerOrg => ({
    id: AUTO_DOMAIN_ORG_CHOICE,
    name: AUTO_DOMAIN_ORG_NAME,
    roles: ["admin"],
    ownDomain: autoDomain,
    kind: "creates",
  });
  for (const { orgId, org, deleted, membership } of found) {
    const isClaim = claim?.orgId === orgId;
    // The founder grant a completion still owes this user (made even if auto-join is off).
    const owedFounder = isClaim && !claim.completed && claim.creatorUserId === user.id;
    if (isClaim && deleted) {
      // Deleted, its cleanup interrupted: approving releases the claim and creates a new org.
      entries.push(creates());
    } else if (!org) {
      if (isClaim && !deleted) {
        // A first sign-in did not get to create it: approving finishes it, for its founder.
        entries.push(
          owedFounder
            ? creates()
            : { ...creates(), roles: [policy.defaultRole], kind: "joins" },
        );
      }
    } else if (membership) {
      // Inactive and pending memberships are never reactivated.
      if (membership.status === "active") {
        entries.push({ id: orgId, name: org.name, roles: [...membership.roles], ownDomain: ownDomainOf(org), kind: "member" });
      }
    } else if (owedFounder || (domain && joinsAutomatically(org, app, domain, autoDomain))) {
      entries.push({
        id: orgId,
        name: org.name,
        roles: owedFounder ? ["admin"] : [policy.defaultRole],
        ownDomain: ownDomainOf(org),
        kind: "joins",
      });
    }
  }

  if (autoDomain && domainState && !claim && !domainState.listedByAppOrg) {
    entries.push({
      id: AUTO_DOMAIN_ORG_CHOICE,
      name: AUTO_DOMAIN_ORG_NAME,
      roles: ["admin"],
      ownDomain: autoDomain,
      kind: "creates",
    });
  }
  return entries;
}

/** An org choice that cannot be honoured; its message is shown to the user. */
export class OrgSelectionError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "OrgSelectionError";
  }
}

const NOT_A_MEMBER = "You are not an active member of the requested organization.";
const CHOOSE_AGAIN = "That organization is no longer available. Choose an organization again.";
const CHOOSE = "Please choose an organization to continue.";

/**
 * Checks, read only, the org an approval asks for, and returns the step that grants it: the
 * requested or pinned org, which the user must be (or become, by auto-join) an active member of;
 * else the user's choice in the picker; else their only org; else none. Several and no choice is
 * refused. Check first, then make the approval's other grants (a username), then `commit()`:
 * a refused org choice then grants nothing at all.
 */
export async function planOrgSelection(params: {
  app: AppRecord;
  policy: AppPolicy;
  user: { id: string; email: string };
  /** An `organization_id` request parameter, or the org a registered client is pinned to. */
  requestedOrgId: string | null;
  /** The picker's choice: an org id, or {@link AUTO_DOMAIN_ORG_CHOICE}. */
  choice: string | null;
}): Promise<{ commit(): Promise<string | null> }> {
  const { app, policy, user, requestedOrgId, choice } = params;
  const preview = await previewUserOrgs(app, policy, user);
  const reachable = (id: string) =>
    id === AUTO_DOMAIN_ORG_CHOICE
      ? preview.some((o) => o.ownDomain !== null)
      : preview.some((o) => o.id === id);
  if (requestedOrgId && !reachable(requestedOrgId)) throw new OrgSelectionError(NOT_A_MEMBER);
  if (!requestedOrgId && choice && !reachable(choice)) throw new OrgSelectionError(CHOOSE_AGAIN);
  if (!requestedOrgId && !choice && preview.length > 1) throw new OrgSelectionError(CHOOSE);

  return {
    async commit() {
      const { domainOrgId } = await provisionUserOrgs(app, policy, user);
      const active = new Set(
        (await listUserOrgsInApp(app, policy, user.id, true)).map((s) => s.org.id),
      );
      if (requestedOrgId) {
        if (!active.has(requestedOrgId)) throw new OrgSelectionError(NOT_A_MEMBER);
        return requestedOrgId;
      }
      if (choice) {
        const chosen = choice === AUTO_DOMAIN_ORG_CHOICE ? domainOrgId : choice;
        if (!chosen || !active.has(chosen)) throw new OrgSelectionError(CHOOSE_AGAIN);
        return chosen;
      }
      if (active.size > 1) throw new OrgSelectionError(CHOOSE);
      return active.size === 1 ? [...active][0] : null;
    },
  };
}

/** Whether `org` is an unclaimed temporary organization whose TTL has already elapsed. */
export function isExpiredTemporaryOrg(
  org: Pick<OrgRecord, "temporaryAccountId" | "temporaryExpiresAt">,
  now = Date.now(),
): boolean {
  return (
    org.temporaryAccountId !== null &&
    org.temporaryExpiresAt !== null &&
    org.temporaryExpiresAt <= now
  );
}

/**
 * Resolves the user's active org membership, roles, and flattened permissions for
 * JWT / userinfo issuance. Returns null if the org doesn't exist in this app or
 * the user is not an active member.
 */
export async function resolveOrgClaimsForToken(
  app: AppRecord,
  policy: AppPolicy,
  userEmail: string,
  orgId: string,
): Promise<ResolvedOrgClaims | null> {
  const orgStub = getOrgStub(orgId);
  const [org, customRoles, membership] = await Promise.all([
    orgStub.getConfig(),
    orgStub.getCustomRolesMap(),
    getOrgMembershipStub(app.id, orgId, userEmail).getOrgMembership(),
  ]);

  if (!org || org.appId !== app.id || isExpiredTemporaryOrg(org)) return null;
  if (!membership || membership.status !== "active") return null;

  const permissions = resolvePermissionsForRoles(membership.roles, policy.roles, customRoles);

  return {
    orgId: org.id,
    orgName: org.name,
    role: membership.role,
    roles: [...membership.roles],
    permissions,
  };
}

export interface UserOrgSummary {
  org: OrgRecord;
  membership: OrgMembershipRecord;
  permissions: string[];
}

export async function listUserOrgsInApp(
  app: AppRecord,
  policy: AppPolicy,
  userId: string,
  activeOnly = false,
): Promise<UserOrgSummary[]> {
  const memberships = await getUserStub(userId).listOrgMemberships(app.id);
  const filtered = activeOnly
    ? memberships.filter((m) => m.status === "active")
    : memberships;
  if (filtered.length === 0) return [];

  const summaries = await Promise.all(
    filtered.map(async (m): Promise<UserOrgSummary | null> => {
      const orgStub = getOrgStub(m.orgId);
      const [org, customRoles] = await Promise.all([
        orgStub.getConfig(),
        orgStub.getCustomRolesMap(),
      ]);
      if (!org || org.appId !== app.id || isExpiredTemporaryOrg(org)) return null;
      const permissions = resolvePermissionsForRoles(m.roles, policy.roles, customRoles);
      return { org, membership: m, permissions };
    }),
  );

  return summaries.filter((s): s is UserOrgSummary => s !== null);
}

export async function requireOrgAccess(
  ctx: ApiAuthContext,
  orgId: string,
  requiredPermission?: string,
): Promise<{
  org: OrgRecord;
  customRoles: Record<string, string[]>;
  callerMembership: OrgMembershipRecord | null;
  callerPermissions: string[];
}> {
  const orgStub = getOrgStub(orgId);
  const [org, customRoles] = await Promise.all([
    orgStub.getConfig(),
    orgStub.getCustomRolesMap(),
  ]);
  if (!org || org.appId !== ctx.app.id || isExpiredTemporaryOrg(org)) {
    throw new ApiError("not_found", "Organization not found", 404);
  }

  const callerMembership = ctx.user
    ? await getOrgMembershipStub(ctx.app.id, org.id, ctx.user.email).getOrgMembership()
    : null;

  const callerPermissions =
    callerMembership && callerMembership.status === "active"
      ? resolvePermissionsForRoles(callerMembership.roles, ctx.policy.roles, customRoles)
      : [];

  if (!ctx.isAppAdmin) {
    if (!callerMembership || callerMembership.status !== "active") {
      throw new ApiError("forbidden", "You are not an active member of this organization", 403);
    }
    if (requiredPermission) {
      const isOrgAdmin =
        callerMembership.roles.includes("admin") ||
        callerPermissions.includes("org:manage") ||
        callerPermissions.includes(requiredPermission);
      if (!isOrgAdmin) {
        throw new ApiError(
          "forbidden",
          `Missing required permission "${requiredPermission}" in this organization`,
          403,
        );
      }
    }
  }

  return { org, customRoles, callerMembership, callerPermissions };
}

/**
 * Validates requested role slugs against app environment roles + org custom roles,
 * and enforces single-role vs multiple-roles mode (exact WorkOS semantics).
 */
export function validateAndResolveRoleSlugs(params: {
  policy: AppPolicy;
  customRoles: Record<string, string[]>;
  roleSlug?: string;
  roleSlugs?: string[];
}): string[] {
  const rawList =
    params.roleSlugs && params.roleSlugs.length > 0
      ? params.roleSlugs
      : params.roleSlug
        ? [params.roleSlug]
        : [params.policy.defaultRole];

  const normalized = Array.from(new Set(rawList.map((s) => normalizeRoleSlug(s))));
  if (!params.policy.multipleRoles && normalized.length > 1) {
    throw new ApiError(
      "multiple_roles_disabled",
      "Multiple roles are not enabled for this app (set multiple_roles: true in its policy)",
      400,
    );
  }

  const allowed = new Set<string>([
    "admin",
    "member",
    params.policy.defaultRole,
    ...Object.keys(params.policy.roles),
    ...Object.keys(params.customRoles),
  ]);

  for (const slug of normalized) {
    if (!allowed.has(slug)) {
      throw new ApiError(
        "invalid_role",
        `Unknown role slug "${slug}". Declare it in app roles or create an org custom role first.`,
        400,
      );
    }
  }

  return normalized;
}

export function buildAllOrgRolesList(
  policy: AppPolicy,
  customRoleRecords: OrgCustomRoleRecord[],
) {
  const envRoleKeys = new Set<string>([
    "admin",
    "member",
    policy.defaultRole,
    ...Object.keys(policy.roles),
  ]);

  const environmentRoles = Array.from(envRoleKeys)
    .sort()
    .map((slug) => ({
      object: "role" as const,
      slug,
      name: slug.charAt(0).toUpperCase() + slug.slice(1),
      type: "environment" as const,
      is_default: slug === policy.defaultRole,
      permissions:
        slug in policy.roles
          ? policy.roles[slug]
          : slug === "admin"
            ? [...BUILTIN_ADMIN_PERMISSIONS]
            : [],
    }));

  const organizationRoles = customRoleRecords.map((r) => ({
    object: "role" as const,
    slug: r.slug,
    name: r.name,
    description: r.description,
    type: "organization" as const,
    is_default: false,
    permissions: r.permissions,
    created_at: r.createdAt,
    updated_at: r.updatedAt,
  }));

  return {
    default_role: policy.defaultRole,
    multiple_roles: policy.multipleRoles,
    roles: [...environmentRoles, ...organizationRoles],
  };
}

/**
 * An org as apps see it. An auto domain org's own domain (`autoDomain`) is never included: apps
 * learn that its members share a domain (`auto_domain_org`), never which.
 */
export function serializeOrg(org: OrgRecord) {
  return {
    object: "organization" as const,
    id: org.id,
    name: org.name,
    slug: org.slug,
    domains: org.domains,
    auto_join_domains: org.autoJoinDomains,
    auto_domain_org: org.autoDomain !== null,
    ...(org.temporaryAccountId && org.temporaryExpiresAt
      ? {
          temporary: true as const,
          temporary_expires_at: Math.floor(org.temporaryExpiresAt / 1000),
        }
      : {}),
    metadata: org.metadata,
    created_at: org.createdAt,
    updated_at: org.updatedAt,
  };
}

/** A member's profile as the app's ID tokens disclose it. */
export interface DisclosedMemberProfile {
  username: string | null;
  name: string | null;
}

/**
 * Whether the app is issued tokens for a member, judged from their app membership as
 * `evaluateAccess` judges it at every mint: admins always, approved members, and waitlisted ones
 * while the policy lets them through (no waitlist, or `waitlist_mode: "app"`). A waitlisted member
 * whose next sign-in would skip the waitlist counts as not yet issued.
 */
function receivesTokens(
  policy: AppPolicy,
  disclosure: Pick<MemberDisclosure, "email" | "status">,
): boolean {
  if (isAppAdmin(policy, disclosure.email)) return true;
  switch (disclosure.status) {
    case "approved":
      return true;
    case "waitlisted":
      return !policy.waitlist || policy.waitlistMode === "app";
    default:
      return false;
  }
}

/**
 * What an org member listing may show of a member: exactly what the app's ID tokens for them
 * carry. Nothing unless the app is issued tokens for them; then the username
 * (`preferred_username`) while the policy requests it, and the name while the policy requests it
 * and the member shared it with this app. `disclosure` must be this member's (same user), or null.
 */
export function discloseMemberProfile(
  policy: AppPolicy,
  disclosure: Omit<MemberDisclosure, "userId"> | null,
): DisclosedMemberProfile {
  if (!disclosure || !receivesTokens(policy, disclosure)) return { username: null, name: null };
  return {
    username: (policy.requestUsername && disclosure.username) || null,
    name: (policy.requestName && disclosure.sharedName) || null,
  };
}

/**
 * Serializes org memberships for the API. Each member's `user_sub` is their pairwise sub for
 * this app, recorded so the app can later act for them with `Bouncer-Act-Sub`; `username` and
 * `name` are what the app's ID tokens disclose (`discloseMemberProfile`), read for every member in
 * one call to the app's Durable Object.
 */
export async function serializeOrgMembers(
  ctx: Pick<ApiAuthContext, "app" | "policy" | "signingKey">,
  members: OrgMembershipRecord[],
  customRoles: Record<string, string[]>,
) {
  const appStub = getAppStub(ctx.app.id);
  const signedUp = members.filter((m) => m.userId && !isTemporaryUserId(m.userId));
  const memberUserIds = members
    .map((m) => m.userId)
    .filter((id): id is string => Boolean(id));
  const [subMap, disclosed] = await Promise.all([
    ensureAppPairwiseSubs(ctx.app, memberUserIds, ctx.signingKey.pairwiseSecret),
    ctx.policy.requestUsername || ctx.policy.requestName
      ? appStub.memberDisclosures(signedUp.map((m) => m.email))
      : Promise.resolve([]),
  ]);
  const subs = members.map((m) => (m.userId ? (subMap.get(m.userId) ?? null) : null));
  const known = members.flatMap((m, i) => {
    const sub = subs[i];
    return m.userId && !isTemporaryUserId(m.userId) && sub ? [{ sub, userId: m.userId }] : [];
  });
  await appStub.recordSubjects(known);
  const byEmail = new Map(disclosed.map((d) => [d.email, d]));

  // Matched on the user too: an app membership under the same email but another account is not
  // this member's.
  const disclosureOf = (member: OrgMembershipRecord) => {
    const d = byEmail.get(member.email.trim().toLowerCase());
    return d && member.userId && d.userId === member.userId ? d : null;
  };

  return members.map((member, i) => ({
    object: "organization_membership" as const,
    id: member.id,
    organization_id: member.orgId,
    user_sub: subs[i],
    ...discloseMemberProfile(ctx.policy, disclosureOf(member)),
    status: member.status,
    role: { slug: member.role },
    roles: member.roles.map((slug) => ({ slug })),
    permissions: resolvePermissionsForRoles(member.roles, ctx.policy.roles, customRoles),
    custom_attributes: member.customAttributes,
    created_at: member.createdAt,
    updated_at: member.updatedAt,
  }));
}

export const DEFAULT_INVITE_TTL_DAYS = 7;

/**
 * Creates a pending org invitation (stored in OrgDO + indexed in RegistryDO), records an
 * audit event, and optionally sends the invitation email. Shared by the management API and
 * the Bouncer Console UI.
 */
export async function createOrgInvitation(params: {
  app: AppRecord;
  policy: AppPolicy;
  org: OrgRecord;
  customRoles: Record<string, string[]>;
  issuer: string;
  request: Request;
  actor: AuditActorInput;
  email: string;
  roleSlug?: string;
  roleSlugs?: string[];
  expiresInDays?: number;
  sendEmail?: boolean;
  invitedByUserId: string | null;
}): Promise<{ invitation: OrgInvitationRecord; acceptUrl: string; emailSent: boolean }> {
  const email = normalizeEmail(params.email);
  if (!email || !isValidEmail(email)) {
    throw new ApiError("invalid_request", "A valid email address is required", 400);
  }

  const roleSlugs = validateAndResolveRoleSlugs({
    policy: params.policy,
    customRoles: params.customRoles,
    roleSlug: params.roleSlug,
    roleSlugs: params.roleSlugs,
  });

  const days =
    typeof params.expiresInDays === "number" &&
    params.expiresInDays >= 1 &&
    params.expiresInDays <= 30
      ? params.expiresInDays
      : DEFAULT_INVITE_TTL_DAYS;
  const expiresAt = Date.now() + days * 24 * 60 * 60 * 1000;

  if (params.sendEmail !== false) {
    await enforcePrivateAppEmailBudget(params.request, params.app);
  }

  const invitationId = randomId("inv_", 12);
  const rawToken = randomToken(32);
  const tokenHash = await sha256Base64Url(rawToken);

  const invitation = await getOrgStub(params.org.id).createInvitation({
    id: invitationId,
    tokenHash,
    email,
    roleSlugs,
    invitedByUserId: params.invitedByUserId,
    expiresAt,
  });

  const acceptUrl = `${params.issuer}/invite?token=${encodeURIComponent(rawToken)}`;
  const displayName = appDisplayName(params.app, params.policy);

  await recordAuditLog({
    action: "org.invitation_created",
    category: "org",
    app: { id: params.app.id, name: displayName, origin: params.app.origin },
    actor: params.actor,
    target: { type: "org_invitation", id: invitation.id, label: email },
    orgId: params.org.id,
    request: params.request,
    metadata: {
      orgName: params.org.name,
      roles: roleSlugs.join(","),
    },
  });

  // The invitation stands once created: a failed send is reported, never thrown, so the caller
  // still gets its link rather than retrying into a second invitation.
  let emailSent = false;
  if (params.sendEmail !== false) {
    try {
      await sendOrgInvitationEmail({
        to: email,
        orgName: params.org.name,
        appName: displayName,
        roleSlugs,
        acceptUrl,
      });
      emailSent = true;
    } catch (err) {
      console.error(`[bouncer] invitation ${invitation.id}: email not sent`, err);
    }
  }

  return { invitation, acceptUrl, emailSent };
}

export function serializeOrgInvitation(inv: OrgInvitationRecord, acceptUrl?: string) {
  return {
    object: "invitation" as const,
    id: inv.id,
    organization_id: inv.orgId,
    invited_hint: maskEmailHint(inv.email),
    role_slug: inv.roleSlugs[0] || "member",
    role_slugs: inv.roleSlugs,
    state: inv.state,
    ...(acceptUrl ? { accept_invitation_url: acceptUrl } : {}),
    expires_at: inv.expiresAt,
    created_at: inv.createdAt,
    accepted_at: inv.acceptedAt,
  };
}

export function handleApiError(err: unknown, headers: Record<string, string>): Response {
  if (err instanceof RateLimitError) {
    return rateLimitJsonResponse(err, headers);
  }
  if (err instanceof ApiError) {
    return new Response(
      JSON.stringify({ error: err.code, error_description: err.message }),
      {
        status: err.status,
        headers: {
          "Content-Type": "application/json; charset=utf-8",
          "Cache-Control": "no-store",
          ...headers,
        },
      },
    );
  }
  return new Response(
    JSON.stringify({
      error: "server_error",
      error_description: err instanceof Error ? err.message : "Unexpected error",
    }),
    {
      status: 500,
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store",
        ...headers,
      },
    },
  );
}
