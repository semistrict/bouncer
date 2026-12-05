import type {
  AppRecord,
  OrgCustomRoleRecord,
  OrgInvitationRecord,
  OrgMembershipRecord,
  OrgRecord,
  SigningKeyRecord,
  UserProfileRecord,
} from "@/do";
import { AppManifestError } from "./app-manifest";
import type { AppPolicy } from "./app-policy";
import { AppTokenKeyRevokedError, authenticateAppToken } from "./app-token";
import { AppTokenError } from "./app-token-core";
import { canManageApp, evaluateAccess, getAppPolicy } from "./apps";
import { meetsMinAge } from "./age";
import { computePairwiseSub } from "./crypto";
import { parseActSubHeader } from "./grant-rules";
import { isBarePublicSuffix } from "./host-display";
import {
  getAppStub,
  getOrgMembershipStub,
  getOrgStub,
  getUserStub,
  isSuperadminEmail,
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
    const clean = raw.trim().toLowerCase().replace(/^@/, "");
    if (!clean) continue;
    if (
      !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(
        clean,
      ) ||
      isBarePublicSuffix(clean)
    ) {
      throw new ApiError("invalid_request", `Invalid domain: "${raw}"`, 400);
    }
    out.add(clean);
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
  await enforceIpRateLimit(request, "management-api", RATE_LIMITS.managementApiIp);

  const auth = request.headers.get("authorization");
  const rawToken = auth && /^Bearer\s+/i.test(auth) ? auth.replace(/^Bearer\s+/i, "").trim() : "";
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
    if (
      err instanceof AppTokenError ||
      err instanceof AppTokenKeyRevokedError ||
      err instanceof AppManifestError
    ) {
      throw new ApiError("unauthorized", err.message, 401);
    }
    throw err;
  }

  const [app, signingKey] = await Promise.all([
    getAppStub(claims.app).getConfig(),
    getSigningKey(),
  ]);
  if (!app || app.origin !== claims.origin) {
    throw new ApiError("unauthorized", "App not found", 401);
  }
  const policy = await getAppPolicy(app);

  // Only an absent header means "as the app": a present-but-blank one (an app that lost its
  // user's sub) must not silently escalate to app-wide authority.
  const actor = parseActSubHeader(request.headers.get(ACT_SUB_HEADER));
  if (actor.as === "app") {
    return { app, policy, signingKey, user: null, isAppAdmin: true };
  }

  const userId = actor.as === "user" ? await resolveActingUserId(app, signingKey, actor.sub) : null;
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
  const isAppAdmin = await canManageApp(app, policy, {
    email: user.email,
    isSuperadmin: isSuperadminEmail(user.email),
  });
  return { app, policy, signingKey, user, isAppAdmin };
}

/**
 * The user behind a pairwise `sub` issued to `app`. Subjects are recorded as tokens are minted;
 * subjects issued before that index existed are recovered by a one-time backfill from the app's
 * members, the first time an unknown sub is asked for.
 */
async function resolveActingUserId(
  app: AppRecord,
  signingKey: SigningKeyRecord,
  sub: string,
): Promise<string | null> {
  const appStub = getAppStub(app.id);
  const known = await appStub.resolveSubject(sub);
  if (known) return known;

  const candidates = await appStub.subjectBackfillCandidates();
  if (candidates === null) return null;
  const entries = await Promise.all(
    candidates.map(async (userId) => ({
      userId,
      sub: await computePairwiseSub(signingKey.pairwiseSecret, app.origin, userId),
    })),
  );
  await appStub.completeSubjectBackfill(entries);
  return entries.find((e) => e.sub === sub)?.userId ?? null;
}

/**
 * WorkOS-style Just-In-Time (JIT) domain auto-join:
 * When a user signs into an app with an email matching an org's auto-join domain,
 * automatically creates an active org membership with the app's default role.
 */
export async function provisionAutoJoinOrgs(
  app: AppRecord,
  policy: AppPolicy,
  user: { id: string; email: string },
): Promise<void> {
  const matchingOrgs = await getAppStub(app.id).findAutoJoinOrgsForEmail(user.email);
  if (matchingOrgs.length === 0) return;

  await Promise.all(
    matchingOrgs.map(async (orgRef) => {
      const stub = getOrgMembershipStub(app.id, orgRef.orgId, user.email);
      const existing = await stub.getOrgMembership();
      if (!existing) {
        await stub.upsertOrgMembership({
          appId: app.id,
          orgId: orgRef.orgId,
          email: user.email,
          userId: user.id,
          status: "active",
          roles: [policy.defaultRole],
        });
      }
    }),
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

  if (!org || org.appId !== app.id) return null;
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
      if (!org || org.appId !== app.id) return null;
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
  if (!org || org.appId !== ctx.app.id) {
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

export function serializeOrg(org: OrgRecord) {
  return {
    object: "organization" as const,
    id: org.id,
    name: org.name,
    slug: org.slug,
    domains: org.domains,
    auto_join_domains: org.autoJoinDomains,
    metadata: org.metadata,
    created_at: org.createdAt,
    updated_at: org.updatedAt,
  };
}

/**
 * Serializes org memberships for the API. Each member's `user_sub` is their pairwise sub for
 * this app, recorded so the app can later act for them with `Bouncer-Act-Sub`.
 */
export async function serializeOrgMembers(
  ctx: Pick<ApiAuthContext, "app" | "policy" | "signingKey">,
  members: OrgMembershipRecord[],
  customRoles: Record<string, string[]>,
) {
  const subs = await Promise.all(
    members.map((m) =>
      m.userId
        ? computePairwiseSub(ctx.signingKey.pairwiseSecret, ctx.app.origin, m.userId)
        : Promise.resolve(null),
    ),
  );
  const known = members.flatMap((m, i) => {
    const sub = subs[i];
    return m.userId && sub ? [{ sub, userId: m.userId }] : [];
  });
  await getAppStub(ctx.app.id).recordSubjects(known);

  return members.map((member, i) => ({
    object: "organization_membership" as const,
    id: member.id,
    organization_id: member.orgId,
    user_sub: subs[i],
    status: member.status,
    role: { slug: member.role },
    roles: member.roles.map((slug) => ({ slug })),
    permissions: resolvePermissionsForRoles(member.roles, ctx.policy.roles, customRoles),
    custom_attributes: member.customAttributes,
    created_at: member.createdAt,
    updated_at: member.updatedAt,
  }));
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
