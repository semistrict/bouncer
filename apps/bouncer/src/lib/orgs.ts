import type {
  AccessTokenRecord,
  AppRecord,
  OrgCustomRoleRecord,
  OrgInvitationRecord,
  OrgMembershipRecord,
  OrgRecord,
  SigningKeyRecord,
  UserProfileRecord,
} from "@/do";
import { computePairwiseSub, sha256Base64Url } from "./crypto";
import { isBarePublicSuffix } from "./host-display";
import {
  ensureSigningKey,
  getAppStub,
  getOrgMembershipStub,
  getOrgStub,
  getRegistryStub,
  getUserStub,
  isSuperadminEmail,
} from "./db";
import {
  BUILTIN_ADMIN_PERMISSIONS,
  normalizeRoleSlug,
  resolvePermissionsForRoles,
} from "./policy";
import { PQ_AUTH_SCHEME, PqAuthError, verifyPqAppAuthRequest } from "./pq-origin";
import {
  RATE_LIMITS,
  RateLimitError,
  enforceIpRateLimit,
  rateLimitJsonResponse,
} from "./rate-limit";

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
  authKind: "user_bearer" | "app_pq";
  token: AccessTokenRecord | null;
  user: UserProfileRecord | null;
  app: AppRecord;
  isAppAdmin: boolean;
  signingKey: SigningKeyRecord;
  pqAuth?: {
    origin: string;
    kid: string;
    verificationMethod: "well_known" | "dns_txt" | "pinned";
    sourceUrl: string;
    actSub: string | null;
  };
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

export async function authenticateApiRequest(request: Request): Promise<ApiAuthContext> {
  await enforceIpRateLimit(request, "oauth-userinfo", RATE_LIMITS.oauthUserInfoIp);

  const auth = request.headers.get("authorization");
  const pqHeader = request.headers.get("x-bouncer-app-auth")?.trim();
  const pqPrefix = `${PQ_AUTH_SCHEME} `;

  // 1. Post-Quantum App Authentication (FIPS 204 ML-DSA-65 request-bound assertion)
  const rawPqToken =
    auth && auth.startsWith(pqPrefix)
      ? auth.slice(pqPrefix.length).trim()
      : pqHeader || null;
  if (rawPqToken) {
    const [verified, signingKey] = await Promise.all([
      verifyPqAppAuthRequest(request, rawPqToken),
      ensureSigningKey(),
    ]);
    return {
      authKind: "app_pq",
      token: null,
      user: null,
      app: verified.app,
      isAppAdmin: true,
      signingKey,
      pqAuth: {
        origin: verified.origin,
        kid: verified.kid,
        verificationMethod: verified.verificationMethod,
        sourceUrl: verified.sourceUrl,
        actSub: verified.actSub,
      },
    };
  }

  // 2. First-party web OIDC user Bearer access_token (with strict isolation guards)
  if (!auth || !auth.startsWith("Bearer ")) {
    throw new ApiError(
      "unauthorized",
      "Missing Authorization header (expected 'Bouncer-PQ <ml-dsa-65-jws>' or 'Bearer <access_token>')",
      401,
    );
  }
  const rawToken = auth.slice(7).trim();
  if (!rawToken) {
    throw new ApiError("unauthorized", "Missing Bearer access token", 401);
  }

  const tokenHash = await sha256Base64Url(rawToken);
  const token = await getRegistryStub().getValidAccessToken(tokenHash);
  if (!token) {
    throw new ApiError("unauthorized", "Access token is invalid or expired", 401);
  }

  // Security isolation: never allow Device Code tokens or RFC 8707 MCP resource tokens on Bouncer's management API
  if (token.grantType === "device_code") {
    throw new ApiError(
      "forbidden",
      "Device-flow tokens cannot access Bouncer management APIs",
      403,
    );
  }
  if (token.resource) {
    throw new ApiError(
      "forbidden",
      "Resource-scoped MCP access tokens cannot access Bouncer management APIs",
      403,
    );
  }

  const [user, app, signingKey] = await Promise.all([
    getUserStub(token.userId).getProfile(),
    getAppStub(token.appId).getConfig(),
    ensureSigningKey(),
  ]);
  if (!user || !app) {
    throw new ApiError("unauthorized", "Account or app not found", 401);
  }

  // Security isolation: reject third-party DCR/CIMD/static client tokens on Bouncer management APIs
  if (token.clientId !== app.origin) {
    throw new ApiError(
      "forbidden",
      "Third-party OAuth client tokens cannot access Bouncer management APIs",
      403,
    );
  }

  // If this origin has opted into strict post-quantum app auth, reject bare user Bearer tokens
  const originVerification = await getRegistryStub().getOriginVerification(app.origin);
  if (originVerification?.requirePqAppAuth) {
    throw new ApiError(
      "forbidden",
      "This origin requires Post-Quantum Bouncer-PQ (ML-DSA-65) authentication for management APIs",
      403,
    );
  }

  if (app.accessMode === "waitlist") {
    const decision = await getAppStub(app.id).evaluateAccess({
      userId: user.id,
      email: user.email,
      isSuperadmin: isSuperadminEmail(user.email),
    });
    if (!decision.allowed) {
      throw new ApiError(
        "forbidden",
        decision.status === "waitlisted"
          ? "Account is currently waitlisted for this app"
          : "Access denied for this app",
        403,
      );
    }
  }

  const isAppAdmin = await getAppStub(app.id).canUserManage(
    user.email,
    isSuperadminEmail(user.email),
  );

  return { authKind: "user_bearer", token, user, app, isAppAdmin, signingKey };
}

/**
 * WorkOS-style Just-In-Time (JIT) domain auto-join:
 * When a user signs into an app with an email matching an org's auto-join domain,
 * automatically creates an active org membership with the app's default role.
 */
export async function provisionAutoJoinOrgs(
  app: AppRecord,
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
          roles: [app.policyConfig.defaultRole || "member"],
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

  const permissions = resolvePermissionsForRoles(
    membership.roles,
    app.policyConfig.roles,
    customRoles,
  );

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
      const permissions = resolvePermissionsForRoles(
        m.roles,
        app.policyConfig.roles,
        customRoles,
      );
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
      ? resolvePermissionsForRoles(callerMembership.roles, ctx.app.policyConfig.roles, customRoles)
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
  app: AppRecord;
  customRoles: Record<string, string[]>;
  roleSlug?: string;
  roleSlugs?: string[];
}): string[] {
  const rawList =
    params.roleSlugs && params.roleSlugs.length > 0
      ? params.roleSlugs
      : params.roleSlug
        ? [params.roleSlug]
        : [params.app.policyConfig.defaultRole || "member"];

  const normalized = Array.from(new Set(rawList.map((s) => normalizeRoleSlug(s))));
  if (!params.app.policyConfig.multipleRoles && normalized.length > 1) {
    throw new ApiError(
      "multiple_roles_disabled",
      "Multiple roles are not enabled for this app (set multipleRoles: true in BouncerClient config)",
      400,
    );
  }

  const allowed = new Set<string>([
    "admin",
    "member",
    params.app.policyConfig.defaultRole || "member",
    ...Object.keys(params.app.policyConfig.roles),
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
  app: AppRecord,
  customRoleRecords: OrgCustomRoleRecord[],
) {
  const envRoleKeys = new Set<string>([
    "admin",
    "member",
    app.policyConfig.defaultRole || "member",
    ...Object.keys(app.policyConfig.roles),
  ]);

  const environmentRoles = Array.from(envRoleKeys)
    .sort()
    .map((slug) => ({
      object: "role" as const,
      slug,
      name: slug.charAt(0).toUpperCase() + slug.slice(1),
      type: "environment" as const,
      is_default: slug === (app.policyConfig.defaultRole || "member"),
      permissions:
        slug in app.policyConfig.roles
          ? app.policyConfig.roles[slug]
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
    default_role: app.policyConfig.defaultRole || "member",
    multiple_roles: app.policyConfig.multipleRoles,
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

export async function serializeOrgMember(
  signingKey: SigningKeyRecord,
  origin: string,
  member: OrgMembershipRecord,
  envRoles: Record<string, string[]>,
  customRoles: Record<string, string[]>,
) {
  const userSub = member.userId
    ? await computePairwiseSub(signingKey.pairwiseSecret, origin, member.userId)
    : null;
  const permissions = resolvePermissionsForRoles(member.roles, envRoles, customRoles);
  return {
    object: "organization_membership" as const,
    id: member.id,
    organization_id: member.orgId,
    user_sub: userSub,
    status: member.status,
    role: { slug: member.role },
    roles: member.roles.map((slug) => ({ slug })),
    permissions,
    custom_attributes: member.customAttributes,
    created_at: member.createdAt,
    updated_at: member.updatedAt,
  };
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
  if (err instanceof PqAuthError) {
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
