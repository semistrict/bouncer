import type { OrgCustomRoleRecord } from "@/do";
import type { AppPolicy } from "./app-policy";

/**
 * Role and permission slugs shared by app policies, organizations and OAuth clients.
 */

export const BUILTIN_ADMIN_PERMISSIONS = [
  "org:manage",
  "org:members:manage",
  "org:roles:manage",
] as const;

export const ROLE_SLUG_RE = /^[a-z0-9][a-z0-9_-]{0,47}$/;
export const PERMISSION_SLUG_RE = /^[a-z0-9][a-z0-9:._-]{0,63}$/;

export function normalizeRoleSlug(slug: string): string {
  const clean = slug.trim().toLowerCase();
  if (!ROLE_SLUG_RE.test(clean)) {
    throw new Error(
      `Invalid role slug "${slug}": use 1-48 lowercase letters, digits, hyphens, or underscores`,
    );
  }
  return clean;
}

export function normalizePermissions(perms: string[]): string[] {
  const unique = new Set<string>();
  for (const raw of perms) {
    const p = raw.trim().toLowerCase();
    if (!p) continue;
    if (!PERMISSION_SLUG_RE.test(p)) {
      throw new Error(
        `Invalid permission slug "${raw}": use lowercase letters, digits, colons, dots, hyphens, or underscores`,
      );
    }
    unique.add(p);
  }
  return Array.from(unique).sort();
}

/** Normalizes a role → permissions map: slugs validated, keys sorted, permissions deduplicated. */
export function canonicalizeRolesMap(
  roles?: Record<string, string[]>,
): Record<string, string[]> | undefined {
  if (!roles) return undefined;
  const entries = Object.entries(roles);
  if (entries.length === 0) return undefined;
  if (entries.length > 50) {
    throw new Error("At most 50 roles may be declared");
  }
  const out: Record<string, string[]> = {};
  for (const [rawKey, rawPerms] of entries) {
    const key = normalizeRoleSlug(rawKey);
    if (!Array.isArray(rawPerms) || rawPerms.length > 100) {
      throw new Error(`Invalid permissions array for role "${key}"`);
    }
    out[key] = normalizePermissions(rawPerms);
  }
  return Object.fromEntries(Object.entries(out).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)));
}

/**
 * Evaluates the flattened, deduplicated, sorted permission slugs granted by a
 * membership's assigned role slugs across app roles and org custom roles.
 */
export function resolvePermissionsForRoles(
  roleSlugs: string[],
  envRoles: Record<string, string[]>,
  orgCustomRoles: Record<string, string[]> = {},
): string[] {
  const perms = new Set<string>();
  for (const slug of roleSlugs) {
    if (slug in orgCustomRoles) {
      for (const p of orgCustomRoles[slug]) perms.add(p);
    }
    if (slug in envRoles) {
      for (const p of envRoles[slug]) perms.add(p);
    } else if (slug === "admin") {
      // Built-in admin permissions when not explicitly overridden in envRoles
      for (const p of BUILTIN_ADMIN_PERMISSIONS) perms.add(p);
    }
  }
  return Array.from(perms).sort();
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
