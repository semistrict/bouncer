import { base64UrlDecode, base64UrlEncode, sha256Base64Url } from "./crypto";

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export const BUILTIN_ADMIN_PERMISSIONS = [
  "org:manage",
  "org:members:manage",
  "org:roles:manage",
] as const;

export const ROLE_SLUG_RE = /^[a-z0-9][a-z0-9_-]{0,47}$/;
export const PERMISSION_SLUG_RE = /^[a-z0-9][a-z0-9:._-]{0,63}$/;

export type WaitlistMode = "bouncer" | "app";

export interface CanonicalPolicy {
  v: 1;
  waitlist: boolean;
  admin_hashes: string[];
  allowed_domain_hashes?: string[];
  waitlist_mode?: "app";
  orgs?: boolean;
  default_role?: string;
  multiple_roles?: boolean;
  roles?: Record<string, string[]>;
}

export interface PolicyCommitment {
  v: 1;
  waitlist: boolean;
  waitlist_mode?: "app";
  orgs?: boolean;
  default_role?: string;
  multiple_roles?: boolean;
  roles?: Record<string, string[]>;
}

export interface ComputedPolicy {
  policy: CanonicalPolicy;
  canonicalJson: string;
  commitmentJson: string;
  encoded: string;
  policyHash: string;
}

export interface PolicyRoleConfig {
  allowedDomainHashes: string[];
  waitlistMode: WaitlistMode;
  orgs: boolean;
  defaultRole: string;
  multipleRoles: boolean;
  roles: Record<string, string[]>;
}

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

export function canonicalizeRolesMap(
  roles?: Record<string, string[]>,
): Record<string, string[]> | undefined {
  if (!roles) return undefined;
  const entries = Object.entries(roles);
  if (entries.length === 0) return undefined;
  if (entries.length > 50) {
    throw new Error("At most 50 environment roles may be declared in bouncer_policy");
  }
  const sortedKeys = entries.map(([k]) => normalizeRoleSlug(k)).sort();
  const out: Record<string, string[]> = {};
  for (const key of sortedKeys) {
    const rawPerms = roles[key] ?? entries.find(([k]) => k.trim().toLowerCase() === key)?.[1] ?? [];
    if (!Array.isArray(rawPerms) || rawPerms.length > 100) {
      throw new Error(`Invalid permissions array for role "${key}"`);
    }
    out[key] = normalizePermissions(rawPerms);
  }
  return out;
}

export async function hashAdminEmail(origin: string, email: string): Promise<string> {
  return sha256Base64Url(`bouncer:admin:v1:${origin}:${email.trim().toLowerCase()}`);
}

export function normalizeAllowedDomain(domain: string): string {
  return domain.trim().toLowerCase().replace(/^@+/, "");
}

export async function hashAllowedDomain(origin: string, domain: string): Promise<string> {
  return sha256Base64Url(`bouncer:domain:v1:${origin}:${normalizeAllowedDomain(domain)}`);
}

export async function computePolicy(input: {
  waitlist: boolean;
  adminHashes: string[];
  allowedDomainHashes?: string[];
  waitlistMode?: WaitlistMode;
  orgs?: boolean;
  defaultRole?: string;
  multipleRoles?: boolean;
  roles?: Record<string, string[]>;
}): Promise<ComputedPolicy> {
  const uniqueSorted = Array.from(new Set(input.adminHashes.filter(Boolean))).sort();
  const uniqueSortedDomains = Array.from(
    new Set((input.allowedDomainHashes ?? []).filter(Boolean)),
  ).sort();
  const policy: CanonicalPolicy = {
    v: 1,
    waitlist: Boolean(input.waitlist),
    admin_hashes: uniqueSorted,
  };

  if (uniqueSortedDomains.length > 0) {
    policy.allowed_domain_hashes = uniqueSortedDomains;
  }
  if (input.waitlistMode === "app") {
    policy.waitlist_mode = "app";
  }
  if (input.orgs) {
    policy.orgs = true;
  }
  if (input.defaultRole) {
    const normDefault = normalizeRoleSlug(input.defaultRole);
    if (normDefault !== "member") {
      policy.default_role = normDefault;
    }
  }
  if (input.multipleRoles) {
    policy.multiple_roles = true;
  }
  const canonicalRoles = canonicalizeRolesMap(input.roles);
  if (canonicalRoles) {
    policy.roles = canonicalRoles;
  }

  const canonicalJson = JSON.stringify(policy);
  const commitment: PolicyCommitment = {
    v: 1,
    waitlist: policy.waitlist,
    ...(policy.waitlist_mode ? { waitlist_mode: policy.waitlist_mode } : {}),
    ...(policy.orgs ? { orgs: policy.orgs } : {}),
    ...(policy.default_role ? { default_role: policy.default_role } : {}),
    ...(policy.multiple_roles ? { multiple_roles: policy.multiple_roles } : {}),
    ...(policy.roles ? { roles: policy.roles } : {}),
  };
  const commitmentJson = JSON.stringify(commitment);
  const encoded = base64UrlEncode(encoder.encode(canonicalJson));
  const policyHash = await sha256Base64Url(commitmentJson);
  return { policy, canonicalJson, commitmentJson, encoded, policyHash };
}

export async function parseAndVerifyEncodedPolicy(
  encodedPolicy: string | null | undefined,
): Promise<ComputedPolicy> {
  if (!encodedPolicy) {
    return computePolicy({ waitlist: false, adminHashes: [] });
  }
  if (encodedPolicy.length > 16384) {
    throw new Error("bouncer_policy parameter is too large");
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(decoder.decode(base64UrlDecode(encodedPolicy)));
  } catch {
    throw new Error("Invalid bouncer_policy encoding");
  }
  if (!parsed || typeof parsed !== "object") {
    throw new Error("Invalid bouncer_policy object");
  }
  const obj = parsed as {
    v?: unknown;
    waitlist?: unknown;
    admin_hashes?: unknown;
    allowed_domain_hashes?: unknown;
    waitlist_mode?: unknown;
    orgs?: unknown;
    default_role?: unknown;
    multiple_roles?: unknown;
    roles?: unknown;
  };
  if (obj.v !== 1) {
    throw new Error("Unsupported bouncer_policy version");
  }
  if (typeof obj.waitlist !== "boolean") {
    throw new Error("Invalid bouncer_policy waitlist flag");
  }
  if (
    !Array.isArray(obj.admin_hashes) ||
    obj.admin_hashes.length > 50 ||
    !obj.admin_hashes.every((h) => typeof h === "string" && /^[A-Za-z0-9_-]{32,64}$/.test(h))
  ) {
    throw new Error("Invalid bouncer_policy admin_hashes");
  }
  let allowedDomainHashes: string[] | undefined;
  if (obj.allowed_domain_hashes !== undefined) {
    if (
      !Array.isArray(obj.allowed_domain_hashes) ||
      obj.allowed_domain_hashes.length > 50 ||
      !obj.allowed_domain_hashes.every(
        (h) => typeof h === "string" && /^[A-Za-z0-9_-]{32,64}$/.test(h),
      )
    ) {
      throw new Error("Invalid bouncer_policy allowed_domain_hashes");
    }
    allowedDomainHashes = obj.allowed_domain_hashes;
  }
  let waitlistMode: WaitlistMode | undefined;
  if (obj.waitlist_mode !== undefined) {
    if (obj.waitlist_mode !== "bouncer" && obj.waitlist_mode !== "app") {
      throw new Error('Invalid bouncer_policy waitlist_mode (expected "bouncer" or "app")');
    }
    waitlistMode = obj.waitlist_mode;
  }
  if (obj.orgs !== undefined && typeof obj.orgs !== "boolean") {
    throw new Error("Invalid bouncer_policy orgs flag");
  }
  if (obj.default_role !== undefined && typeof obj.default_role !== "string") {
    throw new Error("Invalid bouncer_policy default_role");
  }
  if (obj.multiple_roles !== undefined && typeof obj.multiple_roles !== "boolean") {
    throw new Error("Invalid bouncer_policy multiple_roles flag");
  }
  let roles: Record<string, string[]> | undefined;
  if (obj.roles !== undefined) {
    if (!obj.roles || typeof obj.roles !== "object" || Array.isArray(obj.roles)) {
      throw new Error("Invalid bouncer_policy roles map");
    }
    const rawMap = obj.roles as Record<string, unknown>;
    roles = {};
    for (const [k, v] of Object.entries(rawMap)) {
      if (!Array.isArray(v) || !v.every((item) => typeof item === "string")) {
        throw new Error(`Invalid permissions list for role "${k}"`);
      }
      roles[k] = v;
    }
  }

  return computePolicy({
    waitlist: obj.waitlist,
    adminHashes: obj.admin_hashes,
    allowedDomainHashes,
    waitlistMode,
    orgs: obj.orgs,
    defaultRole: obj.default_role,
    multipleRoles: obj.multiple_roles,
    roles,
  });
}

export function extractPolicyRoleConfig(policy: CanonicalPolicy): PolicyRoleConfig {
  return {
    allowedDomainHashes: policy.allowed_domain_hashes ?? [],
    waitlistMode: policy.waitlist_mode === "app" ? "app" : "bouncer",
    orgs: Boolean(policy.orgs),
    defaultRole: policy.default_role || "member",
    multipleRoles: Boolean(policy.multiple_roles),
    roles: policy.roles ?? {},
  };
}

/**
 * Evaluates the flattened, deduplicated, sorted permission slugs granted by a
 * membership's assigned role slugs across environment roles and org custom roles.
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

export async function emailMatchesAdminHashes(
  origin: string,
  email: string,
  adminHashes: string[],
): Promise<boolean> {
  if (!adminHashes.length) return false;
  const h = await hashAdminEmail(origin, email);
  return adminHashes.includes(h);
}

export async function emailMatchesAllowedDomainHashes(
  origin: string,
  email: string,
  allowedDomainHashes: string[],
): Promise<boolean> {
  if (!allowedDomainHashes.length) return false;
  const at = email.lastIndexOf("@");
  if (at <= 0) return false;
  const domain = email.slice(at + 1).trim().toLowerCase();
  if (!domain) return false;
  const h = await hashAllowedDomain(origin, domain);
  return allowedDomainHashes.includes(h);
}
