import { base64UrlEncode } from "./pkce.js";

const encoder = new TextEncoder();

const ROLE_SLUG_RE = /^[a-z0-9][a-z0-9_-]{0,47}$/;
const PERMISSION_SLUG_RE = /^[a-z0-9][a-z0-9:._-]{0,63}$/;

export type WaitlistMode = "bouncer" | "app";

export interface CanonicalBouncerPolicy {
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
  allowed_domain_hashes?: string[];
  waitlist_mode?: "app";
  orgs?: boolean;
  default_role?: string;
  multiple_roles?: boolean;
  roles?: Record<string, string[]>;
}

export interface ComputedBouncerPolicy {
  policy: CanonicalBouncerPolicy;
  canonicalJson: string;
  commitmentJson: string;
  encoded: string;
  policyHash: string;
}

async function sha256Base64Url(input: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(input));
  return base64UrlEncode(digest);
}

function normalizeRoleSlug(slug: string): string {
  const clean = slug.trim().toLowerCase();
  if (!ROLE_SLUG_RE.test(clean)) {
    throw new Error(
      `Invalid role slug "${slug}": use 1-48 lowercase letters, digits, hyphens, or underscores`,
    );
  }
  return clean;
}

function normalizePermissions(perms: string[]): string[] {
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

function canonicalizeRolesMap(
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
    const rawPerms =
      roles[key] ?? entries.find(([k]) => k.trim().toLowerCase() === key)?.[1] ?? [];
    out[key] = normalizePermissions(rawPerms);
  }
  return out;
}

/**
 * Computes the salted SHA-256 hash of an admin email scoped to an origin: the `admin_hash`
 * Bouncer puts in tokens for that admin (identical to the server's `hashAdminEmail`). Hash your
 * own admins with it to check a token's `admin_hash` (`expectedAdminHashes`).
 */
export async function hashAdminEmail(origin: string, email: string): Promise<string> {
  return sha256Base64Url(`bouncer:admin:v1:${origin}:${email.trim().toLowerCase()}`);
}

/**
 * Computes the salted SHA-256 hash of an allowed email domain scoped to an origin.
 * Identical to Bouncer server's `hashAllowedDomain`.
 *
 * @deprecated Only the legacy `bouncer_policy` flow hashes domains locally; `BouncerClient`
 * sends `allowedDomains` in the `POST /oauth/config` body.
 */
export async function hashAllowedDomain(origin: string, domain: string): Promise<string> {
  const clean = domain.trim().toLowerCase().replace(/^@+/, "");
  return sha256Base64Url(`bouncer:domain:v1:${origin}:${clean}`);
}

/**
 * Computes the canonical `bouncer_policy` query/body value and its SHA-256 `policy_hash`.
 *
 * @deprecated Legacy `bouncer_policy` flow only. `BouncerClient` registers its config with
 * `POST /oauth/config` and sends a `config_id` instead.
 */
export async function computeBouncerPolicy(options: {
  origin: string;
  waitlist?: boolean;
  admins?: string[];
  allowedDomains?: string[];
  waitlistMode?: WaitlistMode;
  orgs?: boolean;
  defaultRole?: string;
  multipleRoles?: boolean;
  roles?: Record<string, string[]>;
}): Promise<ComputedBouncerPolicy> {
  const adminEmails = (options.admins ?? [])
    .map((e) => e.trim().toLowerCase())
    .filter(Boolean);

  const hashes = await Promise.all(
    adminEmails.map((email) => hashAdminEmail(options.origin, email)),
  );
  const uniqueSorted = Array.from(new Set(hashes)).sort();

  const domains = (options.allowedDomains ?? [])
    .map((d) => d.trim().toLowerCase().replace(/^@+/, ""))
    .filter(Boolean);
  const domainHashes = await Promise.all(
    domains.map((domain) => hashAllowedDomain(options.origin, domain)),
  );
  const uniqueSortedDomains = Array.from(new Set(domainHashes)).sort();

  const policy: CanonicalBouncerPolicy = {
    v: 1,
    waitlist: Boolean(options.waitlist),
    admin_hashes: uniqueSorted,
  };

  if (uniqueSortedDomains.length > 0) {
    policy.allowed_domain_hashes = uniqueSortedDomains;
  }
  if (options.waitlistMode === "app") {
    policy.waitlist_mode = "app";
  }
  if (options.orgs) {
    policy.orgs = true;
  }
  if (options.defaultRole) {
    const normDefault = normalizeRoleSlug(options.defaultRole);
    if (normDefault !== "member") {
      policy.default_role = normDefault;
    }
  }
  if (options.multipleRoles) {
    policy.multiple_roles = true;
  }
  const canonicalRoles = canonicalizeRolesMap(options.roles);
  if (canonicalRoles) {
    policy.roles = canonicalRoles;
  }

  const canonicalJson = JSON.stringify(policy);
  const commitment: PolicyCommitment = {
    v: 1,
    waitlist: policy.waitlist,
    ...(policy.allowed_domain_hashes ? { allowed_domain_hashes: policy.allowed_domain_hashes } : {}),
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
