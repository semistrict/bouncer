import { validateMinAge } from "./age";
import { emailDomain, isValidEmail, normalizeEmail } from "./email-address";
import { isBarePublicSuffix } from "./host-display";
import { canonicalizeRolesMap, normalizeRoleSlug } from "./policy";

/**
 * An app's policy: the decrypted plaintext of the `policy` field of its
 * `/.well-known/bouncer.json` (version 1, see `docs/app-protocol.md`), normalized.
 */
export interface AppPolicy {
  /** Display name, or null to use the hostname. */
  name: string | null;
  waitlist: boolean;
  waitlistMode: "bouncer" | "app";
  /** Lowercased admin emails. */
  admins: string[];
  /** Lowercased email domains that skip the waitlist. */
  allowedDomains: string[];
  orgs: boolean;
  defaultRole: string;
  multipleRoles: boolean;
  roles: Record<string, string[]>;
  requestName: boolean;
  requestUsername: boolean;
  minAge: number | null;
  /** Public native clients (loopback redirects, device flow) may use this origin as client_id. */
  nativeClients: boolean;
}

export const DEFAULT_APP_POLICY: AppPolicy = Object.freeze({
  name: null,
  waitlist: false,
  waitlistMode: "bouncer",
  admins: [],
  allowedDomains: [],
  orgs: false,
  defaultRole: "member",
  multipleRoles: false,
  roles: {},
  requestName: false,
  requestUsername: false,
  minAge: null,
  nativeClients: false,
}) as AppPolicy;

const MAX_ADMINS = 50;
const MAX_ALLOWED_DOMAINS = 50;
const MAX_NAME_LENGTH = 80;
const DOMAIN_RE =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

export class AppPolicyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "AppPolicyError";
  }
}

function optionalBoolean(obj: Record<string, unknown>, key: string): boolean {
  const value = obj[key];
  if (value === undefined || value === null) return false;
  if (typeof value !== "boolean") {
    throw new AppPolicyError(`"${key}" must be a boolean`);
  }
  return value;
}

function optionalStringArray(obj: Record<string, unknown>, key: string, max: number): string[] {
  const value = obj[key];
  if (value === undefined || value === null) return [];
  if (!Array.isArray(value) || !value.every((v) => typeof v === "string")) {
    throw new AppPolicyError(`"${key}" must be an array of strings`);
  }
  if (value.length > max) {
    throw new AppPolicyError(`At most ${max} "${key}" may be configured`);
  }
  return value as string[];
}

function rethrow(err: unknown): never {
  throw new AppPolicyError(err instanceof Error ? err.message : String(err));
}

/** Validates and normalizes a decrypted v1 policy object. */
export function parseAppPolicy(raw: unknown): AppPolicy {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new AppPolicyError("Policy must be a JSON object");
  }
  const obj = raw as Record<string, unknown>;
  if (obj.v !== 1) {
    throw new AppPolicyError('Unsupported policy version (expected "v": 1)');
  }

  let name: string | null = null;
  if (obj.name !== undefined && obj.name !== null) {
    if (typeof obj.name !== "string") {
      throw new AppPolicyError('"name" must be a string');
    }
    const trimmed = obj.name.trim();
    if (trimmed.length > MAX_NAME_LENGTH) {
      throw new AppPolicyError(`"name" must be at most ${MAX_NAME_LENGTH} characters`);
    }
    name = trimmed || null;
  }

  let waitlistMode: AppPolicy["waitlistMode"] = "bouncer";
  if (obj.waitlist_mode !== undefined && obj.waitlist_mode !== null) {
    if (obj.waitlist_mode !== "bouncer" && obj.waitlist_mode !== "app") {
      throw new AppPolicyError('"waitlist_mode" must be "bouncer" or "app"');
    }
    waitlistMode = obj.waitlist_mode;
  }

  const admins = new Set<string>();
  for (const item of optionalStringArray(obj, "admins", MAX_ADMINS)) {
    const email = normalizeEmail(item);
    if (!isValidEmail(email)) {
      throw new AppPolicyError(`Invalid admin email: "${item}"`);
    }
    admins.add(email);
  }

  const allowedDomains = new Set<string>();
  for (const item of optionalStringArray(obj, "allowed_domains", MAX_ALLOWED_DOMAINS)) {
    const domain = item.trim().toLowerCase().replace(/^@+/, "");
    if (!DOMAIN_RE.test(domain) || isBarePublicSuffix(domain)) {
      throw new AppPolicyError(`Invalid allowed domain: "${item}"`);
    }
    allowedDomains.add(domain);
  }

  let defaultRole = "member";
  if (obj.default_role !== undefined && obj.default_role !== null) {
    if (typeof obj.default_role !== "string") {
      throw new AppPolicyError('"default_role" must be a string');
    }
    try {
      defaultRole = normalizeRoleSlug(obj.default_role);
    } catch (err) {
      rethrow(err);
    }
  }

  let roles: Record<string, string[]> = {};
  if (obj.roles !== undefined && obj.roles !== null) {
    if (typeof obj.roles !== "object" || Array.isArray(obj.roles)) {
      throw new AppPolicyError('"roles" must map role slugs to permission arrays');
    }
    const rawRoles: Record<string, string[]> = {};
    for (const [slug, perms] of Object.entries(obj.roles as Record<string, unknown>)) {
      if (!Array.isArray(perms) || !perms.every((p) => typeof p === "string")) {
        throw new AppPolicyError(`Invalid permissions list for role "${slug}"`);
      }
      rawRoles[slug] = perms as string[];
    }
    try {
      roles = canonicalizeRolesMap(rawRoles) ?? {};
    } catch (err) {
      rethrow(err);
    }
  }

  let minAge: number | null;
  try {
    minAge = validateMinAge(obj.min_age);
  } catch (err) {
    rethrow(err);
  }

  return {
    name,
    waitlist: optionalBoolean(obj, "waitlist"),
    waitlistMode,
    admins: Array.from(admins).sort(),
    allowedDomains: Array.from(allowedDomains).sort(),
    orgs: optionalBoolean(obj, "orgs"),
    defaultRole,
    multipleRoles: optionalBoolean(obj, "multiple_roles"),
    roles,
    requestName: optionalBoolean(obj, "request_name"),
    requestUsername: optionalBoolean(obj, "request_username"),
    minAge,
    nativeClients: optionalBoolean(obj, "native_clients"),
  };
}

/** True when the policy lists `email` as an admin. */
export function isPolicyAdmin(policy: AppPolicy, email: string): boolean {
  return policy.admins.includes(normalizeEmail(email));
}

/** True when `email`'s domain is one of the policy's allowed domains. */
export function isPolicyDomainAllowed(policy: AppPolicy, email: string): boolean {
  const domain = emailDomain(email);
  return Boolean(domain) && policy.allowedDomains.includes(domain);
}
