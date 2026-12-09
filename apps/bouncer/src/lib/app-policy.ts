import type { AccessTokenFormat } from "@/do";
import { validateMinAge } from "./age";
import {
  type AppAvatarConfig,
  AvatarConfigError,
  DEFAULT_APP_AVATAR_CONFIG,
  parseAppAvatarConfig,
} from "./avatar";
import {
  type AppAppearance,
  AppAppearanceError,
  parseAppAppearance,
} from "./app-appearance";
import { isValidEmail, normalizeEmail } from "./email-address";
import { canonicalizeRolesMap, normalizeRoleSlug } from "./policy";
import {
  DEFAULT_TEMP_ACCOUNT_TTL_SEC,
  type TemporaryAccountPow,
  TemporaryInputError,
  type TemporaryTokenFormat,
  validateTemporaryAccountPow,
  validateTemporaryAccountTtl,
  validateTemporaryTokenFormat,
} from "./temporary-account-core";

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
  orgs: boolean;
  /**
   * With `orgs`: each work email domain gets its own organization, whose first user is its admin
   * (lib/domain-orgs.ts). Off unless the policy says `auto_domain_orgs: true`.
   */
  autoDomainOrgs: boolean;
  defaultRole: string;
  multipleRoles: boolean;
  roles: Record<string, string[]>;
  requestName: boolean;
  requestUsername: boolean;
  minAge: number | null;
  /** Public native clients (loopback redirects, device flow) may use this origin as client_id. */
  nativeClients: boolean;
  /**
   * Where a device login of this app's native client may send the user back once they approve it
   * on `/device` (`parseDeviceReturnUri`, normalized): the login names one in `return_uri`, and the
   * approved card links to it. Empty unless the policy declares `device_return_uris`.
   */
  deviceReturnUris: string[];
  /** Format of access tokens minted for this app's resources and agents. */
  accessTokenFormat: AccessTokenFormat;
  /**
   * Other public apps' origins (e.g. `https://loopin.semistrict.com`) allowed to obtain delegated
   * access tokens for this app from their own single user login (via `additional_resources` + RFC
   * 8693 token exchange). Normalized, deduplicated, never includes this app's own origin.
   */
  trustedClients: string[];
  /**
   * The app's privacy policy, linked on the consent pages (`parsePrivacyPolicyUri`), or null when
   * it publishes none.
   */
  privacyPolicyUri: string | null;
  /**
   * The app's admins (and Bouncer's superadmin) may impersonate its users and enter its
   * organizations (lib/impersonation.ts). Off unless the policy says `impersonation_supported: true`.
   */
  impersonationSupported: boolean;
  /**
   * Allow unauthenticated CLIs/AI agents to provision short-lived temporary accounts via PoW
   * challenge and claim them via `/claim` (docs/temporary-accounts-design.md). Requires `nativeClients`.
   */
  temporaryAccounts: boolean;
  /** Unclaimed temporary account lifetime in seconds (300..86400, default 3600). */
  temporaryAccountTtlSec: number;
  /** Default access token format for temporary accounts (`"default"` or `"short"`, default `"default"`). */
  temporaryTokenFormat: TemporaryTokenFormat;
  /** Whether PoW is required for `POST /oauth/temporary` (`"required"` or `"optional"`, default `"required"`). */
  temporaryAccountPow: TemporaryAccountPow;
  /** Optional safe login/consent UI appearance overrides (verified public apps only). */
  appearance: AppAppearance | null;
  /** How users' avatars are generated in this app (lib/avatar.ts); Bouncer's defaults if unset. */
  avatar: AppAvatarConfig;
}

export const DEFAULT_APP_POLICY: AppPolicy = Object.freeze({
  name: null,
  waitlist: false,
  waitlistMode: "bouncer",
  admins: [],
  orgs: false,
  autoDomainOrgs: false,
  defaultRole: "member",
  multipleRoles: false,
  roles: {},
  requestName: false,
  requestUsername: false,
  minAge: null,
  nativeClients: false,
  deviceReturnUris: [],
  accessTokenFormat: "opaque",
  trustedClients: [],
  privacyPolicyUri: null,
  impersonationSupported: false,
  temporaryAccounts: false,
  temporaryAccountTtlSec: DEFAULT_TEMP_ACCOUNT_TTL_SEC,
  temporaryTokenFormat: "default",
  temporaryAccountPow: "required",
  appearance: null,
  avatar: DEFAULT_APP_AVATAR_CONFIG,
}) as AppPolicy;

const MAX_ADMINS = 50;
const MAX_NAME_LENGTH = 80;
/** The longest `privacy_policy_uri`, as written and as normalized. */
export const MAX_PRIVACY_POLICY_URI_LENGTH = 2048;
/** The longest `device_return_uris` entry, as written and as normalized. */
export const MAX_DEVICE_RETURN_URI_LENGTH = 2048;
const MAX_DEVICE_RETURN_URIS = 10;
/** The longest `trusted_clients` entry, as written and as normalized. */
export const MAX_TRUSTED_CLIENT_ORIGIN_LENGTH = 2048;
export const MAX_TRUSTED_CLIENTS = 20;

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

/*
 * Error messages name the field and the rule, never the rejected value: the policy is sealed
 * to Bouncer, and these messages reach whoever tries to sign in to the app.
 */

/**
 * Whitespace, a backslash or a control character: a URL parser would drop, encode or (a backslash)
 * read it as a slash silently.
 */
const WHITESPACE_OR_CONTROL = /[\s\\\u0000-\u001f\u007f-\u009f]/;
/**
 * Written with its scheme and a non-empty authority (`https://host`): a URL parser would otherwise
 * read `https:/privacy` or `https:privacy` as the host `privacy`, and `https:///legal.example/x`
 * as the host `legal.example`.
 */
const HTTP_URL_PREFIX = /^https?:\/\/[^/?#]/i;

/**
 * Validates the privacy policy link of the app at `appOrigin` and returns it normalized (its
 * WHATWG URL serialization, so a host is lowercase ASCII, punycode included). Any absolute `https`
 * URL is accepted, not only the app's own: apps host policies on docs sites and with legal vendors,
 * and the link reaches Bouncer only from the app itself. Plain `http` only on the app's own origin
 * when that is `http` (a private or loopback app). Never credentials, another scheme, whitespace,
 * backslashes, or more than 2048 characters. Test vector: docs/testdata/privacy-policy-uri-v1.json.
 */
export function parsePrivacyPolicyUri(raw: unknown, appOrigin: string): string {
  const invalid = (rule: string) => new AppPolicyError(`"privacy_policy_uri" must ${rule}`);
  if (typeof raw !== "string") throw invalid("be a string");
  if (raw.length > MAX_PRIVACY_POLICY_URI_LENGTH) {
    throw invalid(`be at most ${MAX_PRIVACY_POLICY_URI_LENGTH} characters`);
  }
  if (WHITESPACE_OR_CONTROL.test(raw)) {
    throw invalid("not contain whitespace, backslashes or control characters");
  }
  let url: URL;
  try {
    if (!HTTP_URL_PREFIX.test(raw)) throw new TypeError("no https:// prefix");
    url = new URL(raw);
  } catch {
    throw invalid("be an absolute URL starting with https://");
  }
  const ownHttpOrigin = url.protocol === "http:" && url.origin === appOrigin;
  if (url.protocol !== "https:" && !ownHttpOrigin) {
    throw invalid("be an https:// URL (or on the app's own http:// origin)");
  }
  if (url.username || url.password) throw invalid("not contain credentials");
  if (url.href.length > MAX_PRIVACY_POLICY_URI_LENGTH) {
    throw invalid(`be at most ${MAX_PRIVACY_POLICY_URI_LENGTH} characters once normalized`);
  }
  return url.href;
}

/** An RFC 3986 scheme and its colon, at the start: `browsish:`, `com.example.app:`, `https:`. */
const URI_SCHEME = /^([a-z][a-z0-9+.-]*):/i;
/**
 * Schemes the browser handles itself (scripts, inline documents, local files, other protocols and
 * other apps' handlers): a link to one would never mean "back to the app that asked".
 */
const BROWSER_SCHEMES = new Set([
  "about", "blob", "data", "file", "filesystem", "ftp", "intent", "javascript", "mailto", "sms",
  "tel", "vbscript", "view-source", "ws", "wss",
]);

/**
 * Validates a place a device login of the app at `appOrigin` may send the user back to once they
 * approve it (a `device_return_uris` entry, named `field` in errors) and returns it normalized (its
 * WHATWG URL serialization). Either a URL on the app's own origin (scheme, host and port exactly,
 * e.g. a page its desktop app claims as a universal link) or a custom scheme the app registers
 * (`browsish://signed-in`, `com.example.app:/done`), never a scheme the browser handles itself
 * (`BROWSER_SCHEMES`). Never credentials, whitespace, backslashes, or more than 2048 characters.
 * Test vector: docs/testdata/device-return-uri-v1.json.
 */
export function parseDeviceReturnUri(raw: unknown, appOrigin: string, field: string): string {
  const invalid = (rule: string) => new AppPolicyError(`${field} must ${rule}`);
  if (typeof raw !== "string") throw invalid("be a string");
  if (raw.length > MAX_DEVICE_RETURN_URI_LENGTH) {
    throw invalid(`be at most ${MAX_DEVICE_RETURN_URI_LENGTH} characters`);
  }
  if (WHITESPACE_OR_CONTROL.test(raw)) {
    throw invalid("not contain whitespace, backslashes or control characters");
  }
  const scheme = URI_SCHEME.exec(raw)?.[1].toLowerCase();
  if (!scheme) throw invalid("be an absolute URL with a scheme");
  if (BROWSER_SCHEMES.has(scheme)) throw invalid("not use a scheme the browser handles itself");
  const web = scheme === "http" || scheme === "https";
  let url: URL;
  try {
    if (web && !HTTP_URL_PREFIX.test(raw)) throw new TypeError("no authority");
    url = new URL(raw);
  } catch {
    throw invalid("be an absolute URL (an http(s) one written with its host)");
  }
  if (web && url.origin !== appOrigin) throw invalid("be on the app's own origin, or use a custom scheme");
  if (url.username || url.password) throw invalid("not contain credentials");
  if (url.href.length > MAX_DEVICE_RETURN_URI_LENGTH) {
    throw invalid(`be at most ${MAX_DEVICE_RETURN_URI_LENGTH} characters once normalized`);
  }
  return url.href;
}

/** The policy's `device_return_uris`, normalized, without duplicates, in the order written. */
function parseDeviceReturnUris(obj: Record<string, unknown>, appOrigin: string): string[] {
  const entries = optionalStringArray(obj, "device_return_uris", MAX_DEVICE_RETURN_URIS);
  const uris = entries.map((entry, index) =>
    parseDeviceReturnUri(entry, appOrigin, `"device_return_uris" entry ${index + 1}`),
  );
  return [...new Set(uris)];
}

function isLoopbackHost(hostname: string): boolean {
  return hostname === "localhost" || hostname === "127.0.0.1" || hostname === "[::1]";
}

function isLoopbackHttpOrigin(origin: string): boolean {
  try {
    const url = new URL(origin);
    return url.protocol === "http:" && isLoopbackHost(url.hostname) && url.port !== "";
  } catch {
    return false;
  }
}

/**
 * Validates one entry of `trusted_clients` for the app at `appOrigin` and returns it normalized
 * (`url.origin`, lowercased ASCII/punycode host, default port dropped). Must be an exact
 * `https://` origin on port 443 with no path, trailing slash, query, fragment, credentials,
 * wildcards, whitespace, backslashes, or control characters (or a loopback `http://` origin with
 * a port, strictly when `appOrigin` itself is a loopback `http://` origin).
 * Test vector: docs/testdata/trusted-client-origin-v1.json.
 */
export function parseTrustedClientOrigin(raw: unknown, appOrigin: string, field: string): string {
  const invalid = (rule: string) => new AppPolicyError(`${field} must ${rule}`);
  if (typeof raw !== "string") throw invalid("be a string");
  if (raw.length > MAX_TRUSTED_CLIENT_ORIGIN_LENGTH) {
    throw invalid(`be at most ${MAX_TRUSTED_CLIENT_ORIGIN_LENGTH} characters`);
  }
  if (WHITESPACE_OR_CONTROL.test(raw)) {
    throw invalid("not contain whitespace, backslashes or control characters");
  }
  if (raw.includes("*")) {
    throw invalid("not contain wildcards");
  }
  let url: URL;
  try {
    if (!HTTP_URL_PREFIX.test(raw)) throw new TypeError("no http(s):// prefix");
    url = new URL(raw);
  } catch {
    throw invalid("be an exact https:// origin");
  }
  if (url.username || url.password) {
    throw invalid("not contain credentials");
  }
  const afterScheme = raw.slice(url.protocol.length + 2);
  if (/[/?#]/.test(afterScheme)) {
    throw invalid("be an exact origin without path, query, fragment or trailing slash");
  }
  if (url.protocol === "https:") {
    if (url.port !== "") {
      throw invalid("use default HTTPS port 443");
    }
  } else if (url.protocol === "http:") {
    if (!(isLoopbackHttpOrigin(appOrigin) && isLoopbackHost(url.hostname) && url.port !== "")) {
      throw invalid("be an exact https:// origin");
    }
  } else {
    throw invalid("be an exact https:// origin");
  }
  if (url.origin.length > MAX_TRUSTED_CLIENT_ORIGIN_LENGTH) {
    throw invalid(`be at most ${MAX_TRUSTED_CLIENT_ORIGIN_LENGTH} characters once normalized`);
  }
  return url.origin;
}

/**
 * The policy's `trusted_clients`, normalized, without duplicates or self-entry, in the order
 * written.
 */
function parseTrustedClients(obj: Record<string, unknown>, appOrigin: string): string[] {
  const entries = optionalStringArray(obj, "trusted_clients", MAX_TRUSTED_CLIENTS);
  let normalizedAppOrigin = appOrigin;
  try {
    normalizedAppOrigin = new URL(appOrigin).origin;
  } catch {
    // Keep appOrigin as passed if not a URL.
  }
  const origins = entries
    .map((entry, index) =>
      parseTrustedClientOrigin(entry, appOrigin, `"trusted_clients" entry ${index + 1}`),
    )
    .filter((origin) => origin !== normalizedAppOrigin);
  return [...new Set(origins)];
}

/**
 * Fields Bouncer no longer reads. A policy may still carry one (published by an older SDK): it is
 * ignored, never an error, so the app keeps working until it republishes.
 * `allowed_domains`: the superadmin's global waitlist bypass (`waitlist-bypass.ts`) is the only
 * allowlist.
 */
const RETIRED_POLICY_FIELDS = ["allowed_domains"] as const;

/** The retired fields (see {@link RETIRED_POLICY_FIELDS}) a decrypted policy object carries. */
export function retiredPolicyFields(raw: unknown): string[] {
  if (!raw || typeof raw !== "object") return [];
  return RETIRED_POLICY_FIELDS.filter((field) => field in raw);
}

/**
 * Validates and normalizes a decrypted v1 policy object of the app at `appOrigin` (a public app's
 * origin, or the origin a private app registered). Fields it does not know, retired ones included,
 * are ignored.
 */
export function parseAppPolicy(raw: unknown, appOrigin: string): AppPolicy {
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
  for (const [index, item] of optionalStringArray(obj, "admins", MAX_ADMINS).entries()) {
    const email = normalizeEmail(item);
    if (!isValidEmail(email)) {
      throw new AppPolicyError(`"admins" entry ${index + 1} is not a valid email address`);
    }
    admins.add(email);
  }

  let defaultRole = "member";
  if (obj.default_role !== undefined && obj.default_role !== null) {
    if (typeof obj.default_role !== "string") {
      throw new AppPolicyError('"default_role" must be a string');
    }
    try {
      defaultRole = normalizeRoleSlug(obj.default_role);
    } catch {
      throw new AppPolicyError(
        '"default_role" must be 1-48 lowercase letters, digits, hyphens, or underscores',
      );
    }
  }

  let roles: Record<string, string[]> = {};
  if (obj.roles !== undefined && obj.roles !== null) {
    if (typeof obj.roles !== "object" || Array.isArray(obj.roles)) {
      throw new AppPolicyError('"roles" must map role slugs to permission arrays');
    }
    const rawRoles: Record<string, string[]> = {};
    for (const [index, [slug, perms]] of Object.entries(obj.roles as Record<string, unknown>).entries()) {
      if (!Array.isArray(perms) || !perms.every((p) => typeof p === "string")) {
        throw new AppPolicyError(`"roles" entry ${index + 1} must map to an array of permission strings`);
      }
      rawRoles[slug] = perms as string[];
    }
    try {
      roles = canonicalizeRolesMap(rawRoles) ?? {};
    } catch {
      throw new AppPolicyError(
        '"roles" must have at most 50 roles with slugs of 1-48 lowercase letters, digits, hyphens, or underscores, each with at most 100 permissions of lowercase letters, digits, colons, dots, hyphens, or underscores',
      );
    }
  }

  let accessTokenFormat: AccessTokenFormat = "opaque";
  if (obj.access_token_format !== undefined && obj.access_token_format !== null) {
    if (obj.access_token_format !== "opaque" && obj.access_token_format !== "jwt") {
      throw new AppPolicyError('"access_token_format" must be "opaque" or "jwt"');
    }
    accessTokenFormat = obj.access_token_format;
  }

  let minAge: number | null;
  try {
    minAge = validateMinAge(obj.min_age);
  } catch {
    throw new AppPolicyError('"min_age" must be an integer between 1 and 120');
  }

  const privacyPolicyUri =
    obj.privacy_policy_uri === undefined || obj.privacy_policy_uri === null
      ? null
      : parsePrivacyPolicyUri(obj.privacy_policy_uri, appOrigin);

  const nativeClients = optionalBoolean(obj, "native_clients");
  const deviceReturnUris = parseDeviceReturnUris(obj, appOrigin);
  if (deviceReturnUris.length > 0 && !nativeClients) {
    throw new AppPolicyError('"device_return_uris" needs "native_clients": true');
  }
  const trustedClients = parseTrustedClients(obj, appOrigin);

  const orgs = optionalBoolean(obj, "orgs");
  const autoDomainOrgs = optionalBoolean(obj, "auto_domain_orgs");
  if (autoDomainOrgs && !orgs) {
    throw new AppPolicyError('"auto_domain_orgs" needs "orgs": true');
  }

  const temporaryAccounts = optionalBoolean(obj, "temporary_accounts");
  if (temporaryAccounts && !nativeClients) {
    throw new AppPolicyError('"temporary_accounts" needs "native_clients": true');
  }
  const hasTempTtl =
    obj.temporary_account_ttl_seconds !== undefined && obj.temporary_account_ttl_seconds !== null;
  if (hasTempTtl && !temporaryAccounts) {
    throw new AppPolicyError('"temporary_account_ttl_seconds" needs "temporary_accounts": true');
  }
  let temporaryAccountTtlSec = DEFAULT_TEMP_ACCOUNT_TTL_SEC;
  if (hasTempTtl) {
    try {
      temporaryAccountTtlSec = validateTemporaryAccountTtl(obj.temporary_account_ttl_seconds);
    } catch (err) {
      throw new AppPolicyError(
        err instanceof TemporaryInputError
          ? err.message
          : '"temporary_account_ttl_seconds" must be an integer between 300 and 86400',
      );
    }
  }

  const hasTempTokenFormat =
    obj.temporary_token_format !== undefined && obj.temporary_token_format !== null;
  if (hasTempTokenFormat && !temporaryAccounts) {
    throw new AppPolicyError('"temporary_token_format" needs "temporary_accounts": true');
  }
  let temporaryTokenFormat: TemporaryTokenFormat = "default";
  if (hasTempTokenFormat) {
    try {
      temporaryTokenFormat = validateTemporaryTokenFormat(obj.temporary_token_format);
    } catch (err) {
      throw new AppPolicyError(
        err instanceof TemporaryInputError
          ? err.message
          : '"temporary_token_format" must be "default" or "short"',
      );
    }
  }

  const hasTempPow =
    obj.temporary_account_pow !== undefined && obj.temporary_account_pow !== null;
  if (hasTempPow && !temporaryAccounts) {
    throw new AppPolicyError('"temporary_account_pow" needs "temporary_accounts": true');
  }
  let temporaryAccountPow: TemporaryAccountPow = "required";
  if (hasTempPow) {
    try {
      temporaryAccountPow = validateTemporaryAccountPow(obj.temporary_account_pow);
    } catch (err) {
      throw new AppPolicyError(
        err instanceof TemporaryInputError
          ? err.message
          : '"temporary_account_pow" must be "required" or "optional"',
      );
    }
  }

  let appearance: AppAppearance | null = null;
  if (obj.appearance !== undefined && obj.appearance !== null) {
    try {
      appearance = parseAppAppearance(obj.appearance, appOrigin);
    } catch (err) {
      throw new AppPolicyError(
        err instanceof AppAppearanceError ? err.message : '"appearance" is invalid',
      );
    }
  }

  let avatar = DEFAULT_APP_AVATAR_CONFIG;
  if (obj.avatar !== undefined && obj.avatar !== null) {
    try {
      avatar = parseAppAvatarConfig(obj.avatar);
    } catch (err) {
      throw new AppPolicyError(err instanceof AvatarConfigError ? err.message : '"avatar" is invalid');
    }
  }

  return {
    name,
    waitlist: optionalBoolean(obj, "waitlist"),
    waitlistMode,
    admins: Array.from(admins).sort(),
    orgs,
    autoDomainOrgs,
    defaultRole,
    multipleRoles: optionalBoolean(obj, "multiple_roles"),
    roles,
    requestName: optionalBoolean(obj, "request_name"),
    requestUsername: optionalBoolean(obj, "request_username"),
    minAge,
    nativeClients,
    deviceReturnUris,
    accessTokenFormat,
    trustedClients,
    privacyPolicyUri,
    impersonationSupported: optionalBoolean(obj, "impersonation_supported"),
    temporaryAccounts,
    temporaryAccountTtlSec,
    temporaryTokenFormat,
    temporaryAccountPow,
    appearance,
    avatar,
  };
}

/** True when the policy lists `email` as an admin. */
export function isPolicyAdmin(policy: AppPolicy, email: string): boolean {
  return policy.admins.includes(normalizeEmail(email));
}
