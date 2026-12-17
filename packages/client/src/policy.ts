import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { AVATAR_SHAPES, AVATAR_STYLES, type AvatarStyle, isAvatarPalette, isAvatarShape, isAvatarStyle } from "./avatar.js";
import { base64UrlDecode, base64UrlEncode } from "./pkce.js";
import {
  type AppearanceBackgroundStyle,
  type AppearanceColorScheme,
  type AppearanceFonts,
  type AppearancePalette,
  type AppearanceRadius,
  type AppearanceStyle,
  type BouncerAppearanceConfig,
  type BouncerAvatarConfig,
  BouncerError,
  type BouncerClientConfig,
  type BouncerPolicy,
  type BouncerPolicyAppearance,
  type BouncerPolicyAvatar,
  type JwksDocument,
  type PublicJwk,
  type SealedPolicy,
} from "./types.js";

const POLICY_SEAL_ALG = "ML-KEM-768+A256GCM";
const ML_KEM_768_PUBLIC_KEY_BYTES = 1184;
const AES_GCM_IV_BYTES = 12;

const encoder = new TextEncoder();

/** The longest `privacyPolicyUri`, as written and as normalized. */
const MAX_PRIVACY_POLICY_URI_LENGTH = 2048;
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
 * Validates `privacyPolicyUri` for the app at `origin` exactly as Bouncer does, and returns it
 * normalized (its WHATWG URL serialization): any absolute `https` URL, or one on the app's own
 * origin when that is plain `http` (a private or loopback app); never credentials, another scheme,
 * whitespace, backslashes, or more than 2048 characters. Test vector: docs/testdata/privacy-policy-uri-v1.json.
 */
export function normalizePrivacyPolicyUri(input: unknown, origin: string): string {
  const invalid = (rule: string) => new BouncerError("invalid_config", `privacyPolicyUri must ${rule}`);
  if (typeof input !== "string") throw invalid("be a string");
  if (input.length > MAX_PRIVACY_POLICY_URI_LENGTH) {
    throw invalid(`be at most ${MAX_PRIVACY_POLICY_URI_LENGTH} characters`);
  }
  if (WHITESPACE_OR_CONTROL.test(input)) {
    throw invalid("not contain whitespace, backslashes or control characters");
  }
  let url: URL;
  try {
    if (!HTTP_URL_PREFIX.test(input)) throw new TypeError("no https:// prefix");
    url = new URL(input);
  } catch {
    throw invalid("be an absolute URL starting with https://");
  }
  const ownHttpOrigin = url.protocol === "http:" && url.origin === origin;
  if (url.protocol !== "https:" && !ownHttpOrigin) {
    throw invalid(`be an https:// URL (or on the app's own origin ${origin})`);
  }
  if (url.username || url.password) throw invalid("not contain credentials");
  if (url.href.length > MAX_PRIVACY_POLICY_URI_LENGTH) {
    throw invalid(`be at most ${MAX_PRIVACY_POLICY_URI_LENGTH} characters once normalized`);
  }
  return url.href;
}

/** The longest `deviceReturnUris` entry, as written and as normalized. */
const MAX_DEVICE_RETURN_URI_LENGTH = 2048;
const MAX_DEVICE_RETURN_URIS = 10;
/** An RFC 3986 scheme and its colon, at the start: `myapp:`, `com.example.app:`, `https:`. */
const URI_SCHEME = /^([a-z][a-z0-9+.-]*):/i;
/** Schemes the browser handles itself: a link to one never means "back to the app". */
const BROWSER_SCHEMES = new Set([
  "about", "blob", "data", "file", "filesystem", "ftp", "intent", "javascript", "mailto", "sms",
  "tel", "vbscript", "view-source", "ws", "wss",
]);

/**
 * Validates a `deviceReturnUris` entry for the app at `origin` exactly as Bouncer does, and returns
 * it normalized (its WHATWG URL serialization): a URL on the app's own origin, or a custom scheme
 * that is not one the browser handles itself; never credentials, whitespace, backslashes, or more
 * than 2048 characters. Test vector: docs/testdata/device-return-uri-v1.json.
 */
export function normalizeDeviceReturnUri(input: unknown, origin: string): string {
  const invalid = (rule: string) => new BouncerError("invalid_config", `deviceReturnUris entries must ${rule}`);
  if (typeof input !== "string") throw invalid("be strings");
  if (input.length > MAX_DEVICE_RETURN_URI_LENGTH) {
    throw invalid(`be at most ${MAX_DEVICE_RETURN_URI_LENGTH} characters`);
  }
  if (WHITESPACE_OR_CONTROL.test(input)) {
    throw invalid("not contain whitespace, backslashes or control characters");
  }
  const scheme = URI_SCHEME.exec(input)?.[1].toLowerCase();
  if (!scheme) throw invalid("be absolute URLs with a scheme");
  if (BROWSER_SCHEMES.has(scheme)) throw invalid(`not use ${scheme}: (a scheme the browser handles itself)`);
  const web = scheme === "http" || scheme === "https";
  let url: URL;
  try {
    if (web && !HTTP_URL_PREFIX.test(input)) throw new TypeError("no authority");
    url = new URL(input);
  } catch {
    throw invalid("be absolute URLs (an http(s) one written with its host)");
  }
  if (web && url.origin !== origin) throw invalid(`be on the app's own origin ${origin}, or use a custom scheme`);
  if (url.username || url.password) throw invalid("not contain credentials");
  if (url.href.length > MAX_DEVICE_RETURN_URI_LENGTH) {
    throw invalid(`be at most ${MAX_DEVICE_RETURN_URI_LENGTH} characters once normalized`);
  }
  return url.href;
}

/** `deviceReturnUris` normalized, without duplicates, in the order written. */
function normalizeDeviceReturnUris(input: unknown, origin: string): string[] {
  if (!Array.isArray(input)) throw new BouncerError("invalid_config", "deviceReturnUris must be an array of strings");
  if (input.length > MAX_DEVICE_RETURN_URIS) {
    throw new BouncerError("invalid_config", `deviceReturnUris has at most ${MAX_DEVICE_RETURN_URIS} entries`);
  }
  return [...new Set(input.map((entry) => normalizeDeviceReturnUri(entry, origin)))];
}

/** The longest URL Bouncer accepts as a trusted client origin or delegation resource. */
export const MAX_DELEGATION_URL_LENGTH = 2048;
const MAX_TRUSTED_CLIENTS = 20;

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
 * Whether `url` is on an origin Bouncer accepts for cross-app delegation (a public app's) for the
 * app at `appOrigin`: `https://` on port 443, or a loopback `http://` origin with a port, strictly
 * when `appOrigin` is one too (Bouncer in development).
 */
export function isDelegationOrigin(url: URL, appOrigin: string): boolean {
  if (url.protocol === "https:") return url.port === "";
  return url.protocol === "http:" && isLoopbackHost(url.hostname) && url.port !== "" && isLoopbackHttpOrigin(appOrigin);
}

/**
 * Validates a `trustedClients` entry for the app at `origin` exactly as Bouncer does, and returns
 * it normalized (`url.origin`, lowercased ASCII/punycode host, default port 443 dropped). Must be
 * an exact `https://` origin on port 443 without path, trailing slash, query, fragment,
 * credentials, wildcards, whitespace, backslashes, or control characters (or a loopback `http://`
 * origin with a port, strictly when `origin` itself is a loopback `http://` origin).
 * Test vector: docs/testdata/trusted-client-origin-v1.json.
 */
export function normalizeTrustedClientOrigin(input: unknown, origin: string): string {
  const invalid = (rule: string) => new BouncerError("invalid_config", `trustedClients entries must ${rule}`);
  if (typeof input !== "string") throw invalid("be strings");
  if (input.length > MAX_DELEGATION_URL_LENGTH) {
    throw invalid(`be at most ${MAX_DELEGATION_URL_LENGTH} characters`);
  }
  if (WHITESPACE_OR_CONTROL.test(input)) {
    throw invalid("not contain whitespace, backslashes or control characters");
  }
  if (input.includes("*")) {
    throw invalid("not contain wildcards");
  }
  let url: URL;
  try {
    if (!HTTP_URL_PREFIX.test(input)) throw new TypeError("no http(s):// prefix");
    url = new URL(input);
  } catch {
    throw invalid("be exact https:// origins");
  }
  if (url.username || url.password) throw invalid("not contain credentials");
  const afterScheme = input.slice(url.protocol.length + 2);
  if (/[/?#]/.test(afterScheme)) {
    throw invalid("be exact origins without path, query, fragment or trailing slash");
  }
  if (url.protocol === "https:" && url.port !== "") throw invalid("use default HTTPS port 443");
  if (!isDelegationOrigin(url, origin)) throw invalid("be exact https:// origins");
  if (url.origin.length > MAX_DELEGATION_URL_LENGTH) {
    throw invalid(`be at most ${MAX_DELEGATION_URL_LENGTH} characters once normalized`);
  }
  return url.origin;
}

/** `trustedClients` normalized, without duplicates or self-entry, in the order written. */
function normalizeTrustedClients(input: unknown, origin: string): string[] {
  if (!Array.isArray(input)) throw new BouncerError("invalid_config", "trustedClients must be an array of strings");
  if (input.length > MAX_TRUSTED_CLIENTS) {
    throw new BouncerError("invalid_config", `trustedClients has at most ${MAX_TRUSTED_CLIENTS} entries`);
  }
  let normalizedOrigin = origin;
  try {
    normalizedOrigin = new URL(origin).origin;
  } catch {
    // Keep as passed.
  }
  const origins = input
    .map((entry) => normalizeTrustedClientOrigin(entry, origin))
    .filter((entry) => entry !== normalizedOrigin);
  return [...new Set(origins)];
}

const APPEARANCE_STYLES = new Set<AppearanceStyle>(["brutal", "clean", "flat"]);
const APPEARANCE_RADII = new Set<AppearanceRadius>(["none", "sm", "md", "lg", "full"]);
const APPEARANCE_COLOR_SCHEMES = new Set<AppearanceColorScheme>(["auto", "light", "dark"]);
const APPEARANCE_BACKGROUND_STYLES = new Set<AppearanceBackgroundStyle>(["solid", "gradient", "mesh"]);
const APPEARANCE_PALETTE_KEYS = ["background", "card", "primary", "accent", "border"] as const;
const HEX_COLOR_RE = /^#[0-9a-fA-F]{6}$/;
const MAX_APPEARANCE_URL_LENGTH = 2048;

const ALLOWED_SANS_FONTS = new Set([
  "Albert Sans",
  "Archivo Black",
  "Bricolage Grotesque",
  "Cabin",
  "DM Sans",
  "DM Serif Display",
  "Figtree",
  "Fraunces",
  "Geist",
  "IBM Plex Sans",
  "Instrument Sans",
  "Instrument Serif",
  "Inter",
  "Karla",
  "Lato",
  "Lexend",
  "Libre Baskerville",
  "Lora",
  "Manrope",
  "Merriweather",
  "Montserrat",
  "Newsreader",
  "Nunito",
  "Onest",
  "Open Sans",
  "Outfit",
  "Playfair Display",
  "Plus Jakarta Sans",
  "Poppins",
  "Raleway",
  "Roboto",
  "Roboto Slab",
  "Rubik",
  "Sora",
  "Source Sans 3",
  "Source Serif 4",
  "Space Grotesk",
  "Syne",
  "Urbanist",
  "Work Sans",
]);

const ALLOWED_MONO_FONTS = new Set([
  "Fira Code",
  "Geist Mono",
  "IBM Plex Mono",
  "Inconsolata",
  "JetBrains Mono",
  "Roboto Mono",
  "Source Code Pro",
  "Space Mono",
]);

function normalizeAppearanceAssetUrl(raw: unknown, origin: string, field: string): string {
  const invalid = (rule: string) => new BouncerError("invalid_config", `${field} must ${rule}`);
  if (typeof raw !== "string") throw invalid("be a string");
  if (raw.length > MAX_APPEARANCE_URL_LENGTH) {
    throw invalid(`be at most ${MAX_APPEARANCE_URL_LENGTH} characters`);
  }
  if (WHITESPACE_OR_CONTROL.test(raw)) {
    throw invalid("not contain whitespace, backslashes or control characters");
  }
  let url: URL;
  try {
    if (!HTTP_URL_PREFIX.test(raw)) throw new TypeError("no http(s):// prefix");
    url = new URL(raw);
  } catch {
    throw invalid(`be an absolute URL on the app's own origin ${origin}`);
  }
  if (url.origin !== origin) {
    throw invalid(`be on the app's own origin ${origin}`);
  }
  if (url.username || url.password) {
    throw invalid("not contain credentials");
  }
  if (url.href.length > MAX_APPEARANCE_URL_LENGTH) {
    throw invalid(`be at most ${MAX_APPEARANCE_URL_LENGTH} characters once normalized`);
  }
  return url.href;
}

function normalizeAppearancePalette(
  raw: AppearancePalette | undefined,
  field: string,
): AppearancePalette | undefined {
  if (raw === undefined || raw === null) return undefined;
  if (typeof raw !== "object" || Array.isArray(raw)) {
    throw new BouncerError("invalid_config", `${field} must be an object`);
  }
  const out: AppearancePalette = {};
  for (const key of APPEARANCE_PALETTE_KEYS) {
    const val = raw[key];
    if (val === undefined || val === null) continue;
    if (typeof val !== "string" || !HEX_COLOR_RE.test(val)) {
      throw new BouncerError("invalid_config", `${field}.${key} must be a 6-digit hex color like "#2563eb"`);
    }
    out[key] = val.toLowerCase();
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

function normalizeAppearanceFonts(raw: AppearanceFonts | undefined): AppearanceFonts | undefined {
  if (raw === undefined || raw === null) return undefined;
  if (typeof raw !== "object" || Array.isArray(raw)) {
    throw new BouncerError("invalid_config", "appearance.fonts must be an object");
  }
  const out: AppearanceFonts = {};
  const check = (val: unknown, allowlist: Set<string>, field: string): string | undefined => {
    if (val === undefined || val === null) return undefined;
    if (typeof val !== "string") {
      throw new BouncerError("invalid_config", `${field} must be a string`);
    }
    const trimmed = val.trim();
    if (!trimmed) return undefined;
    if (!allowlist.has(trimmed)) {
      throw new BouncerError("invalid_config", `${field} must be an allowlisted Google Font name`);
    }
    return trimmed;
  };
  const display = check(raw.display, ALLOWED_SANS_FONTS, "appearance.fonts.display");
  const sans = check(raw.sans, ALLOWED_SANS_FONTS, "appearance.fonts.sans");
  const mono = check(raw.mono, ALLOWED_MONO_FONTS, "appearance.fonts.mono");
  if (display) out.display = display;
  if (sans) out.sans = sans;
  if (mono) out.mono = mono;
  return Object.keys(out).length > 0 ? out : undefined;
}

/** Validates and normalizes `appearance` for the policy plaintext of the app at `origin`. */
export function normalizeAppearanceConfig(
  input: BouncerAppearanceConfig,
  origin: string,
): BouncerPolicyAppearance | undefined {
  if (typeof input !== "object" || input === null || Array.isArray(input)) {
    throw new BouncerError("invalid_config", "appearance must be an object");
  }
  const out: BouncerPolicyAppearance = {};
  if (input.style !== undefined && input.style !== null) {
    if (!APPEARANCE_STYLES.has(input.style)) {
      throw new BouncerError("invalid_config", 'appearance.style must be "brutal", "clean", or "flat"');
    }
    if (input.style !== "brutal") out.style = input.style;
  }
  if (input.radius !== undefined && input.radius !== null) {
    if (!APPEARANCE_RADII.has(input.radius)) {
      throw new BouncerError("invalid_config", 'appearance.radius must be "none", "sm", "md", "lg", or "full"');
    }
    if (input.radius !== "md") out.radius = input.radius;
  }
  if (input.colorScheme !== undefined && input.colorScheme !== null) {
    if (!APPEARANCE_COLOR_SCHEMES.has(input.colorScheme)) {
      throw new BouncerError("invalid_config", 'appearance.colorScheme must be "auto", "light", or "dark"');
    }
    if (input.colorScheme !== "auto") out.color_scheme = input.colorScheme;
  }
  if (input.backgroundStyle !== undefined && input.backgroundStyle !== null) {
    if (!APPEARANCE_BACKGROUND_STYLES.has(input.backgroundStyle)) {
      throw new BouncerError(
        "invalid_config",
        'appearance.backgroundStyle must be "solid", "gradient", or "mesh"',
      );
    }
    if (input.backgroundStyle !== "solid") out.background_style = input.backgroundStyle;
  }
  const fonts = normalizeAppearanceFonts(input.fonts);
  if (fonts) out.fonts = fonts;
  const light = normalizeAppearancePalette(input.light, "appearance.light");
  if (light) out.light = light;
  const dark = normalizeAppearancePalette(input.dark, "appearance.dark");
  if (dark) out.dark = dark;
  if (input.iconUrl !== undefined && input.iconUrl !== null) {
    out.icon_url = normalizeAppearanceAssetUrl(input.iconUrl, origin, "appearance.iconUrl");
  }
  if (input.backgroundImageUrl !== undefined && input.backgroundImageUrl !== null) {
    out.background_image_url = normalizeAppearanceAssetUrl(
      input.backgroundImageUrl,
      origin,
      "appearance.backgroundImageUrl",
    );
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

const quotedList = (values: readonly string[]) => values.map((v) => `"${v}"`).join(", ");

/**
 * Validates and normalizes `avatar` for the policy plaintext (the rules Bouncer applies to it):
 * only what differs from Bouncer's defaults, or undefined when nothing does.
 */
export function normalizeAvatarConfig(input: BouncerAvatarConfig): BouncerPolicyAvatar | undefined {
  if (typeof input !== "object" || input === null || Array.isArray(input)) {
    throw new BouncerError("invalid_config", "avatar must be an object");
  }
  const out: BouncerPolicyAvatar = {};
  let styles: AvatarStyle[] | undefined;
  if (input.styles !== undefined && input.styles !== null) {
    if (!Array.isArray(input.styles) || input.styles.length === 0 || !input.styles.every(isAvatarStyle)) {
      throw new BouncerError("invalid_config", `avatar.styles must be a non-empty array of ${quotedList(AVATAR_STYLES)}`);
    }
    styles = [...new Set(input.styles)];
  }
  if (input.style !== undefined && input.style !== null) {
    if (!isAvatarStyle(input.style)) {
      throw new BouncerError("invalid_config", `avatar.style must be one of ${quotedList(AVATAR_STYLES)}`);
    }
    if (styles && !styles.includes(input.style)) {
      throw new BouncerError("invalid_config", "avatar.styles must include avatar.style");
    }
    out.style = input.style;
  }
  if (styles) out.styles = styles;
  if (input.palette !== undefined && input.palette !== null) {
    const palette = Array.isArray(input.palette)
      ? input.palette.map((c) => (typeof c === "string" && HEX_COLOR_RE.test(c) ? c.toLowerCase() : ""))
      : null;
    if (!palette || !isAvatarPalette(palette)) {
      throw new BouncerError(
        "invalid_config",
        'avatar.palette must be an array of 2 to 8 distinct 6-digit hex colors like "#ff8fab"',
      );
    }
    out.palette = palette;
  }
  if (input.shape !== undefined && input.shape !== null) {
    if (!isAvatarShape(input.shape)) {
      throw new BouncerError("invalid_config", `avatar.shape must be one of ${quotedList(AVATAR_SHAPES)}`);
    }
    if (input.shape !== "circle") out.shape = input.shape;
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

/**
 * The version 1 policy plaintext for the config of the app at `origin` (normalized): `v` plus
 * every setting that is not its default, in the order docs/app-protocol.md lists them.
 */
export function policyFromConfig(config: BouncerClientConfig, origin: string): BouncerPolicy {
  if (
    config.minAge !== undefined &&
    (!Number.isInteger(config.minAge) || config.minAge < 1 || config.minAge > 120)
  ) {
    throw new BouncerError("invalid_config", "minAge must be an integer between 1 and 120");
  }
  if (config.autoDomainOrgs && !config.orgs) {
    throw new BouncerError("invalid_config", "autoDomainOrgs needs orgs: true");
  }
  const policy: BouncerPolicy = { v: 1 };
  if (config.name) policy.name = config.name;
  // null means unset, as in the policy plaintext Bouncer reads.
  if (config.privacyPolicyUri !== undefined && config.privacyPolicyUri !== null) {
    policy.privacy_policy_uri = normalizePrivacyPolicyUri(config.privacyPolicyUri, origin);
  }
  if (config.waitlist) policy.waitlist = true;
  if (config.waitlistMode === "app") policy.waitlist_mode = "app";
  if (config.admins?.length) policy.admins = [...config.admins];
  if (config.orgs) policy.orgs = true;
  // On by default with orgs: sent explicitly, since a policy without it means off.
  if (config.orgs && config.autoDomainOrgs !== false) policy.auto_domain_orgs = true;
  if (config.defaultRole && config.defaultRole !== "member") policy.default_role = config.defaultRole;
  if (config.multipleRoles) policy.multiple_roles = true;
  if (config.roles && Object.keys(config.roles).length > 0) {
    policy.roles = Object.fromEntries(
      Object.entries(config.roles).map(([role, permissions]) => [role, [...permissions]]),
    );
  }
  if (config.requestName) policy.request_name = true;
  if (config.requestUsername) policy.request_username = true;
  if (config.minAge !== undefined) policy.min_age = config.minAge;
  if (config.nativeClients) policy.native_clients = true;
  // null means unset, as in the policy plaintext Bouncer reads.
  const deviceReturnUris =
    config.deviceReturnUris === undefined || config.deviceReturnUris === null
      ? []
      : normalizeDeviceReturnUris(config.deviceReturnUris, origin);
  if (deviceReturnUris.length > 0) {
    if (!config.nativeClients) {
      throw new BouncerError("invalid_config", "deviceReturnUris needs nativeClients: true");
    }
    policy.device_return_uris = deviceReturnUris;
  }
  if (config.accessTokenFormat !== undefined && config.accessTokenFormat !== "opaque") {
    if (config.accessTokenFormat !== "jwt") {
      throw new BouncerError("invalid_config", 'accessTokenFormat must be "opaque" or "jwt"');
    }
    policy.access_token_format = "jwt";
  }
  const trustedClients =
    config.trustedClients === undefined || config.trustedClients === null
      ? []
      : normalizeTrustedClients(config.trustedClients, origin);
  if (trustedClients.length > 0) {
    policy.trusted_clients = trustedClients;
  }
  if (config.impersonationSupported) policy.impersonation_supported = true;
  if (config.temporaryAccounts) {
    if (!config.nativeClients) {
      throw new BouncerError("invalid_config", "temporaryAccounts needs nativeClients: true");
    }
    policy.temporary_accounts = true;
  }
  if (config.temporaryAccountTtlSec !== undefined) {
    if (!config.temporaryAccounts) {
      throw new BouncerError("invalid_config", "temporaryAccountTtlSec needs temporaryAccounts: true");
    }
    if (
      !Number.isInteger(config.temporaryAccountTtlSec) ||
      config.temporaryAccountTtlSec < 300 ||
      config.temporaryAccountTtlSec > 86400
    ) {
      throw new BouncerError(
        "invalid_config",
        "temporaryAccountTtlSec must be an integer between 300 and 86400",
      );
    }
    if (config.temporaryAccountTtlSec !== 3600) {
      policy.temporary_account_ttl_seconds = config.temporaryAccountTtlSec;
    }
  }
  if (config.temporaryTokenFormat !== undefined) {
    if (!config.temporaryAccounts) {
      throw new BouncerError("invalid_config", "temporaryTokenFormat needs temporaryAccounts: true");
    }
    if (config.temporaryTokenFormat !== "default" && config.temporaryTokenFormat !== "short") {
      throw new BouncerError("invalid_config", 'temporaryTokenFormat must be "default" or "short"');
    }
    if (config.temporaryTokenFormat !== "default") {
      policy.temporary_token_format = config.temporaryTokenFormat;
    }
  }
  if (config.temporaryAccountPow !== undefined) {
    if (!config.temporaryAccounts) {
      throw new BouncerError("invalid_config", "temporaryAccountPow needs temporaryAccounts: true");
    }
    if (config.temporaryAccountPow !== "required" && config.temporaryAccountPow !== "optional") {
      throw new BouncerError("invalid_config", 'temporaryAccountPow must be "required" or "optional"');
    }
    if (config.temporaryAccountPow !== "required") {
      policy.temporary_account_pow = config.temporaryAccountPow;
    }
  }
  if (config.appearance !== undefined && config.appearance !== null) {
    const normalized = normalizeAppearanceConfig(config.appearance, origin);
    if (normalized) policy.appearance = normalized;
  }
  if (config.avatar !== undefined && config.avatar !== null) {
    const normalized = normalizeAvatarConfig(config.avatar);
    if (normalized) policy.avatar = normalized;
  }
  return policy;
}

/** A JWKS entry Bouncer publishes for apps to seal their policy to. */
export type PolicyEncryptionKey = PublicJwk & { alg: "ML-KEM-768"; kid: string };

/** Bouncer's ML-KEM-768 policy encryption key (`use: "enc"`) in its JWKS, if it publishes one. */
export function findPolicyEncryptionKey(jwks: JwksDocument): PolicyEncryptionKey | undefined {
  return jwks.keys.find(
    (k): k is PolicyEncryptionKey =>
      k.kty === "AKP" &&
      k.alg === "ML-KEM-768" &&
      k.use === "enc" &&
      typeof k.kid === "string" &&
      k.kid !== "" &&
      typeof k.pub === "string",
  );
}

/**
 * HKDF-SHA256 (empty salt, `info = "bouncer-policy-v1:" || client_id`) of an ML-KEM shared secret
 * into the AES-256-GCM key that seals the policy of the app `clientId`.
 */
async function policyKey(sharedSecret: Uint8Array, clientId: string): Promise<CryptoKey> {
  const ikm = await crypto.subtle.importKey("raw", new Uint8Array(sharedSecret), "HKDF", false, [
    "deriveKey",
  ]);
  return crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: new Uint8Array(0),
      info: encoder.encode(`bouncer-policy-v1:${clientId}`),
    },
    ikm,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt"],
  );
}

/**
 * Seals `policy` for the app `clientId` (a public app's origin, or a private app's
 * `urn:bouncer:private:…`) to Bouncer's ML-KEM-768 encryption key (`ML-KEM-768+A256GCM`,
 * docs/app-protocol.md). The `client_id` is bound into both the key and the AAD, so the sealed
 * policy only opens for that app.
 */
export async function sealPolicy(params: {
  clientId: string;
  policy: BouncerPolicy;
  /** Bouncer's JWKS `use: "enc"` ML-KEM-768 entry (`kid` and base64url `pub`). */
  key: { kid: string; pub: string };
}): Promise<SealedPolicy> {
  const publicKey = base64UrlDecode(params.key.pub);
  if (publicKey.length !== ML_KEM_768_PUBLIC_KEY_BYTES) {
    throw new BouncerError(
      "invalid_key",
      `ML-KEM-768 public key must be ${ML_KEM_768_PUBLIC_KEY_BYTES} bytes, got ${publicKey.length}`,
    );
  }
  const { cipherText, sharedSecret } = ml_kem768.encapsulate(publicKey);
  const iv = crypto.getRandomValues(new Uint8Array(AES_GCM_IV_BYTES));
  const ct = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: encoder.encode(params.clientId) },
    await policyKey(sharedSecret, params.clientId),
    encoder.encode(JSON.stringify(params.policy)),
  );
  return {
    alg: POLICY_SEAL_ALG,
    kid: params.key.kid,
    ek: base64UrlEncode(cipherText),
    iv: base64UrlEncode(iv),
    ct: base64UrlEncode(ct),
  };
}
