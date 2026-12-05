import type { AccessTokenFormat, TokenEndpointAuthMethod } from "@/do";
import { normalizeRoleSlug } from "./policy";

export const ALLOWED_STATIC_GRANT_TYPES = new Set([
  "authorization_code",
  "refresh_token",
  "client_credentials",
  "urn:ietf:params:oauth:grant-type:device_code",
]);

export const ALLOWED_DYNAMIC_GRANT_TYPES = new Set([
  "authorization_code",
  "refresh_token",
]);

export const ALLOWED_TOKEN_AUTH_METHODS = new Set<TokenEndpointAuthMethod>([
  "none",
  "client_secret_basic",
  "client_secret_post",
]);

const DISALLOWED_REDIRECT_SCHEMES = new Set([
  "javascript:",
  "data:",
  "vbscript:",
  "file:",
  "blob:",
  "about:",
  "ftp:",
  "ftps:",
  "ws:",
  "wss:",
  "mailto:",
  "tel:",
  "chrome:",
  "chrome-extension:",
  "moz-extension:",
]);

const CUSTOM_SCHEME_PATTERN = /^[a-z][a-z0-9+.-]{1,63}:$/i;
export const SCOPE_TOKEN_PATTERN = /^[a-zA-Z0-9._:/-]{1,64}$/;
export const STATIC_CLIENT_ID_PATTERN = /^[a-zA-Z0-9][a-zA-Z0-9._-]{2,79}$/;
export const MAX_REDIRECT_URIS = 20;
const MAX_SCOPES = 30;
export const MAX_CIMD_BYTES = 64 * 1024;
export const CIMD_FETCH_TIMEOUT_MS = 5000;
const CIMD_DEFAULT_TTL_SEC = 300;
const CIMD_MIN_TTL_SEC = 60;
const CIMD_MAX_TTL_SEC = 3600;
const MAX_CIMD_ISOLATE_ENTRIES = 200;
const MAX_PRM_ISOLATE_ENTRIES = 200;

export class OAuthClientError extends Error {
  constructor(
    public readonly errorCode: string,
    public readonly errorDescription: string,
    public readonly status = 400,
  ) {
    super(errorDescription);
    this.name = "OAuthClientError";
  }
}

export function isLoopbackHostname(hostname: string): boolean {
  const lower = hostname.trim().toLowerCase();
  return lower === "localhost" || lower === "127.0.0.1" || lower === "[::1]" || lower === "::1";
}

/**
 * Validates OAuth 2.1 / RFC 8252 redirect URIs:
 * - HTTPS URLs
 * - Loopback HTTP URLs (`http://localhost`, `http://127.0.0.1`, `http://[::1]` with any port)
 * - Custom native app schemes (e.g. `cursor://...`, `vscode://...`, `com.example.app:/callback`)
 */
export function isValidOAuthRedirectUri(uri: string): boolean {
  const trimmed = uri.trim();
  if (!trimmed || trimmed.length > 2048) return false;
  let url: URL;
  try {
    url = new URL(trimmed);
  } catch {
    return false;
  }
  if (url.hash || url.username || url.password) return false;

  const proto = url.protocol.toLowerCase();
  if (proto === "https:") {
    return Boolean(url.hostname);
  }
  if (proto === "http:") {
    return isLoopbackHostname(url.hostname);
  }
  if (DISALLOWED_REDIRECT_SCHEMES.has(proto)) {
    return false;
  }
  return CUSTOM_SCHEME_PATTERN.test(proto);
}

/**
 * Matches a requested redirect_uri against a registered allowlist.
 * Supports exact match AND RFC 8252 §7.3 loopback ephemeral port matching.
 */
export function redirectUriMatchesRegistered(
  requestedUri: string,
  registeredUris: string[],
): boolean {
  if (!requestedUri || registeredUris.length === 0) return false;
  if (registeredUris.includes(requestedUri)) return true;

  let reqUrl: URL;
  try {
    reqUrl = new URL(requestedUri);
  } catch {
    return false;
  }

  if (reqUrl.protocol !== "http:" || !isLoopbackHostname(reqUrl.hostname)) {
    return false;
  }

  for (const reg of registeredUris) {
    try {
      const regUrl = new URL(reg);
      if (
        regUrl.protocol === "http:" &&
        regUrl.hostname.toLowerCase() === reqUrl.hostname.toLowerCase() &&
        regUrl.pathname === reqUrl.pathname &&
        regUrl.search === reqUrl.search
      ) {
        return true;
      }
    } catch {
      // ignore invalid stored entry
    }
  }
  return false;
}

/**
 * Validates and normalizes an RFC 8707 `resource` URI (e.g. `https://flamingo.semistrict.com/mcp`).
 */
export function normalizeResourceUri(raw: string | null | undefined): string | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 2048) return null;
  let url: URL;
  try {
    url = new URL(trimmed);
  } catch {
    return null;
  }
  if (url.hash || url.username || url.password) return null;
  const proto = url.protocol.toLowerCase();
  if (proto !== "https:" && !(proto === "http:" && isLoopbackHostname(url.hostname))) {
    return null;
  }
  if (!url.hostname) return null;

  // Preserve origin-only URIs without adding a trailing slash
  if (url.pathname === "/" && !url.search && !trimmed.endsWith("/")) {
    return url.origin;
  }
  return `${url.origin}${url.pathname}${url.search}`;
}

export function resourceMatchesAllowed(resource: string, allowedResources: string[]): boolean {
  if (allowedResources.length === 0) return true;
  const normalized = normalizeResourceUri(resource);
  if (!normalized) return false;
  const resOrigin = new URL(normalized).origin;

  for (const rawAllowed of allowedResources) {
    const allowed = normalizeResourceUri(rawAllowed);
    if (!allowed) continue;
    if (allowed === normalized) return true;
    const allowedUrl = new URL(allowed);
    if (allowedUrl.pathname === "/" && !allowedUrl.search && allowedUrl.origin === resOrigin) {
      return true;
    }
  }
  return false;
}

export function parseScopeList(input: string | string[] | null | undefined): string[] {
  if (!input) return [];
  const rawTokens = Array.isArray(input)
    ? input.flatMap((s) => (typeof s === "string" ? s.split(/\s+/) : []))
    : input.split(/\s+/);
  const out = new Set<string>();
  for (const tok of rawTokens) {
    const clean = tok.trim();
    if (!clean) continue;
    if (!SCOPE_TOKEN_PATTERN.test(clean)) {
      throw new OAuthClientError("invalid_scope", `Invalid scope token: "${clean}"`);
    }
    out.add(clean);
    if (out.size > MAX_SCOPES) {
      throw new OAuthClientError("invalid_scope", `At most ${MAX_SCOPES} scopes are supported`);
    }
  }
  return Array.from(out);
}

// ---------------------------------------------------------------------------
// SSRF Protection & Client ID Metadata Documents (CIMD)
// ---------------------------------------------------------------------------

function isBlockedIpv4Octets(a: number, b: number, c: number, d: number): boolean {
  if ([a, b, c, d].some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true;
  if (a === 0) return true;
  if (a === 10) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 0 && c === 0) return true;
  if (a === 192 && b === 0 && c === 2) return true;
  if (a === 192 && b === 168) return true;
  if (a === 198 && (b === 18 || b === 19)) return true;
  if (a === 198 && b === 51 && c === 100) return true;
  if (a === 203 && b === 0 && c === 113) return true;
  if (a >= 224) return true;
  return false;
}

function parseIpv4Dotted(host: string): [number, number, number, number] | null {
  const parts = host.split(".");
  if (parts.length !== 4) return null;
  const nums: number[] = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const n = Number.parseInt(part, 10);
    if (n < 0 || n > 255) return null;
    nums.push(n);
  }
  return [nums[0], nums[1], nums[2], nums[3]];
}

function isBlockedIpv6(rawHost: string): boolean {
  const ip = rawHost.toLowerCase();
  if (ip === "::" || ip === "::1" || ip === "0:0:0:0:0:0:0:0" || ip === "0:0:0:0:0:0:0:1") {
    return true;
  }
  const mappedDotted = /^::ffff:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/i.exec(ip);
  if (mappedDotted) {
    const octets = parseIpv4Dotted(mappedDotted[1]);
    return !octets || isBlockedIpv4Octets(...octets);
  }
  const mappedHex = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i.exec(ip);
  if (mappedHex) {
    const hi = Number.parseInt(mappedHex[1], 16);
    const lo = Number.parseInt(mappedHex[2], 16);
    return isBlockedIpv4Octets((hi >> 8) & 0xff, hi & 0xff, (lo >> 8) & 0xff, lo & 0xff);
  }
  const firstSegment = ip.split(":")[0];
  if (firstSegment) {
    const first = Number.parseInt(firstSegment, 16);
    if (Number.isFinite(first)) {
      if ((first & 0xfe00) === 0xfc00) return true;
      if ((first & 0xffc0) === 0xfe80) return true;
      if ((first & 0xffc0) === 0xfec0) return true;
      if ((first & 0xff00) === 0xff00) return true;
      if (first === 0x0100) return true;
      if (first === 0x2001 && ip.startsWith("2001:db8:")) return true;
    }
  }
  if (ip.includes(".")) {
    const lastColon = ip.lastIndexOf(":");
    const tail = ip.slice(lastColon + 1);
    const octets = parseIpv4Dotted(tail);
    if (octets && isBlockedIpv4Octets(...octets)) return true;
  }
  return false;
}

export function isBlockedSsrfHostname(rawHostname: string): boolean {
  const trimmed = rawHostname.trim().toLowerCase().replace(/\.+$/, "");
  if (!trimmed) return true;

  if (trimmed.startsWith("[") && trimmed.endsWith("]")) {
    return isBlockedIpv6(trimmed.slice(1, -1));
  }
  if (trimmed.includes(":")) {
    return isBlockedIpv6(trimmed);
  }

  if (
    trimmed === "localhost" ||
    trimmed.endsWith(".localhost") ||
    trimmed.endsWith(".local") ||
    trimmed.endsWith(".internal") ||
    trimmed.endsWith(".home.arpa") ||
    trimmed.endsWith(".lan") ||
    trimmed.endsWith(".localdomain") ||
    trimmed === "metadata" ||
    trimmed === "metadata.google.internal"
  ) {
    return true;
  }

  if (!trimmed.includes(".")) return true;
  if (/^0x[0-9a-f]+$/i.test(trimmed) || /^\d+$/.test(trimmed)) return true;

  const parts = trimmed.split(".");
  if (parts.every((p) => /^(?:0x[0-9a-f]+|0[0-7]*|\d+)$/i.test(p))) {
    const dotted = parseIpv4Dotted(trimmed);
    if (!dotted) return true;
    return isBlockedIpv4Octets(...dotted);
  }

  return false;
}

export function isCimdClientId(clientId: string): boolean {
  const trimmed = clientId.trim();
  if (!trimmed.startsWith("https://")) return false;
  try {
    const url = new URL(trimmed);
    if (url.protocol !== "https:") return false;
    if (url.username || url.password || url.hash) return false;
    if (!url.hostname) return false;
    return url.pathname !== "" && url.pathname !== "/";
  } catch {
    return false;
  }
}

export function assertSafeCimdUrl(clientId: string): URL {
  if (!isCimdClientId(clientId)) {
    throw new OAuthClientError(
      "invalid_client",
      "CIMD client_id must be an https:// URL with a non-root path",
    );
  }
  const url = new URL(clientId.trim());
  if (url.port && url.port !== "443") {
    throw new OAuthClientError(
      "invalid_client",
      "CIMD client_id must use standard HTTPS port 443",
    );
  }
  if (isBlockedSsrfHostname(url.hostname)) {
    throw new OAuthClientError(
      "invalid_client",
      "CIMD client_id host is not allowed (private, loopback, or internal address blocked)",
    );
  }
  return url;
}

export interface ValidatedCimdDocument {
  clientId: string;
  clientName: string;
  redirectUris: string[];
  grantTypes: string[];
  responseTypes: string[];
  tokenEndpointAuthMethod: "none";
  scopes: string[];
  expiresAt: number;
}

export interface VerifiedResourceBouncerPolicy {
  configId: string | null;
  orgs?: boolean;
  waitlist?: boolean;
  waitlistMode?: "bouncer" | "app";
  defaultRole?: string;
  multipleRoles?: boolean;
  roles?: Record<string, string[]>;
  requestName?: boolean;
  requestUsername?: boolean;
  minAge?: number | null;
  accessTokenFormat?: AccessTokenFormat;
}

export interface VerifiedProtectedResourceMetadata {
  resource: string;
  origin: string;
  sourceUrl: string;
  authorizationServers: string[];
  scopesSupported: string[];
  bouncer: VerifiedResourceBouncerPolicy | null;
  expiresAt: number;
}

const cimdIsolateCache = new Map<string, ValidatedCimdDocument>();
const prmIsolateCache = new Map<string, VerifiedProtectedResourceMetadata | null>();

export function getCimdFromIsolate(clientId: string): ValidatedCimdDocument | null {
  const hit = cimdIsolateCache.get(clientId);
  if (!hit) return null;
  if (hit.expiresAt <= Date.now()) {
    cimdIsolateCache.delete(clientId);
    return null;
  }
  cimdIsolateCache.delete(clientId);
  cimdIsolateCache.set(clientId, hit);
  return hit;
}

export function setCimdInIsolate(doc: ValidatedCimdDocument): void {
  if (cimdIsolateCache.has(doc.clientId)) {
    cimdIsolateCache.delete(doc.clientId);
  } else if (cimdIsolateCache.size >= MAX_CIMD_ISOLATE_ENTRIES) {
    const oldest = cimdIsolateCache.keys().next().value;
    if (oldest !== undefined) cimdIsolateCache.delete(oldest);
  }
  cimdIsolateCache.set(doc.clientId, doc);
}

export function getPrmFromIsolate(
  cacheKey: string,
): { hit: true; value: VerifiedProtectedResourceMetadata | null } | { hit: false } {
  if (!prmIsolateCache.has(cacheKey)) return { hit: false };
  const val = prmIsolateCache.get(cacheKey) ?? null;
  if (val && val.expiresAt <= Date.now()) {
    prmIsolateCache.delete(cacheKey);
    return { hit: false };
  }
  prmIsolateCache.delete(cacheKey);
  prmIsolateCache.set(cacheKey, val);
  return { hit: true, value: val };
}

export function setPrmInIsolate(
  cacheKey: string,
  value: VerifiedProtectedResourceMetadata | null,
): void {
  if (prmIsolateCache.has(cacheKey)) {
    prmIsolateCache.delete(cacheKey);
  } else if (prmIsolateCache.size >= MAX_PRM_ISOLATE_ENTRIES) {
    const oldest = prmIsolateCache.keys().next().value;
    if (oldest !== undefined) prmIsolateCache.delete(oldest);
  }
  prmIsolateCache.set(cacheKey, value);
}

export function clearCimdCacheForTests(): void {
  cimdIsolateCache.clear();
  prmIsolateCache.clear();
}

export function parseCacheTtlSec(cacheControlHeader: string | null): {
  ttlSec: number;
  noStore: boolean;
} {
  if (!cacheControlHeader) {
    return { ttlSec: CIMD_DEFAULT_TTL_SEC, noStore: false };
  }
  const lower = cacheControlHeader.toLowerCase();
  if (lower.includes("no-store")) {
    return { ttlSec: 0, noStore: true };
  }
  const match = /(?:^|,|\s)max-age=(\d+)/.exec(lower);
  if (match) {
    const parsed = Number.parseInt(match[1], 10);
    if (Number.isFinite(parsed)) {
      return {
        ttlSec: Math.max(CIMD_MIN_TTL_SEC, Math.min(CIMD_MAX_TTL_SEC, parsed)),
        noStore: false,
      };
    }
  }
  return { ttlSec: CIMD_DEFAULT_TTL_SEC, noStore: false };
}

export function validateCimdPayload(
  expectedClientId: string,
  rawJson: unknown,
  expiresAt: number,
): ValidatedCimdDocument {
  if (!rawJson || typeof rawJson !== "object" || Array.isArray(rawJson)) {
    throw new OAuthClientError("invalid_client", "Client metadata document must be a JSON object");
  }
  const doc = rawJson as Record<string, unknown>;

  if (doc.client_id !== expectedClientId) {
    throw new OAuthClientError(
      "invalid_client",
      "Client metadata document client_id does not match the requested client_id",
    );
  }

  if (!Array.isArray(doc.redirect_uris) || doc.redirect_uris.length === 0) {
    throw new OAuthClientError(
      "invalid_client",
      "Client metadata document must declare at least one redirect_uri",
    );
  }
  if (doc.redirect_uris.length > MAX_REDIRECT_URIS) {
    throw new OAuthClientError(
      "invalid_client",
      `Client metadata document may declare at most ${MAX_REDIRECT_URIS} redirect_uris`,
    );
  }
  const redirectUris: string[] = [];
  for (const item of doc.redirect_uris) {
    if (typeof item !== "string" || !isValidOAuthRedirectUri(item)) {
      throw new OAuthClientError(
        "invalid_client",
        `Invalid redirect_uri in client metadata document: "${String(item)}"`,
      );
    }
    redirectUris.push(item.trim());
  }

  const authMethod =
    typeof doc.token_endpoint_auth_method === "string"
      ? doc.token_endpoint_auth_method.trim()
      : "none";
  if (authMethod !== "none") {
    throw new OAuthClientError(
      "invalid_client",
      `Unsupported token_endpoint_auth_method "${authMethod}" for CIMD client (must be "none")`,
    );
  }

  let grantTypes = ["authorization_code", "refresh_token"];
  if (doc.grant_types !== undefined) {
    if (!Array.isArray(doc.grant_types) || doc.grant_types.length === 0) {
      throw new OAuthClientError("invalid_client", "Invalid grant_types in client metadata document");
    }
    grantTypes = [];
    for (const g of doc.grant_types) {
      if (typeof g !== "string" || !ALLOWED_DYNAMIC_GRANT_TYPES.has(g)) {
        throw new OAuthClientError(
          "invalid_client",
          `Unsupported grant_type "${String(g)}" in client metadata document`,
        );
      }
      if (!grantTypes.includes(g)) grantTypes.push(g);
    }
  }

  const responseTypes =
    Array.isArray(doc.response_types) && doc.response_types.length > 0
      ? doc.response_types.filter((r): r is string => r === "code")
      : ["code"];
  if (grantTypes.includes("authorization_code") && responseTypes.length === 0) {
    throw new OAuthClientError("invalid_client", "Client metadata document must allow response_type=code");
  }

  const scopes = typeof doc.scope === "string" ? parseScopeList(doc.scope) : [];
  const fallbackName = new URL(expectedClientId).hostname;
  const clientName =
    typeof doc.client_name === "string" && doc.client_name.trim()
      ? doc.client_name.trim().slice(0, 120)
      : fallbackName;

  return {
    clientId: expectedClientId,
    clientName,
    redirectUris,
    grantTypes,
    responseTypes,
    tokenEndpointAuthMethod: "none",
    scopes,
    expiresAt,
  };
}

/**
 * RFC 9728 metadata URLs to try for a resource, in order. Only public https hosts are fetched;
 * `allowLoopbackHttp` (dev mode only) also admits `http://127.0.0.1:<port>`-style resources.
 */
export function buildProtectedResourceMetadataUrls(
  resourceUri: string,
  opts: { allowLoopbackHttp?: boolean } = {},
): string[] {
  const normalized = normalizeResourceUri(resourceUri);
  if (!normalized) return [];
  const url = new URL(normalized);
  const devLoopback =
    Boolean(opts.allowLoopbackHttp) && url.protocol === "http:" && isLoopbackHostname(url.hostname);
  if (!devLoopback) {
    if (url.protocol !== "https:") return [];
    if (url.port && url.port !== "443") return [];
    if (isBlockedSsrfHostname(url.hostname)) return [];
  }

  const urls: string[] = [];
  const trimmedPath = url.pathname.replace(/^\/+|\/+$/g, "");
  if (trimmedPath) {
    urls.push(`${url.origin}/.well-known/oauth-protected-resource/${trimmedPath}`);
  }
  urls.push(`${url.origin}/.well-known/oauth-protected-resource`);
  urls.push(`${url.origin}/.well-known/bouncer.json`);
  return urls;
}

function parseRolesRecord(raw: unknown): Record<string, string[]> | undefined {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return undefined;
  const out: Record<string, string[]> = {};
  for (const [role, perms] of Object.entries(raw as Record<string, unknown>)) {
    const slug = normalizeRoleSlug(role);
    if (!slug) continue;
    if (Array.isArray(perms)) {
      out[slug] = Array.from(
        new Set(
          perms
            .filter((p): p is string => typeof p === "string")
            .map((p) => p.trim())
            .filter((p) => p.length > 0 && p.length <= 80),
        ),
      );
    }
  }
  return out;
}

export function validateProtectedResourceMetadataPayload(params: {
  resource: string;
  sourceUrl: string;
  expectedIssuer?: string;
  rawJson: unknown;
  expiresAt: number;
}): VerifiedProtectedResourceMetadata | null {
  if (!params.rawJson || typeof params.rawJson !== "object" || Array.isArray(params.rawJson)) {
    return null;
  }
  const doc = params.rawJson as Record<string, unknown>;
  const resourceUrl = new URL(params.resource);
  const origin = resourceUrl.origin;

  if (typeof doc.resource === "string" && doc.resource.trim()) {
    const declared = normalizeResourceUri(doc.resource);
    if (!declared || (declared !== params.resource && declared !== origin)) {
      return null;
    }
  }

  const authorizationServers = Array.isArray(doc.authorization_servers)
    ? doc.authorization_servers
        .filter((s): s is string => typeof s === "string")
        .map((s) => s.trim().replace(/\/+$/, ""))
        .filter(Boolean)
    : [];

  if (params.expectedIssuer && authorizationServers.length > 0) {
    const normIssuer = params.expectedIssuer.replace(/\/+$/, "");
    if (!authorizationServers.includes(normIssuer)) {
      return null;
    }
  }

  const scopesSupported = Array.isArray(doc.scopes_supported)
    ? doc.scopes_supported
        .filter((s): s is string => typeof s === "string")
        .map((s) => s.trim())
        .filter((s) => SCOPE_TOKEN_PATTERN.test(s))
    : [];

  const bouncerObj =
    doc.bouncer && typeof doc.bouncer === "object" && !Array.isArray(doc.bouncer)
      ? (doc.bouncer as Record<string, unknown>)
      : params.sourceUrl.endsWith("/.well-known/bouncer.json")
        ? doc
        : null;

  let bouncer: VerifiedResourceBouncerPolicy | null = null;
  if (bouncerObj) {
    const rawConfigId =
      typeof bouncerObj.config_id === "string" &&
      /^cfg_[a-zA-Z0-9_-]{8,64}$/.test(bouncerObj.config_id.trim())
        ? bouncerObj.config_id.trim()
        : null;
    const minAge =
      typeof bouncerObj.min_age === "number" &&
      Number.isInteger(bouncerObj.min_age) &&
      bouncerObj.min_age >= 1 &&
      bouncerObj.min_age <= 120
        ? bouncerObj.min_age
        : undefined;

    bouncer = {
      configId: rawConfigId,
      ...(typeof bouncerObj.orgs === "boolean" ? { orgs: bouncerObj.orgs } : {}),
      ...(typeof bouncerObj.waitlist === "boolean" ? { waitlist: bouncerObj.waitlist } : {}),
      ...(bouncerObj.waitlist_mode === "app" || bouncerObj.waitlist_mode === "bouncer"
        ? { waitlistMode: bouncerObj.waitlist_mode }
        : {}),
      ...(typeof bouncerObj.default_role === "string" && bouncerObj.default_role.trim()
        ? { defaultRole: normalizeRoleSlug(bouncerObj.default_role) }
        : {}),
      ...(typeof bouncerObj.multiple_roles === "boolean"
        ? { multipleRoles: bouncerObj.multiple_roles }
        : {}),
      ...(bouncerObj.roles !== undefined ? { roles: parseRolesRecord(bouncerObj.roles) } : {}),
      ...(typeof bouncerObj.request_name === "boolean"
        ? { requestName: bouncerObj.request_name }
        : {}),
      ...(typeof bouncerObj.request_username === "boolean"
        ? { requestUsername: bouncerObj.request_username }
        : {}),
      ...(minAge !== undefined ? { minAge } : {}),
      ...(bouncerObj.access_token_format === "jwt" || bouncerObj.access_token_format === "opaque"
        ? { accessTokenFormat: bouncerObj.access_token_format }
        : {}),
    };
  }

  return {
    resource: params.resource,
    origin,
    sourceUrl: params.sourceUrl,
    authorizationServers,
    scopesSupported,
    bouncer,
    expiresAt: params.expiresAt,
  };
}

export async function fetchClientMetadataDocumentCore(
  rawClientId: string,
  fetchImpl: typeof fetch,
): Promise<{ doc: ValidatedCimdDocument; ttlSec: number; noStore: boolean }> {
  const clientId = rawClientId.trim();
  const safeUrl = assertSafeCimdUrl(clientId);

  const memHit = getCimdFromIsolate(clientId);
  if (memHit) {
    return {
      doc: memHit,
      ttlSec: Math.max(0, Math.floor((memHit.expiresAt - Date.now()) / 1000)),
      noStore: false,
    };
  }

  let res: Response;
  try {
    res = await fetchImpl(safeUrl.toString(), {
      method: "GET",
      headers: { Accept: "application/json" },
      redirect: "manual",
      signal: AbortSignal.timeout(CIMD_FETCH_TIMEOUT_MS),
    });
  } catch (err) {
    throw new OAuthClientError(
      "invalid_client",
      `Failed to fetch client metadata document: ${err instanceof Error ? err.message : "network error"}`,
    );
  }

  if (res.status >= 300 && res.status < 400) {
    throw new OAuthClientError(
      "invalid_client",
      "Client metadata document must not redirect",
    );
  }
  if (!res.ok) {
    throw new OAuthClientError(
      "invalid_client",
      `Client metadata document returned HTTP ${res.status}`,
    );
  }

  const contentType = (res.headers.get("content-type") || "").toLowerCase();
  if (contentType && !contentType.includes("json")) {
    throw new OAuthClientError(
      "invalid_client",
      `Client metadata document must return JSON (got "${contentType}")`,
    );
  }

  const rawText = await res.text();
  if (rawText.length > MAX_CIMD_BYTES) {
    throw new OAuthClientError(
      "invalid_client",
      `Client metadata document exceeds maximum size (${MAX_CIMD_BYTES} bytes)`,
    );
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    throw new OAuthClientError("invalid_client", "Client metadata document is not valid JSON");
  }

  const { ttlSec, noStore } = parseCacheTtlSec(res.headers.get("cache-control"));
  const expiresAt = Date.now() + ttlSec * 1000;
  const validated = validateCimdPayload(clientId, parsed, expiresAt);

  if (!noStore && ttlSec > 0) {
    setCimdInIsolate(validated);
  }

  return { doc: validated, ttlSec, noStore };
}

export async function fetchProtectedResourceMetadataCore(
  rawResource: string,
  opts: { expectedIssuer?: string; fetchImpl: typeof fetch; allowLoopbackHttp?: boolean },
): Promise<{ doc: VerifiedProtectedResourceMetadata | null; ttlSec: number; noStore: boolean }> {
  const resource = normalizeResourceUri(rawResource);
  if (!resource) return { doc: null, ttlSec: 0, noStore: true };

  const candidateUrls = buildProtectedResourceMetadataUrls(resource, {
    allowLoopbackHttp: opts.allowLoopbackHttp,
  });
  if (candidateUrls.length === 0) return { doc: null, ttlSec: 0, noStore: true };

  const cacheKey = `${opts.expectedIssuer ?? ""}|${resource}`;
  const memHit = getPrmFromIsolate(cacheKey);
  if (memHit.hit) {
    return {
      doc: memHit.value,
      ttlSec: memHit.value
        ? Math.max(0, Math.floor((memHit.value.expiresAt - Date.now()) / 1000))
        : 60,
      noStore: false,
    };
  }

  for (const url of candidateUrls) {
    let res: Response;
    try {
      res = await opts.fetchImpl(url, {
        method: "GET",
        headers: { Accept: "application/json" },
        redirect: "manual",
        signal: AbortSignal.timeout(CIMD_FETCH_TIMEOUT_MS),
      });
    } catch {
      continue;
    }

    if (!res.ok || (res.status >= 300 && res.status < 400)) continue;
    const ct = (res.headers.get("content-type") || "").toLowerCase();
    if (ct && !ct.includes("json")) continue;

    const rawText = await res.text();
    if (rawText.length > MAX_CIMD_BYTES) continue;

    let parsed: unknown;
    try {
      parsed = JSON.parse(rawText);
    } catch {
      continue;
    }

    const { ttlSec, noStore } = parseCacheTtlSec(res.headers.get("cache-control"));
    const expiresAt = Date.now() + ttlSec * 1000;
    const validated = validateProtectedResourceMetadataPayload({
      resource,
      sourceUrl: url,
      expectedIssuer: opts.expectedIssuer,
      rawJson: parsed,
      expiresAt,
    });
    if (!validated) continue;

    let finalDoc = validated;
    if (!validated.bouncer && !url.endsWith("/.well-known/bouncer.json")) {
      const bouncerUrl = `${new URL(resource).origin}/.well-known/bouncer.json`;
      try {
        const bRes = await opts.fetchImpl(bouncerUrl, {
          method: "GET",
          headers: { Accept: "application/json" },
          redirect: "manual",
          signal: AbortSignal.timeout(CIMD_FETCH_TIMEOUT_MS),
        });
        if (bRes.ok && bRes.status < 300) {
          const bText = await bRes.text();
          if (bText.length <= MAX_CIMD_BYTES) {
            const bValidated = validateProtectedResourceMetadataPayload({
              resource,
              sourceUrl: bouncerUrl,
              expectedIssuer: opts.expectedIssuer,
              rawJson: JSON.parse(bText),
              expiresAt,
            });
            if (bValidated?.bouncer) {
              finalDoc = { ...validated, bouncer: bValidated.bouncer };
            }
          }
        }
      } catch {
        // ignore optional bouncer.json failure
      }
    }

    if (!noStore && ttlSec > 0) {
      setPrmInIsolate(cacheKey, finalDoc);
    }
    return { doc: finalDoc, ttlSec, noStore };
  }

  setPrmInIsolate(cacheKey, null);
  return { doc: null, ttlSec: 60, noStore: false };
}

// ---------------------------------------------------------------------------
// Client Authentication Extraction (Basic & Post)
// ---------------------------------------------------------------------------

export interface ExtractedClientAuth {
  clientId: string | null;
  clientSecret: string | null;
  authMethod: TokenEndpointAuthMethod;
}

function decodeFormComponent(raw: string): string {
  try {
    return decodeURIComponent(raw.replace(/\+/g, " "));
  } catch {
    return raw;
  }
}

export function extractClientAuth(
  request: Request,
  body: Record<string, string>,
): ExtractedClientAuth {
  const authHeader = request.headers.get("authorization");
  let basicClientId: string | null = null;
  let basicClientSecret: string | null = null;

  if (authHeader && /^Basic\s+/i.test(authHeader)) {
    const b64 = authHeader.replace(/^Basic\s+/i, "").trim();
    let decoded: string;
    try {
      decoded = atob(b64);
    } catch {
      throw new OAuthClientError("invalid_client", "Malformed Authorization Basic header", 401);
    }
    const colon = decoded.indexOf(":");
    if (colon <= 0) {
      throw new OAuthClientError("invalid_client", "Malformed Authorization Basic credentials", 401);
    }
    basicClientId = decodeFormComponent(decoded.slice(0, colon));
    basicClientSecret = decodeFormComponent(decoded.slice(colon + 1));
  }

  const bodyClientId = body.client_id?.trim() || null;
  const bodyClientSecret = body.client_secret ?? null;

  if (basicClientId && bodyClientSecret) {
    throw new OAuthClientError(
      "invalid_request",
      "Client credentials must not be sent in both Authorization Basic header and request body",
      400,
    );
  }
  if (basicClientId && bodyClientId && basicClientId !== bodyClientId) {
    throw new OAuthClientError(
      "invalid_request",
      "client_id in Authorization header does not match body client_id",
      400,
    );
  }

  if (basicClientId !== null) {
    return {
      clientId: basicClientId,
      clientSecret: basicClientSecret,
      authMethod: "client_secret_basic",
    };
  }
  if (bodyClientSecret) {
    return {
      clientId: bodyClientId,
      clientSecret: bodyClientSecret,
      authMethod: "client_secret_post",
    };
  }
  return {
    clientId: bodyClientId,
    clientSecret: null,
    authMethod: "none",
  };
}
