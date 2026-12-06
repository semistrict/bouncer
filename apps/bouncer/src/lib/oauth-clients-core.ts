import type { TokenEndpointAuthMethod } from "@/do";
import { CLIENT_ASSERTION_TYPE } from "./client-assertion-core";
import { isPrivateClientId } from "./private-app-core";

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

const cimdIsolateCache = new Map<string, ValidatedCimdDocument>();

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

export function clearCimdCacheForTests(): void {
  cimdIsolateCache.clear();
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

// ---------------------------------------------------------------------------
// Client Authentication Extraction (Basic & Post)
// ---------------------------------------------------------------------------

export type ExtractedAuthMethod = TokenEndpointAuthMethod | "private_key_jwt";

export interface ExtractedClientAuth {
  clientId: string | null;
  clientSecret: string | null;
  /** RFC 7523 JWT client assertion (`private_key_jwt`). */
  clientAssertion: string | null;
  authMethod: ExtractedAuthMethod;
}

function decodeFormComponent(raw: string): string {
  try {
    return decodeURIComponent(raw.replace(/\+/g, " "));
  } catch {
    return raw;
  }
}

/**
 * Extracts client authentication from a token-endpoint request: HTTP Basic, `client_secret`
 * in the body, an RFC 7523 `client_assertion`, or none. At most one method may be used.
 */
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
  const assertionType = body.client_assertion_type?.trim() || null;
  const assertion = body.client_assertion?.trim() || null;

  if (assertionType || assertion) {
    if (assertionType !== CLIENT_ASSERTION_TYPE || !assertion) {
      throw new OAuthClientError(
        "invalid_client",
        `client_assertion requires client_assertion_type=${CLIENT_ASSERTION_TYPE}`,
        401,
      );
    }
    if (basicClientId || bodyClientSecret) {
      throw new OAuthClientError(
        "invalid_request",
        "Use exactly one client authentication method",
        400,
      );
    }
    return {
      clientId: bodyClientId,
      clientSecret: null,
      clientAssertion: assertion,
      authMethod: "private_key_jwt",
    };
  }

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
      clientAssertion: null,
      authMethod: "client_secret_basic",
    };
  }
  if (bodyClientSecret) {
    return {
      clientId: bodyClientId,
      clientSecret: bodyClientSecret,
      clientAssertion: null,
      authMethod: "client_secret_post",
    };
  }
  return {
    clientId: bodyClientId,
    clientSecret: null,
    clientAssertion: null,
    authMethod: "none",
  };
}

/**
 * Validates a static client's `allowed_resources`: each must be a resource on the app's own
 * verified origin. An app speaks only for itself; it cannot mint agent tokens for another service.
 * A private app owns no URL, so its clients take none (their only audience is its client_id).
 */
export function validateStaticAllowedResources(
  resources: string[],
  app: { clientId: string; origin: string },
): string[] {
  const appOrigin = app.origin;
  const out: string[] = [];
  for (const raw of resources) {
    const trimmed = raw.trim();
    if (!trimmed) continue;
    if (isPrivateClientId(app.clientId)) {
      throw new OAuthClientError(
        "invalid_request",
        `A private app's clients take no allowed_resources: their only audience is ${app.clientId}`,
        400,
      );
    }
    const normalized = normalizeResourceUri(trimmed);
    if (!normalized) {
      throw new OAuthClientError("invalid_request", `Invalid resource URI: "${trimmed}"`, 400);
    }
    if (new URL(normalized).origin !== appOrigin) {
      throw new OAuthClientError(
        "invalid_request",
        `allowed_resources must be on the app's own origin (${appOrigin}): "${trimmed}"`,
        400,
      );
    }
    if (!out.includes(normalized)) out.push(normalized);
  }
  return out;
}
