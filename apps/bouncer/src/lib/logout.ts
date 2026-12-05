import { BOUNCER_SIGNING_ALG, type PublicJwk, base64UrlDecode, verifyJwt } from "./crypto";

const decoder = new TextDecoder();

export class LogoutValidationError extends Error {
  constructor(
    public readonly errorCode: string,
    public readonly errorDescription: string,
    public readonly status = 400,
  ) {
    super(errorDescription);
    this.name = "LogoutValidationError";
  }
}

export interface LogoutClientOrigin {
  origin: string;
  hostname: string;
  isLoopbackNoPort: boolean;
}

export interface ParsedLogoutParams {
  postLogoutRedirectUri: string | null;
  clientId: string | null;
  idTokenHint: string | null;
  state: string | null;
  refreshToken: string | null;
  token: string | null;
  accessToken: string | null;
}

export interface VerifiedIdTokenHint {
  aud: string;
  sub: string | null;
}

export function isLocalhostHostname(hostname: string): boolean {
  return hostname === "localhost" || hostname === "127.0.0.1" || hostname === "[::1]";
}

export function parseLogoutClientOrigin(clientId: string): LogoutClientOrigin | null {
  try {
    const trimmed = clientId.trim();
    if (!trimmed || trimmed === "null") return null;
    const url = new URL(trimmed);
    if (url.origin !== trimmed) return null;
    if (
      url.protocol !== "https:" &&
      !(url.protocol === "http:" && isLocalhostHostname(url.hostname))
    ) {
      return null;
    }
    const isLoopbackNoPort =
      url.protocol === "http:" && isLocalhostHostname(url.hostname) && url.port === "";
    return { origin: url.origin, hostname: url.hostname, isLoopbackNoPort };
  } catch {
    return null;
  }
}

export function isValidPostLogoutRedirectUri(uri: string): boolean {
  const trimmed = uri.trim();
  if (!trimmed || /[\s\u0000-\u001f\u007f]/.test(trimmed)) {
    return false;
  }
  try {
    const url = new URL(trimmed);
    if (url.hash) return false;
    if (url.username || url.password) return false;
    if (url.protocol === "https:") return true;
    if (url.protocol === "http:" && isLocalhostHostname(url.hostname)) return true;
    return false;
  } catch {
    return false;
  }
}

/**
 * Cryptographically verifies an `id_token_hint` JWT against Bouncer's JWKS.
 * Per OIDC RP-Initiated Logout 1.0, expired ID tokens are still accepted as hints
 * as long as their signature, issuer, and audience are valid.
 */
export async function verifyIdTokenHint(
  idTokenHint: string,
  jwks: { keys: PublicJwk[] },
  expectedIssuer: string,
): Promise<VerifiedIdTokenHint> {
  const token = idTokenHint.trim();
  const parts = token.split(".");
  if (parts.length !== 3) {
    throw new LogoutValidationError("invalid_request", "Malformed id_token_hint");
  }

  let header: { alg?: unknown; kid?: unknown };
  try {
    header = JSON.parse(decoder.decode(base64UrlDecode(parts[0]))) as {
      alg?: unknown;
      kid?: unknown;
    };
  } catch {
    throw new LogoutValidationError("invalid_request", "Malformed id_token_hint header");
  }

  if (header.alg !== BOUNCER_SIGNING_ALG) {
    throw new LogoutValidationError("invalid_request", "Unsupported id_token_hint algorithm");
  }

  const candidates =
    typeof header.kid === "string" && header.kid
      ? jwks.keys.filter((k) => k.kid === header.kid)
      : jwks.keys;

  if (candidates.length === 0) {
    throw new LogoutValidationError("invalid_request", "Unknown id_token_hint signing key");
  }

  let claims: Record<string, unknown> | null = null;
  for (const key of candidates) {
    try {
      claims = await verifyJwt(token, key);
      break;
    } catch {
      // Try next candidate key if kid was omitted
    }
  }

  if (!claims) {
    throw new LogoutValidationError("invalid_request", "Invalid id_token_hint signature");
  }

  const normalizedExpectedIssuer = expectedIssuer.replace(/\/+$/, "");
  const claimIss = typeof claims.iss === "string" ? claims.iss.replace(/\/+$/, "") : "";
  if (claimIss !== normalizedExpectedIssuer) {
    throw new LogoutValidationError("invalid_request", "id_token_hint issuer mismatch");
  }

  let rawAud = "";
  if (typeof claims.aud === "string") {
    rawAud = claims.aud;
  } else if (
    Array.isArray(claims.aud) &&
    claims.aud.length === 1 &&
    typeof claims.aud[0] === "string"
  ) {
    rawAud = claims.aud[0];
  }

  const audOrigin = parseLogoutClientOrigin(rawAud);
  if (!audOrigin) {
    throw new LogoutValidationError("invalid_request", "Invalid id_token_hint audience");
  }

  return {
    aud: audOrigin.origin,
    sub: typeof claims.sub === "string" && claims.sub ? claims.sub : null,
  };
}

/**
 * Validates `client_id`, `id_token_hint` audience, and `post_logout_redirect_uri`
 * to prevent open redirects.
 */
export function validatePostLogoutRedirect(params: {
  postLogoutRedirectUri?: string | null;
  clientId?: string | null;
  idTokenHintAud?: string | null;
  issuer: string;
  state?: string | null;
}): { redirectUrl: string | null; clientOrigin: string | null } {
  const rawClientId = params.clientId?.trim() || null;
  const rawHintAud = params.idTokenHintAud?.trim() || null;
  const rawRedirectUri = params.postLogoutRedirectUri?.trim() || null;
  const state = params.state?.trim() || null;

  let clientOriginInfo: LogoutClientOrigin | null = null;
  if (rawClientId) {
    clientOriginInfo = parseLogoutClientOrigin(rawClientId);
    if (!clientOriginInfo) {
      throw new LogoutValidationError(
        "invalid_client",
        "client_id must be a valid origin URL (e.g. https://myapp.com or http://127.0.0.1).",
      );
    }
  }

  let hintOriginInfo: LogoutClientOrigin | null = null;
  if (rawHintAud) {
    hintOriginInfo = parseLogoutClientOrigin(rawHintAud);
    if (!hintOriginInfo) {
      throw new LogoutValidationError("invalid_request", "Invalid id_token_hint audience");
    }
  }

  if (clientOriginInfo && hintOriginInfo && clientOriginInfo.origin !== hintOriginInfo.origin) {
    throw new LogoutValidationError(
      "invalid_request",
      "client_id does not match id_token_hint audience",
    );
  }

  const expectedOriginInfo = hintOriginInfo ?? clientOriginInfo;

  if (!rawRedirectUri) {
    return {
      redirectUrl: null,
      clientOrigin: expectedOriginInfo?.origin ?? null,
    };
  }

  if (!isValidPostLogoutRedirectUri(rawRedirectUri)) {
    throw new LogoutValidationError(
      "invalid_request",
      "Invalid post_logout_redirect_uri (must be an https:// or loopback http:// URL without fragment or credentials)",
    );
  }

  const parsedRedirect = new URL(rawRedirectUri);

  if (expectedOriginInfo) {
    const matches = expectedOriginInfo.isLoopbackNoPort
      ? parsedRedirect.protocol === "http:" &&
        parsedRedirect.hostname === expectedOriginInfo.hostname
      : parsedRedirect.origin === expectedOriginInfo.origin;

    if (!matches) {
      throw new LogoutValidationError(
        "invalid_request",
        "post_logout_redirect_uri must match the origin of client_id / id_token_hint",
      );
    }
  } else {
    const issuerOrigin = new URL(params.issuer).origin;
    if (parsedRedirect.origin !== issuerOrigin) {
      throw new LogoutValidationError(
        "invalid_request",
        "post_logout_redirect_uri requires a matching client_id or id_token_hint",
      );
    }
  }

  if (state) {
    parsedRedirect.searchParams.set("state", state);
  }

  return {
    redirectUrl: parsedRedirect.toString(),
    clientOrigin: expectedOriginInfo?.origin ?? new URL(params.issuer).origin,
  };
}

function cleanString(value: unknown): string | null {
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
}

/**
 * Parses RP-Initiated Logout parameters from query string and (for POST) form or JSON body.
 * Accepts `application/x-www-form-urlencoded`, `multipart/form-data`, and `application/json`,
 * and never rejects requests with `Origin: null` or missing `Referer` headers.
 */
export async function parseLogoutRequestParams(request: Request): Promise<ParsedLogoutParams> {
  const url = new URL(request.url);
  const query = url.searchParams;

  const out: ParsedLogoutParams = {
    postLogoutRedirectUri: cleanString(query.get("post_logout_redirect_uri")),
    clientId: cleanString(query.get("client_id")),
    idTokenHint: cleanString(query.get("id_token_hint")),
    state: cleanString(query.get("state")),
    refreshToken: cleanString(query.get("refresh_token")),
    token: cleanString(query.get("token")),
    accessToken: cleanString(query.get("access_token")),
  };

  if (request.method !== "POST") {
    return out;
  }

  const ct = (request.headers.get("content-type") || "").toLowerCase();
  const applyField = (key: string, value: unknown) => {
    const cleaned = cleanString(value);
    if (!cleaned) return;
    switch (key) {
      case "post_logout_redirect_uri":
        out.postLogoutRedirectUri = cleaned;
        break;
      case "client_id":
        out.clientId = cleaned;
        break;
      case "id_token_hint":
        out.idTokenHint = cleaned;
        break;
      case "state":
        out.state = cleaned;
        break;
      case "refresh_token":
        out.refreshToken = cleaned;
        break;
      case "token":
        out.token = cleaned;
        break;
      case "access_token":
        out.accessToken = cleaned;
        break;
    }
  };

  if (ct.includes("application/json")) {
    const json = (await request.json().catch(() => null)) as Record<string, unknown> | null;
    if (json && typeof json === "object" && !Array.isArray(json)) {
      for (const [k, v] of Object.entries(json)) {
        applyField(k, v);
      }
    }
    return out;
  }

  if (ct.includes("multipart/form-data")) {
    const form = await request.formData().catch(() => null);
    if (form) {
      for (const [k, v] of form.entries()) {
        if (typeof v === "string") {
          applyField(k, v);
        }
      }
    }
    return out;
  }

  const text = await request.text().catch(() => "");
  if (text.trim()) {
    const bodyParams = new URLSearchParams(text);
    for (const [k, v] of bodyParams.entries()) {
      applyField(k, v);
    }
  }
  return out;
}

/**
 * Builds CORS headers for `/oauth/logout`.
 * - Reflects valid `https://` or loopback `http://` origins with `Access-Control-Allow-Credentials: true`
 *   so credentialed cross-origin `fetch(..., { credentials: "include" })` works cleanly.
 * - Handles `Origin: null` (sent by browsers on POST from `Referrer-Policy: no-referrer` pages)
 *   and absent `Origin` safely by returning `*` without credentials.
 */
export function buildLogoutCorsHeaders(request: Request): Record<string, string> {
  const originHeader = request.headers.get("origin");
  const validOrigin = originHeader ? parseLogoutClientOrigin(originHeader) : null;

  if (validOrigin) {
    return {
      "Access-Control-Allow-Origin": validOrigin.origin,
      "Access-Control-Allow-Credentials": "true",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Authorization, Content-Type",
      Vary: "Origin",
    };
  }

  return {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Authorization, Content-Type",
    Vary: "Origin",
  };
}

export function shouldReturnJsonLogoutResponse(
  request: Request,
  hasPostLogoutRedirect: boolean,
): boolean {
  if (hasPostLogoutRedirect) return false;
  const ct = (request.headers.get("content-type") || "").toLowerCase();
  if (ct.includes("application/json")) return true;
  if (request.headers.get("sec-fetch-mode")?.toLowerCase() === "cors") return true;
  const accept = (request.headers.get("accept") || "").toLowerCase();
  if (accept.includes("application/json") && !accept.includes("text/html")) return true;
  return false;
}

export function collectTokensToRevoke(params: ParsedLogoutParams): string[] {
  const seen = new Set<string>();
  for (const candidate of [params.refreshToken, params.token, params.accessToken]) {
    if (candidate) seen.add(candidate);
  }
  return Array.from(seen);
}
