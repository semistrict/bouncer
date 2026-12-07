import { BOUNCER_SIGNING_ALG, type PublicJwk, base64UrlDecode, verifyJwt } from "./crypto";
import { isPrivateClientId } from "./private-app-core";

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
  /** The client the token was issued to: a public app's origin or a private app's `client_id`. */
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

  let header: { alg?: unknown; kid?: unknown; typ?: unknown };
  try {
    header = JSON.parse(decoder.decode(base64UrlDecode(parts[0]))) as {
      alg?: unknown;
      kid?: unknown;
      typ?: unknown;
    };
  } catch {
    throw new LogoutValidationError("invalid_request", "Malformed id_token_hint header");
  }

  if (header.alg !== BOUNCER_SIGNING_ALG) {
    throw new LogoutValidationError("invalid_request", "Unsupported id_token_hint algorithm");
  }
  // Bouncer signs access tokens and device certificates with the same keys: only an ID token.
  if (header.typ !== "JWT") {
    throw new LogoutValidationError("invalid_request", "id_token_hint is not an ID token");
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

  let aud: string;
  if (isPrivateClientId(rawAud)) {
    aud = rawAud;
  } else {
    const audOrigin = parseLogoutClientOrigin(rawAud);
    if (!audOrigin) {
      throw new LogoutValidationError("invalid_request", "Invalid id_token_hint audience");
    }
    aud = audOrigin.origin;
  }

  return {
    aud,
    sub: typeof claims.sub === "string" && claims.sub ? claims.sub : null,
  };
}

/** A logout party: a public app named by its origin, or a private app by its exact `client_id`. */
type LogoutParty =
  | ({ kind: "public" } & LogoutClientOrigin)
  | { kind: "private"; clientId: string; origin: string };

function parseLogoutParty(
  raw: string,
  privateAppOrigins: ReadonlyMap<string, string>,
  invalid: LogoutValidationError,
): LogoutParty {
  if (isPrivateClientId(raw)) {
    const origin = privateAppOrigins.get(raw);
    if (!origin) {
      throw new LogoutValidationError("invalid_client", `${raw} is not a registered private app`);
    }
    return { kind: "private", clientId: raw, origin };
  }
  const parsed = parseLogoutClientOrigin(raw);
  if (!parsed) throw invalid;
  return { kind: "public", ...parsed };
}

function sameParty(a: LogoutParty, b: LogoutParty): boolean {
  if (a.kind === "private" && b.kind === "private") return a.clientId === b.clientId;
  if (a.kind === "public" && b.kind === "public") return a.origin === b.origin;
  return false;
}

/**
 * Validates `client_id`, `id_token_hint` audience, and `post_logout_redirect_uri`
 * to prevent open redirects. A private app's `client_id` is compared exactly (never by the origin
 * it claims), and its redirect must be on exactly its registered origin (`privateAppOrigins`,
 * resolved by the caller for every private `client_id` involved).
 */
export function validatePostLogoutRedirect(params: {
  postLogoutRedirectUri?: string | null;
  clientId?: string | null;
  idTokenHintAud?: string | null;
  issuer: string;
  state?: string | null;
  privateAppOrigins?: ReadonlyMap<string, string>;
}): { redirectUrl: string | null; clientOrigin: string | null } {
  const rawClientId = params.clientId?.trim() || null;
  const rawHintAud = params.idTokenHintAud?.trim() || null;
  const rawRedirectUri = params.postLogoutRedirectUri?.trim() || null;
  const state = params.state?.trim() || null;
  const privateAppOrigins = params.privateAppOrigins ?? new Map<string, string>();

  const clientParty = rawClientId
    ? parseLogoutParty(
        rawClientId,
        privateAppOrigins,
        new LogoutValidationError(
          "invalid_client",
          "client_id must be a valid origin URL (e.g. https://myapp.com or http://127.0.0.1) or a private app's client_id.",
        ),
      )
    : null;
  const hintParty = rawHintAud
    ? parseLogoutParty(
        rawHintAud,
        privateAppOrigins,
        new LogoutValidationError("invalid_request", "Invalid id_token_hint audience"),
      )
    : null;

  if (clientParty && hintParty && !sameParty(clientParty, hintParty)) {
    throw new LogoutValidationError(
      "invalid_request",
      "client_id does not match id_token_hint audience",
    );
  }

  const expected = hintParty ?? clientParty;

  if (!rawRedirectUri) {
    return {
      redirectUrl: null,
      clientOrigin: expected?.origin ?? null,
    };
  }

  const validUri =
    expected?.kind === "private"
      ? isOnExactOrigin(rawRedirectUri, expected.origin)
      : isValidPostLogoutRedirectUri(rawRedirectUri);
  if (!validUri) {
    throw new LogoutValidationError(
      "invalid_request",
      expected?.kind === "private"
        ? `post_logout_redirect_uri must be on the app's registered origin (${expected.origin})`
        : "Invalid post_logout_redirect_uri (must be an https:// or loopback http:// URL without fragment or credentials)",
    );
  }

  const parsedRedirect = new URL(rawRedirectUri);

  if (expected) {
    const matches =
      expected.kind === "public" && expected.isLoopbackNoPort
        ? parsedRedirect.protocol === "http:" &&
          parsedRedirect.hostname === expected.hostname
        : parsedRedirect.origin === expected.origin;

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
    clientOrigin: expected?.origin ?? new URL(params.issuer).origin,
  };
}

/** A redirect URI on exactly `origin` (scheme, host and port), without fragment or credentials. */
function isOnExactOrigin(uri: string, origin: string): boolean {
  if (/[\s\u0000-\u001f\u007f]/.test(uri)) return false;
  try {
    const url = new URL(uri);
    return !url.hash && !url.username && !url.password && url.origin === origin;
  } catch {
    return false;
  }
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

/**
 * The same logout as a GET, minus the tokens to revoke (revoked already): where a browser's form
 * POST from another site is sent back, because that POST carries none of Bouncer's `SameSite=Lax`
 * cookies and the GET, a top-level navigation, does.
 */
export function logoutByGetUrl(issuer: string, params: ParsedLogoutParams): string {
  const url = new URL("/oauth/logout", issuer);
  const carried: Array<[string, string | null]> = [
    ["client_id", params.clientId],
    ["id_token_hint", params.idTokenHint],
    ["post_logout_redirect_uri", params.postLogoutRedirectUri],
    ["state", params.state],
  ];
  for (const [name, value] of carried) {
    if (value) url.searchParams.set(name, value);
  }
  return url.toString();
}

export function collectTokensToRevoke(params: ParsedLogoutParams): string[] {
  const seen = new Set<string>();
  for (const candidate of [params.refreshToken, params.token, params.accessToken]) {
    if (candidate) seen.add(candidate);
  }
  return Array.from(seen);
}
