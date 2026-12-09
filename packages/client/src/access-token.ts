import {
  type VerifyAccessTokenWithJwksOptions,
  assertAccessTokenClaims,
  normalizeIssuer,
  standaloneJwksLoader,
  toAudienceList,
  verifyAccessTokenWithJwks,
  verifyWithJwksRefresh,
} from "./jwt.js";
import {
  type BouncerAccessTokenClaims,
  BouncerError,
  type BouncerIntrospectionResponse,
  DEFAULT_BOUNCER_ISSUER,
  type IntrospectTokenOptions,
  type StandaloneVerifyAccessTokenOptions,
} from "./types.js";

const SHORT_TOKEN_INPUT_RE = /^[0-9A-Za-z]{12}$/;
const SHORT_TOKEN_CANONICAL_RE = /^[0-9A-HJKMNP-TV-Z]{12}$/;
const BAT_OPAQUE_ACCESS_TOKEN_RE = /^bat_[A-Za-z0-9_-]+$/;

/**
 * Normalizes a 12-character Crockford Base32 short access token: strips whitespace and hyphens,
 * requires 12 ASCII alphanumeric characters, uppercases, maps `I`/`L` -> `1` and `O` -> `0`, and
 * rejects `U` or any non-Crockford character. Returns the canonical 12-character uppercase token,
 * or `null` when the input is not a valid short access token.
 */
export function normalizeShortAccessToken(token: string): string | null {
  if (typeof token !== "string") return null;
  const stripped = token.replace(/[\s-]+/g, "");
  if (!SHORT_TOKEN_INPUT_RE.test(stripped)) return null;
  const canonical = stripped.toUpperCase().replace(/[IL]/g, "1").replace(/O/g, "0");
  return SHORT_TOKEN_CANONICAL_RE.test(canonical) ? canonical : null;
}

/** Whether `token` is a 12-character Crockford Base32 short access token (after normalization). */
export function isShortAccessToken(token: string): boolean {
  return normalizeShortAccessToken(token) !== null;
}

/**
 * Whether `token` is a Bouncer opaque access token: either a standard `bat_...` token or a
 * 12-character Crockford Base32 short access token.
 */
export function isOpaqueAccessToken(token: string): boolean {
  if (typeof token !== "string") return false;
  const trimmed = token.trim();
  return BAT_OPAQUE_ACCESS_TOKEN_RE.test(trimmed) || isShortAccessToken(trimmed);
}

/**
 * Whether `token` is a JWT (`header.payload.signature`) rather than an opaque access token.
 * Opaque tokens (`bat_...` and 12-char Crockford Base32) contain no `.`, so this never misreads one.
 */
export function isJwtAccessToken(token: string): boolean {
  return token.split(".").length === 3;
}

/**
 * Asks Bouncer (`POST /oauth/introspect`, RFC 7662) whether `token` is active for `resource`,
 * one of the caller's own audiences: its RFC 8707 resource URI, or its origin for tokens issued
 * to it without one. The call is authenticated with the caller's app token. Works for opaque
 * (`bat_...` and 12-char Crockford Base32, canonicalized automatically) and JWT access tokens.
 */
export async function introspectToken(
  token: string,
  options: IntrospectTokenOptions,
): Promise<BouncerIntrospectionResponse> {
  const issuer = normalizeIssuer(options.issuer ?? DEFAULT_BOUNCER_ISSUER);
  const normalizedToken = normalizeShortAccessToken(token) ?? token.trim();
  const res = await (options.fetch ?? globalThis.fetch)(`${issuer}/oauth/introspect`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${options.appToken}`,
      "Content-Type": "application/x-www-form-urlencoded",
      Accept: "application/json",
    },
    body: new URLSearchParams({ token: normalizedToken, resource: options.resource }).toString(),
  });
  const data = (await res.json().catch(() => ({}))) as Record<string, unknown>;
  if (!res.ok) {
    throw new BouncerError(
      typeof data.error === "string" ? data.error : "introspection_failed",
      typeof data.error_description === "string"
        ? data.error_description
        : `/oauth/introspect failed (${res.status})`,
      res.status,
      data,
    );
  }
  return data as unknown as BouncerIntrospectionResponse;
}

/**
 * Verifies an opaque access token by introspecting it (`introspect(resource)`) for each accepted
 * audience in turn. An active result must then pass the same claim checks as a JWT (`iss`,
 * `aud`, `sub`, `client_id`, `exp`, scopes). Throws `invalid_token` when it is active for none.
 */
export async function verifyOpaqueAccessToken(
  options: VerifyAccessTokenWithJwksOptions & {
    introspect: (resource: string) => Promise<BouncerIntrospectionResponse>;
  },
): Promise<BouncerAccessTokenClaims> {
  const audiences = toAudienceList(options.audience ?? options.resource);
  if (audiences.length === 0) {
    throw new BouncerError(
      "invalid_config",
      "verifyAccessToken requires an expected audience or resource URI",
    );
  }
  for (const resource of audiences) {
    const result = await options.introspect(resource);
    if (result.active === true) {
      const { active, token_type, ...claims } = result;
      return assertAccessTokenClaims(claims, { ...options, audience: resource, resource: undefined });
    }
  }
  throw new BouncerError(
    "invalid_token",
    "Access token is not active: unknown, expired, revoked, or issued for another resource",
    401,
  );
}

/**
 * Verifies a Bouncer access token for an RFC 8707 protected resource (e.g. an MCP server).
 * JWTs (`typ: "at+jwt"`) are checked offline against Bouncer's cached JWKS; opaque tokens are
 * introspected with `appToken` (required for them). Either way the token must be issued for
 * `audience` / `resource`.
 */
export async function verifyAccessToken(
  accessToken: string,
  options: StandaloneVerifyAccessTokenOptions,
): Promise<BouncerAccessTokenClaims> {
  const issuer = normalizeIssuer(options.issuer ?? DEFAULT_BOUNCER_ISSUER);
  const trimmed = accessToken.trim();
  if (isJwtAccessToken(trimmed)) {
    return verifyWithJwksRefresh(standaloneJwksLoader(issuer, options), (jwks) =>
      verifyAccessTokenWithJwks(trimmed, jwks, { ...options, issuer }),
    );
  }
  if (!isOpaqueAccessToken(trimmed)) {
    throw new BouncerError(
      "invalid_token",
      "Access token is malformed: expected a JWT, bat_... token, or 12-character Crockford Base32 token",
      401,
    );
  }
  const normalizedToken = normalizeShortAccessToken(trimmed) ?? trimmed;
  const { appToken } = options;
  if (!appToken) {
    throw new BouncerError(
      "invalid_config",
      "Opaque access tokens are introspected with your app token: pass appToken, or use BouncerClient.verifyAccessToken",
    );
  }
  return verifyOpaqueAccessToken({
    ...options,
    issuer,
    introspect: async (resource) =>
      introspectToken(normalizedToken, {
        issuer,
        resource,
        appToken: typeof appToken === "string" ? appToken : await appToken(),
        fetch: options.fetch,
      }),
  });
}
