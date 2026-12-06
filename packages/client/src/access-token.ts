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

/**
 * Whether `token` is a JWT (`header.payload.signature`) rather than an opaque `bat_...` token.
 * Opaque tokens are base64url, which has no `.`, so this never misreads one.
 */
export function isJwtAccessToken(token: string): boolean {
  return token.split(".").length === 3;
}

/**
 * Asks Bouncer (`POST /oauth/introspect`, RFC 7662) whether `token` is active for `resource`,
 * one of the caller's own audiences: its RFC 8707 resource URI, or its origin for tokens issued
 * to it without one. The call is authenticated with the caller's app token. Works for opaque and
 * JWT access tokens. Bouncer answers from a KV cache; a revoked token stops being active within
 * about a minute.
 */
export async function introspectToken(
  token: string,
  options: IntrospectTokenOptions,
): Promise<BouncerIntrospectionResponse> {
  const issuer = normalizeIssuer(options.issuer ?? DEFAULT_BOUNCER_ISSUER);
  const res = await (options.fetch ?? globalThis.fetch)(`${issuer}/oauth/introspect`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${options.appToken}`,
      "Content-Type": "application/x-www-form-urlencoded",
      Accept: "application/json",
    },
    body: new URLSearchParams({ token, resource: options.resource }).toString(),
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
  if (isJwtAccessToken(accessToken)) {
    return verifyWithJwksRefresh(standaloneJwksLoader(issuer, options), (jwks) =>
      verifyAccessTokenWithJwks(accessToken, jwks, { ...options, issuer }),
    );
  }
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
      introspectToken(accessToken, {
        issuer,
        resource,
        appToken: typeof appToken === "string" ? appToken : await appToken(),
        fetch: options.fetch,
      }),
  });
}
