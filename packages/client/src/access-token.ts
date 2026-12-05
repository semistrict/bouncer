import {
  type VerifyAccessTokenWithJwksOptions,
  assertAccessTokenClaims,
  assertSameOriginBinding,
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
 * the resource server's own RFC 8707 resource URI (or the client_id, for tokens issued without
 * one). Works for opaque and JWT access tokens. Bouncer answers from a KV cache; a revoked token
 * stops being active within about a minute.
 */
export async function introspectToken(
  token: string,
  options: IntrospectTokenOptions,
): Promise<BouncerIntrospectionResponse> {
  const issuer = normalizeIssuer(options.issuer ?? DEFAULT_BOUNCER_ISSUER);
  const res = await (options.fetch ?? globalThis.fetch)(`${issuer}/oauth/introspect`, {
    method: "POST",
    headers: {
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
 * Verifies an opaque access token by introspecting it for each accepted audience in turn. An
 * active result must then pass the same claim checks as a JWT (`iss`, `aud`, `sub`, `client_id`,
 * `exp`, scopes, `expectedConfigId`). Throws `invalid_token` when it is active for none of them.
 */
export async function verifyOpaqueAccessToken(
  accessToken: string,
  options: VerifyAccessTokenWithJwksOptions & { fetch?: typeof fetch },
): Promise<BouncerAccessTokenClaims> {
  const audiences = toAudienceList(options.audience ?? options.resource);
  if (audiences.length === 0) {
    throw new BouncerError(
      "invalid_config",
      "verifyAccessToken requires an expected audience or resource URI",
    );
  }
  for (const resource of audiences) {
    const result = await introspectToken(accessToken, {
      issuer: options.issuer,
      resource,
      fetch: options.fetch,
    });
    if (result.active === true) {
      const { active, token_type, ...rest } = result;
      const claims = assertAccessTokenClaims(rest, {
        ...options,
        audience: resource,
        resource: undefined,
      });
      await assertSameOriginBinding(claims, options);
      return claims;
    }
  }
  throw new BouncerError(
    "invalid_token",
    "Access token is not active: unknown, expired, revoked, or issued for another resource",
    401,
  );
}

/**
 * Verifies a Bouncer access token for an RFC 9728 protected resource (e.g. an MCP server).
 * JWTs (`typ: "at+jwt"`) are checked offline against Bouncer's cached JWKS; opaque tokens are
 * introspected. Either way the token must be issued for `audience` / `resource`.
 */
export async function verifyAccessToken(
  accessToken: string,
  options: StandaloneVerifyAccessTokenOptions,
): Promise<BouncerAccessTokenClaims> {
  const issuer = normalizeIssuer(options.issuer ?? DEFAULT_BOUNCER_ISSUER);
  if (!isJwtAccessToken(accessToken)) {
    return verifyOpaqueAccessToken(accessToken, { ...options, issuer });
  }
  return verifyWithJwksRefresh(standaloneJwksLoader(issuer, options), (jwks) =>
    verifyAccessTokenWithJwks(accessToken, jwks, { ...options, issuer }),
  );
}
