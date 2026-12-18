import { createFileRoute } from "@tanstack/react-router";
import { OAuthClientError, extractClientAuth } from "@/lib/oauth-clients";
import {
  CORS_HEADERS,
  HANDOFF_CODE_GRANT,
  OAuthError,
  TOKEN_EXCHANGE_GRANT,
  exchangeAuthorizationCode,
  exchangeClientCredentials,
  exchangeDeviceCode,
  exchangeHandoffCode,
  exchangeRefreshToken,
  exchangeToken,
  jsonResponse,
} from "@/lib/oidc";
import {
  RATE_LIMITS,
  RateLimitError,
  enforceIpRateLimit,
  enforceOriginRateLimit,
  enforceRedirectUrlRateLimit,
  rateLimitJsonResponse,
} from "@/lib/rate-limit";

async function parseTokenBody(request: Request): Promise<Record<string, string>> {
  const ct = request.headers.get("content-type") || "";
  if (ct.includes("application/json")) {
    const json = (await request.json().catch(() => ({}))) as Record<string, unknown>;
    const out: Record<string, string> = {};
    for (const [k, v] of Object.entries(json)) {
      if (typeof v === "string") out[k] = v;
    }
    return out;
  }
  const text = await request.text();
  const params = new URLSearchParams(text);
  const out: Record<string, string> = {};
  for (const [k, v] of params.entries()) {
    out[k] = v;
  }
  return out;
}

export const Route = createFileRoute("/oauth/token")({
  server: {
    handlers: {
      OPTIONS: async () => new Response(null, { status: 204, headers: CORS_HEADERS }),
      POST: async ({ request }) => {
        let usedBasicAuth = false;
        try {
          await enforceIpRateLimit(request, RATE_LIMITS.oauthTokenIp);

          const body = await parseTokenBody(request);
          const clientAuth = extractClientAuth(request, body);
          usedBasicAuth = clientAuth.authMethod === "client_secret_basic";
          const grantType = body.grant_type;

          if (clientAuth.clientId) {
            await enforceOriginRateLimit(request, RATE_LIMITS.originToken, clientAuth.clientId);
          }

          if (grantType === "authorization_code") {
            if (!body.code || !body.redirect_uri) {
              throw new OAuthError("invalid_request", "Missing code or redirect_uri");
            }
            await enforceRedirectUrlRateLimit(request, RATE_LIMITS.redirectUriToken, body.redirect_uri);
            const tokens = await exchangeAuthorizationCode({
              request,
              code: body.code,
              redirectUri: body.redirect_uri,
              codeVerifier: body.code_verifier ?? null,
              resource: body.resource ?? null,
              clientAuth,
            });
            return jsonResponse(tokens, { headers: CORS_HEADERS });
          }

          if (grantType === "refresh_token") {
            if (!body.refresh_token) {
              throw new OAuthError("invalid_request", "Missing refresh_token");
            }
            const tokens = await exchangeRefreshToken({
              request,
              refreshToken: body.refresh_token,
              organizationId: body.organization_id ?? null,
              resource: body.resource ?? null,
              clientAuth,
            });
            return jsonResponse(tokens, { headers: CORS_HEADERS });
          }

          if (grantType === "client_credentials") {
            const tokens = await exchangeClientCredentials({
              request,
              clientAuth,
              scope: body.scope ?? null,
              resource: body.resource ?? null,
            });
            return jsonResponse(tokens, { headers: CORS_HEADERS });
          }

          if (grantType === "urn:ietf:params:oauth:grant-type:device_code") {
            if (!body.device_code) {
              throw new OAuthError("invalid_request", "Missing device_code");
            }
            const tokens = await exchangeDeviceCode({
              request,
              deviceCode: body.device_code,
              clientAuth,
            });
            return jsonResponse(tokens, { headers: CORS_HEADERS });
          }

          if (grantType === TOKEN_EXCHANGE_GRANT) {
            if (!body.subject_token || !body.subject_token_type || !body.resource) {
              throw new OAuthError(
                "invalid_request",
                "Missing subject_token, subject_token_type, or resource",
              );
            }
            const tokens = await exchangeToken({
              request,
              subjectToken: body.subject_token,
              subjectTokenType: body.subject_token_type,
              requestedTokenType: body.requested_token_type ?? null,
              resource: body.resource,
              organizationId: body.organization_id ?? null,
              scope: body.scope ?? null,
              clientAuth,
            });
            return jsonResponse(tokens, { headers: CORS_HEADERS });
          }

          if (grantType === HANDOFF_CODE_GRANT) {
            if (!body.code) {
              throw new OAuthError("invalid_request", "Missing code");
            }
            const tokens = await exchangeHandoffCode({
              request,
              code: body.code,
              additionalResources: body.additional_resources ?? null,
              clientAuth,
            });
            return jsonResponse(tokens, { headers: CORS_HEADERS });
          }

          throw new OAuthError(
            "unsupported_grant_type",
            `Supported grant types: authorization_code, refresh_token, client_credentials, urn:ietf:params:oauth:grant-type:device_code, ${TOKEN_EXCHANGE_GRANT}, ${HANDOFF_CODE_GRANT}`,
          );
        } catch (err) {
          if (err instanceof RateLimitError) {
            return rateLimitJsonResponse(err, CORS_HEADERS);
          }
          if (err instanceof OAuthClientError || err instanceof OAuthError) {
            const headers: Record<string, string> = { ...CORS_HEADERS };
            if (err.status === 401 && usedBasicAuth) {
              headers["WWW-Authenticate"] = 'Basic realm="bouncer"';
            }
            return jsonResponse(
              err instanceof OAuthError
                ? err.body()
                : { error: err.errorCode, error_description: err.errorDescription },
              { status: err.status, headers },
            );
          }
          return jsonResponse(
            {
              error: "server_error",
              error_description: err instanceof Error ? err.message : "Unexpected error",
            },
            { status: 500, headers: CORS_HEADERS },
          );
        }
      },
    },
  },
});
