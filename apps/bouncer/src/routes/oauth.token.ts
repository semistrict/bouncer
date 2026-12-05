import { createFileRoute } from "@tanstack/react-router";
import {
  CORS_HEADERS,
  OAuthError,
  exchangeAuthorizationCode,
  exchangeDeviceCode,
  exchangeRefreshToken,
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
        try {
          await enforceIpRateLimit(request, "oauth-token", RATE_LIMITS.oauthTokenIp);

          const body = await parseTokenBody(request);
          const grantType = body.grant_type;

          if (body.client_id) {
            await enforceOriginRateLimit(request, body.client_id, "token", RATE_LIMITS.originToken);
          }

          if (grantType === "authorization_code") {
            if (!body.code || !body.redirect_uri) {
              throw new OAuthError("invalid_request", "Missing code or redirect_uri");
            }
            await enforceRedirectUrlRateLimit(
              request,
              body.redirect_uri,
              "token",
              RATE_LIMITS.redirectUriToken,
            );
            const tokens = await exchangeAuthorizationCode({
              request,
              code: body.code,
              redirectUri: body.redirect_uri,
              clientId: body.client_id ?? null,
              codeVerifier: body.code_verifier ?? null,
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
              clientId: body.client_id ?? null,
              organizationId: body.organization_id ?? null,
              configId: body.config_id ?? null,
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
              clientId: body.client_id ?? null,
            });
            return jsonResponse(tokens, { headers: CORS_HEADERS });
          }

          throw new OAuthError(
            "unsupported_grant_type",
            "Supported grant types: authorization_code, refresh_token, urn:ietf:params:oauth:grant-type:device_code",
          );
        } catch (err) {
          if (err instanceof RateLimitError) {
            return rateLimitJsonResponse(err, CORS_HEADERS);
          }
          if (err instanceof OAuthError) {
            return jsonResponse(
              { error: err.errorCode, error_description: err.errorDescription },
              { status: err.status, headers: CORS_HEADERS },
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
