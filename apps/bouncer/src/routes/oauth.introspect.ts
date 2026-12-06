import { createFileRoute } from "@tanstack/react-router";
import { introspectAccessToken } from "@/lib/access-tokens";
import { authenticateAppToken, isAppTokenRejection, readBearerToken } from "@/lib/app-token";
import { CORS_HEADERS, jsonResponse } from "@/lib/oidc";
import { RateLimitError, rateLimitJsonResponse } from "@/lib/rate-limit";

async function readParams(request: Request): Promise<{ token: string; resource: string }> {
  const ct = request.headers.get("content-type") || "";
  if (ct.includes("application/json")) {
    const parsed: unknown = await request.json().catch(() => null);
    const body = parsed && typeof parsed === "object" ? (parsed as Record<string, unknown>) : {};
    return {
      token: typeof body.token === "string" ? body.token.trim() : "",
      resource: typeof body.resource === "string" ? body.resource.trim() : "",
    };
  }
  const params = new URLSearchParams(await request.text());
  return {
    token: params.get("token")?.trim() ?? "",
    resource: params.get("resource")?.trim() ?? "",
  };
}

function invalidClient(description: string): Response {
  return jsonResponse(
    { error: "invalid_client", error_description: description },
    {
      status: 401,
      headers: { ...CORS_HEADERS, "WWW-Authenticate": 'Bearer error="invalid_token"' },
    },
  );
}

/**
 * RFC 7662 token introspection for resource servers. The caller is an app authenticated by its
 * app token (`Authorization: Bearer bapp_…`, from `client_credentials` with its RFC 7523 client
 * assertion), and names the audience it accepts with `resource`: one of its own RFC 8707 resource
 * URIs, or its `client_id` for tokens issued to it without one. A token is active only for exactly
 * that audience, only when the audience is the caller's own, and only when its grant is bound to
 * the caller's app.
 */
export const Route = createFileRoute("/oauth/introspect")({
  server: {
    handlers: {
      OPTIONS: async () => new Response(null, { status: 204, headers: CORS_HEADERS }),
      POST: async ({ request }) => {
        const appToken = readBearerToken(request);
        if (!appToken) {
          return invalidClient(
            "Missing Authorization: Bearer <app token> (get one from POST /oauth/token with grant_type=client_credentials and your client assertion)",
          );
        }
        let caller: { clientId: string; appId: string };
        try {
          const claims = await authenticateAppToken(appToken);
          caller = { clientId: claims.client_id, appId: claims.app };
        } catch (err) {
          if (isAppTokenRejection(err)) return invalidClient(err.message);
          throw err;
        }

        const { token, resource } = await readParams(request);
        if (!token || !resource) {
          return jsonResponse(
            {
              error: "invalid_request",
              error_description:
                "Both token and resource (the audience the token must be issued for) are required",
            },
            { status: 400, headers: CORS_HEADERS },
          );
        }
        try {
          return jsonResponse(
            await introspectAccessToken({ request, token, resource, caller }),
            { headers: CORS_HEADERS },
          );
        } catch (err) {
          if (err instanceof RateLimitError) {
            return rateLimitJsonResponse(err, CORS_HEADERS);
          }
          throw err;
        }
      },
    },
  },
});
