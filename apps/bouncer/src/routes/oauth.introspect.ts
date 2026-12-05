import { createFileRoute } from "@tanstack/react-router";
import { introspectAccessToken } from "@/lib/access-tokens";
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

/**
 * RFC 7662 token introspection. The caller names itself with `resource` (its RFC 8707 resource
 * URI, or its client_id for tokens issued without one) and gets `active: true` only for tokens
 * minted for that audience. No caller credential: tokens are 256-bit random or signed, and a
 * holder can already read the same claims from `/oauth/userinfo`.
 */
export const Route = createFileRoute("/oauth/introspect")({
  server: {
    handlers: {
      OPTIONS: async () => new Response(null, { status: 204, headers: CORS_HEADERS }),
      POST: async ({ request }) => {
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
          return jsonResponse(await introspectAccessToken({ request, token, resource }), {
            headers: CORS_HEADERS,
          });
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
