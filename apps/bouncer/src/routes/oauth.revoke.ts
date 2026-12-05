import { createFileRoute } from "@tanstack/react-router";
import { CORS_HEADERS, jsonResponse, revokeToken } from "@/lib/oidc";
import {
  RATE_LIMITS,
  RateLimitError,
  enforceIpRateLimit,
  rateLimitJsonResponse,
} from "@/lib/rate-limit";

export const Route = createFileRoute("/oauth/revoke")({
  server: {
    handlers: {
      OPTIONS: async () => new Response(null, { status: 204, headers: CORS_HEADERS }),
      POST: async ({ request }) => {
        try {
          await enforceIpRateLimit(request, "oauth-revoke", RATE_LIMITS.oauthRevokeIp);
        } catch (err) {
          if (err instanceof RateLimitError) {
            return rateLimitJsonResponse(err, CORS_HEADERS);
          }
          throw err;
        }

        const ct = request.headers.get("content-type") || "";
        let token = "";
        if (ct.includes("application/json")) {
          const body = (await request.json().catch(() => ({}))) as { token?: string };
          token = body.token || "";
        } else {
          const params = new URLSearchParams(await request.text());
          token = params.get("token") || "";
        }

        if (token) {
          await revokeToken(token);
        }
        return jsonResponse({ revoked: true }, { headers: CORS_HEADERS });
      },
    },
  },
});
