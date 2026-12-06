import { createFileRoute } from "@tanstack/react-router";
import { CORS_HEADERS } from "@/lib/oidc";
import { RateLimitError, enforceAuthorizeRateLimits, rateLimitJsonResponse } from "@/lib/rate-limit";

export const Route = createFileRoute("/oauth/authorize")({
  server: {
    handlers: {
      GET: async ({ request }) => {
        try {
          const url = new URL(request.url);
          await enforceAuthorizeRateLimits(request, {
            clientId: url.searchParams.get("client_id"),
            redirectUri: url.searchParams.get("redirect_uri"),
          });

          const dest = new URL("/authorize", url.origin);
          dest.search = url.search;
          return Response.redirect(dest.toString(), 302);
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
