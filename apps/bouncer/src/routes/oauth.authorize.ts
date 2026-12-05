import { createFileRoute } from "@tanstack/react-router";
import { CORS_HEADERS } from "@/lib/oidc";
import {
  RATE_LIMITS,
  RateLimitError,
  enforceIpRateLimit,
  enforceOriginRateLimit,
  enforceRedirectUrlRateLimit,
  rateLimitJsonResponse,
} from "@/lib/rate-limit";

export const Route = createFileRoute("/oauth/authorize")({
  server: {
    handlers: {
      GET: async ({ request }) => {
        try {
          const url = new URL(request.url);
          await enforceIpRateLimit(request, "oauth-authorize", RATE_LIMITS.oauthAuthorizeIp);

          const redirectUri = url.searchParams.get("redirect_uri");
          if (redirectUri) {
            await enforceRedirectUrlRateLimit(
              request,
              redirectUri,
              "authorize",
              RATE_LIMITS.redirectUriAuthorize,
            );
          }

          const clientId = url.searchParams.get("client_id");
          if (clientId) {
            await enforceOriginRateLimit(
              request,
              clientId,
              "authorize",
              RATE_LIMITS.originAuthorize,
            );
          }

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
