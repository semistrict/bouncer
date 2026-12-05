import { createFileRoute } from "@tanstack/react-router";
import { getIssuer } from "@/lib/db";
import { CORS_HEADERS, buildDiscoveryDocument, jsonResponse } from "@/lib/oidc";

export const Route = createFileRoute("/.well-known/oauth-authorization-server")({
  server: {
    handlers: {
      OPTIONS: async () => new Response(null, { status: 204, headers: CORS_HEADERS }),
      GET: async ({ request }) => {
        const issuer = getIssuer(request);
        return jsonResponse(buildDiscoveryDocument(issuer), {
          headers: {
            ...CORS_HEADERS,
            "Cache-Control": "public, max-age=300",
          },
        });
      },
    },
  },
});
