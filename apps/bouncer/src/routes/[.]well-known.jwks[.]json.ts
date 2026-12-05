import { createFileRoute } from "@tanstack/react-router";
import { getPublicJwks } from "@/lib/db";
import { CORS_HEADERS, jsonResponse } from "@/lib/oidc";

export const Route = createFileRoute("/.well-known/jwks.json")({
  server: {
    handlers: {
      OPTIONS: async () => new Response(null, { status: 204, headers: CORS_HEADERS }),
      GET: async () => {
        const jwks = await getPublicJwks();
        return jsonResponse(jwks, {
          headers: {
            ...CORS_HEADERS,
            "Cache-Control": "public, max-age=300",
          },
        });
      },
    },
  },
});
