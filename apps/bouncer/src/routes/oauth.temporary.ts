import { createFileRoute } from "@tanstack/react-router";
import { CORS_HEADERS } from "@/lib/oidc";
import { handleTemporaryAccountPost } from "@/lib/temporary-accounts";

export const Route = createFileRoute("/oauth/temporary")({
  server: {
    handlers: {
      OPTIONS: async () => new Response(null, { status: 204, headers: CORS_HEADERS }),
      POST: async ({ request }) => handleTemporaryAccountPost(request),
    },
  },
});
