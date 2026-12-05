import { createFileRoute } from "@tanstack/react-router";
import { getIssuer } from "@/lib/db";
import { buildLlmsFullTxt, markdownTextResponse } from "@/lib/llms";
import { CORS_HEADERS } from "@/lib/oidc";

export const Route = createFileRoute("/llms-full.txt")({
  server: {
    handlers: {
      OPTIONS: async () => new Response(null, { status: 204, headers: CORS_HEADERS }),
      GET: async ({ request }) => markdownTextResponse(buildLlmsFullTxt(getIssuer(request))),
    },
  },
});
