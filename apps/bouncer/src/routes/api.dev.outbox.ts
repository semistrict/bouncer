import { createFileRoute } from "@tanstack/react-router";
import { getRegistryStub, isDevMode } from "@/lib/db";
import { jsonResponse } from "@/lib/oidc";

export const Route = createFileRoute("/api/dev/outbox")({
  server: {
    handlers: {
      GET: async ({ request }) => {
        if (!isDevMode()) {
          return new Response("Not Found", { status: 404 });
        }
        const url = new URL(request.url);
        const email = url.searchParams.get("email")?.trim().toLowerCase();
        const messages = await getRegistryStub().listDevOutbox(email || undefined);
        return jsonResponse({ messages });
      },
      DELETE: async () => {
        if (!isDevMode()) {
          return new Response("Not Found", { status: 404 });
        }
        await getRegistryStub().clearDevOutbox();
        return jsonResponse({ ok: true });
      },
    },
  },
});
