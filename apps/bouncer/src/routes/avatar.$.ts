import { createFileRoute } from "@tanstack/react-router";
import { avatarSvgResponse } from "@/lib/avatar";

/** Users' avatars as the `picture` claim names them (lib/avatar.ts). */
export const Route = createFileRoute("/avatar/$")({
  server: {
    handlers: {
      GET: async ({ request }) => avatarSvgResponse(new URL(request.url).pathname),
    },
  },
});
