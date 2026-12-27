import { createFileRoute } from "@tanstack/react-router";
import { workloadResponse } from "@/lib/workload";

export const Route = createFileRoute("/oauth/workload")({
  server: {
    handlers: {
      POST: ({ request }) => workloadResponse(request),
    },
  },
});
