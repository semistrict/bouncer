import { createFileRoute } from "@tanstack/react-router";
import { NPM_REGISTRY_PATH, buildPackument, packageNameFromPath } from "@/npm/registry";
import { jsonResponse } from "@/lib/oidc";
import published from "@/npm/published.json";

// Package documents only; tarballs are static assets under `public/npm/`.
export const Route = createFileRoute("/npm/$")({
  server: {
    handlers: {
      GET: async ({ request, params }) => {
        const name = packageNameFromPath(params._splat ?? "");
        const registryUrl = new URL(NPM_REGISTRY_PATH, request.url).href;
        const packument = name ? buildPackument(name, registryUrl, published) : null;
        if (!packument) {
          return jsonResponse({ error: "Not found" }, { status: 404 });
        }
        return jsonResponse(packument, {
          headers: { "Cache-Control": "public, max-age=60" },
        });
      },
    },
  },
});
