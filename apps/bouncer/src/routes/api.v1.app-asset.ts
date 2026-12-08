import { createFileRoute } from "@tanstack/react-router";
import {
  APP_BACKGROUND_MAX_BYTES,
  APP_ICON_MAX_BYTES,
  fetchSafeAppAsset,
} from "@/lib/app-asset-core";
import { tryLoadAppManifest } from "@/lib/app-manifest";
import { isManifestOrigin } from "@/lib/app-manifest-core";
import { isDevMode } from "@/lib/db";

/**
 * Proxies a verified public app's declared `appearance.icon_url` or
 * `appearance.background_image_url` through Bouncer so:
 * - The user's browser never hotlinks directly to the app before consenting (no IP/tracking leak).
 * - Only PNG/JPEG/WebP images matching the app's own currently published manifest are served.
 * - Responses are sandboxed with `nosniff` and `default-src 'none'`.
 */
export const Route = createFileRoute("/api/v1/app-asset")({
  server: {
    handlers: {
      GET: async ({ request }) => {
        const url = new URL(request.url);
        const origin = url.searchParams.get("origin")?.trim() ?? "";
        const kind = url.searchParams.get("kind");

        if (kind !== "icon" && kind !== "background") {
          return new Response("Invalid asset kind", { status: 400 });
        }

        const allowLoopbackHttp = isDevMode();
        if (!isManifestOrigin(origin, allowLoopbackHttp)) {
          return new Response("Invalid app origin", { status: 400 });
        }

        const manifest = await tryLoadAppManifest(origin);
        const appearance = manifest?.policy.appearance;
        const targetUrl =
          kind === "icon" ? appearance?.iconUrl : appearance?.backgroundImageUrl;

        if (!targetUrl) {
          return new Response("Not found", { status: 404 });
        }

        const fetched = await fetchSafeAppAsset(targetUrl, origin, {
          fetchImpl: fetch,
          allowLoopbackHttp,
          maxBytes: kind === "icon" ? APP_ICON_MAX_BYTES : APP_BACKGROUND_MAX_BYTES,
        });

        if (!fetched.ok) {
          return new Response("Asset unavailable", { status: 502 });
        }

        const body = new Uint8Array(fetched.bytes);
        return new Response(body, {
          status: 200,
          headers: {
            "Content-Type": fetched.contentType,
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "default-src 'none'; sandbox",
            "Cross-Origin-Resource-Policy": "same-origin",
            "Cache-Control": "public, max-age=300",
          },
        });
      },
    },
  },
});
