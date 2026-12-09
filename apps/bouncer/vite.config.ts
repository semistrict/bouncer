import { resolve } from "node:path";
import { cloudflare } from "@cloudflare/vite-plugin";
import tailwindcss from "@tailwindcss/vite";
import { tanstackStart } from "@tanstack/react-start/plugin/vite";
import viteReact from "@vitejs/plugin-react";
import { defineConfig } from "vite";
import { rawSqlPlugin } from "./raw-sql-plugin.ts";

export default defineConfig({
  server: {
    // The Worker answers CORS itself (lib/oidc.ts CORS_HEADERS, per-route OPTIONS); Vite's dev
    // middleware would answer preflights first, unlike production.
    cors: false,
  },
  resolve: {
    alias: {
      "@": resolve(import.meta.dirname, "src"),
      // The avatar renderer is shared with the SDK from source (no build step, live edits): Bouncer
      // serves byte-for-byte what apps render locally.
      "@bouncer/client/avatar": resolve(import.meta.dirname, "../../packages/client/src/avatar.ts"),
    },
  },
  plugins: [
    rawSqlPlugin(),
    cloudflare({
      viteEnvironment: { name: "ssr" },
      // The e2e suite runs each time on fresh state of its own (e2e/run-dir.ts).
      ...(process.env.BOUNCER_DEV_STATE ? { persistState: { path: process.env.BOUNCER_DEV_STATE } } : {}),
    }),
    tailwindcss(),
    tanstackStart(),
    viteReact(),
  ],
});
