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
    },
  },
  plugins: [
    rawSqlPlugin(),
    cloudflare({ viteEnvironment: { name: "ssr" } }),
    tailwindcss(),
    tanstackStart(),
    viteReact(),
  ],
});
