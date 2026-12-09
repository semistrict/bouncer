import { resolve } from "node:path";
import { defineConfig } from "vitest/config";
import { rawSqlPlugin } from "./raw-sql-plugin.ts";

export default defineConfig({
  plugins: [rawSqlPlugin()],
  resolve: {
    alias: {
      "@": resolve(import.meta.dirname, "src"),
      // As in vite.config.ts: the SDK's avatar renderer, from source.
      "@bouncer/client/avatar": resolve(import.meta.dirname, "../../packages/client/src/avatar.ts"),
      // Durable Objects run in unit tests over node:sqlite (src/do/testing).
      "cloudflare:workers": resolve(import.meta.dirname, "src/do/testing/cloudflare-workers.ts"),
    },
  },
  test: {
    include: ["src/**/*.test.ts"],
  },
});
