import { resolve } from "node:path";
import { defineConfig } from "vitest/config";
import { rawSqlPlugin } from "./raw-sql-plugin.ts";

export default defineConfig({
  plugins: [rawSqlPlugin()],
  resolve: {
    alias: {
      "@": resolve(import.meta.dirname, "src"),
      // Durable Objects run in unit tests over node:sqlite (src/do/testing).
      "cloudflare:workers": resolve(import.meta.dirname, "src/do/testing/cloudflare-workers.ts"),
    },
  },
  test: {
    include: ["src/**/*.test.ts"],
  },
});
