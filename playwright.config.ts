import { defineConfig } from "@playwright/test";
import { BASE, E2E_PORT } from "./e2e/base-url";

export default defineConfig({
  testDir: "./e2e",
  fullyParallel: false,
  workers: 1,
  retries: 0,
  timeout: 45_000,
  expect: {
    timeout: 10_000,
  },
  use: {
    baseURL: BASE,
    trace: "on-first-retry",
  },
  webServer: {
    command: `pnpm --filter @bouncer/web exec vite dev --port ${E2E_PORT} --strictPort`,
    url: `${BASE}/.well-known/openid-configuration`,
    reuseExistingServer: !process.env.CI,
    timeout: 60_000,
  },
});
