import { defineConfig } from "@playwright/test";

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
    baseURL: "http://localhost:3000",
    trace: "on-first-retry",
  },
  webServer: {
    command: "pnpm --filter @bouncer/web dev",
    url: "http://localhost:3000/.well-known/openid-configuration",
    reuseExistingServer: !process.env.CI,
    timeout: 60_000,
  },
});
