import { defineConfig } from "@playwright/test";
import { BASE, E2E_PORT } from "./e2e/base-url";
import { E2E_STATE_DIR } from "./e2e/run-dir";

export default defineConfig({
  testDir: "./e2e",
  globalTeardown: "./e2e/global-teardown.ts",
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
    launchOptions: {
      // A private app on a non-loopback origin (e2e/support/test-app.ts PRIVATE_TEST_HOST): only
      // the browser resolves it, so Bouncer could never reach it.
      args: ["--host-resolver-rules=MAP *.private.test 127.0.0.1"],
    },
  },
  webServer: {
    command: `pnpm --filter @bouncer/web exec vite dev --port ${E2E_PORT} --strictPort`,
    url: `${BASE}/.well-known/openid-configuration`,
    // A dev server of this run's own, on fresh state (e2e/run-dir.ts): one already running has
    // state from earlier test apps whose origins this run could hand out again.
    env: { BOUNCER_DEV_STATE: E2E_STATE_DIR },
    reuseExistingServer: false,
    timeout: 60_000,
  },
});
