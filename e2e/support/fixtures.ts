import { test as base } from "@playwright/test";
import {
  type AppPolicyConfig,
  type LocalServer,
  type RouteHandler,
  TestApp,
  startLoopbackListener,
} from "./test-app";

export interface LocalServers {
  /** Starts a web app on a fresh loopback origin with `policy` sealed in its bouncer.json. */
  app(policy?: AppPolicyConfig, routes?: RouteHandler): Promise<TestApp>;
  /** Starts a native client's loopback listener (answers everything with `200 ok`). */
  loopback(): Promise<LocalServer>;
  /** An origin nothing listens on (a server started and closed again). */
  deadOrigin(): Promise<string>;
}

/** `test` with a `local` fixture whose servers are closed after each test. */
export const test = base.extend<{ local: LocalServers }>({
  // Playwright requires fixture functions to destructure their first argument.
  local: async ({}, use) => {
    const open: Array<{ close(): Promise<void> }> = [];
    const track = <T extends { close(): Promise<void> }>(server: T): T => {
      open.push(server);
      return server;
    };
    await use({
      app: async (policy, routes) => track(await TestApp.start(policy, routes)),
      loopback: async () => track(await startLoopbackListener()),
      deadOrigin: async () => {
        const server = await startLoopbackListener();
        await server.close();
        return server.origin;
      },
    });
    await Promise.all(open.map((s) => s.close()));
  },
});

export { expect } from "@playwright/test";
