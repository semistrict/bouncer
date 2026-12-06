import { closeSync, mkdirSync, openSync } from "node:fs";
import { type Server, createServer } from "node:net";
import { join } from "node:path";
import { E2E_RUN_DIR } from "../run-dir";

/**
 * Bouncer identifies an app by its origin, and the dev server under test keeps what it learned
 * about each one (the cached bouncer.json, the app, its orgs and members). An app on a loopback
 * port an earlier test app used would inherit all of that, e.g. a cached document without its
 * key. So every test origin gets a port no earlier test app of this run used: the dev server's
 * state is fresh every run (run-dir.ts), and each claimed port is recorded next to it, visible
 * to every worker and spawned process.
 */
const CLAIMS = join(E2E_RUN_DIR, "loopback-ports");
const MAX_ATTEMPTS = 500;

function listen(server: Server, port: number): Promise<number> {
  return new Promise((done, fail) => {
    server.once("error", fail);
    server.listen(port, "127.0.0.1", () => {
      server.off("error", fail);
      done((server.address() as { port: number }).port);
    });
  });
}

function close(server: Server): Promise<void> {
  return new Promise((done) => server.close(() => done()));
}

/** Records `port` as used; false when an earlier test app already used it. */
function claim(port: number): boolean {
  mkdirSync(CLAIMS, { recursive: true });
  try {
    closeSync(openSync(join(CLAIMS, String(port)), "wx"));
    return true;
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "EEXIST") return false;
    throw err;
  }
}

/**
 * Binds `server` (a `node:http` server too) to a 127.0.0.1 port no earlier test app of this run
 * used, and returns the port.
 */
export async function listenOnUnusedLoopbackPort(server: Server): Promise<number> {
  // Used ports stay bound meanwhile, so the OS hands out a different one on the next attempt.
  const held: Server[] = [];
  try {
    for (let attempt = 0; attempt < MAX_ATTEMPTS; attempt++) {
      const port = await listen(server, 0);
      let claimed: boolean;
      try {
        claimed = claim(port);
      } catch (err) {
        await close(server);
        throw err;
      }
      if (claimed) return port;
      await close(server);
      const holder = createServer();
      try {
        await listen(holder, port);
        held.push(holder);
      } catch (err) {
        // Someone else took it in between, which keeps it from coming back just the same.
        if ((err as NodeJS.ErrnoException).code !== "EADDRINUSE") throw err;
      }
    }
  } finally {
    await Promise.all(held.map(close));
  }
  throw new Error(`No unused loopback port after ${MAX_ATTEMPTS} attempts`);
}

/**
 * Claims an unused 127.0.0.1 port for a server another process binds. The port is free on
 * return: only an unrelated process handed that exact port in the moment before the other
 * process binds it could take it.
 */
export async function reserveLoopbackPort(): Promise<number> {
  const probe = createServer();
  const port = await listenOnUnusedLoopbackPort(probe);
  await close(probe);
  return port;
}
