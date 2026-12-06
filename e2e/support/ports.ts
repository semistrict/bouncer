import { closeSync, mkdirSync, openSync } from "node:fs";
import { type Server, createServer } from "node:net";
import { join, resolve } from "node:path";

/**
 * Bouncer identifies an app by its origin, and the dev server under test keeps what it learned
 * about each one (the cached bouncer.json, the app, its orgs and members) in its persisted state.
 * An app that later reuses a loopback port would inherit all of that, e.g. a cached document
 * without its key. So every test origin gets a port no earlier test app used against this state:
 * each claimed port is recorded in a directory inside the state, which goes when the state does.
 */
const CLAIMS = resolve(import.meta.dirname, "../../apps/bouncer/.wrangler/state/e2e-loopback-ports");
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

/** Binds `server` (a `node:http` server too) to a 127.0.0.1 port that no earlier test app used, and returns the port. */
export async function listenOnUnusedLoopbackPort(server: Server): Promise<number> {
  // Used ports stay bound meanwhile, so the OS hands out a different one on the next attempt.
  const held: Server[] = [];
  try {
    for (let attempt = 0; attempt < MAX_ATTEMPTS; attempt++) {
      const port = await listen(server, 0);
      if (claim(port)) return port;
      await close(server);
      const holder = createServer();
      await listen(holder, port);
      held.push(holder);
    }
  } finally {
    await Promise.all(held.map(close));
  }
  throw new Error(
    `No unused loopback port after ${MAX_ATTEMPTS} attempts: stop the dev server and delete apps/bouncer/.wrangler/state`,
  );
}

/** Claims an unused 127.0.0.1 port for a server another process will bind (it is free on return). */
export async function reserveLoopbackPort(): Promise<number> {
  const probe = createServer();
  const port = await listenOnUnusedLoopbackPort(probe);
  await close(probe);
  return port;
}
