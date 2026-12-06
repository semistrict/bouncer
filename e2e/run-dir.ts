import { mkdirSync, mkdtempSync, readdirSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

/** Where every e2e run's directory lives; nothing else is ever put there. */
const RUNS = join(tmpdir(), "bouncer-e2e-runs");
/** No run lasts this long, so an older run directory is a leftover. */
const LEFTOVER_AFTER_MS = 24 * 60 * 60 * 1000;

/**
 * Creates this run's directory, first removing leftovers of earlier runs. Nothing removes a run's
 * own directory at its end: Playwright's global teardown can run while the dev server still holds
 * its SQLite files, and is skipped when the server fails to start.
 */
function createRunDir(): string {
  mkdirSync(RUNS, { recursive: true });
  for (const name of readdirSync(RUNS)) {
    const dir = join(RUNS, name);
    try {
      if (Date.now() - statSync(dir).mtimeMs > LEFTOVER_AFTER_MS) rmSync(dir, { recursive: true, force: true });
    } catch {
      // Another run removed it first.
    }
  }
  return mkdtempSync(join(RUNS, "run-"));
}

/**
 * This run's own directory. It holds the dev Bouncer's persisted state, fresh every run, and the
 * loopback ports test apps claimed against that state (support/ports.ts), so the two can never
 * disagree. The Playwright runner (no TEST_WORKER_INDEX) creates it when it loads
 * playwright.config.ts; its workers inherit it through the environment.
 */
export const E2E_RUN_DIR =
  process.env.TEST_WORKER_INDEX === undefined
    ? (process.env.BOUNCER_E2E_RUN_DIR = createRunDir())
    : process.env.BOUNCER_E2E_RUN_DIR!;

/** The dev Bouncer's persisted state (vite.config.ts `persistState`, via BOUNCER_DEV_STATE). */
export const E2E_STATE_DIR = join(E2E_RUN_DIR, "state");
