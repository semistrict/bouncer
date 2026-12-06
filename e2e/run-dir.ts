import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

/**
 * This run's own directory. It holds the dev Bouncer's persisted state, fresh every run, and the
 * loopback ports test apps claimed against that state (support/ports.ts), so the two can never
 * disagree. playwright.config.ts creates it first; workers and the processes tests spawn inherit
 * it through the environment.
 */
export const E2E_RUN_DIR = (process.env.BOUNCER_E2E_RUN_DIR ??= mkdtempSync(join(tmpdir(), "bouncer-e2e-")));

/** The dev Bouncer's persisted state (vite.config.ts `persistState`, via BOUNCER_DEV_STATE). */
export const E2E_STATE_DIR = join(E2E_RUN_DIR, "state");
