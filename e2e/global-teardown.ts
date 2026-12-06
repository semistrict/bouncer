import { rmSync } from "node:fs";
import { E2E_RUN_DIR } from "./run-dir";

/** Removes this run's dev Bouncer state and port claims. */
export default function globalTeardown(): void {
  rmSync(E2E_RUN_DIR, { recursive: true, force: true, maxRetries: 5 });
}
