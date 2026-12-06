import { waitUntil } from "cloudflare:workers";

/** Runs `work` after the response (Workers `waitUntil`), such as refreshing a cache. */
export function background(work: Promise<unknown>): void {
  try {
    waitUntil(work);
  } catch {
    void work; // Outside a request (tests): let it run unattended.
  }
}
