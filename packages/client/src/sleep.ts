import { BouncerError } from "./types.js";

/** Waits `ms`, or rejects with `BouncerError("aborted")` as soon as `signal` aborts. */
export function sleep(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(new BouncerError("aborted", "Polling aborted"));
      return;
    }
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      reject(new BouncerError("aborted", "Polling aborted"));
    };
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}
