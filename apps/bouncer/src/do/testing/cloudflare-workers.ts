/**
 * Stand-in for the `cloudflare:workers` module in unit tests (aliased in vitest.config.ts), so
 * Durable Object classes run unchanged over {@link createTestEnv}'s in-memory storage.
 */

export class DurableObject<E = unknown> {
  constructor(
    protected readonly ctx: DurableObjectState,
    protected readonly env: E,
  ) {}
}

export function waitUntil(promise: Promise<unknown>): void {
  void promise;
}

export const env = {};
