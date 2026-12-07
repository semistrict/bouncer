/**
 * Bouncer's administrator in DEV_MODE and tests, where the `SUPERADMIN_EMAIL` secret is unset.
 * Production reads the real address from that secret (see `apps/bouncer/wrangler.jsonc`), so it
 * never sits in the repository. Shared with the e2e suite (`e2e/support/bouncer.ts`).
 */
export const DEV_SUPERADMIN_EMAIL = "superadmin@bouncer.test";
