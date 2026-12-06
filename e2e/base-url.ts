/** Port of the Bouncer dev server under test; set BOUNCER_E2E_PORT when 3000 is taken. */
export const E2E_PORT = Number(process.env.BOUNCER_E2E_PORT ?? 3000);
export const BASE = `http://localhost:${E2E_PORT}`;
