import { type APIRequestContext, type APIResponse, type Browser, type Page, expect } from "@playwright/test";
import jsQR from "jsqr";
import { PNG } from "pngjs";
import { BASE } from "../base-url";
import { devVar } from "./dev-vars";

/** The Bouncer dev server under test (playwright.config.ts starts it in DEV_MODE). */
export { BASE };
/** Bouncer's administrator on the dev server under test: its SUPERADMIN_EMAIL. */
export const SUPERADMIN = devVar("SUPERADMIN_EMAIL");

export interface DevEmail {
  id: string;
  to: string;
  subject: string;
  text: string;
  html: string;
  meta: {
    type?: string;
    magicLink?: string;
    code?: string;
    appName?: string | null;
    rememberMe?: boolean;
  } | null;
  createdAt: number;
}

/** Polls the DEV_MODE outbox until a message to `email` matching `predicate` arrives. */
export async function waitForEmail(
  request: APIRequestContext,
  email: string,
  predicate?: (msg: DevEmail) => boolean,
): Promise<DevEmail> {
  let found: DevEmail | undefined;
  await expect
    .poll(
      async () => {
        const res = await request.get(`${BASE}/api/dev/outbox?email=${encodeURIComponent(email)}`);
        expect(res.status()).toBe(200);
        const data = (await res.json()) as { messages: DevEmail[] };
        found = data.messages.find((m) => (predicate ? predicate(m) : true));
        return found !== undefined;
      },
      { message: `email to ${email}`, intervals: [150] },
    )
    .toBe(true);
  return found!;
}

/** Rate limit budgets per 60 s window, as declared in apps/bouncer/wrangler.jsonc. */
export const RATE_LIMIT_BUDGETS = {
  oauthIntrospectMissIp: 120,
  redirectUriAuthorize: 120,
} as const;

/** Rate limit headers for a request from `ip`, which the dev server limits only when asked. */
export function rateLimited(ip: string): Record<string, string> {
  return { "cf-connecting-ip": ip, "x-bouncer-enforce-ratelimit": "1" };
}

/**
 * Sends `2 × budget + 1` requests to one rate limit bucket (`send(i)` for the i-th), and expects
 * the first `budget` to get `allowedStatus` and a later one a 429 with Retry-After and
 * `rate_limit_exceeded`.
 *
 * Rate limit windows are fixed 60 s spans of the wall clock, and a burst may cross one boundary.
 * Either way the first `budget` requests pass, and of the next `budget + 1` at least one is
 * refused: the window holding more of the burst holds more than `budget` of it.
 */
export async function expectRateLimited(
  budget: number,
  allowedStatus: number,
  send: (i: number) => Promise<APIResponse>,
): Promise<void> {
  const responses: APIResponse[] = [];
  for (let i = 0; i < 2 * budget + 1; i++) responses.push(await send(i));
  const statuses = responses.map((r) => r.status());

  expect(statuses.slice(0, budget)).toEqual(Array(budget).fill(allowedStatus));
  expect(statuses.slice(budget)).toContain(429);
  expect(new Set(statuses)).toEqual(new Set([allowedStatus, 429]));
  const refused = responses[statuses.indexOf(429)];
  expect(refused.headers()["retry-after"]).toBe("60");
  expect(((await refused.json()) as { error: string }).error).toBe("rate_limit_exceeded");
}

export async function clearOutbox(request: APIRequestContext): Promise<void> {
  const res = await request.delete(`${BASE}/api/dev/outbox`);
  expect(res.status()).toBe(200);
}

/**
 * Decodes the scan sign-in QR code from the pixels on screen, as a phone camera would.
 * A capture that lands while the code is changing is retried.
 */
export async function readScanQr(page: Page): Promise<string> {
  const qr = page.getByTestId("scan-login-qr");
  let url = "";
  await expect(async () => {
    const png = PNG.sync.read(await qr.screenshot({ animations: "disabled", timeout: 2_000 }));
    const decoded = jsQR(new Uint8ClampedArray(png.data), png.width, png.height);
    expect(decoded?.data).toMatch(/\/scan#t=/);
    url = decoded!.data;
  }).toPass({ timeout: 10_000 });
  return url;
}

/** Opens the app with `origin` from the console's app list (the signed-in user must manage it). */
export async function openConsoleApp(page: Page, origin: string): Promise<void> {
  await page.goto(`${BASE}/`);
  const escaped = origin.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  // The card shows the origin; (?!\d) keeps :5123 from matching :51234.
  await page.getByRole("link", { name: new RegExp(`${escaped}(?!\\d)`) }).click();
  await page.waitForURL(/\/apps\//);
}

/** Bouncer's session cookie of one signed-in account (`bouncer_session_<userId>`). */
export function isBouncerSessionCookie(cookie: { name: string }): boolean {
  return cookie.name.startsWith("bouncer_session_");
}

/**
 * Signs `page` into Bouncer itself with the emailed magic link. `addAccount` signs in to one more
 * account, keeping those signed in (the account menu's "Add another account").
 */
export async function signInWithMagicLink(
  page: Page,
  request: APIRequestContext,
  email: string,
  rememberMe = false,
  { addAccount = false }: { addAccount?: boolean } = {},
): Promise<void> {
  await clearOutbox(request);
  await page.goto(addAccount ? `${BASE}/login?add=true` : `${BASE}/login`);
  await page.locator('form[data-hydrated="true"]').waitFor({ state: "visible" });
  await page.getByTestId("email-input").fill(email);
  const checkbox = page.getByTestId("remember-me-checkbox");
  const isChecked = (await checkbox.getAttribute("data-state")) === "checked";
  if (rememberMe !== isChecked) {
    await checkbox.click();
  }
  await page.getByTestId("send-magic-link-button").click();
  await expect(page.getByTestId("magic-check-email")).toBeVisible();

  const mail = await waitForEmail(request, email, (m) => m.meta?.type === "magic_link");
  expect(mail.meta?.magicLink).toMatch(/\/magic\?/);
  await page.goto(mail.meta!.magicLink!);
  await page.waitForURL((url) => !url.pathname.startsWith("/magic"));
}

/**
 * The export a dev-server `/_serverFn/<id>` request calls (e.g. "listWaitlistBypassFn_…"), or
 * null for any other URL. In dev, TanStack Start's id is base64url JSON `{ file, export }`.
 */
export function devServerFnExport(url: string): string | null {
  const id = new URL(url).pathname.match(/\/_serverFn\/([^/]+)$/)?.[1];
  if (!id) return null;
  try {
    const fn = JSON.parse(Buffer.from(id, "base64url").toString("utf8")) as { export?: unknown };
    return typeof fn.export === "string" ? fn.export : null;
  } catch {
    return null;
  }
}

/**
 * Lists `entries` (lowercase emails or domains) on Bouncer's global waitlist bypass, its only
 * allowlist, as the superadmin in a browser context of its own. Returns a function that removes
 * them again and closes that context. Signing in clears the outbox: call it before waiting on mail.
 */
export async function bypassWaitlist(
  browser: Browser,
  request: APIRequestContext,
  entries: string[],
): Promise<() => Promise<void>> {
  const context = await browser.newContext();
  const page = await context.newPage();
  const card = page.getByTestId("waitlist-bypass-card");
  const listed: string[] = [];
  const remove = async () => {
    try {
      for (const entry of listed) {
        await card.getByTestId(`waitlist-bypass-remove-${entry}`).click();
        await expect(card.getByTestId(`waitlist-bypass-row-${entry}`)).toHaveCount(0);
      }
    } finally {
      await context.close();
    }
  };
  try {
    await signInWithMagicLink(page, request, SUPERADMIN);
    await page.goto(`${BASE}/`);
    await page.getByTestId("tab-superadmin").click();
    for (const entry of entries) {
      await card.getByTestId("waitlist-bypass-entry-input").fill(entry);
      listed.push(entry); // before submitting: an add that lands but is not seen is removed too
      await card.getByTestId("waitlist-bypass-add-button").click();
      await expect(card.getByTestId(`waitlist-bypass-row-${entry}`)).toBeVisible();
    }
  } catch (err) {
    await remove().catch(() => {}); // best effort: the setup error is what the test reports
    throw err;
  }
  return remove;
}
