import { type APIRequestContext, type Page, expect } from "@playwright/test";
import jsQR from "jsqr";
import { PNG } from "pngjs";
import { BASE } from "../base-url";

/** The Bouncer dev server under test (playwright.config.ts starts it in DEV_MODE). */
export { BASE };
export const SUPERADMIN = "ramon@echophase.com";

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

/** Signs `page` into Bouncer itself with the emailed magic link. */
export async function signInWithMagicLink(
  page: Page,
  request: APIRequestContext,
  email: string,
  rememberMe = false,
): Promise<void> {
  await clearOutbox(request);
  await page.goto(`${BASE}/login`);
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
