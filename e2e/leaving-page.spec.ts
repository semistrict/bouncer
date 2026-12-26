import type { Locator, Page } from "@playwright/test";
import { signInWithMagicLink, waitForEmail } from "./support/bouncer";
import { expect, test } from "./support/fixtures";

/*
 * A sign-in control stays disabled from the click until the browser has left the page, however long
 * the page it goes to takes to answer (apps/bouncer/src/lib/leave-page.ts).
 */

/** Makes the pages at `path` take a second to answer, as a slow app would. */
async function answerSlowly(page: Page, path: string): Promise<void> {
  await page.route(
    (url) => url.pathname === path,
    async (route) => {
      await new Promise((resolve) => setTimeout(resolve, 1000));
      await route.continue();
    },
  );
}

/** Records each change of `control` between "disabled" and "enabled", also after its page is gone. */
async function recordStates(page: Page, control: Locator): Promise<string[]> {
  const states: string[] = [];
  await page.exposeFunction("recordControlState", (state: string) => {
    states.push(state);
  });
  await control.evaluate((element) => {
    const { recordControlState } = window as unknown as { recordControlState: (state: string) => void };
    new MutationObserver(() => recordControlState(element.matches(":disabled") ? "disabled" : "enabled")).observe(
      element,
      { attributeFilter: ["disabled"] },
    );
  });
  return states;
}

test.describe("Leaving a page", () => {
  test("the consent button stays disabled until the app's page loads", async ({ page, request, local }) => {
    await signInWithMagicLink(page, request, `leaving-consent-${Date.now()}@example.com`);
    const app = await local.app({ name: "Slow App" });
    await page.goto((await app.client.createAuthorizationUrl()).url);
    const button = page.getByTestId("authorize-continue-button");
    await expect(button).toBeEnabled();

    await answerSlowly(page, "/callback");
    const states = await recordStates(page, button);
    await button.click();
    await page.waitForURL((url) => url.origin === app.origin);
    expect(states).toEqual(["disabled"]);
  });

  test("the emailed code's field stays disabled until the next page loads", async ({ page, request }) => {
    const email = `leaving-code-${Date.now()}@example.com`;
    await page.goto("/login?returnTo=%2Fdevice");
    await page.locator('form[data-hydrated="true"]').waitFor({ state: "visible" });
    await page.getByTestId("email-input").fill(email);
    await page.getByTestId("send-magic-link-button").click();
    const mail = await waitForEmail(request, email, (m) => m.meta?.type === "magic_link");
    const codeInput = page.getByTestId("magic-code-input");
    await expect(codeInput).toBeEnabled();

    await answerSlowly(page, "/device");
    const states = await recordStates(page, codeInput);
    await codeInput.fill(mail.meta!.code!);
    await page.waitForURL((url) => url.pathname === "/device");
    expect(states).toEqual(["disabled"]);
  });
});
