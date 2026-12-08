import type { Page } from "@playwright/test";
import { BASE, isBouncerSessionCookie, signInWithMagicLink, waitForEmail } from "./support/bouncer";
import { expect, test } from "./support/fixtures";
import { type TestApp, signInToApp } from "./support/test-app";

/*
 * Several accounts signed in to one browser (docs/app-protocol.md, "Several accounts in one
 * browser"): each app uses the account chosen for it, switched without touching any other app or
 * Bouncer's own pages; signing one account out leaves the others.
 */

/** Chooses `email` in the account chooser of the page signing in to an app. */
function chooseAccount(email: string) {
  return async (page: Page) => {
    await expect(page.getByTestId("account-chooser")).toBeVisible();
    await page.getByTestId(`account-option-${email}`).click();
    await expect(page.getByTestId("authorize-continue-button")).toContainText(email);
  };
}

/** Checks the page signing in to an app goes straight to consent, as `email`. */
function continueAs(email: string) {
  return async (page: Page) => {
    await expect(page.getByTestId("account-chooser")).toHaveCount(0);
    await expect(page.getByTestId("authorize-continue-button")).toContainText(email);
  };
}

async function consoleAccount(page: Page): Promise<string | null> {
  await page.goto(`${BASE}/`);
  await expect(page.getByTestId("account-menu-button")).toBeVisible();
  return page.getByTestId("account-menu-email").textContent();
}

async function subOf(page: Page, app: TestApp, beforeContinue: (page: Page) => Promise<void>, prompt?: "select_account") {
  return (await signInToApp(page, app, { beforeContinue, ...(prompt ? { prompt } : {}) })).user.sub;
}

test.describe("Several accounts in one browser", () => {
  test("each app uses the account chosen for it, switched independently of the others", async ({
    page,
    request,
    context,
    local,
  }) => {
    const alice = `multi-alice-${Date.now()}@example.com`;
    const bob = `multi-bob-${Date.now()}@example.com`;
    await signInWithMagicLink(page, request, alice);
    await signInWithMagicLink(page, request, bob, false, { addAccount: true });

    // Both are signed in, one cookie each; Bouncer's own pages moved to the account just added.
    expect((await context.cookies(BASE)).filter(isBouncerSessionCookie)).toHaveLength(2);
    expect(await consoleAccount(page)).toBe(bob);
    await page.getByTestId("account-menu-button").click();
    await expect(page.getByTestId(`switch-account-${alice}`)).toBeVisible();
    await page.keyboard.press("Escape");

    // With two accounts, an app that chose none asks; each choice sticks to its app only.
    const appA = await local.app({ name: "Multi A" });
    const appB = await local.app({ name: "Multi B" });
    const aliceInA = await subOf(page, appA, chooseAccount(alice));
    const bobInB = await subOf(page, appB, chooseAccount(bob));
    expect(await subOf(page, appA, continueAs(alice))).toBe(aliceInA);
    expect(await subOf(page, appB, continueAs(bob))).toBe(bobInB);

    // prompt=select_account (an app's "Switch account") moves app A to bob, and nothing else.
    const bobInA = await subOf(page, appA, chooseAccount(bob), "select_account");
    expect(bobInA).not.toBe(aliceInA);
    expect(await subOf(page, appA, continueAs(bob))).toBe(bobInA);
    expect(await subOf(page, appB, continueAs(bob))).toBe(bobInB);
    expect(await consoleAccount(page)).toBe(bob);

    // The consent screen switches too: back to alice for app A.
    expect(
      await subOf(page, appA, async (p) => {
        await continueAs(bob)(p);
        await p.getByTestId("switch-account-button").click();
        await chooseAccount(alice)(p);
      }),
    ).toBe(aliceInA);

    // Switching Bouncer's own pages leaves every app's account alone.
    expect(await consoleAccount(page)).toBe(bob);
    await page.getByTestId("account-menu-button").click();
    await page.getByTestId(`switch-account-${alice}`).click();
    await expect(page.getByTestId("account-menu-email")).toHaveText(alice);
    expect(await subOf(page, appB, continueAs(bob))).toBe(bobInB);

    // An app's logout forgets that app's account choice without signing out of Bouncer: both stay.
    const { idToken } = await signInToApp(page, appB, { beforeContinue: continueAs(bob) });
    const { url: logoutUrl } = await appB.client.logout({
      idTokenHint: idToken,
      postLogoutRedirectUri: `${appB.origin}/signed-out`,
    });
    await page.goto(logoutUrl);
    await page.waitForURL(`${appB.origin}/signed-out`);
    expect((await context.cookies(BASE)).filter(isBouncerSessionCookie)).toHaveLength(2);
    expect(await consoleAccount(page)).toBe(alice);

    // App B's remembered choice is gone: it asks which account to use, with both still available.
    await page.goto((await appB.client.createAuthorizationUrl()).url);
    await expect(page.getByTestId("account-chooser")).toBeVisible();
    await expect(page.getByTestId(`account-option-${alice}`)).toBeVisible();
    await expect(page.getByTestId(`account-option-${bob}`)).toBeVisible();

    // "Use another account" lets you add another account from there, for app B.
    await page.getByTestId("add-account-button").click();
    await expect(page.getByTestId("email-input")).toBeVisible();

    // Signing out of Bouncer's own account leaves bob signed in; signing bob out too clears all.
    await page.goto(`${BASE}/`);
    await page.getByTestId("account-menu-button").click();
    await page.getByTestId("logout-button").click();
    await expect(page.getByTestId("account-menu-email")).toHaveText(bob);
    expect((await context.cookies(BASE)).filter(isBouncerSessionCookie)).toHaveLength(1);
    await page.getByTestId("account-menu-button").click();
    await page.getByTestId("logout-button").click();
    await expect(page.getByTestId("home-login-card")).toBeVisible();
    expect((await context.cookies(BASE)).filter(isBouncerSessionCookie)).toHaveLength(0);
  });

  test("signing in from an app's account chooser adds the account for that app, keeping the others", async ({
    page,
    request,
    local,
  }) => {
    const alice = `multi-add-a-${Date.now()}@example.com`;
    const bob = `multi-add-b-${Date.now()}@example.com`;
    await signInWithMagicLink(page, request, alice);
    const app = await local.app({ name: "Multi Add" });

    // Alice alone is used without asking; "Switch account" then "Use another account" adds bob.
    await page.goto((await app.client.createAuthorizationUrl()).url);
    await continueAs(alice)(page);
    await page.getByTestId("switch-account-button").click();
    await page.getByTestId("add-account-button").click();
    await page.locator('form[data-hydrated="true"]').waitFor({ state: "visible" });
    await page.getByTestId("email-input").fill(bob);
    await page.getByTestId("send-magic-link-button").click();
    await expect(page.getByTestId("magic-check-email")).toBeVisible();
    const mail = await waitForEmail(request, bob, (m) => m.meta?.type === "magic_link");
    await page.getByTestId("magic-code-input").fill(mail.meta!.code!);

    // Back on the consent screen as bob, for this app; Bouncer's own pages keep alice.
    await expect(page.getByTestId("authorize-continue-button")).toContainText(bob);
    expect(await consoleAccount(page)).toBe(alice);
    await page.getByTestId("account-menu-button").click();
    await expect(page.getByTestId(`switch-account-${bob}`)).toBeVisible();
  });
});
