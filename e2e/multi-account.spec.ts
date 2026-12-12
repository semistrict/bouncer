import type { Page } from "@playwright/test";
import { BASE, isBouncerSessionCookie, readScanQr, signInWithMagicLink, waitForEmail } from "./support/bouncer";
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

  test("logged-in computer shows a QR code that signs in a phone (adding to any accounts already on the phone)", async ({
    browser,
    request,
  }) => {
    const computerCtx = await browser.newContext();
    const phoneCtx = await browser.newContext();
    const snooperCtx = await browser.newContext();
    try {
      const work = `qr-work-${Date.now()}@example.com`;
      const personal = `qr-personal-${Date.now()}@example.com`;
      const phoneExisting = `qr-phone-${Date.now()}@example.com`;

      const computer = await computerCtx.newPage();
      const phone = await phoneCtx.newPage();

      // Computer is signed in to two accounts (work + personal); phone is already signed in to phoneExisting.
      await signInWithMagicLink(computer, request, work);
      await signInWithMagicLink(computer, request, personal, false, { addAccount: true });
      await signInWithMagicLink(phone, request, phoneExisting);

      // Computer navigates to /scan via Account Menu's "Sign in on phone (QR)" link
      await computer.goto(`${BASE}/`);
      await computer.getByTestId("account-menu-button").click();
      await expect(computer.getByTestId("account-menu-count")).toHaveText("+1");
      await computer.getByTestId("sign-in-device-link").click();
      await computer.waitForURL(`${BASE}/scan`);
      await expect(computer.getByTestId("scan-push-card")).toBeVisible();

      // Switch the QR code on /scan to the other signed-in account (work)
      await computer.getByTestId("push-switch-account-button").click();
      await computer.getByTestId(`account-option-${work}`).click();
      await expect(computer.getByTestId("push-login-panel-code")).toContainText(work);

      // Decode the QR code pixels off the computer screen, like a phone camera
      const qrUrl = await readScanQr(computer);
      expect(qrUrl).toMatch(new RegExp(`^${BASE}/scan#t=[A-Za-z0-9_-]{22}$`));

      // Phone opens the scanned URL: hash is scrubbed, code is shown, work email is NOT leaked yet,
      // and phone sees the multi-account reassurance note.
      await phone.goto(qrUrl);
      await expect(phone.getByTestId("scan-push-waiting")).toBeVisible();
      expect(new URL(phone.url()).hash).toBe("");
      await expect(phone.getByTestId("scan-push-waiting")).not.toContainText(work);
      await expect(phone.getByTestId("push-multi-account-note")).toBeVisible();
      const phoneCode = (await phone.getByTestId("push-claimer-confirm-code").textContent())?.trim();
      expect(phoneCode).toMatch(/^\d{2}-\d{2}$/);

      // A second device scanning the exact same QR URL is rejected as already used
      const snooper = await snooperCtx.newPage();
      await snooper.goto(qrUrl);
      await expect(snooper.getByTestId("scan-invalid-alert")).toHaveText("This sign-in code was already used.");
      await snooper.close();

      // Computer polls, sees the exact same confirmation code, and approves
      await expect(computer.getByTestId("push-confirm-panel")).toBeVisible({ timeout: 10_000 });
      await expect(computer.getByTestId("push-confirm-code")).toHaveText(phoneCode!);
      await computer.getByTestId("push-approve-button").click();
      await expect(computer.getByTestId("push-result-approved")).toBeVisible();

      // Phone automatically signs in as `work` AND keeps `phoneExisting` signed in too!
      await phone.waitForURL((u) => u.pathname === "/", { timeout: 15_000 });
      await expect(phone.getByTestId("account-menu-email")).toHaveText(work);
      expect((await phoneCtx.cookies(BASE)).filter(isBouncerSessionCookie)).toHaveLength(2);

      // Phone can see both accounts in the BrowserAccountsCard and switch / sign out individually
      await expect(phone.getByTestId("browser-accounts-card")).toBeVisible();
      await expect(phone.getByTestId(`browser-account-row-${work}`)).toBeVisible();
      await expect(phone.getByTestId(`browser-account-row-${phoneExisting}`)).toBeVisible();

      await phone.getByTestId(`accounts-card-switch-${phoneExisting}`).click();
      await expect(phone.getByTestId("account-menu-email")).toHaveText(phoneExisting);

      // Sign out `work` directly from the header menu without switching back to it
      await phone.getByTestId("account-menu-button").click();
      await phone.getByTestId(`sign-out-account-${work}`).click();
      await expect(phone.getByTestId(`browser-account-row-${work}`)).toHaveCount(0);
      await expect(phone.getByTestId("account-menu-email")).toHaveText(phoneExisting);
      expect((await phoneCtx.cookies(BASE)).filter(isBouncerSessionCookie)).toHaveLength(1);
    } finally {
      await computerCtx.close();
      await phoneCtx.close();
      await snooperCtx.close();
    }
  });

  test("computer declining a push QR sign-in keeps the scanning phone signed out", async ({
    browser,
    request,
  }) => {
    const computerCtx = await browser.newContext();
    const phoneCtx = await browser.newContext();
    try {
      const email = `qr-decline-${Date.now()}@example.com`;
      const computer = await computerCtx.newPage();
      const phone = await phoneCtx.newPage();

      await signInWithMagicLink(computer, request, email);
      await computer.goto(`${BASE}/scan`);
      const qrUrl = await readScanQr(computer);

      await phone.goto(qrUrl);
      await expect(phone.getByTestId("scan-push-waiting")).toBeVisible();

      await expect(computer.getByTestId("push-confirm-panel")).toBeVisible({ timeout: 10_000 });
      await computer.getByTestId("push-deny-button").click();
      await expect(computer.getByTestId("push-result-denied")).toBeVisible();

      await expect(phone.getByTestId("scan-push-denied-alert")).toBeVisible({ timeout: 10_000 });
      expect((await phoneCtx.cookies(BASE)).filter(isBouncerSessionCookie)).toHaveLength(0);
    } finally {
      await computerCtx.close();
      await phoneCtx.close();
    }
  });

  test("multi-account phone can switch which account it approves on /scan for a pull QR transfer", async ({
    browser,
    request,
  }) => {
    const phoneCtx = await browser.newContext();
    const laptopCtx = await browser.newContext();
    try {
      const alice = `scan-pull-a-${Date.now()}@example.com`;
      const bob = `scan-pull-b-${Date.now()}@example.com`;

      const phone = await phoneCtx.newPage();
      const laptop = await laptopCtx.newPage();

      // Phone is signed in to alice, then adds bob (so console defaults to bob)
      await signInWithMagicLink(phone, request, alice);
      await signInWithMagicLink(phone, request, bob, false, { addAccount: true });

      // Unauthenticated laptop shows a pull QR code
      await laptop.goto(`${BASE}/login`);
      await laptop.locator('form[data-hydrated="true"]').waitFor({ state: "visible" });
      await laptop.getByTestId("tab-scan-login").click();
      const qrUrl = await readScanQr(laptop);

      // Phone scans it, switches from bob to alice right on /scan, and approves
      await phone.goto(qrUrl);
      await expect(phone.getByTestId("scan-confirm-card")).toContainText(bob);
      await phone.getByTestId("scan-switch-account-button").click();
      await phone.getByTestId(`account-option-${alice}`).click();
      await expect(phone.getByTestId("scan-confirm-card")).toContainText(alice);
      await phone.getByTestId("scan-approve-button").click();
      await expect(phone.getByTestId("scan-result-approved")).toBeVisible();

      // Laptop signs in as alice (not bob!)
      await laptop.waitForURL((u) => u.pathname === "/", { timeout: 15_000 });
      await expect(laptop.getByTestId("account-menu-email")).toHaveText(alice);
    } finally {
      await phoneCtx.close();
      await laptopCtx.close();
    }
  });

  test("adding an account on /login?add=true has a Scan QR camera tab that decodes a live camera frame and signs in the phone", async ({
    browser,
    request,
  }) => {
    const computerCtx = await browser.newContext();
    const phoneCtx = await browser.newContext();
    try {
      const computerAccount = `cam-computer-${Date.now()}@example.com`;
      const phoneExisting = `cam-phone-${Date.now()}@example.com`;

      const computer = await computerCtx.newPage();
      const phone = await phoneCtx.newPage();

      await signInWithMagicLink(computer, request, computerAccount);
      await signInWithMagicLink(phone, request, phoneExisting);

      // Computer opens /scan and renders the rotating push QR SVG; capture it as a PNG data URL
      // so we can feed it through a mocked live camera MediaStream on the phone.
      await computer.goto(`${BASE}/scan`);
      const qrEl = computer.getByTestId("scan-login-qr");
      await expect(qrEl).toBeVisible();
      const qrPngBase64 = (await qrEl.screenshot({ animations: "disabled" })).toString("base64");

      // Provide a live <canvas> video stream carrying the computer's QR pixels via getUserMedia
      // (and force the jsQR decoder path by hiding BarcodeDetector so both Safari and Chrome paths work).
      await phone.addInitScript((pngBase64: string) => {
        Object.defineProperty(window, "BarcodeDetector", { value: undefined, configurable: true });
        const mediaDevices = navigator.mediaDevices ?? ({} as MediaDevices);
        Object.defineProperty(navigator, "mediaDevices", {
          value: {
            ...mediaDevices,
            async getUserMedia() {
              const img = new Image();
              await new Promise<void>((resolve, reject) => {
                img.onload = () => resolve();
                img.onerror = (e) => reject(e);
                img.src = `data:image/png;base64,${pngBase64}`;
              });
              const canvas = document.createElement("canvas");
              canvas.width = Math.max(320, img.width + 64);
              canvas.height = Math.max(320, img.height + 64);
              const ctx = canvas.getContext("2d")!;
              ctx.fillStyle = "#ffffff";
              ctx.fillRect(0, 0, canvas.width, canvas.height);
              ctx.drawImage(
                img,
                Math.floor((canvas.width - img.width) / 2),
                Math.floor((canvas.height - img.height) / 2),
              );
              return canvas.captureStream(15);
            },
          },
          configurable: true,
        });
      }, qrPngBase64);

      // On the phone, open "Add another account" (/login?add=true) and pick the "Scan QR" camera tab
      await phone.goto(`${BASE}/login?add=true`);
      await phone.locator('form[data-hydrated="true"]').waitFor({ state: "visible" });
      await phone.getByTestId("tab-camera-login").click();

      // The in-page camera decodes the QR frame automatically and shows the 4-digit confirmation code
      await expect(phone.getByTestId("camera-push-waiting")).toBeVisible({ timeout: 15_000 });
      const phoneCode = (await phone.getByTestId("camera-confirm-code").textContent())?.trim();
      expect(phoneCode).toMatch(/^\d{2}-\d{2}$/);

      // Computer sees the exact same code and approves
      await expect(computer.getByTestId("push-confirm-panel")).toBeVisible({ timeout: 10_000 });
      await expect(computer.getByTestId("push-confirm-code")).toHaveText(phoneCode!);
      await computer.getByTestId("push-approve-button").click();
      await expect(computer.getByTestId("push-result-approved")).toBeVisible();

      // Phone lands on / signed in as computerAccount while keeping phoneExisting signed in too!
      await phone.waitForURL((u) => u.pathname === "/", { timeout: 15_000 });
      await expect(phone.getByTestId("account-menu-email")).toHaveText(computerAccount);
      expect((await phoneCtx.cookies(BASE)).filter(isBouncerSessionCookie)).toHaveLength(2);
    } finally {
      await computerCtx.close();
      await phoneCtx.close();
    }
  });
});
