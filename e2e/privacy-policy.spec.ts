import type { Page } from "@playwright/test";
import { BouncerClient, generatePkcePair } from "../packages/client/src";
import { BASE, openConsoleApp, signInWithMagicLink } from "./support/bouncer";
import { expect, test } from "./support/fixtures";
import { type LocalServer, type TestApp, signInToApp } from "./support/test-app";

/*
 * Privacy policy links (docs/app-protocol.md, "Privacy policy"): an app's `privacyPolicyUri` is
 * linked as "Privacy Policy" on /authorize and /device before the user approves, in a new tab with
 * neither an opener nor a referrer, naming the host it opens on when that is not the app's.
 */

/** Expects the page's privacy policy link to open `url` in a new tab, unable to reach back. */
async function expectPrivacyLink(page: Page, url: string): Promise<void> {
  const link = page.getByTestId("privacy-policy-link");
  await expect(link).toBeVisible();
  await expect(link).toHaveAccessibleName("Privacy Policy (opens in a new tab)");
  await expect(link).toHaveAttribute("href", url);
  await expect(link).toHaveAttribute("target", "_blank");
  await expect(link).toHaveAttribute("rel", "noopener noreferrer");
}

/** Approves a device login of `cli` on `page`, after running `check` on the approval card. */
async function approveDeviceLogin(page: Page, cli: BouncerClient, check: (page: Page) => Promise<void>) {
  const device = await cli.startDeviceLogin();
  const poll = cli.pollDeviceLogin({ deviceCode: device.device_code, intervalSec: 1 });
  await page.goto(device.verification_uri_complete);
  await expect(page.getByTestId("device-approve-card")).toBeVisible();
  await check(page);
  await page.getByTestId("device-approve-button").click();
  await expect(page.getByTestId("device-approved")).toBeVisible();
  await poll;
}

/** Opens /authorize for a static public client of `app` that redirects to `listener`. */
async function openStaticClientConsent(page: Page, app: TestApp, listener: LocalServer) {
  const redirectUri = `${listener.origin}/callback`;
  const desktop = await app.client.createClient({
    client_name: "Acme Desktop",
    client_type: "public",
    grant_types: ["authorization_code"],
    redirect_uris: [redirectUri],
  });
  const pkce = await generatePkcePair();
  const url = new URL(`${BASE}/oauth/authorize`);
  url.search = new URLSearchParams({
    response_type: "code",
    client_id: desktop.client_id,
    redirect_uri: redirectUri,
    scope: "openid",
    state: "desktop",
    code_challenge: pkce.codeChallenge,
    code_challenge_method: "S256",
  }).toString();
  await page.goto(url.toString());
  await expect(page.getByTestId("authorize-card")).toBeVisible();
}

test.describe("Privacy policy link", () => {
  test("is shown on /authorize (signed out and in), /device, a client's consent and the console, naming an off-site host", async ({
    page,
    request,
    local,
  }) => {
    const email = `privacy-${Date.now()}@example.com`;
    const policyUrl = "https://legal.vendor.example/acme/privacy";
    const app = await local.app({
      name: "Acme",
      privacyPolicyUri: policyUrl,
      nativeClients: true,
      admins: [email],
    });

    // Before signing in to Bouncer at all.
    await page.goto((await app.client.createAuthorizationUrl()).url);
    await expect(page.getByTestId("authorize-card")).toBeVisible();
    await expectPrivacyLink(page, policyUrl);
    await expect(page.getByTestId("privacy-policy-host")).toHaveText("on legal.vendor.example");
    await expect(page.getByTestId("privacy-policy-unverified")).toHaveCount(0);
    // The app signs users in to itself: the link needs no owner.
    await expect(page.getByTestId("privacy-policy")).not.toContainText(" of ");

    await signInWithMagicLink(page, request, email);
    await signInToApp(page, app, {
      beforeContinue: (p) => expectPrivacyLink(p, policyUrl),
    });

    const cli = new BouncerClient({ issuer: BASE, privateApp: false, origin: app.origin });
    await approveDeviceLogin(page, cli, async (p) => {
      await expectPrivacyLink(p, policyUrl);
      await expect(p.getByTestId("privacy-policy-host")).toHaveText("on legal.vendor.example");
    });

    // Another client signing users in to the app: the policy is named as the app's.
    await openStaticClientConsent(page, app, await local.loopback());
    await expectPrivacyLink(page, policyUrl);
    await expect(page.getByTestId("privacy-policy")).toContainText(`of ${new URL(app.origin).host}`);

    // The app's admin sees it in the console.
    await openConsoleApp(page, app.origin);
    await page.getByTestId("app-tab-settings").click();
    await expect(page.getByTestId("app-privacy-policy-link")).toHaveAttribute("href", policyUrl);
    await expect(page.getByTestId("app-privacy-policy-link")).toHaveAttribute("rel", "noopener noreferrer");
  });

  test("is absent when unset, and the console recommends one", async ({ page, request, local }) => {
    const email = `no-privacy-${Date.now()}@example.com`;
    await signInWithMagicLink(page, request, email);
    const app = await local.app({ name: "No Policy", nativeClients: true, admins: [email] });

    await signInToApp(page, app, {
      beforeContinue: async (p) => {
        await expect(p.getByTestId("privacy-notice")).toBeVisible();
        await expect(p.getByTestId("privacy-policy")).toHaveCount(0);
      },
    });
    const cli = new BouncerClient({ issuer: BASE, privateApp: false, origin: app.origin });
    await approveDeviceLogin(page, cli, async (p) => {
      await expect(p.getByTestId("privacy-policy")).toHaveCount(0);
    });

    await openConsoleApp(page, app.origin);
    await page.getByTestId("app-tab-settings").click();
    await expect(page.getByTestId("app-privacy-policy")).toContainText("Not set");
    await expect(page.getByTestId("app-privacy-policy-link")).toHaveCount(0);
  });

  test("on the app's own http origin: no host for a loopback app, host and an unverified mark for a private app", async ({
    page,
    request,
    local,
  }) => {
    await signInWithMagicLink(page, request, `privacy-http-${Date.now()}@example.com`);

    // A loopback app (public in development mode) linking a page on its own origin.
    const loopback = await local.app({ name: "Loopback" });
    await loopback.rotate({ name: "Loopback", privacyPolicyUri: `${loopback.origin}/privacy` });
    await signInToApp(page, loopback, {
      beforeContinue: async (p) => {
        await expectPrivacyLink(p, `${loopback.origin}/privacy`);
        await expect(p.getByTestId("privacy-policy-host")).toHaveCount(0);
      },
    });

    // A private app: nobody verified who runs it, so its link is marked and its host named.
    const flamingo = await local.app({ privateApp: true, name: "Flamingo", nativeClients: true });
    await flamingo.rotate({
      privateApp: true,
      name: "Flamingo",
      nativeClients: true,
      privacyPolicyUri: `${flamingo.origin}/privacy`,
    });
    await signInToApp(page, flamingo, {
      beforeContinue: async (p) => {
        await expectPrivacyLink(p, `${flamingo.origin}/privacy`);
        await expect(p.getByTestId("privacy-policy-host")).toHaveText(`on ${new URL(flamingo.origin).host}`);
        await expect(p.getByTestId("privacy-policy-unverified")).toBeVisible();
      },
    });
    const cli = new BouncerClient({ issuer: BASE, origin: flamingo.origin });
    await approveDeviceLogin(page, cli, async (p) => {
      await expectPrivacyLink(p, `${flamingo.origin}/privacy`);
      await expect(p.getByTestId("privacy-policy-unverified")).toBeVisible();
    });
  });
});
