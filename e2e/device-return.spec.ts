import type { Page } from "@playwright/test";
import { BouncerClient } from "../packages/client/src";
import { BASE, signInWithMagicLink } from "./support/bouncer";
import { expect, test } from "./support/fixtures";

/*
 * Back to the app (docs/app-protocol.md, "Back to the app"): a device login names one of the
 * `device_return_uris` its app's policy declares, and the approved card on /device links back to
 * it (a link the user follows, never a redirect). Anything the policy does not declare is refused
 * when the login starts, so the card never links anywhere the app did not choose.
 */

const RETURN_URI = "bouncer-e2e-app://signed-in";

interface DeviceStart {
  device_token: string;
  verification_uri_complete: string;
}

/** Approves the device login at `verificationUri` on `page`, after running `check` on its card. */
async function approve(page: Page, verificationUri: string, check: (page: Page) => Promise<void> = async () => {}) {
  await page.goto(verificationUri);
  await expect(page.getByTestId("device-approve-card")).toBeVisible();
  await check(page);
  await page.getByTestId("device-approve-button").click();
  await expect(page.getByTestId("device-approved")).toBeVisible();
}

test.describe("Device login back to the app", () => {
  test("links the approved card to the return_uri the app declared, through the web layer and a native client", async ({
    page,
    request,
    local,
  }) => {
    await signInWithMagicLink(page, request, `device-return-${Date.now()}@example.com`);
    const app = await local.app({
      name: "Return App",
      nativeClients: true,
      deviceReturnUris: [RETURN_URI],
      web: { deviceLogin: true },
    });

    // The app's own page (e.g. in a desktop app's web view) starts the login through the web layer.
    const startRes = await request.post(`${app.origin}/auth/device/start`, {
      data: { return_uri: RETURN_URI, device_name: "Return App for macOS" },
    });
    expect(startRes.status()).toBe(200);
    const start = (await startRes.json()) as DeviceStart;
    await approve(page, start.verification_uri_complete, async (p) => {
      await expect(p.getByTestId("device-client-kind")).toHaveText("App");
      await expect(p.getByTestId("device-name-claimed")).toHaveText("Return App for macOS");
    });
    const card = page.getByTestId("device-approved");
    await expect(card).toContainText("Return App is now signed in.");
    await expect(card).not.toContainText("terminal");
    const link = page.getByTestId("device-return-link");
    await expect(link).toHaveText("Return to Return App");
    await expect(link).toHaveAttribute("href", RETURN_URI);
    await expect(link).toHaveAttribute("rel", "noreferrer");
    await expect(link).not.toHaveAttribute("target", /.*/);
    await expect(page.getByTestId("device-return-uri")).toHaveText(`Opens ${RETURN_URI}`);
    // No redirect: the page stays on /device until the user follows the link.
    expect(new URL(page.url()).pathname).toBe("/device");

    // The approval signs the app in as usual.
    const poll = await request.post(`${app.origin}/auth/device/poll`, {
      data: { device_token: start.device_token, mode: "token" },
    });
    expect(await poll.json()).toMatchObject({ status: "approved", user: { sub: expect.stringMatching(/^usr_/) } });

    // A native client names it directly, written in any case the URL parser normalizes.
    const cli = new BouncerClient({ issuer: BASE, privateApp: false, origin: app.origin });
    const device = await cli.startDeviceLogin({ returnUri: "Bouncer-E2E-App://signed-in" });
    const polled = cli.pollDeviceLogin({ deviceCode: device.device_code, intervalSec: 1 });
    await approve(page, device.verification_uri_complete);
    await expect(page.getByTestId("device-return-link")).toHaveAttribute("href", RETURN_URI);
    await expect(page.getByTestId("device-return-unverified")).toHaveCount(0);
    await polled;
  });

  test("marks the link of a private app, whose owner nobody verified", async ({ page, request, local }) => {
    await signInWithMagicLink(page, request, `device-return-private-${Date.now()}@example.com`);
    const flamingo = await local.app({
      privateApp: true,
      name: "Flamingo",
      nativeClients: true,
      deviceReturnUris: [RETURN_URI],
    });

    const cli = new BouncerClient({ issuer: BASE, origin: flamingo.origin });
    const device = await cli.startDeviceLogin({ returnUri: RETURN_URI });
    const polled = cli.pollDeviceLogin({ deviceCode: device.device_code, intervalSec: 1 });
    await approve(page, device.verification_uri_complete, async (p) => {
      await expect(p.getByTestId("device-requester-unverified")).toBeVisible();
    });
    // The wording carries the label every page gives a private app; the button names the claim.
    await expect(page.getByTestId("device-approved")).toContainText(
      `Flamingo (unverified app at ${flamingo.origin}) is now signed in.`,
    );
    const link = page.getByTestId("device-return-link");
    await expect(link).toHaveText("Return to “Flamingo”");
    await expect(link).toHaveAttribute("href", RETURN_URI);
    await expect(page.getByTestId("device-return-unverified")).toContainText("Linked by this unverified app");
    await polled;
  });

  test("refuses a return_uri the policy does not declare, and keeps the terminal wording without one", async ({
    page,
    request,
    local,
  }) => {
    await signInWithMagicLink(page, request, `device-return-refused-${Date.now()}@example.com`);
    const app = await local.app({
      name: "Strict App",
      nativeClients: true,
      deviceReturnUris: [RETURN_URI],
      web: { deviceLogin: true },
    });
    const undeclared = await local.app({ name: "Undeclared App", nativeClients: true, web: { deviceLogin: true } });

    for (const [origin, returnUri] of [
      [app.origin, "bouncer-e2e-app://elsewhere"],
      [app.origin, "javascript:alert(1)"],
      [app.origin, "https://evil.example/phish"],
      [undeclared.origin, RETURN_URI],
    ] as const) {
      const res = await request.post(`${origin}/auth/device/start`, { data: { return_uri: returnUri } });
      expect(res.status(), returnUri).toBe(400);
      expect(await res.json()).toEqual({
        error: "invalid_request",
        error_description: "return_uri must be one of the device_return_uris in the app's policy",
      });
    }

    // A return_uri that is not a string is refused, not taken as no return_uri at all.
    const notString = await request.post(`${BASE}/oauth/device_authorization`, {
      data: { client_id: app.origin, scope: "openid", return_uri: [RETURN_URI] },
    });
    expect(notString.status()).toBe(400);
    expect(await notString.json()).toMatchObject({ error: "invalid_request", error_description: "return_uri must be a string" });

    // Straight to Bouncer, as a registered client of the app: the targets are the app's own.
    const desktop = await app.client.createClient({
      client_name: "Strict TV",
      client_type: "confidential",
      grant_types: ["urn:ietf:params:oauth:grant-type:device_code"],
    });
    const registered = await request.post(`${BASE}/oauth/device_authorization`, {
      form: { client_id: desktop.client_id, scope: "openid", return_uri: RETURN_URI },
    });
    expect(registered.status()).toBe(400);
    expect(await registered.json()).toMatchObject({
      error: "invalid_request",
      error_description: "return_uri is only for native clients of an app",
    });

    // Without a return_uri: a CLI, told to go back to its terminal, with no link.
    const start = (await (await request.post(`${app.origin}/auth/device/start`)).json()) as DeviceStart;
    await approve(page, start.verification_uri_complete, async (p) => {
      await expect(p.getByTestId("device-client-kind")).toHaveText("CLI");
    });
    await expect(page.getByTestId("device-approved")).toContainText("You can return to your terminal");
    await expect(page.getByTestId("device-return-link")).toHaveCount(0);
  });
});
