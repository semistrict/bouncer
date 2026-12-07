import type { Browser, Page } from "@playwright/test";
import { BASE, openConsoleApp, signInWithMagicLink } from "./support/bouncer";
import { expect, test } from "./support/fixtures";
import type { TestApp } from "./support/test-app";

/*
 * Admin impersonation (docs/app-protocol.md, "Admin impersonation"): an app's admin acts as one of
 * its users after confirming on Bouncer, through the SDK's web layer (two cookies: the admin's own
 * session, and the impersonation bound to it), and stops back to their own session.
 */

interface Me {
  user: { sub: string; appRole: string; isAdmin: boolean; act: { sub: string; appRole: string } | null } | null;
  actor: { sub: string } | null;
}

async function me(page: Page, app: TestApp): Promise<Me> {
  await page.goto(`${app.origin}/me`);
  return JSON.parse((await page.locator("body").textContent()) ?? "") as Me;
}

/** Signs `page` (already signed into Bouncer) into the web-layer `app`; returns the user. */
async function signInToWebApp(page: Page, app: TestApp): Promise<NonNullable<Me["user"]>> {
  await page.goto(`${app.origin}/auth/login?return_to=%2Fme`);
  await expect(page.getByTestId("authorize-card")).toBeVisible();
  await page.getByTestId("authorize-continue-button").click();
  await page.waitForURL(`${app.origin}/me`);
  return (await me(page, app)).user!;
}

/** A browser of its own, signed into Bouncer by magic link (a fresh, direct email proof). */
async function personIn(browser: Browser, request: Parameters<typeof signInWithMagicLink>[1], email: string) {
  const context = await browser.newContext();
  const page = await context.newPage();
  await signInWithMagicLink(page, request, email);
  return { context, page };
}

/** Starts an impersonation from the app and confirms it on Bouncer's page. */
async function impersonate(page: Page, app: TestApp, query: string): Promise<void> {
  await page.goto(`${app.origin}/auth/impersonate?${query}&return_to=%2Fme`);
  await expect(page.getByTestId("impersonate-card")).toBeVisible();
  await page.getByTestId("impersonate-confirm").click();
  await page.waitForURL(`${app.origin}/me`);
}

test.describe("admin impersonation", () => {
  test("an admin acts as a user, stops back to themselves, and signs out of both", async ({ browser, request, local }) => {
    const stamp = Date.now();
    const adminEmail = `imp-admin-${stamp}@example.com`;
    const targetEmail = `imp-target-${stamp}@example.com`;
    const app = await local.app({ name: "Support Desk", admins: [adminEmail], impersonationSupported: true, web: {} });

    // The user signs in themselves first (only they can be impersonated), and is told.
    const target = await personIn(browser, request, targetEmail);
    await target.page.goto(`${app.origin}/auth/login?return_to=%2Fme`);
    await expect(target.page.getByTestId("impersonation-notice")).toContainText("Support Desk");
    await target.page.getByTestId("authorize-continue-button").click();
    await target.page.waitForURL(`${app.origin}/me`);
    const targetUser = (await me(target.page, app)).user!;

    const admin = await personIn(browser, request, adminEmail);
    const adminUser = await signInToWebApp(admin.page, app);
    expect(adminUser).toMatchObject({ appRole: "admin", isAdmin: true, act: null });

    // Bouncer's page names the user, refuses framing, and needs the confirm click.
    const start = await admin.page.goto(`${app.origin}/auth/impersonate?sub=${targetUser.sub}&return_to=%2Fme`);
    expect(start).not.toBeNull();
    await expect(admin.page.getByTestId("impersonate-target-email")).toHaveText(targetEmail);
    const pageResponse = await admin.page.request.get(admin.page.url());
    expect(pageResponse.headers()["content-security-policy"]).toBe("frame-ancestors 'none'");
    expect(pageResponse.headers()["x-frame-options"]).toBe("DENY");
    await admin.page.getByTestId("impersonate-confirm").click();
    await admin.page.waitForURL(`${app.origin}/me`);

    const acting = await me(admin.page, app);
    expect(acting.user).toMatchObject({ sub: targetUser.sub, appRole: "member", isAdmin: false });
    expect(acting.user!.act).toEqual({ sub: adminUser.sub, appRole: "admin" });
    expect(acting.actor).toMatchObject({ sub: adminUser.sub });

    // Stop (from the app's own page) restores the admin's own session.
    const stopped = await admin.page.evaluate(async () => {
      const res = await fetch("/auth/impersonate/stop", { method: "POST" });
      return res.json();
    });
    expect(stopped.user.sub).toBe(adminUser.sub);
    expect(await me(admin.page, app)).toMatchObject({ user: { sub: adminUser.sub, act: null }, actor: null });

    // Again, then sign out: both are gone.
    await impersonate(admin.page, app, `sub=${targetUser.sub}`);
    expect((await me(admin.page, app)).user?.sub).toBe(targetUser.sub);
    await admin.page.goto(`${app.origin}/auth/logout`);
    await admin.page.waitForURL(`${app.origin}/`);
    expect((await me(admin.page, app)).user).toBeNull();
    const cookies = (await admin.context.cookies(app.origin)).map((c) => c.name);
    expect(cookies).not.toContain("bouncer_session");
    expect(cookies).not.toContain("bouncer_impersonation");

    await target.context.close();
    await admin.context.close();
  });

  test("the console lists and ends live impersonations", async ({ browser, request, local }) => {
    const stamp = Date.now();
    const adminEmail = `imp-console-admin-${stamp}@example.com`;
    const targetEmail = `imp-console-target-${stamp}@example.com`;
    const app = await local.app({ name: "Console Desk", admins: [adminEmail], impersonationSupported: true, web: {} });
    const target = await personIn(browser, request, targetEmail);
    const targetUser = await signInToWebApp(target.page, app);

    const admin = await personIn(browser, request, adminEmail);
    await signInToWebApp(admin.page, app);
    // Without a sub the admin picks the user on Bouncer's page, by email.
    await admin.page.goto(`${app.origin}/auth/impersonate?return_to=%2Fme`);
    await admin.page.getByTestId("impersonate-search").fill(targetEmail);
    await admin.page.getByTestId(`impersonate-candidate-${targetEmail}`).click();
    await expect(admin.page.getByTestId("impersonate-workspace-personal")).toHaveAttribute("aria-pressed", "true");
    await admin.page.getByTestId("impersonate-confirm").click();
    await admin.page.waitForURL(`${app.origin}/me`);
    expect((await me(admin.page, app)).user?.sub).toBe(targetUser.sub);

    await openConsoleApp(admin.page, app.origin);
    await admin.page.getByTestId("app-tab-impersonation").click();
    const card = admin.page.getByTestId("impersonations-card");
    await expect(card).toContainText(adminEmail);
    await expect(card).toContainText(targetEmail);
    await admin.page.getByTestId("end-all-impersonations").click();
    await expect(admin.page.getByTestId("end-all-impersonations")).toHaveCount(0);
    await expect(card).toContainText("ended_by_admin");

    await target.context.close();
    await admin.context.close();
  });

  test("an app that does not opt in refuses impersonation on Bouncer's page", async ({ browser, request, local }) => {
    const adminEmail = `imp-off-admin-${Date.now()}@example.com`;
    const app = await local.app({ name: "No Support", admins: [adminEmail], web: {} });
    const admin = await personIn(browser, request, adminEmail);
    await signInToWebApp(admin.page, app);
    await admin.page.goto(`${app.origin}/auth/impersonate?sub=usr_anyone`);
    await expect(admin.page.getByTestId("impersonate-invalid")).toContainText("impersonation_supported");
    await admin.context.close();
  });

  test("only an admin of the app can impersonate", async ({ browser, request, local }) => {
    const stamp = Date.now();
    const memberEmail = `imp-member-${stamp}@example.com`;
    const app = await local.app({ name: "Members Only", admins: [`someone-else-${stamp}@example.com`], impersonationSupported: true, web: {} });
    const member = await personIn(browser, request, memberEmail);
    await signInToWebApp(member.page, app);
    await member.page.goto(`${app.origin}/auth/impersonate`);
    await expect(member.page.getByTestId("impersonate-invalid")).toContainText("Only an admin of this app");
    await member.context.close();
  });

  test("the impersonated user sees it on their Bouncer home page, without the admin's email", async ({ browser, request, local }) => {
    const stamp = Date.now();
    const adminEmail = `imp-home-admin-${stamp}@example.com`;
    const targetEmail = `imp-home-target-${stamp}@example.com`;
    const app = await local.app({ name: "Home Desk", admins: [adminEmail], impersonationSupported: true, web: {} });
    const target = await personIn(browser, request, targetEmail);
    const targetUser = await signInToWebApp(target.page, app);
    const admin = await personIn(browser, request, adminEmail);
    await signInToWebApp(admin.page, app);
    await impersonate(admin.page, app, `sub=${targetUser.sub}`);

    await target.page.goto(`${BASE}/`);
    const card = target.page.getByTestId("my-impersonations-card");
    await expect(card).toContainText("An administrator of");
    await expect(card).not.toContainText(adminEmail);

    await target.context.close();
    await admin.context.close();
  });
});
