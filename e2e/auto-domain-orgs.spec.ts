import type { APIRequestContext, Browser, Page } from "@playwright/test";
import {
  BouncerClient,
  type BouncerAuthResult,
  type DeviceAuthorizationResponse,
  type TokenResponse,
  verifyAccessToken,
} from "../packages/client/src";
import {
  BASE,
  SUPERADMIN,
  bypassWaitlist,
  clearOutbox,
  openConsoleApp,
  signInWithMagicLink,
  waitForEmail,
} from "./support/bouncer";
import { expect, test } from "./support/fixtures";
import { type TestApp, signInToApp } from "./support/test-app";

/*
 * Auto domain orgs (docs/app-protocol.md): with `orgs` and the SDK's default `autoDomainOrgs`, the
 * first user of a work email domain gets a new org ("Team") and is its admin; coworkers join it;
 * device logins land in it like browser sign-ins; apps never see the domain.
 */

const DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code";

/** A page signed into Bouncer as `email`, in a browser context of its own. */
async function userPage(browser: Browser, request: APIRequestContext, email: string): Promise<Page> {
  const page = await (await browser.newContext()).newPage();
  await signInWithMagicLink(page, request, email);
  return page;
}

/** Runs a device login of `cli` approved on `page`, optionally picking an org first. */
async function deviceLogin(
  page: Page,
  cli: BouncerClient,
  check: (page: Page) => Promise<void> = async () => {},
  pickOrgId?: string,
): Promise<BouncerAuthResult> {
  const device = await cli.startDeviceLogin();
  const poll = cli.pollDeviceLogin({ deviceCode: device.device_code, intervalSec: 1 });
  await page.goto(device.verification_uri_complete);
  await expect(page.getByTestId("device-approve-card")).toBeVisible();
  await check(page);
  if (pickOrgId) await page.getByTestId(`org-option-${pickOrgId}`).click();
  await page.getByTestId("device-approve-button").click();
  await expect(page.getByTestId("device-approved")).toBeVisible();
  return poll;
}

/** Opens the app's consent page on `page` and runs `check` on it without approving. */
async function onConsentPage(page: Page, app: TestApp, check: (page: Page) => Promise<void>) {
  await page.goto((await app.client.createAuthorizationUrl()).url);
  await expect(page.getByTestId("authorize-card")).toBeVisible();
  await check(page);
}

test.describe("Auto domain orgs", () => {
  test("browser sign-in: the first user of a work domain is the admin of a new org, coworkers join it, consumer mail gets none, and apps never see the domain", async ({
    browser,
    request,
    local,
  }) => {
    const ts = Date.now();
    const domain = `langchain-${ts}.test`;
    const app = await local.app({ name: "Domain Orgs", orgs: true, offlineAccess: true });

    // Nothing is created by looking at the consent page: the picker previews the new org.
    const alice = await userPage(browser, request, `alice-${ts}@${domain}`);
    await onConsentPage(alice, app, async (page) => {
      await expect(page.getByTestId("selected-org-banner")).toContainText("Team");
      await expect(page.getByTestId("org-hint")).toHaveText(
        `· new organization for your ${domain} address`,
      );
    });
    expect(await app.client.listOrgs()).toEqual([]);

    const aliceAuth = await signInToApp(alice, app);
    expect(aliceAuth.user.orgId).toMatch(/^org_/);
    expect(aliceAuth.claims).toMatchObject({
      org_name: "Team",
      role: "admin",
      roles: ["admin"],
      app_role: "member",
    });
    const orgId = aliceAuth.user.orgId!;

    // The app sees an org named "Team" that says it is a domain org, and never which domain.
    const listed = await app.client.listOrgs();
    expect(listed.map((o) => o.organization)).toEqual([
      expect.objectContaining({
        id: orgId,
        name: "Team",
        slug: "team",
        domains: [],
        auto_join_domains: true,
        auto_domain_org: true,
      }),
    ]);
    expect(JSON.stringify(listed)).not.toContain("langchain");
    expect(JSON.stringify(aliceAuth.claims)).not.toContain("langchain");

    // A coworker joins it with the default role.
    const bob = await userPage(browser, request, `bob-${ts}@${domain}`);
    await onConsentPage(bob, app, async (page) => {
      await expect(page.getByTestId("org-hint")).toHaveText(`· your ${domain} organization`);
    });
    const bobAuth = await signInToApp(bob, app);
    expect(bobAuth.user.orgId).toBe(orgId);
    expect(bobAuth.claims).toMatchObject({ role: "member", app_role: "member" });

    // The admin renames it; the coworker's next refresh carries the new name. The coworker cannot.
    await app.client.updateOrg(orgId, { name: "LangChain" }, { actSub: aliceAuth.user.sub });
    expect((await app.client.refresh({ refreshToken: bobAuth.refreshToken! })).claims.org_name).toBe(
      "LangChain",
    );
    await expect(
      app.client.updateOrg(orgId, { name: "Mine" }, { actSub: bobAuth.user.sub }),
    ).rejects.toMatchObject({ status: 403 });
    // Domains stay app-admin only: the org's admin cannot claim other companies' users.
    await expect(
      app.client.updateOrg(orgId, { domains: ["other.example"] }, { actSub: aliceAuth.user.sub }),
    ).rejects.toMatchObject({ status: 403 });

    // Consumer mail never gets an org: a personal sign-in, with no org.
    const gina = await userPage(browser, request, `gina-${ts}@gmail.com`);
    await onConsentPage(gina, app, async (page) => {
      await expect(page.getByTestId("selected-org-banner")).toHaveCount(0);
      await expect(page.getByTestId("org-picker")).toHaveCount(0);
    });
    const ginaAuth = await signInToApp(gina, app);
    expect(ginaAuth.user.orgId).toBeUndefined();
    expect((await app.client.listOrgs()).map((o) => o.organization.id)).toEqual([orgId]);
  });

  test("device login: CLI tokens land in the work org, and the user picks on /device when they have several", async ({
    browser,
    request,
    local,
  }) => {
    const ts = Date.now();
    const domain = `acme-${ts}.test`;
    const app = await local.app({ name: "Domain CLI", orgs: true, nativeClients: true, offlineAccess: true });
    const cli = new BouncerClient({ issuer: BASE, privateApp: false, origin: app.origin, offlineAccess: true });

    // One org (to be created): selected without a picker, and the CLI gets it.
    const carol = await userPage(browser, request, `carol-${ts}@${domain}`);
    const first = await deviceLogin(carol, cli, async (page) => {
      await expect(page.getByTestId("selected-org-banner")).toContainText("Team");
      await expect(page.getByTestId("org-picker")).toHaveCount(0);
    });
    expect(first.user.orgId).toMatch(/^org_/);
    expect(first.claims).toMatchObject({ org_name: "Team", role: "admin", app_role: "member" });
    const workOrgId = first.user.orgId!;
    // Refreshing the device's grant keeps its org.
    expect((await cli.refresh({ refreshToken: first.refreshToken! })).user.orgId).toBe(workOrgId);

    // A second org: /device now asks which one, and the CLI lands in the one picked.
    const side = await app.client.createOrg({ name: "Side Project" }, { actSub: first.user.sub });
    const inSide = await deviceLogin(
      carol,
      cli,
      async (page) => {
        await expect(page.getByTestId("org-picker")).toBeVisible();
        await expect(page.getByTestId(`org-option-${workOrgId}`)).toContainText(
          `your ${domain} organization`,
        );
      },
      side.id,
    );
    expect(inSide.user.orgId).toBe(side.id);
    const inWork = await deviceLogin(carol, cli, async () => {}, workOrgId);
    expect(inWork.user.orgId).toBe(workOrgId);

    // A code the CLI bound to an org keeps it: no picker.
    const bound = await cli.startDeviceLogin({ organizationId: side.id });
    await carol.goto(bound.verification_uri_complete);
    await expect(carol.getByTestId("org-picker")).toHaveCount(0);
    await carol.getByTestId("device-approve-button").click();
    await expect(carol.getByTestId("device-approved")).toBeVisible();
    expect((await cli.pollDeviceLogin({ deviceCode: bound.device_code, intervalSec: 1 })).user.orgId).toBe(
      side.id,
    );

    // Consumer mail with no org: the CLI signs in without one.
    const gina = await userPage(browser, request, `gina-${ts}@gmail.com`);
    const personal = await deviceLogin(gina, cli, async (page) => {
      await expect(page.getByTestId("selected-org-banner")).toHaveCount(0);
    });
    expect(personal.user.orgId).toBeUndefined();
  });

  test("admins: [] — only Bouncer's superadmin gets app_role admin (ID token, introspection, at+jwt, refresh, userinfo, Bouncer-Act-Sub), never an auto org's admin", async ({
    browser,
    request,
    local,
  }) => {
    const ts = Date.now();
    const app = await local.app({
      name: "No Admins",
      admins: [],
      orgs: true,
      nativeClients: true,
      offlineAccess: true,
      accessTokenFormat: "jwt",
    });
    const resource = `${app.origin}/mcp`;

    /** Every place app_role reaches the app, for one signed-in user. */
    const appRoles = async (page: Page, auth: BouncerAuthResult) => {
      const refreshed = await app.client.refresh({ refreshToken: auth.refreshToken! });
      // A device login for the app's resource: an ML-DSA-65 at+jwt access token.
      const start = (await (
        await request.post(`${BASE}/oauth/device_authorization`, {
          form: { client_id: app.origin, scope: "openid", resource },
        })
      ).json()) as DeviceAuthorizationResponse;
      await page.goto(start.verification_uri_complete);
      await page.getByTestId("device-approve-button").click();
      await expect(page.getByTestId("device-approved")).toBeVisible();
      const tokens = (await (
        await request.post(`${BASE}/oauth/token`, {
          form: { grant_type: DEVICE_GRANT, device_code: start.device_code, client_id: app.origin },
        })
      ).json()) as TokenResponse;
      expect(JSON.parse(Buffer.from(tokens.access_token.split(".")[0], "base64url").toString())).toMatchObject({
        typ: "at+jwt",
      });
      const atJwt = await verifyAccessToken(tokens.access_token, { issuer: BASE, resource });
      return {
        idToken: auth.claims.app_role,
        sdkUser: auth.user.appRole,
        introspection: (await app.client.verifyAccessToken(auth.accessToken)).app_role,
        refreshed: refreshed.claims.app_role,
        userinfo: (await app.client.getUserInfo(auth.accessToken)).app_role,
        atJwt: atJwt.app_role,
      };
    };

    // Bouncer's superadmin, though the policy lists no admins (and an auto org was made for them).
    const superPage = await userPage(browser, request, SUPERADMIN);
    const superAuth = await signInToApp(superPage, app);
    expect(await appRoles(superPage, superAuth)).toEqual({
      idToken: "admin",
      sdkUser: "admin",
      introspection: "admin",
      refreshed: "admin",
      userinfo: "admin",
      atJwt: "admin",
    });
    expect(superAuth.user.isAdmin).toBe(true);
    // Acting for the superadmin, the management API grants app-admin rights (org domains).
    const asSuper = await app.client.createOrg(
      { name: "Configured", domains: [`configured-${ts}.test`] },
      { actSub: superAuth.user.sub },
    );
    expect(asSuper.domains).toEqual([`configured-${ts}.test`]);

    // The admin of their own auto domain org is still an app member everywhere.
    const dave = await userPage(browser, request, `dave-${ts}@dave-${ts}.test`);
    const daveAuth = await signInToApp(dave, app);
    expect(daveAuth.claims).toMatchObject({ role: "admin", org_name: "Team" });
    expect(await appRoles(dave, daveAuth)).toEqual({
      idToken: "member",
      sdkUser: "member",
      introspection: "member",
      refreshed: "member",
      userinfo: "member",
      atJwt: "member",
    });
    expect(daveAuth.user.isAdmin).toBe(false);
    await expect(
      app.client.createOrg({ name: "Grab", domains: [`grab-${ts}.test`] }, { actSub: daveAuth.user.sub }),
    ).rejects.toMatchObject({ status: 403 });
  });
  test("invite-only apps: no org for a refused sign-in (waitlisted, underage), and an auto org's invitation does not admit anyone past the waitlist", async ({
    browser,
    request,
    local,
  }) => {
    const ts = Date.now();
    const domain = `crew-${ts}.test`;
    const app = await local.app({
      name: "Invite Only",
      waitlist: true,
      orgs: true,
      offlineAccess: true,
    });

    const removeBypass = await bypassWaitlist(browser, request, [domain]);
    try {
      // The founder's domain is on the global waitlist bypass: they skip the waitlist, and get
      // the org and its admin role.
      const alice = await userPage(browser, request, `alice-${ts}@${domain}`);
      const aliceAuth = await signInToApp(alice, app);
      expect(aliceAuth.claims).toMatchObject({ org_name: "Team", role: "admin" });

      // A waitlisted user of another work domain is refused: no org is created for them.
      const queued = await userPage(browser, request, `queued-${ts}@queued-${ts}.test`);
      await queued.goto((await app.client.createAuthorizationUrl()).url);
      await queued.getByTestId("authorize-continue-button").click();
      await expect(queued.getByTestId("authorize-waitlisted")).toBeVisible();
      expect((await app.client.listOrgs()).map((o) => o.organization.id)).toEqual([aliceAuth.user.orgId]);

      // Alice invites someone from outside: they join her org, and still wait for the app.
      const inviteeEmail = `invitee-${ts}@elsewhere-${ts}.test`;
      await clearOutbox(request);
      const invitation = await app.client.createOrgInvitation(
        aliceAuth.user.orgId!,
        { email: inviteeEmail },
        { actSub: aliceAuth.user.sub },
      );
      await waitForEmail(request, inviteeEmail, (m) => m.meta?.type === "org_invitation");
      const invitee = await userPage(browser, request, inviteeEmail);
      await invitee.goto(invitation.accept_invitation_url!);
      await invitee.getByTestId("accept-invitation-button").click();
      await expect(invitee.getByTestId("invite-accepted-card")).toBeVisible();
      await invitee.goto((await app.client.createAuthorizationUrl()).url);
      await invitee.getByTestId("authorize-continue-button").click();
      await expect(invitee.getByTestId("authorize-waitlisted")).toBeVisible();
    } finally {
      await removeBypass();
    }

    // An underage user of an open app with orgs is refused, and gets no org either.
    const ageApp = await local.app({ name: "Adults", orgs: true, minAge: 18 });
    const minor = await userPage(browser, request, `minor-${ts}@minor-${ts}.test`);
    await minor.goto((await ageApp.client.createAuthorizationUrl()).url);
    await minor.getByTestId("authorize-dob").fill(`${new Date().getUTCFullYear() - 15}-01-01`);
    await minor.getByTestId("authorize-continue-button").click();
    await expect(minor.getByTestId("authorize-age_restricted")).toBeVisible();
    expect(await ageApp.client.listOrgs()).toEqual([]);
  });

  test("device login: a membership revoked between approval and redemption fails the exchange", async ({
    browser,
    request,
    local,
  }) => {
    const ts = Date.now();
    const app = await local.app({ name: "Revoke CLI", orgs: true, nativeClients: true, offlineAccess: true });
    const cli = new BouncerClient({ issuer: BASE, privateApp: false, origin: app.origin, offlineAccess: true });
    const domain = `revoke-${ts}.test`;

    const founder = await userPage(browser, request, `founder-${ts}@${domain}`);
    const founderAuth = await signInToApp(founder, app);
    const erin = await userPage(browser, request, `erin-${ts}@${domain}`);
    const erinAuth = await signInToApp(erin, app);
    expect(erinAuth.user.orgId).toBe(founderAuth.user.orgId);

    const device = await cli.startDeviceLogin();
    await erin.goto(device.verification_uri_complete);
    await erin.getByTestId("device-approve-button").click();
    await expect(erin.getByTestId("device-approved")).toBeVisible();

    // The org's admin removes Erin before the CLI redeems the approval.
    const members = await app.client.listOrgMembers(founderAuth.user.orgId!, { actSub: founderAuth.user.sub });
    const erinMember = members.find((m) => m.user_sub === erinAuth.user.sub)!;
    await app.client.removeOrgMember(founderAuth.user.orgId!, erinMember.id, { actSub: founderAuth.user.sub });

    await expect(cli.pollDeviceLogin({ deviceCode: device.device_code, intervalSec: 1 })).rejects.toMatchObject({
      code: "access_denied",
    });
  });
});

/*
 * Auto-join backfill (docs/auto-join-backfill-design.md): an org that starts auto-joining a domain
 * takes in the domain's earlier app members without a new sign-in, and an org-less session moves
 * into the user's only org at its next refresh.
 */
test.describe("Auto-join backfill", () => {
  test("an org created with domains takes in a user who signed in before it, whose session gains it at refresh", async ({
    browser,
    request,
    local,
  }) => {
    const ts = Date.now();
    const domain = `backfill-${ts}.test`;
    const app = await local.app({
      name: "Backfill",
      orgs: true,
      autoDomainOrgs: false,
      offlineAccess: true,
    });

    // Signed in before any org: an org-less session.
    const alice = await userPage(browser, request, `alice-${ts}@${domain}`);
    const aliceAuth = await signInToApp(alice, app);
    expect(aliceAuth.user.orgId).toBeUndefined();
    // Someone at another domain stays out.
    const gina = await userPage(browser, request, `gina-${ts}@other-${ts}.test`);
    const ginaAuth = await signInToApp(gina, app);

    const org = await app.client.createOrg({
      name: "langchain",
      domains: [domain],
      auto_join_domains: true,
    });

    // The backfill runs in the background (the app's alarm): alice joins without signing in.
    await expect
      .poll(async () => (await app.client.listOrgMembers(org.id)).map((m) => m.user_sub))
      .toEqual([aliceAuth.user.sub]);
    const [member] = await app.client.listOrgMembers(org.id);
    expect(member).toMatchObject({ status: "active", role: { slug: "member" } });

    // Her session moves into it at its next refresh, and stays there.
    const refreshed = await app.client.refresh({ refreshToken: aliceAuth.refreshToken! });
    expect(refreshed.user.orgId).toBe(org.id);
    expect(refreshed.claims).toMatchObject({ org_name: "langchain", role: "member" });
    const again = await app.client.refresh({ refreshToken: refreshed.refreshToken! });
    expect(again.user.orgId).toBe(org.id);

    expect((await app.client.refresh({ refreshToken: ginaAuth.refreshToken! })).user.orgId).toBeUndefined();

    // The console shows the org, and the superadmin's check finds nobody missing.
    const superPage = await userPage(browser, request, SUPERADMIN);
    await openConsoleApp(superPage, app.origin);
    await superPage.getByTestId("app-tab-orgs").click();
    await expect(superPage.getByTestId(`app-org-members-${org.id}`)).toContainText("1 member");
    await superPage.getByTestId(`app-org-check-button-${org.id}`).click();
    await expect(superPage.getByTestId(`app-org-check-${org.id}`)).toContainText("0 missing");
    await expect(superPage.getByTestId(`app-org-check-${org.id}`)).toContainText(
      "1 app members at its domains: 1 active",
    );
  });
});
