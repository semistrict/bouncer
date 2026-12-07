import { BouncerClient, claimsToUser, createTemporaryAccount } from "../packages/client/src";
import { BASE, signInWithMagicLink } from "./support/bouncer";
import { expect, test } from "./support/fixtures";
import { signInToApp } from "./support/test-app";

test.describe("Temporary ('burner') accounts for AI agents", () => {
  test("org mode: agent provisions temp workspace, uses opaque token, human claims & renames, token flips live to permanent", async ({
    page,
    request,
    local,
  }) => {
    const app = await local.app({
      name: "Flamingo Temp E2E",
      orgs: true,
      nativeClients: true,
      temporaryAccounts: true,
      temporaryAccountTtlSec: 3600,
      deviceReturnUris: ["bouncer-e2e-app://claimed"],
    });

    // 1. Agent provisions a temporary account directly against Bouncer (no browser login).
    const temp = await createTemporaryAccount({
      issuer: BASE,
      clientId: app.origin,
      resource: `${app.origin}/api`,
      workspaceName: "Agent Preview",
      agentName: "Flamingo CLI",
      returnUri: "bouncer-e2e-app://claimed",
    });

    expect(temp.temporary).toBe(true);
    expect(temp.orgId).toMatch(/^org_/);
    expect(temp.accessToken).toMatch(/^bat_/);
    expect(temp.refreshToken).toMatch(/^brt_/);
    expect(temp.claimUrl).toContain("/claim?token=");
    expect(temp.user).toMatchObject({
      appRole: "member",
      isAdmin: false,
      role: "admin",
      orgId: temp.orgId,
      temporary: true,
      temporaryExpiresAt: temp.temporaryExpiresAt,
    });

    // 2. App server verifies the opaque bearer token and sees temporary: true.
    const beforeClaims = await app.client.verifyAccessToken(temp.accessToken, {
      resource: `${app.origin}/api`,
    });
    expect(claimsToUser(beforeClaims)).toMatchObject({
      appRole: "member",
      isAdmin: false,
      role: "admin",
      orgId: temp.orgId,
      orgName: "Agent Preview",
      temporary: true,
      temporaryExpiresAt: temp.temporaryExpiresAt,
    });

    // 3. Human signs in to Bouncer, opens the Claim URL, renames workspace, and claims it.
    const email = `temp-claim-org-${Date.now()}@example.com`;
    await signInWithMagicLink(page, request, email);
    await page.goto(temp.claimUrl);

    await expect(page.getByTestId("claim-card")).toBeVisible();
    await expect(page.getByTestId("claim-agent-name")).toHaveText("Flamingo CLI");
    await expect(page.getByTestId("claim-security-notice")).toBeVisible();
    await expect(page.getByTestId("claim-workspace-name")).toHaveValue("Agent Preview");

    await page.getByTestId("claim-workspace-name").fill("Flamingo Prod");
    await page.getByTestId("claim-submit-button").click();

    await expect(page.getByTestId("claim-success")).toBeVisible();
    await expect(page.getByTestId("claim-return-link")).toHaveAttribute(
      "href",
      "bouncer-e2e-app://claimed",
    );
    await expect(page.getByTestId("claim-return-link")).toHaveAttribute("rel", "noreferrer");
    // No automatic redirect away from /claim.
    expect(new URL(page.url()).pathname).toBe("/claim");

    // 4. Immediately re-verify the agent's SAME opaque token -> temporary is now omitted & org renamed!
    const afterClaims = await app.client.verifyAccessToken(temp.accessToken, {
      resource: `${app.origin}/api`,
    });
    const afterUser = claimsToUser(afterClaims);
    expect(afterUser).toMatchObject({
      appRole: "member",
      isAdmin: false,
      role: "admin",
      orgId: temp.orgId,
      orgName: "Flamingo Prod",
    });
    expect(afterUser.temporary).toBeUndefined();
    expect(afterUser.temporaryExpiresAt).toBeUndefined();
    expect(afterClaims.temporary).toBeUndefined();
    expect(afterClaims.temporary_expires_at).toBeUndefined();

    // 5. Human signs into the app and lands in the EXACT same org_id as org admin!
    const humanAuth = await signInToApp(page, app);
    expect(humanAuth.user.orgId).toBe(temp.orgId);
    expect(humanAuth.user.orgName).toBe("Flamingo Prod");
    expect(humanAuth.user.role).toBe("admin");
    expect(humanAuth.user.temporary).toBeUndefined();

    // 6. Agent refresh produces fresh non-temporary tokens on the same org_id.
    const cli = new BouncerClient({ issuer: BASE, privateApp: false, origin: app.origin });
    const refreshed = await cli.refreshAccessToken({
      refreshToken: temp.refreshToken!,
      resource: `${app.origin}/api`,
    });
    expect(refreshed.user?.temporary).toBeUndefined();
    expect(refreshed.user?.orgId).toBe(temp.orgId);
    expect(refreshed.user?.orgName).toBe("Flamingo Prod");

    // 7. Re-opening the same claim URL shows already claimed.
    await page.goto(temp.claimUrl);
    await expect(page.getByTestId("claim-already_claimed")).toBeVisible();
  });

  test("org mode with revoke agent tokens checked invalidates agent tokens immediately", async ({
    page,
    request,
    local,
  }) => {
    const app = await local.app({
      name: "Revoke Temp E2E",
      orgs: true,
      nativeClients: true,
      temporaryAccounts: true,
    });

    const temp = await createTemporaryAccount({
      issuer: BASE,
      clientId: app.origin,
      resource: `${app.origin}/api`,
    });

    await signInWithMagicLink(page, request, `temp-revoke-${Date.now()}@example.com`);
    await page.goto(temp.claimUrl);
    await expect(page.getByTestId("claim-card")).toBeVisible();
    await page.getByTestId("claim-revoke-agent").click();
    await page.getByTestId("claim-submit-button").click();
    await expect(page.getByTestId("claim-success")).toBeVisible();

    const intro = await app.client.introspectToken(temp.accessToken, {
      resource: `${app.origin}/api`,
    });
    expect(intro).toEqual({ active: false });
  });

  test("personal mode (orgs: false): opaque-only unclaimed token, claim adopts sub and revokes agent", async ({
    page,
    request,
    local,
  }) => {
    const app = await local.app({
      name: "Personal Temp E2E",
      orgs: false,
      nativeClients: true,
      temporaryAccounts: true,
    });

    const temp = await createTemporaryAccount({
      issuer: BASE,
      clientId: app.origin,
      resource: `${app.origin}/api`,
    });
    expect(temp.orgId).toBeUndefined();
    expect(temp.idToken).toBeUndefined();
    expect(temp.accessToken).toMatch(/^bat_/);

    const beforeClaims = await app.client.verifyAccessToken(temp.accessToken, {
      resource: `${app.origin}/api`,
    });
    const tempUser = claimsToUser(beforeClaims);
    expect(tempUser.temporary).toBe(true);

    // Fresh human signs in and claims the personal temporary account.
    await signInWithMagicLink(page, request, `temp-personal-${Date.now()}@example.com`);
    await page.goto(temp.claimUrl);
    await expect(page.getByTestId("claim-card")).toBeVisible();
    await page.getByTestId("claim-submit-button").click();
    await expect(page.getByTestId("claim-success")).toBeVisible();

    // Agent token is immediately revoked.
    const afterIntro = await app.client.introspectToken(temp.accessToken, {
      resource: `${app.origin}/api`,
    });
    expect(afterIntro).toEqual({ active: false });

    // Human logs into the app normally and receives the EXACT same pairwise sub!
    const humanAuth = await signInToApp(page, app);
    expect(humanAuth.user.sub).toBe(tempUser.sub);
    expect(humanAuth.user.temporary).toBeUndefined();
  });
});
