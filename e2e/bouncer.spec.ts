import type { APIRequestContext, Page } from "@playwright/test";
import {
  BouncerClient,
  type BouncerOrgMember,
  CLIENT_ASSERTION_TYPE,
  type DeviceAuthorizationResponse,
  type JwksDocument,
  type TokenResponse,
  base64UrlDecode,
  findPolicyEncryptionKey,
  generateOriginKeyPair,
  generatePkcePair,
  signClientAssertion,
  verifyAccessToken,
  verifyIdToken,
} from "../packages/client/src";
import {
  BASE,
  RATE_LIMIT_BUDGETS,
  SUPERADMIN,
  bypassWaitlist,
  clearOutbox,
  devServerFnExport,
  expectRateLimited,
  isBouncerSessionCookie,
  openConsoleApp,
  rateLimited,
  readScanQr,
  signInWithMagicLink,
  waitForEmail,
} from "./support/bouncer";
import { expect, test } from "./support/fixtures";
import {
  PRIVATE_TEST_HOST,
  type TestApp,
  authorizeInBrowser,
  signInToApp,
} from "./support/test-app";

const DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code";

/** POSTs a form to `/oauth/token` and returns the status and JSON body. */
async function postToken(
  request: APIRequestContext,
  form: Record<string, string>,
): Promise<{ status: number; body: Record<string, unknown> }> {
  const res = await request.post(`${BASE}/oauth/token`, { form });
  return { status: res.status(), body: (await res.json()) as Record<string, unknown> };
}

/** The form fields that authenticate `app` with a fresh client assertion signed by its key. */
async function appAssertion(app: TestApp): Promise<Record<string, string>> {
  return {
    client_id: app.origin,
    client_assertion_type: CLIENT_ASSERTION_TYPE,
    client_assertion: await signClientAssertion({
      clientId: app.origin,
      issuer: BASE,
      originKey: app.client.toConfig().originKey!,
    }),
  };
}

/** Calls the management API with a raw bearer token. */
async function apiGet(request: APIRequestContext, path: string, token?: string) {
  const res = await request.get(`${BASE}${path}`, {
    headers: token ? { Authorization: `Bearer ${token}` } : {},
  });
  return { status: res.status(), body: (await res.json()) as Record<string, unknown> };
}

test.describe("Bouncer end-to-end (Drizzle + Durable Objects + Workers RPC)", () => {
  test("1. OIDC discovery, Post-Quantum JWKS (ML-DSA-65 signing + ML-KEM-768 policy encryption), and retired endpoints", async ({
    request,
  }) => {
    const discRes = await request.get(`${BASE}/.well-known/openid-configuration`);
    expect(discRes.status()).toBe(200);
    const disc = (await discRes.json()) as Record<string, unknown>;
    expect(disc.issuer).toBe(BASE);
    expect(disc.authorization_endpoint).toBe(`${BASE}/oauth/authorize`);
    expect(disc.token_endpoint).toBe(`${BASE}/oauth/token`);
    expect(disc.device_authorization_endpoint).toBe(`${BASE}/oauth/device_authorization`);
    expect(disc.userinfo_endpoint).toBe(`${BASE}/oauth/userinfo`);
    expect(disc.jwks_uri).toBe(`${BASE}/.well-known/jwks.json`);
    expect(disc.revocation_endpoint).toBe(`${BASE}/oauth/revoke`);
    expect(disc.end_session_endpoint).toBe(`${BASE}/oauth/logout`);
    expect(disc.id_token_signing_alg_values_supported).toEqual(["ML-DSA-65"]);
    expect(disc.access_token_signing_alg_values_supported).toEqual(["ML-DSA-65"]);
    expect(disc.code_challenge_methods_supported).toEqual(["S256"]);
    expect(disc.scopes_supported).toEqual(["openid", "offline_access"]);
    expect(disc.grant_types_supported).toEqual([
      "authorization_code",
      "refresh_token",
      "client_credentials",
      DEVICE_GRANT,
      "urn:ietf:params:oauth:grant-type:token-exchange",
    ]);
    expect(disc.registration_endpoint).toBe(`${BASE}/oauth/register`);
    // Origin apps authenticate with RFC 7523 private_key_jwt client assertions signed with ML-DSA-65.
    expect(disc.token_endpoint_auth_methods_supported).toEqual([
      "private_key_jwt",
      "none",
      "client_secret_basic",
      "client_secret_post",
    ]);
    expect(disc.token_endpoint_auth_signing_alg_values_supported).toEqual(["ML-DSA-65"]);
    expect(disc.client_id_metadata_document_supported).toBe(true);
    expect(disc).not.toHaveProperty("config_endpoint");
    expect(disc).not.toHaveProperty("origin_auth_alg_values_supported");
    expect(disc.claims_supported).toContain("client_auth");
    for (const retired of ["policy_hash", "config_id", "admin_hash"]) {
      expect(disc.claims_supported).not.toContain(retired);
    }

    // RFC 8414 OAuth Authorization Server Metadata is the same document
    const rfc8414Res = await request.get(`${BASE}/.well-known/oauth-authorization-server`);
    expect(rfc8414Res.status()).toBe(200);
    expect(await rfc8414Res.json()).toEqual(disc);

    // JWKS: one ML-DSA-65 signing key and one ML-KEM-768 key apps seal their policy to
    const jwksRes = await request.get(`${BASE}/.well-known/jwks.json`);
    expect(jwksRes.status()).toBe(200);
    const jwks = (await jwksRes.json()) as JwksDocument;
    expect(jwks.keys.map((k) => [k.kty, k.alg, k.use])).toEqual([
      ["AKP", "ML-DSA-65", "sig"],
      ["AKP", "ML-KEM-768", "enc"],
    ]);
    const [sig, enc] = jwks.keys;
    expect(sig.kid).toMatch(/^key_/);
    expect(base64UrlDecode(sig.pub)).toHaveLength(1952);
    expect(enc.kid).toMatch(/^kem_/);
    expect(base64UrlDecode(enc.pub)).toHaveLength(1184);
    expect(findPolicyEncryptionKey(jwks)).toEqual(enc);

    // The registered-config and origin-verification endpoints are gone
    expect((await request.post(`${BASE}/oauth/config`, { data: { origin: "https://x.example.com" } })).status()).toBe(404);
    expect((await request.get(`${BASE}/api/v1/origin/verify`)).status()).toBe(404);
  });

  test("2. Magic link sign-in, session-only cookie when Remember Me is turned off (and stays off), single-use link, and invite-only console gate", async ({
    page,
    request,
    context,
  }) => {
    const email = `guest-${Date.now()}@example.com`;
    await clearOutbox(request);

    await page.goto("/login");
    await page.locator('form[data-hydrated="true"]').waitFor({ state: "visible" });
    await page.getByTestId("email-input").fill(email);
    await expect(page.getByText("Remember me on this computer")).toBeVisible();
    const rememberMe = page.getByTestId("remember-me-checkbox");
    await expect(rememberMe).toHaveAttribute("data-state", "checked");
    await rememberMe.click();
    await expect(rememberMe).toHaveAttribute("data-state", "unchecked");
    await page.getByTestId("send-magic-link-button").click();
    await expect(page.getByTestId("magic-check-email")).toBeVisible();

    const mail = await waitForEmail(request, email, (m) => m.meta?.type === "magic_link");
    const link = mail.meta!.magicLink!;
    await page.goto(link);
    await page.waitForURL((u) => u.pathname === "/");

    // Uninvited user hits Bouncer's invite-only waitlist screen (not console)
    await expect(page.getByText(/invite-only/i)).toBeVisible();

    // Cookie must be session-only (expires === -1) when Remember Me is unchecked
    const cookies = await context.cookies(BASE);
    const sessionCookie = cookies.find(isBouncerSessionCookie);
    expect(sessionCookie?.httpOnly).toBe(true);
    expect(sessionCookie?.expires).toBe(-1);

    // Reusing the same magic link must fail
    await page.goto(link);
    await expect(page.getByText(/already been used/i)).toBeVisible();

    // This browser keeps Remember Me off for its next sign-in
    const next = await context.newPage();
    await next.goto("/login?add=true");
    await next.locator('form[data-hydrated="true"]').waitFor({ state: "visible" });
    await expect(next.getByTestId("remember-me-checkbox")).toHaveAttribute("data-state", "unchecked");
    await next.close();
  });

  test("3. 6-digit code auto-submits on 6th digit (no Verify button) and sets persistent Remember Me cookie by default", async ({
    page,
    request,
    context,
  }) => {
    await clearOutbox(request);
    await page.goto("/login");
    await page.locator('form[data-hydrated="true"]').waitFor({ state: "visible" });
    await page.getByTestId("email-input").fill(SUPERADMIN);
    await expect(page.getByTestId("remember-me-checkbox")).toHaveAttribute("data-state", "checked");
    await page.getByTestId("send-magic-link-button").click();
    await expect(page.getByTestId("magic-check-email")).toBeVisible();

    // No Verify button should exist — auto-submits on 6th digit
    await expect(page.getByRole("button", { name: /verify/i })).toHaveCount(0);

    const mail = await waitForEmail(request, SUPERADMIN, (m) => m.meta?.type === "magic_link");
    const code = mail.meta!.code!;
    expect(code).toMatch(/^\d{6}$/);

    await page.getByTestId("magic-code-input").fill(code);
    await page.waitForURL((u) => u.pathname === "/");

    // Superadmin has console access immediately
    await expect(page.getByRole("tab", { name: /apps/i })).toBeVisible();

    // Remember Me cookie must persist ~30 days
    const cookies = await context.cookies(BASE);
    const sessionCookie = cookies.find(isBouncerSessionCookie);
    expect(sessionCookie?.expires).toBeGreaterThan(Date.now() / 1000 + 25 * 24 * 3600);
  });

  test("4. Cross-device magic link polling signs in the original tab", async ({
    browser,
    request,
  }) => {
    const email = `poll-${Date.now()}@example.com`;
    await clearOutbox(request);

    const desktopCtx = await browser.newContext();
    const phoneCtx = await browser.newContext();
    try {
      const desktop = await desktopCtx.newPage();
      await desktop.goto(`${BASE}/login`);
      await desktop.locator('form[data-hydrated="true"]').waitFor({ state: "visible" });
      await desktop.getByTestId("email-input").fill(email);
      await desktop.getByTestId("send-magic-link-button").click();
      await expect(desktop.getByTestId("magic-check-email")).toBeVisible();

      const mail = await waitForEmail(request, email, (m) => m.meta?.type === "magic_link");

      // Open magic link on "phone" context
      const phone = await phoneCtx.newPage();
      await phone.goto(mail.meta!.magicLink!);
      await phone.waitForURL((u) => u.pathname === "/");

      // Desktop tab should automatically poll and navigate to /
      await desktop.waitForURL((u) => u.pathname === "/", { timeout: 15_000 });
    } finally {
      await desktopCtx.close();
      await phoneCtx.close();
    }
  });

  test("5. Origin-only anonymous login: pairwise sub isolation, no email leaked, open-redirect rejected", async ({
    page,
    request,
    local,
  }) => {
    const userEmail = `anon-${Date.now()}@example.com`;
    await signInWithMagicLink(page, request, userEmail);

    const appA = await local.app();
    const appB = await local.app();
    const resA = await signInToApp(page, appA);
    const resB = await signInToApp(page, appB);

    expect(resA.user.sub).toMatch(/^usr_/);
    expect(resB.user.sub).toMatch(/^usr_/);
    expect(resA.user.sub).not.toBe(resB.user.sub);
    expect(resA.claims.aud).toBe(appA.origin);
    expect(resB.claims.aud).toBe(appB.origin);
    expect(resA.claims).not.toHaveProperty("email");
    // The policy reaches Bouncer only from the app's own origin: nothing to re-check in tokens.
    for (const retired of ["policy_hash", "config_id", "admin_hash", "client_auth"]) {
      expect(resA.claims).not.toHaveProperty(retired);
    }

    const uiA = await appA.client.getUserInfo(resA.accessToken);
    expect(uiA.sub).toBe(resA.user.sub);
    expect(uiA).not.toHaveProperty("email");

    // Open-redirect attack: redirect_uri on a different origin must be rejected
    const badAuth = await appA.client.createAuthorizationUrl({
      redirectUri: "https://evil.example.com/steal",
    });
    await page.goto(badAuth.url);
    await expect(page.getByTestId("authorize-invalid")).toContainText(
      "redirect_uri must have the exact same origin as client_id.",
    );
  });

  test("6. Sealed policy: waitlist and admins enforced though bouncer.json reveals neither, approval flow, refresh rotation, denial and revocation", async ({
    browser,
    request,
    local,
  }) => {
    const ts = Date.now();
    const adminEmail = `admin-${ts}@example.com`;
    const memberEmail = `member-${ts}@example.com`;
    const appName = `Waitlist ${ts}`;
    const app = await local.app({
      name: appName,
      waitlist: true,
      admins: [adminEmail],
      offlineAccess: true,
    });

    // 1) bouncer.json publishes the origin, its ML-DSA-65 key, and the policy sealed to
    //    Bouncer's ML-KEM-768 key: no admin email, app name or setting in the clear.
    const wkRes = await request.get(`${app.origin}/.well-known/bouncer.json`);
    expect(wkRes.status()).toBe(200);
    expect(wkRes.headers()["content-type"]).toBe("application/json");
    expect(wkRes.headers()["cache-control"]).toBe("public, max-age=300");
    const wkText = await wkRes.text();
    expect(wkText).not.toContain(adminEmail);
    expect(wkText).not.toContain(appName);
    expect(wkText).not.toContain("waitlist");
    const jwks = (await (await request.get(`${BASE}/.well-known/jwks.json`)).json()) as JwksDocument;
    expect(JSON.parse(wkText)).toEqual({
      origin: app.origin,
      keys: [
        {
          kid: await app.kid(),
          alg: "ML-DSA-65",
          use: "sig",
          public_key: expect.stringMatching(/^[A-Za-z0-9_-]{2603}$/),
        },
      ],
      policy: {
        alg: "ML-KEM-768+A256GCM",
        kid: findPolicyEncryptionKey(jwks)!.kid,
        ek: expect.stringMatching(/^[A-Za-z0-9_-]{1451}$/),
        iv: expect.stringMatching(/^[A-Za-z0-9_-]{16}$/),
        ct: expect.stringMatching(/^[A-Za-z0-9_-]+$/),
      },
    });

    const authReq = await app.client.createAuthorizationUrl();
    expect(authReq.url).not.toContain(adminEmail);

    const memberCtx = await browser.newContext();
    const adminCtx = await browser.newContext();
    try {
      // 2) Regular user tries to sign in -> waitlisted under the sealed policy's name
      const memberPage = await memberCtx.newPage();
      await signInWithMagicLink(memberPage, request, memberEmail);
      await memberPage.goto(authReq.url);
      await expect(memberPage.getByTestId("waitlist-badge")).toBeVisible();
      await memberPage.getByTestId("authorize-continue-button").click();
      await expect(memberPage.getByTestId("authorize-waitlisted")).toContainText(
        `You're on the waitlist for ${appName}`,
      );
      expect(app.callbacks()).toEqual([]);

      // 3) The admin listed only in the sealed policy signs in as role "admin"
      const adminPage = await adminCtx.newPage();
      await signInWithMagicLink(adminPage, request, adminEmail);
      const adminAuth = await signInToApp(adminPage, app);
      expect(adminAuth.user.role).toBe("admin");
      expect(adminAuth.user.isAdmin).toBe(true);

      // 4) ...and manages the app's waitlist in the Bouncer console
      await openConsoleApp(adminPage, app.origin);
      await expect(adminPage.getByRole("heading", { name: appName })).toBeVisible();
      await expect(adminPage.getByTestId(`member-row-${memberEmail}`)).toBeVisible();

      await clearOutbox(request);
      await adminPage.getByTestId(`approve-member-${memberEmail}`).click();
      await expect(adminPage.getByTestId(`member-status-${memberEmail}`)).toHaveText("approved");

      const approvalEmail = await waitForEmail(
        request,
        memberEmail,
        (m) => m.meta?.type === "waitlist_approved",
      );
      expect(approvalEmail.subject).toMatch(/approved/i);

      // 5) Approved member signs in as "member" with a refresh token
      const memberAuth = await signInToApp(memberPage, app);
      expect(memberAuth.user.role).toBe("member");
      expect(memberAuth.user.isAdmin).toBe(false);
      expect(memberAuth.refreshToken).toMatch(/^brt_[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{43}$/);

      // 6) Refresh token rotation with a short overlap: a concurrent request presenting the
      // same (just rotated) token still gets its own fresh pair instead of signing the user out.
      const [rotated, concurrent] = await Promise.all([
        app.client.refresh({ refreshToken: memberAuth.refreshToken! }),
        app.client.refresh({ refreshToken: memberAuth.refreshToken! }),
      ]);
      expect(rotated.user.sub).toBe(memberAuth.user.sub);
      expect(concurrent.user.sub).toBe(memberAuth.user.sub);
      expect(rotated.refreshToken).toMatch(/^brt_[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{43}$/);
      expect(new Set([memberAuth.refreshToken, rotated.refreshToken, concurrent.refreshToken]).size).toBe(3);

      // 7) Admin denies member -> future refresh MUST fail immediately with access_denied
      await adminPage.getByTestId(`deny-member-${memberEmail}`).click();
      await expect(adminPage.getByTestId(`member-status-${memberEmail}`)).toHaveText("denied");
      await expect(
        app.client.refresh({ refreshToken: rotated.refreshToken! }),
      ).rejects.toMatchObject({ code: "access_denied" });

      // 8) Revoking an access token invalidates /oauth/userinfo
      await app.client.revokeToken(adminAuth.accessToken);
      await expect(app.client.getUserInfo(adminAuth.accessToken)).rejects.toMatchObject({
        code: "userinfo_failed",
        status: 401,
      });

      // 9) Revoking a refresh token revokes its whole family at once, including a sibling minted
      // during the rotation overlap, so logout leaves no stray session behind.
      const adminFirst = await app.client.refresh({ refreshToken: adminAuth.refreshToken! });
      const adminSibling = await app.client.refresh({ refreshToken: adminAuth.refreshToken! });
      await app.client.revokeToken(adminSibling.refreshToken!);
      for (const refreshToken of [adminFirst.refreshToken!, adminSibling.refreshToken!, adminAuth.refreshToken!]) {
        await expect(app.client.refresh({ refreshToken })).rejects.toMatchObject({
          code: "invalid_grant",
          message: "Refresh token is invalid or expired",
        });
      }
    } finally {
      await memberCtx.close();
      await adminCtx.close();
    }
  });

  test("7. Native clients of an origin with native_clients: RFC 8252 loopback redirect on any port and RFC 8628 Device Code Flow, issued as public tokens", async ({
    page,
    request,
    local,
  }) => {
    const cliEmail = `cli-${Date.now()}@example.com`;
    await signInWithMagicLink(page, request, cliEmail);

    const app = await local.app({ name: "CLI Demo", nativeClients: true, offlineAccess: true });
    // The CLI is the app's public client: same origin, no origin key.
    const cli = new BouncerClient({ issuer: BASE, privateApp: false, origin: app.origin, offlineAccess: true });

    // 7a. Loopback redirect to an ephemeral port on another origin than the app
    const listener = await local.loopback();
    const redirectUri = `${listener.origin}/callback`;
    const loop = await authorizeInBrowser(page, cli, listener, { redirectUri });
    const loopAuth = await cli.exchangeCode({
      code: loop.code,
      codeVerifier: loop.codeVerifier,
      redirectUri,
    });
    expect(loopAuth.user.sub).toMatch(/^usr_/);
    expect(loopAuth.claims.aud).toBe(app.origin);
    expect(loopAuth.claims.client_auth).toBe("none");
    expect(loopAuth.refreshToken).toMatch(/^brt_[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{43}$/);

    // A public refresh token rotates without a client assertion
    const loopRefreshed = await cli.refresh({ refreshToken: loopAuth.refreshToken! });
    expect(loopRefreshed.user.sub).toBe(loopAuth.user.sub);
    expect(loopRefreshed.claims.client_auth).toBe("none");

    // The web app signs the same user in confidentially: same pairwise sub, no client_auth
    const webAuth = await signInToApp(page, app);
    expect(webAuth.user.sub).toBe(loopAuth.user.sub);
    expect(webAuth.claims).not.toHaveProperty("client_auth");

    // 7b. RFC 8628 Device Code Flow
    const device = await cli.startDeviceLogin();
    expect(device.user_code).toMatch(/^[A-Z0-9]{4}-[A-Z0-9]{4}$/);
    const pollPromise = cli.pollDeviceLogin({ deviceCode: device.device_code, intervalSec: 1 });

    // Typed in by hand: a code too short to be one keeps the form, saying so, and is never looked up
    await page.goto(device.verification_uri);
    await page.getByTestId("device-code-input").fill("12"); // all digits: parsed as a number from ?code=
    await page.getByTestId("device-code-continue").click();
    await expect(page.getByTestId("device-code-too-short")).toBeVisible();
    await page.getByTestId("device-code-input").fill(device.user_code);
    await page.getByTestId("device-code-continue").click();
    await expect(page.getByTestId("device-approve-card")).toBeVisible();
    // The heading names the app by its policy name, like the approved screen does
    await expect(page.getByRole("heading", { name: "Authorize CLI Demo" })).toBeVisible();
    await page.getByTestId("device-approve-button").click();
    await expect(page.getByTestId("device-approved")).toBeVisible();

    const deviceAuth = await pollPromise;
    expect(deviceAuth.user.sub).toBe(loopAuth.user.sub);
    expect(deviceAuth.refreshToken).toMatch(/^brt_[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{43}$/);
    expect(deviceAuth.claims.aud).toBe(app.origin);
    expect(deviceAuth.claims.client_auth).toBe("none");

    // 7c. Device flow for the app's own RFC 8707 resource: the (opaque) access token is marked
    //     public too, as the web app sees it through introspection
    const resource = `${app.origin}/mcp`;
    const startRes = await request.post(`${BASE}/oauth/device_authorization`, {
      form: { client_id: app.origin, scope: "openid", resource },
    });
    expect(startRes.status()).toBe(200);
    const start = (await startRes.json()) as DeviceAuthorizationResponse;
    await page.goto(start.verification_uri_complete);
    await page.getByTestId("device-approve-button").click();
    await expect(page.getByTestId("device-approved")).toBeVisible();
    const tokenRes = await postToken(request, {
      grant_type: DEVICE_GRANT,
      device_code: start.device_code,
      client_id: app.origin,
    });
    expect(tokenRes.status).toBe(200);
    const at = await verifyAccessToken((tokenRes.body as unknown as TokenResponse).access_token, {
      issuer: BASE,
      resource,
      appToken: () => app.client.getAppToken(),
    });
    expect(at.aud).toBe(resource);
    expect(at.client_id).toBe(app.origin);
    expect(at.client_auth).toBe("none");
    expect(at.actor_type).toBe("user");
    expect(at.sub).toBe(loopAuth.user.sub);
  });

  test("8. Multi-page docs, llms.txt/agents.txt, dark mode, mobile 390px layout, zero Cloudflare mentions", async ({
    page,
    request,
  }) => {
    for (const txtPath of ["/llms.txt", "/llms-full.txt", "/agents.txt", "/agent.txt"]) {
      const res = await request.get(`${BASE}${txtPath}`);
      expect(res.ok(), `${txtPath} should return 200`).toBeTruthy();
      const text = await res.text();
      expect(text).toContain("# Bouncer");
      expect(text).toContain("/.well-known/bouncer.json");
      expect(text).not.toContain("/oauth/config");
      expect(text.toLowerCase()).not.toContain("cloudflare");
    }

    const fullText = await (await request.get(`${BASE}/llms-full.txt`)).text();
    expect(fullText).toContain("BouncerClient");
    for (const removed of ["LoginCLI", "bouncer_client", "packages/client-go", "packages/client-rust"]) {
      expect(fullText).not.toContain(removed);
    }
    expect(fullText).toContain("ML-KEM-768+A256GCM");
    expect(fullText).toContain("client_assertion");
    for (const retired of ["policy_hash", "config_id", "admin_hash", "Bouncer-PQ", "bouncer_policy"]) {
      expect(fullText).not.toContain(retired);
    }

    const docRoutes = [
      "/docs",
      "/docs/typescript",
      "/docs/cli",
      "/docs/oidc",
    ];

    for (const path of docRoutes) {
      await page.goto(path);
      const bodyText = (await page.locator("body").textContent()) ?? "";
      expect(bodyText.toLowerCase()).not.toContain("cloudflare");
    }

    // BouncerClient and the web layer take no `issuer` option (the standalone helpers may).
    await page.goto("/docs/typescript");
    for (const [title, firstOption] of [
      ["new BouncerClient(options)", "clientId"],
      ["web options (handleRequest, getSession)", "basePath"],
    ]) {
      const optionsText = (await page.getByRole("region", { name: title, exact: true }).textContent()) ?? "";
      expect(optionsText).toContain(firstOption);
      expect(optionsText).not.toMatch(/\bissuer\b/);
    }

    // Dark mode toggle persists across reload
    await page.getByTestId("theme-toggle").click();
    const isDarkAfterToggle = await page.evaluate(() =>
      document.documentElement.classList.contains("dark"),
    );
    await page.reload();
    const isDarkAfterReload = await page.evaluate(() =>
      document.documentElement.classList.contains("dark"),
    );
    expect(isDarkAfterReload).toBe(isDarkAfterToggle);

    // Mobile 375px viewport: verify viewport prevents pinch-zoom AND zero elements clip outside viewport
    const viewportMeta = await page.locator('meta[name="viewport"]').getAttribute("content");
    expect(viewportMeta).toContain("user-scalable=no");
    expect(viewportMeta).toContain("maximum-scale=1");

    await page.setViewportSize({ width: 375, height: 812 });
    for (const path of [
      "/",
      "/login",
      "/scan",
      "/docs",
      "/docs/orgs",
      "/docs/typescript",
      "/docs/cli",
      "/docs/oidc",
      "/device",
      "/invite",
    ]) {
      await page.goto(path, { waitUntil: "networkidle" });
      const offenders = await page.evaluate(() => {
        const vw = window.innerWidth;
        const bad: string[] = [];
        for (const el of document.querySelectorAll("*")) {
          if (el.closest("pre")) continue; // pre itself is checked; inner code scrolls horizontally
          const r = el.getBoundingClientRect();
          if (r.width > 0 && r.height > 0 && (r.right > vw + 1 || r.left < -1)) {
            bad.push(`${el.tagName}[${Math.round(r.left)}..${Math.round(r.right)}]`);
          }
        }
        return bad.slice(0, 5);
      });
      expect(offenders, `Elements overflow 375px viewport on ${path}`).toEqual([]);
    }
  });

  test("9. Scan-to-sign-in: phone camera opens the morphing QR code, phone approves, laptop signs in", async ({
    browser,
    request,
  }) => {
    test.setTimeout(75_000);
    const laptopCtx = await browser.newContext();
    const phoneCtx = await browser.newContext();
    try {
      // 1) Sign in on the "phone" first (as superadmin so laptop lands in console)
      const phone = await phoneCtx.newPage();
      await signInWithMagicLink(phone, request, SUPERADMIN, true);

      // 2) On the new laptop, open /login and switch to "Scan with phone"
      const laptop = await laptopCtx.newPage();
      await laptop.goto(`${BASE}/login`);
      await laptop.locator('form[data-hydrated="true"]').waitFor({ state: "visible" });
      await laptop.getByTestId("tab-scan-login").click();
      // Remember Me is on by default
      await expect(laptop.getByTestId("remember-me-checkbox")).toHaveAttribute("data-state", "checked");

      // 3) Read the code off the screen pixels with an independent QR reader, like a phone camera
      const firstUrl = await readScanQr(laptop);
      expect(firstUrl).toMatch(new RegExp(`^${BASE}/scan#t=[A-Za-z0-9_-]{22}$`));

      // 4) The code morphs into a new one by itself
      let morphedUrl = firstUrl;
      await expect
        .poll(
          async () => {
            morphedUrl = await readScanQr(laptop);
            return morphedUrl;
          },
          { timeout: 25_000, intervals: [500] },
        )
        .not.toBe(firstUrl);

      // 5) The phone opens the code it saw just before the morph (still within its lifetime)
      await phone.goto(firstUrl);
      await expect(phone.getByTestId("scan-confirm-card").getByText(SUPERADMIN)).toBeVisible();
      expect(new URL(phone.url()).hash).toBe("");
      await expect(laptop.getByTestId("scan-login-scanned")).toBeVisible();

      // 6) Once claimed, the newer code is dead
      const otherPhone = await phoneCtx.newPage();
      await otherPhone.goto(morphedUrl);
      await expect(otherPhone.getByTestId("scan-invalid-alert")).toHaveText(
        "This sign-in code is not valid. Scan the code on the other screen again.",
      );
      await otherPhone.close();

      await phone.getByTestId("scan-approve-button").click();
      await expect(phone.getByTestId("scan-result-approved")).toBeVisible();

      // 7) Laptop automatically polls, gets persistent Remember Me cookie, and signs into console!
      await laptop.waitForURL((u) => u.pathname === "/", { timeout: 15_000 });
      await expect(laptop.getByRole("tab", { name: /apps/i })).toBeVisible();

      const laptopCookies = await laptopCtx.cookies(BASE);
      const sessionCookie = laptopCookies.find(isBouncerSessionCookie);
      expect(sessionCookie?.httpOnly).toBe(true);
      expect(sessionCookie?.expires).toBeGreaterThan(Date.now() / 1000 + 25 * 24 * 3600);
    } finally {
      await laptopCtx.close();
      await phoneCtx.close();
    }
  });

  test("9b. Scan-to-sign-in with a copied link from a signed-out phone keeps the code while signing in", async ({
    browser,
    request,
  }) => {
    const laptopCtx = await browser.newContext();
    const phoneCtx = await browser.newContext();
    try {
      const laptop = await laptopCtx.newPage();
      await laptop.goto(`${BASE}/login`);
      await laptop.locator('form[data-hydrated="true"]').waitFor({ state: "visible" });
      await laptop.getByTestId("tab-scan-login").click();
      // The copied link is the URL the QR code holds.
      await laptopCtx.grantPermissions(["clipboard-read", "clipboard-write"], { origin: BASE });
      await laptop.getByTestId("copy-scan-link-button").click();
      await expect(laptop.getByTestId("copy-scan-link-button")).toHaveText("Copied");
      const scanUrl = await laptop.evaluate(() => navigator.clipboard.readText());
      expect(scanUrl).toMatch(new RegExp(`^${BASE}/scan#t=[A-Za-z0-9_-]{22}$`));

      const phone = await phoneCtx.newPage();
      await phone.goto(scanUrl);
      await expect(phone.getByTestId("scan-sign-in-card")).toBeVisible();
      await expect(laptop.getByTestId("scan-login-scanned")).toBeVisible();

      await clearOutbox(request);
      await phone.locator('form[data-hydrated="true"]').waitFor({ state: "visible" });
      await phone.getByTestId("email-input").fill(SUPERADMIN);
      await phone.getByTestId("send-magic-link-button").click();
      const mail = await waitForEmail(request, SUPERADMIN, (m) => m.meta?.type === "magic_link");
      await phone.getByTestId("magic-code-input").fill(mail.meta!.code!);

      await expect(phone.getByTestId("scan-confirm-card").getByText(SUPERADMIN)).toBeVisible();
      await phone.getByTestId("scan-deny-button").click();
      await expect(phone.getByTestId("scan-result-denied")).toBeVisible();
      await expect(laptop.getByTestId("transfer-denied-alert")).toHaveText(
        "Sign-in was declined on the other device.",
      );
    } finally {
      await laptopCtx.close();
      await phoneCtx.close();
    }
  });

  test("10. Rate limiting by normalized redirect_uri returns 429 with Retry-After", async ({
    request,
  }) => {
    const ts = Date.now();
    const redirectBase = `https://rl-${ts}.example.com/auth/callback`;
    const ipOctet = Math.floor(Math.random() * 200) + 10;

    // Per-redirect_uri limit: vary IP, client and query params so ONLY the redirect_uri bucket
    // (normalized: no query string) can refuse. The other bindings are pinned by unit tests.
    await expectRateLimited(RATE_LIMIT_BUDGETS.redirectUriAuthorize, 302, (i) =>
      request.get(
        `${BASE}/oauth/authorize?client_id=https://rl-${ts}-${i}.example.com&redirect_uri=${encodeURIComponent(`${redirectBase}?attempt=${i}`)}`,
        { maxRedirects: 0, headers: rateLimited(`198.51.${ipOctet}.${i + 1}`) },
      ),
    );
  });

  test("11. Organizations, RBAC, custom org-* roles, invitations, JIT domain auto-join, org picker, and refresh org switching (management API acting for users)", async ({
    browser,
    request,
    local,
  }) => {
    const ts = Date.now();
    const aliceEmail = `alice-${ts}@founder.test`;
    const bobEmail = `bob-${ts}@partner.test`;
    const carolEmail = `carol-${ts}@acme-${ts}.test`;
    const acmeDomain = `acme-${ts}.test`;

    const app = await local.app({
      name: "Org Suite",
      admins: [aliceEmail],
      orgs: true,
      // Org features other than auto domain orgs (covered in their own test).
      autoDomainOrgs: false,
      defaultRole: "member",
      multipleRoles: true,
      offlineAccess: true,
      roles: {
        admin: ["org:manage", "org:members:manage", "org:roles:manage", "posts:write", "posts:read"],
        editor: ["posts:write", "posts:read"],
        member: ["posts:read"],
      },
    });
    const client = app.client;

    const aliceCtx = await browser.newContext();
    const bobCtx = await browser.newContext();
    const carolCtx = await browser.newContext();
    const danCtx = await browser.newContext();
    const eveCtx = await browser.newContext();
    try {
      // 1) Alice signs in with 0 orgs (onboarding state: no org_id yet)
      const alicePage = await aliceCtx.newPage();
      await signInWithMagicLink(alicePage, request, aliceEmail);
      const aliceAuth = await signInToApp(alicePage, app);
      expect(aliceAuth.user.orgId).toBeUndefined();
      const asAlice = { actSub: aliceAuth.user.sub };

      // 2) The app, acting for Alice, creates Org 1 (Acme with JIT auto_join_domains) and Org 2 (Beta)
      const org1 = await client.createOrg(
        {
          name: "Acme Corp",
          domains: [acmeDomain],
          auto_join_domains: true,
          metadata: { tier: "enterprise" },
        },
        asAlice,
      );
      expect(org1.id).toMatch(/^org_/);
      expect(org1.domains).toEqual([acmeDomain]);
      expect(org1.auto_join_domains).toBe(true);
      // The acting user becomes the org's admin
      expect(org1.membership?.roles).toEqual([{ slug: "admin" }]);

      const org2 = await client.createOrg({ name: "Beta Labs" }, asAlice);
      expect(org2.id).toMatch(/^org_/);

      // Alice's orgs, and the app-wide list (no acting user) holds the same two orgs
      const aliceOrgs = await client.listOrgs(asAlice);
      expect(aliceOrgs.map((o) => o.organization.id).sort()).toEqual([org1.id, org2.id].sort());
      const appOrgs = await client.listOrgs();
      expect(appOrgs.map((o) => o.organization.id).sort()).toEqual([org1.id, org2.id].sort());
      expect(appOrgs.map((o) => o.membership)).toEqual([null, null]);

      // 3) Alice creates an org-scoped custom role ("org-billing-auditor") on Org 1
      const billingRole = await client.upsertOrgRole(
        org1.id,
        { slug: "billing-auditor", name: "Billing Auditor", permissions: ["billing:read"] },
        asAlice,
      );
      expect(billingRole.slug).toBe("org-billing-auditor");
      expect(billingRole.type).toBe("organization");

      const rolesList = await client.listOrgRoles(org1.id, asAlice);
      expect(rolesList.multiple_roles).toBe(true);
      expect(rolesList.roles.filter((r) => r.slug === "editor").map((r) => r.type)).toEqual([
        "environment",
      ]);
      expect(
        rolesList.roles.filter((r) => r.slug === "org-billing-auditor").map((r) => r.type),
      ).toEqual(["organization"]);

      // 4) Alice invites Bob to Org 1 with multiple roles: ["editor", "org-billing-auditor"]
      await clearOutbox(request);
      const invitation = await client.createOrgInvitation(
        org1.id,
        { email: bobEmail, role_slugs: ["editor", "org-billing-auditor"] },
        asAlice,
      );
      expect(invitation.state).toBe("pending");
      expect(invitation.invited_hint).toBe(`bo***@partner.test`);
      expect(invitation.accept_invitation_url).toContain("/invite?token=");

      const inviteMail = await waitForEmail(
        request,
        bobEmail,
        (m) => m.meta?.type === "org_invitation",
      );
      expect(inviteMail.text).toContain("Acme Corp");

      // 5) Bob signs in and accepts the invitation via /invite?token=...
      const bobPage = await bobCtx.newPage();
      await signInWithMagicLink(bobPage, request, bobEmail);
      await bobPage.goto(invitation.accept_invitation_url!);
      await expect(bobPage.getByTestId("invite-card")).toBeVisible();
      // The invitation names the app by its policy name, not its hostname
      await expect(bobPage.getByTestId("invite-card")).toContainText("Org Suite");
      await bobPage.getByTestId("accept-invitation-button").click();
      await expect(bobPage.getByTestId("invite-accepted-card")).toBeVisible();

      // 6) Bob signs into the app (has 1 org -> auto-selected without picker!)
      const bobAuth1 = await signInToApp(bobPage, app);
      expect(bobAuth1.user.orgId).toBe(org1.id);
      expect(bobAuth1.user.orgName).toBe("Acme Corp");
      expect(bobAuth1.user.roles).toEqual(["editor", "org-billing-auditor"]);
      expect(bobAuth1.user.permissions).toEqual(["billing:read", "posts:read", "posts:write"]);
      expect(bobAuth1.user.isAdmin).toBe(false);

      // /oauth/userinfo matches verified claims and never leaks email
      const bobInfo = await client.getUserInfo(bobAuth1.accessToken);
      expect(bobInfo.org_id).toBe(org1.id);
      expect(bobInfo.org_name).toBe("Acme Corp");
      expect(bobInfo.permissions).toEqual(["billing:read", "posts:read", "posts:write"]);
      expect(JSON.stringify(bobInfo)).not.toContain(bobEmail);

      // listOrgMembers returns pairwise user_sub and ZERO raw emails
      const members = await client.listOrgMembers(org1.id, asAlice);
      expect(members.map((m) => m.user_sub).sort()).toEqual(
        [aliceAuth.user.sub, bobAuth1.user.sub].sort(),
      );
      const bobMember = members.find((m) => m.user_sub === bobAuth1.user.sub)!;
      expect(JSON.stringify(members)).not.toContain(bobEmail);
      expect(JSON.stringify(members)).not.toContain(aliceEmail);

      // Acting for Bob, the app has only Bob's org permissions: he cannot manage members
      await expect(
        client.addOrgMember(org1.id, { email: carolEmail }, { actSub: bobAuth1.user.sub }),
      ).rejects.toMatchObject({
        status: 403,
        code: "forbidden",
        message: 'Missing required permission "org:members:manage" in this organization',
      });
      await expect(client.getOrg(org2.id, { actSub: bobAuth1.user.sub })).rejects.toMatchObject({
        status: 403,
        code: "forbidden",
        message: "You are not an active member of this organization",
      });

      // 7) Alice adds Bob to Org 2 as "member" -> Bob now has 2 orgs -> Org Picker appears!
      await client.addOrgMember(org2.id, { email: bobEmail, role_slug: "member" }, asAlice);
      const bobAuth2 = await signInToApp(bobPage, app, { pickOrgId: org2.id });
      expect(bobAuth2.user.orgId).toBe(org2.id);
      expect(bobAuth2.user.orgName).toBe("Beta Labs");
      expect(bobAuth2.user.roles).toEqual(["member"]);
      expect(bobAuth2.user.permissions).toEqual(["posts:read"]);

      // 8) Refresh-token org switching: switch Bob from Org 2 -> Org 1 without re-auth
      const bobSwitched = await client.refresh({
        refreshToken: bobAuth2.refreshToken!,
        organizationId: org1.id,
      });
      expect(bobSwitched.user.orgId).toBe(org1.id);
      expect(bobSwitched.user.orgName).toBe("Acme Corp");
      expect(bobSwitched.user.permissions).toEqual(["billing:read", "posts:read", "posts:write"]);

      // Context memory: refreshing again WITHOUT organizationId remembers Org 1!
      const bobRemembered = await client.refresh({ refreshToken: bobSwitched.refreshToken! });
      expect(bobRemembered.user.orgId).toBe(org1.id);
      expect(bobRemembered.user.roles).toEqual(["editor", "org-billing-auditor"]);

      // A switch to an org Bob is not in is refused without consuming his refresh token
      await expect(
        client.refresh({ refreshToken: bobRemembered.refreshToken!, organizationId: "org_notamember00000" }),
      ).rejects.toMatchObject({
        code: "access_denied",
        message: "User does not have an active membership in the requested organization",
      });

      // 9) Deleting custom role "org-billing-auditor" strips it cleanly from Bob on next refresh
      await client.deleteOrgRole(org1.id, "org-billing-auditor", asAlice);
      const bobAfterRoleDelete = await client.refresh({
        refreshToken: bobRemembered.refreshToken!,
      });
      expect(bobAfterRoleDelete.user.roles).toEqual(["editor"]);
      expect(bobAfterRoleDelete.user.permissions).toEqual(["posts:read", "posts:write"]);

      // 10) Deactivating Bob's membership ("inactive") immediately blocks refresh with access_denied
      await client.updateOrgMember(org1.id, bobMember.id, { status: "inactive" }, asAlice);
      await expect(
        client.refresh({ refreshToken: bobAfterRoleDelete.refreshToken! }),
      ).rejects.toMatchObject({ code: "access_denied" });

      // 11) JIT Domain Auto-Join: Carol (@acme-<ts>.test) signs into app -> automatically joins Org 1!
      const carolPage = await carolCtx.newPage();
      await signInWithMagicLink(carolPage, request, carolEmail);
      const carolAuth = await signInToApp(carolPage, app);
      expect(carolAuth.user.orgId).toBe(org1.id);
      expect(carolAuth.user.orgName).toBe("Acme Corp");
      expect(carolAuth.user.roles).toEqual(["member"]);
      expect(carolAuth.user.permissions).toEqual(["posts:read"]);

      // 12) app_role separates app admins from org admins. Carol creates her own org and is its
      // admin, yet her org-scoped token says she is no admin of the app...
      const carolOrg = await client.createOrg({ name: "Carol Co" }, { actSub: carolAuth.user.sub });
      const carolInOwnOrg = await client.refresh({
        refreshToken: carolAuth.refreshToken!,
        organizationId: carolOrg.id,
      });
      expect(carolInOwnOrg.user.orgId).toBe(carolOrg.id);
      expect(carolInOwnOrg.user.role).toBe("admin");
      expect(carolInOwnOrg.user.appRole).toBe("member");
      expect(carolInOwnOrg.user.isAdmin).toBe(false);
      const carolInfo = await client.getUserInfo(carolInOwnOrg.accessToken);
      expect([carolInfo.org_id, carolInfo.role, carolInfo.app_role]).toEqual([
        carolOrg.id,
        "admin",
        "member",
      ]);

      // ...while Alice, the policy's admin, stays an app admin inside any org.
      const aliceInOrg = await client.refresh({
        refreshToken: aliceAuth.refreshToken!,
        organizationId: org2.id,
      });
      expect(aliceInOrg.user.orgId).toBe(org2.id);
      expect(aliceInOrg.user.role).toBe("admin");
      expect(aliceInOrg.user.appRole).toBe("admin");
      expect(aliceInOrg.user.isAdmin).toBe(true);
      const aliceInfo = await client.getUserInfo(aliceInOrg.accessToken);
      expect([aliceInfo.org_id, aliceInfo.app_role]).toEqual([org2.id, "admin"]);

      // 13) An org admin can invite someone as an admin of their org, never of the whole app
      const danEmail = `dan-${ts}@partner.test`;
      await clearOutbox(request);
      const adminInvite = await client.createOrgInvitation(
        carolOrg.id,
        { email: danEmail, role_slug: "admin" },
        { actSub: carolAuth.user.sub },
      );
      const danPage = await danCtx.newPage();
      await signInWithMagicLink(danPage, request, danEmail);
      await danPage.goto(adminInvite.accept_invitation_url!);
      await danPage.getByTestId("accept-invitation-button").click();
      await expect(danPage.getByTestId("invite-accepted-card")).toBeVisible();
      const danAuth = await signInToApp(danPage, app);
      expect(danAuth.user.orgId).toBe(carolOrg.id);
      expect(danAuth.user.role).toBe("admin");
      expect(danAuth.user.appRole).toBe("member");
      expect(danAuth.user.isAdmin).toBe(false);

      // 14) Any app admin (Alice, not superadmin) can invite users to any org from the Bouncer Console UI
      const eveEmail = `eve-${ts}@partner.test`;
      const frankEmail = `frank-${ts}@partner.test`;
      await openConsoleApp(alicePage, app.origin);
      await alicePage.getByTestId("app-tab-orgs").click();
      await expect(alicePage.getByTestId(`app-org-${org1.id}`)).toBeVisible();
      await expect(alicePage.getByTestId(`app-org-${org2.id}`)).toBeVisible();
      await expect(alicePage.getByTestId(`app-org-${carolOrg.id}`)).toBeVisible();

      // Invite Eve to Carol Co (an org Alice is not even a member of) with role "editor"
      await clearOutbox(request);
      await alicePage.getByTestId("org-invite-org-select").selectOption(carolOrg.id);
      await alicePage.getByTestId("org-invite-email-input").fill(eveEmail);
      await alicePage.getByTestId("org-invite-role-checkbox-member").click();
      await alicePage.getByTestId("org-invite-role-checkbox-editor").click();
      await alicePage.getByTestId("org-invite-submit").click();

      await expect(alicePage.getByTestId("org-invite-created-banner")).toBeVisible();
      const eveAcceptUrl = (
        await alicePage.getByTestId("org-invite-accept-url").textContent()
      )!.trim();
      expect(eveAcceptUrl).toContain("/invite?token=");

      const eveInviteMail = await waitForEmail(
        request,
        eveEmail,
        (m) => m.meta?.type === "org_invitation",
      );
      expect(eveInviteMail.text).toContain("Carol Co");
      expect(eveInviteMail.text).toContain("Org Suite");

      // Create an invite without emailing and revoke it from the UI
      await alicePage.getByTestId("org-invite-org-select").selectOption(org2.id);
      await alicePage.getByTestId("org-invite-email-input").fill(frankEmail);
      await alicePage.getByTestId("org-invite-send-email").click();
      await alicePage.getByTestId("org-invite-submit").click();

      const org2Row = alicePage.getByTestId(`app-org-${org2.id}`);
      const frankRow = org2Row.locator('[data-testid^="org-invitation-row-"]', {
        hasText: frankEmail,
      });
      await expect(frankRow).toBeVisible();
      await frankRow.getByRole("button", { name: "Revoke" }).click();
      await expect(frankRow).toContainText("revoked");

      // Eve accepts the UI-created invitation and signs in with the invited role & permissions
      const evePage = await eveCtx.newPage();
      await signInWithMagicLink(evePage, request, eveEmail);
      await evePage.goto(eveAcceptUrl);
      await expect(evePage.getByTestId("invite-card")).toContainText("Carol Co");
      await evePage.getByTestId("accept-invitation-button").click();
      await expect(evePage.getByTestId("invite-accepted-card")).toBeVisible();

      const eveAuth = await signInToApp(evePage, app);
      expect(eveAuth.user.orgId).toBe(carolOrg.id);
      expect(eveAuth.user.orgName).toBe("Carol Co");
      expect(eveAuth.user.roles).toEqual(["editor"]);
      expect(eveAuth.user.permissions).toEqual(["posts:read", "posts:write"]);

      // Reloading the console shows Eve's invitation as accepted and member count updated to 3
      await alicePage.reload();
      await alicePage.getByTestId("app-tab-orgs").click();
      const carolOrgRow = alicePage.getByTestId(`app-org-${carolOrg.id}`);
      await expect(alicePage.getByTestId(`app-org-members-${carolOrg.id}`)).toContainText(
        "3 members",
      );
      await expect(
        carolOrgRow.locator('[data-testid^="org-invitation-row-"]', { hasText: eveEmail }),
      ).toContainText("accepted");
    } finally {
      await aliceCtx.close();
      await bobCtx.close();
      await carolCtx.close();
      await danCtx.close();
      await eveCtx.close();
    }
  });

  test("12. Waitlist modes: a bypassed domain skips both, 'app' passes queued users through with waitlisted: true, 'bouncer' holds them on its page, and an admin's denial wins", async ({
    browser,
    request,
    local,
  }) => {
    const ts = Date.now();
    const adminEmail = `owner-${ts}@founder.test`;
    const fastDomain = `vip-${ts}.test`;
    const vipEmail = `vip-user@${fastDomain}`;
    const queuedEmail = `queued-${ts}@public.test`;

    const appModeApp = await local.app({
      waitlist: true,
      admins: [adminEmail],
      waitlistMode: "app",
      offlineAccess: true,
    });
    const hostedModeApp = await local.app({
      waitlist: true,
      admins: [adminEmail],
      waitlistMode: "bouncer",
    });
    const removeBypass = await bypassWaitlist(browser, request, [fastDomain]);

    const adminCtx = await browser.newContext();
    const vipCtx = await browser.newContext();
    const queuedCtx = await browser.newContext();
    try {
      // 1) VIP domain user skips the waitlist queue automatically in BOTH modes
      const vipPage = await vipCtx.newPage();
      await signInWithMagicLink(vipPage, request, vipEmail);

      const vipAuth = await signInToApp(vipPage, appModeApp);
      expect(vipAuth.user.role).toBe("member");
      expect(vipAuth.user.isAdmin).toBe(false);
      expect(vipAuth.user.waitlisted).toBe(false);

      const vipHostedAuth = await signInToApp(vipPage, hostedModeApp);
      expect(vipHostedAuth.user.role).toBe("member");
      expect(vipHostedAuth.user.waitlisted).toBe(false);

      // 2) Public user under waitlistMode: "bouncer" is held on Bouncer's waitlist page
      const queuedPage = await queuedCtx.newPage();
      await signInWithMagicLink(queuedPage, request, queuedEmail);

      const hostedReq = await hostedModeApp.client.createAuthorizationUrl();
      await queuedPage.goto(hostedReq.url);
      await expect(queuedPage.getByTestId("authorize-card")).toBeVisible();
      await queuedPage.getByTestId("authorize-continue-button").click();
      await expect(queuedPage.getByTestId("authorize-waitlisted")).toBeVisible();
      expect(hostedModeApp.callbacks()).toHaveLength(1); // only the VIP's

      // 3) Same public user under waitlistMode: "app" IS returned authenticated with waitlisted: true!
      const queuedAuth = await signInToApp(queuedPage, appModeApp);
      expect(queuedAuth.user.sub).toMatch(/^usr_/);
      expect(queuedAuth.user.waitlisted).toBe(true);
      expect(queuedAuth.claims.waitlisted).toBe(true);
      expect(queuedAuth.refreshToken).toMatch(/^brt_[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{43}$/);

      // /oauth/userinfo reflects waitlisted: true, and the management API refuses to act for them
      const queuedInfo = await appModeApp.client.getUserInfo(queuedAuth.accessToken);
      expect(queuedInfo.waitlisted).toBe(true);
      await expect(
        appModeApp.client.listOrgs({ actSub: queuedAuth.user.sub }),
      ).rejects.toMatchObject({
        status: 403,
        code: "forbidden",
        message: "The acting user is waitlisted for this app",
      });

      // Refresh while still queued succeeds and keeps waitlisted: true
      const stillQueued = await appModeApp.client.refresh({
        refreshToken: queuedAuth.refreshToken!,
      });
      expect(stillQueued.user.waitlisted).toBe(true);

      // 4) Admin signs in, approves the queued user in Bouncer console, AND explicitly denies the VIP user
      const adminPage = await adminCtx.newPage();
      await signInWithMagicLink(adminPage, request, adminEmail);
      const adminAuth = await signInToApp(adminPage, appModeApp);
      expect(adminAuth.user.role).toBe("admin");
      await openConsoleApp(adminPage, appModeApp.origin);

      // No per-app allowlist: the console approves people who asked, nobody in advance.
      await expect(adminPage.getByTestId(`member-row-${queuedEmail}`)).toBeVisible();
      await expect(adminPage.getByTestId("invite-email-input")).toHaveCount(0);
      await adminPage.getByTestId(`approve-member-${queuedEmail}`).click();
      await expect(adminPage.getByTestId(`member-status-${queuedEmail}`)).toHaveText("approved");

      // Explicitly deny the VIP domain user -> explicit admin denial must override the bypass!
      await expect(adminPage.getByTestId(`member-row-${vipEmail}`)).toBeVisible();
      await adminPage.getByTestId(`deny-member-${vipEmail}`).click();
      await expect(adminPage.getByTestId(`member-status-${vipEmail}`)).toHaveText("denied");

      // 5) Queued user refreshes -> immediately flips to waitlisted: false!
      const nowApproved = await appModeApp.client.refresh({
        refreshToken: stillQueued.refreshToken!,
      });
      expect(nowApproved.user.waitlisted).toBe(false);
      const approvedInfo = await appModeApp.client.getUserInfo(nowApproved.accessToken);
      expect(approvedInfo.waitlisted).toBe(false);

      // 6) Explicitly denied VIP user is blocked on refresh with access_denied despite the bypass
      await expect(
        appModeApp.client.refresh({ refreshToken: vipAuth.refreshToken! }),
      ).rejects.toMatchObject({ code: "access_denied" });
    } finally {
      await adminCtx.close();
      await vipCtx.close();
      await queuedCtx.close();
      await removeBypass();
    }
  });

  test("13. Origin client authentication: code exchange and refresh need a client assertion from a published key, a sealed policy only opens for its own origin, and the origin must publish bouncer.json", async ({
    page,
    request,
    local,
  }) => {
    const ts = Date.now();
    const userEmail = `assert-${ts}@example.com`;
    await signInWithMagicLink(page, request, userEmail);

    const app = await local.app({ offlineAccess: true });
    const { code, codeVerifier, redirectUri } = await authorizeInBrowser(page, app.client, app);
    const exchange = {
      grant_type: "authorization_code",
      code,
      code_verifier: codeVerifier,
      redirect_uri: redirectUri,
      client_id: app.origin,
    };
    const assertionRequired = {
      status: 401,
      body: {
        error: "invalid_client",
        error_description:
          "Client authentication required: send a private_key_jwt client_assertion signed with a key from your /.well-known/bouncer.json",
      },
    };

    // 1) No client authentication: the code alone (even with PKCE) is not enough
    expect(await postToken(request, exchange)).toEqual(assertionRequired);

    // 2) An assertion signed with another key under the published kid
    const forged = await signClientAssertion({
      clientId: app.origin,
      issuer: BASE,
      originKey: { seed: (await generateOriginKeyPair()).seed, kid: await app.kid() },
    });
    expect(
      await postToken(request, {
        ...exchange,
        client_assertion_type: CLIENT_ASSERTION_TYPE,
        client_assertion: forged,
      }),
    ).toEqual({
      status: 401,
      body: { error: "invalid_client", error_description: "client_assertion signature is invalid" },
    });

    // 3) A client secret is not an origin's credential
    expect(await postToken(request, { ...exchange, client_secret: "bcs_guess" })).toEqual({
      status: 401,
      body: {
        error: "invalid_client",
        error_description: "Apps authenticate with private_key_jwt, not a client secret",
      },
    });

    // 4) Two authentication methods at once
    expect(
      await postToken(request, {
        ...exchange,
        ...(await appAssertion(app)),
        client_secret: "bcs_guess",
      }),
    ).toEqual({
      status: 400,
      body: {
        error: "invalid_request",
        error_description: "Use exactly one client authentication method",
      },
    });

    // 5) Failed attempts did not consume the code: the app's own exchange succeeds
    const auth = await app.client.exchangeCode({ code, codeVerifier });
    expect(auth.claims.aud).toBe(app.origin);
    expect(auth.refreshToken).toMatch(/^brt_[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{43}$/);

    // 6) A confidentially issued refresh token needs the assertion too, and an
    //    unauthenticated attempt does not burn it
    expect(
      await postToken(request, {
        grant_type: "refresh_token",
        refresh_token: auth.refreshToken!,
        client_id: app.origin,
      }),
    ).toEqual(assertionRequired);
    const refreshed = await app.client.refresh({ refreshToken: auth.refreshToken! });
    expect(refreshed.user.sub).toBe(auth.user.sub);

    // 7) A sealed policy copied into another origin's bouncer.json does not open there
    const victim = await local.app({ waitlist: true, admins: [`owner-${ts}@example.com`] });
    const copycat = await local.app();
    copycat.serveDocument({
      ...(await copycat.wellKnownDocument()),
      policy: (await victim.wellKnownDocument()).policy,
    });
    await page.goto((await copycat.client.createAuthorizationUrl()).url);
    await expect(page.getByTestId("authorize-invalid")).toContainText("invalid_client");
    await expect(page.getByTestId("authorize-invalid")).toContainText(
      `${copycat.origin}/.well-known/bouncer.json: policy cannot be decrypted for this origin`,
    );
    await expect(copycat.client.getAppToken()).rejects.toMatchObject({
      code: "invalid_client",
      status: 401,
    });
    // ...while it still opens (and is enforced) for the origin it was sealed for
    await page.goto((await victim.client.createAuthorizationUrl()).url);
    await expect(page.getByTestId("waitlist-badge")).toBeVisible();

    // 8) An origin that serves no bouncer.json is not a client
    const dead = await local.deadOrigin();
    const ghost = new BouncerClient({ issuer: BASE, privateApp: false, origin: dead, redirectUri: `${dead}/callback` });
    await page.goto((await ghost.createAuthorizationUrl()).url);
    await expect(page.getByTestId("authorize-invalid")).toContainText("invalid_client");
    await expect(page.getByTestId("authorize-invalid")).toContainText(
      `${dead}/.well-known/bouncer.json: fetch failed`,
    );

    // 9) Plain http is an origin only on loopback (in development)
    const pkce = await generatePkcePair();
    const httpOrigin = "http://app.example.com";
    await page.goto(
      `${BASE}/oauth/authorize?response_type=code&client_id=${encodeURIComponent(httpOrigin)}&redirect_uri=${encodeURIComponent(`${httpOrigin}/callback`)}&code_challenge=${pkce.codeChallenge}&code_challenge_method=S256`,
    );
    await expect(page.getByTestId("authorize-invalid")).toContainText(
      "Unknown client_id. Pass an origin URL, a Client ID Metadata Document URL, or a registered client_id.",
    );
  });

  test("14. Full hostname & URL display (PSL shared hosts), app names from the policy, and organization_id validation/UX", async ({
    browser,
    request,
    local,
  }) => {
    const ts = Date.now();
    const userEmail = `psl-user-${ts}@example.test`;

    // Fake https hosts cannot publish bouncer.json, so these redirect URIs belong to a dynamically
    // registered client (bound to Bouncer's placeholder app, no bouncer.json needed).
    const subRedirect = "https://very-long-workspace.d7.semistrict.com/api/auth/callback";
    const herokuRedirect = `https://acme-demo-${ts}.herokuapp.com/oauth/callback`;
    const dcrRes = await request.post(`${BASE}/oauth/register`, {
      data: {
        client_name: "Workspace Portal",
        redirect_uris: [subRedirect, herokuRedirect],
        token_endpoint_auth_method: "none",
      },
    });
    expect(dcrRes.status()).toBe(201);
    const dcr = (await dcrRes.json()) as { client_id: string };
    const pkce = await generatePkcePair();
    const dcrAuthorizeUrl = (redirectUri: string, extra: Record<string, string> = {}) => {
      const url = new URL(`${BASE}/oauth/authorize`);
      url.search = new URLSearchParams({
        response_type: "code",
        client_id: dcr.client_id,
        redirect_uri: redirectUri,
        scope: "openid",
        state: "s",
        code_challenge: pkce.codeChallenge,
        code_challenge_method: "S256",
        ...extra,
      }).toString();
      return url.toString();
    };

    const named = await local.app({ name: "Acme Portal" });
    const unnamed = await local.app();

    const ctx = await browser.newContext({ viewport: { width: 390, height: 844 } });
    try {
      const page = await ctx.newPage();
      await signInWithMagicLink(page, request, userEmail);

      // 1) Origin apps: the policy's name, else the full hostname, plus the full redirect URL
      await page.goto((await named.client.createAuthorizationUrl()).url);
      await expect(page.getByTestId("authorize-hostname")).toHaveText("Continue to Acme Portal");
      await expect(page.getByTestId("authorize-full-url")).toHaveText(named.redirectUri);
      await page.goto((await unnamed.client.createAuthorizationUrl()).url);
      await expect(page.getByTestId("authorize-hostname")).toHaveText("Continue to 127.0.0.1");
      await expect(page.getByTestId("authorize-full-url")).toHaveText(unnamed.redirectUri);

      // 2) Long subdomain shows the full untruncated redirect URL on mobile
      await page.goto(dcrAuthorizeUrl(subRedirect));
      await expect(page.getByTestId("authorize-hostname")).toHaveText("Authorize Workspace Portal");
      await expect(page.getByTestId("authorize-full-url")).toHaveText(subRedirect);
      await expect(page.getByTestId("shared-host-badge")).toHaveCount(0);

      // Verify zero horizontal overflow on 390px mobile
      const overflowSub = await page.evaluate(
        () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
      );
      expect(overflowSub).toBeLessThanOrEqual(1);

      // 3) Public Suffix List private shared host (*.herokuapp.com) displays shared-host badge + full URL
      await page.goto(dcrAuthorizeUrl(herokuRedirect));
      await expect(page.getByTestId("shared-host-badge")).toContainText("herokuapp.com");
      await expect(page.getByTestId("authorize-full-url")).toHaveText(herokuRedirect);

      // 4) Syntactically invalid organization_id (e.g. legacy slug) -> immediate invalid_request
      await page.goto(dcrAuthorizeUrl(subRedirect, { organization_id: "semistrict" }));
      await expect(page.getByTestId("authorize-invalid")).toContainText("invalid_request");

      // 5) Valid-format org_... ID the user isn't a member of -> blocked without looping Continue button
      await page.goto(dcrAuthorizeUrl(subRedirect, { organization_id: "org_nonexistent1234" }));
      await expect(page.getByTestId("org-access-blocked")).toBeVisible();
      await expect(page.getByTestId("authorize-continue-button")).toHaveCount(0);
      await expect(page.getByTestId("org-blocked-return-button")).toContainText(
        "very-long-workspace.d7.semistrict.com",
      );
    } finally {
      await ctx.close();
    }
  });

  test("15. requestName (first & last name) and minAge (private DOB check without leaking DOB)", async ({
    browser,
    request,
    local,
  }) => {
    const ts = Date.now();
    const minorEmail = `minor-${ts}@example.test`;
    const adultEmail = `adult-${ts}@example.test`;
    const noDobEmail = `nodob-${ts}@example.test`;

    const nowYear = new Date().getUTCFullYear();
    const minorDob = `${nowYear - 15}-06-15`;
    const adultDob = `${nowYear - 25}-04-10`;

    const agePolicy = { requestName: true, offlineAccess: true };
    const ageApp = await local.app({ ...agePolicy, minAge: 18 });
    // Two plain apps: each later rolls out one stricter policy.
    const plainApp = await local.app({ offlineAccess: true });
    const plainAgeApp = await local.app({ offlineAccess: true });
    const consentApp = await local.app({ offlineAccess: true });

    const minorCtx = await browser.newContext();
    const adultCtx = await browser.newContext();
    const noDobCtx = await browser.newContext();
    try {
      // 1) Underage user (15) enters name & DOB -> blocked, DOB locked on revisit
      const minorPage = await minorCtx.newPage();
      await signInWithMagicLink(minorPage, request, minorEmail);
      const minorReq = await ageApp.client.createAuthorizationUrl();
      await minorPage.goto(minorReq.url);

      await expect(minorPage.getByTestId("request-name-badge")).toBeVisible();
      await expect(minorPage.getByTestId("min-age-badge")).toContainText("18+");
      await expect(minorPage.getByTestId("authorize-continue-button")).toBeDisabled();

      await minorPage.getByTestId("authorize-first-name").fill("Tim");
      await minorPage.getByTestId("authorize-last-name").fill("Minor");
      await minorPage.getByTestId("authorize-dob").fill(minorDob);
      await expect(minorPage.getByTestId("authorize-continue-button")).toBeEnabled();
      await minorPage.getByTestId("authorize-continue-button").click();

      await expect(minorPage.getByTestId("authorize-age_restricted")).toBeVisible();
      await expect(minorPage.getByTestId("authorize-age_restricted")).toContainText("18");

      // Revisiting /authorize immediately blocks without allowing DOB overwrite or Continue
      await minorPage.goto(minorReq.url);
      await expect(minorPage.getByTestId("authorize-age_restricted")).toBeVisible();
      await expect(minorPage.getByTestId("authorize-dob")).toHaveCount(0);
      await expect(minorPage.getByTestId("authorize-continue-button")).toHaveCount(0);
      expect(ageApp.callbacks()).toEqual([]);

      // 2) Adult user (25) enters Ada Lovelace + DOB -> succeeds with name & age_verified (no DOB/email)
      const adultPage = await adultCtx.newPage();
      await signInWithMagicLink(adultPage, request, adultEmail);
      const auth = await signInToApp(adultPage, ageApp, {
        beforeContinue: async (p) => {
          await p.getByTestId("authorize-first-name").fill("Ada");
          await p.getByTestId("authorize-last-name").fill("Lovelace");
          await p.getByTestId("authorize-dob").fill(adultDob);
        },
      });

      expect(auth.user.firstName).toBe("Ada");
      expect(auth.user.lastName).toBe("Lovelace");
      expect(auth.user.name).toBe("Ada Lovelace");
      expect(auth.user.ageVerified).toBe(true);
      expect(auth.user.minAgeVerified).toBe(18);
      expect(JSON.stringify(auth.claims)).not.toContain(adultEmail);
      expect(JSON.stringify(auth.claims)).not.toContain(adultDob);
      expect(auth.claims).not.toHaveProperty("birthdate");

      const info = await ageApp.client.getUserInfo(auth.accessToken);
      expect(info.given_name).toBe("Ada");
      expect(info.family_name).toBe("Lovelace");
      expect(info.name).toBe("Ada Lovelace");
      expect(info.age_verified).toBe(true);
      expect(info.min_age_verified).toBe(18);
      expect(JSON.stringify(info)).not.toContain(adultEmail);
      expect(JSON.stringify(info)).not.toContain(adultDob);

      // 3) Returning to an 18+ app shows pre-verified age pill (no DOB input!) and read-only name summary with Edit link
      await adultPage.goto((await ageApp.client.createAuthorizationUrl()).url);
      await expect(adultPage.getByTestId("authorize-dob")).toHaveCount(0);
      await expect(adultPage.getByTestId("authorize-age-verified-pill")).toBeVisible();
      await expect(adultPage.getByTestId("authorize-name-fields")).toHaveCount(0);
      await expect(adultPage.getByTestId("authorize-name-summary")).toBeVisible();
      await expect(adultPage.getByTestId("authorize-name-value")).toHaveText("Ada Lovelace");
      await adultPage.getByTestId("authorize-name-edit").click();
      await expect(adultPage.getByTestId("authorize-first-name")).toHaveValue("Ada");
      await expect(adultPage.getByTestId("authorize-last-name")).toHaveValue("Lovelace");
      await adultPage.getByTestId("authorize-name-cancel").click();
      await expect(adultPage.getByTestId("authorize-name-fields")).toHaveCount(0);
      await expect(adultPage.getByTestId("authorize-name-summary")).toBeVisible();

      // 4) Plain app (requestName: false, no minAge) does NOT receive name or age claims
      const plainAuth = await signInToApp(adultPage, plainApp, {
        beforeContinue: async (p) => {
          await expect(p.getByTestId("authorize-name-fields")).toHaveCount(0);
          await expect(p.getByTestId("authorize-name-summary")).toHaveCount(0);
          await expect(p.getByTestId("authorize-dob-field")).toHaveCount(0);
        },
      });
      expect(plainAuth.user.firstName).toBeUndefined();
      expect(plainAuth.user.lastName).toBeUndefined();
      expect(plainAuth.user.name).toBeUndefined();
      expect(plainAuth.user.ageVerified).toBeUndefined();
      expect(plainAuth.claims).not.toHaveProperty("given_name");
      expect(plainAuth.claims).not.toHaveProperty("age_verified");

      // 4b) The plain app rolls out requestName: true. Its refresh MUST NOT silently leak the
      //     name the user saved for ageApp: interaction_required.
      await plainApp.rotate({ requestName: true, offlineAccess: true });
      await expect(
        plainApp.client.refresh({ refreshToken: plainAuth.refreshToken! }),
      ).rejects.toMatchObject({ code: "interaction_required" });

      // 4c) A user with NO DOB saved yet, refreshing after an app rolls out minAge: 18, gets
      //     interaction_required (distinct from underage access_denied)
      const noDobPage = await noDobCtx.newPage();
      await signInWithMagicLink(noDobPage, request, noDobEmail);
      const noDobAuth = await signInToApp(noDobPage, plainAgeApp);
      await plainAgeApp.rotate({ minAge: 18, offlineAccess: true });
      await expect(
        plainAgeApp.client.refresh({ refreshToken: noDobAuth.refreshToken! }),
      ).rejects.toMatchObject({ code: "interaction_required" });

      // 4d) A consent page that did not ask for names cannot approve sharing them: the app rolls
      //     out requestName: true while the page is open, and approving it asks for a reload
      //     instead of filling in the name the adult saved for ageApp.
      const consentReq = await consentApp.client.createAuthorizationUrl();
      await adultPage.goto(consentReq.url);
      await expect(adultPage.getByTestId("authorize-card")).toBeVisible();
      await expect(adultPage.getByTestId("authorize-name-fields")).toHaveCount(0);
      await consentApp.rotate({ requestName: true, offlineAccess: true });
      await adultPage.getByTestId("authorize-continue-button").click();
      await expect(adultPage.getByTestId("authorize-error")).toHaveText(
        "This app now asks for your first and last name. Reload the page to review the request and confirm again.",
      );
      expect(consentApp.callbacks()).toEqual([]);
      // Reloaded, the page shows the saved name summary; approving it shares the name it showed
      const consented = await signInToApp(adultPage, consentApp, {
        beforeContinue: async (p) => {
          await expect(p.getByTestId("authorize-name-fields")).toHaveCount(0);
          await expect(p.getByTestId("authorize-name-value")).toHaveText("Ada Lovelace");
        },
      });
      expect(consented.user.name).toBe("Ada Lovelace");

      // 4e) Editing the saved name via the Edit link updates login tokens, /oauth/userinfo, and refresh
      const editedAuth = await signInToApp(adultPage, ageApp, {
        beforeContinue: async (p) => {
          await expect(p.getByTestId("authorize-name-summary")).toBeVisible();
          await p.getByTestId("authorize-name-edit").click();
          await p.getByTestId("authorize-first-name").fill("Augusta");
        },
      });
      expect(editedAuth.user.firstName).toBe("Augusta");
      expect(editedAuth.user.lastName).toBe("Lovelace");
      expect(editedAuth.user.name).toBe("Augusta Lovelace");

      // Existing access token's /oauth/userinfo immediately reflects the updated name
      const updatedInfo = await ageApp.client.getUserInfo(auth.accessToken);
      expect(updatedInfo.given_name).toBe("Augusta");
      expect(updatedInfo.name).toBe("Augusta Lovelace");

      // Refresh also carries the updated name
      const refreshedEdited = await ageApp.client.refresh({ refreshToken: editedAuth.refreshToken! });
      expect(refreshedEdited.user.name).toBe("Augusta Lovelace");

      // 5) Raising minAge to 30 immediately rejects the 25-year-old's refresh token with access_denied
      await ageApp.rotate({ ...agePolicy, minAge: 30 });
      await expect(
        ageApp.client.refresh({ refreshToken: refreshedEdited.refreshToken! }),
      ).rejects.toMatchObject({ code: "access_denied" });
    } finally {
      await minorCtx.close();
      await adultCtx.close();
      await noDobCtx.close();
    }
  });

  test("16. requestUsername: per-app unique usernames (KV cache + Member DO strong consistency)", async ({
    browser,
    request,
    local,
  }) => {
    const ts = Date.now();
    const aliceEmail = `uname-alice-${ts}@example.test`;
    const bobEmail = `uname-bob-${ts}@example.test`;

    const appA = await local.app({ requestUsername: true, offlineAccess: true });
    const appB = await local.app({ requestUsername: true });
    const appC = await local.app({ offlineAccess: true });
    const pickUsername = (username: string) => async (p: Page) => {
      await p.getByTestId("authorize-username").fill(username);
      await expect(p.getByTestId("username-status-available")).toContainText(username.toLowerCase());
    };

    const aliceCtx = await browser.newContext();
    const bobCtx = await browser.newContext();
    try {
      // 1) Alice claims @ada_01 on App A
      const alicePage = await aliceCtx.newPage();
      await signInWithMagicLink(alicePage, request, aliceEmail);
      const aliceAuth = await signInToApp(alicePage, appA, {
        beforeContinue: async (p) => {
          await expect(p.getByTestId("request-username-badge")).toBeVisible();
          await pickUsername("Ada_01")(p);
        },
      });
      expect(aliceAuth.user.username).toBe("ada_01");
      expect(aliceAuth.claims.preferred_username).toBe("ada_01");
      expect(JSON.stringify(aliceAuth.claims)).not.toContain(aliceEmail);

      const aliceInfo = await appA.client.getUserInfo(aliceAuth.accessToken);
      expect(aliceInfo.preferred_username).toBe("ada_01");

      // 2) Bob tries @ADA_01 (case-insensitive) on App A -> blocked by KV + DO uniqueness check!
      const bobPage = await bobCtx.newPage();
      await signInWithMagicLink(bobPage, request, bobEmail);
      const bobAuthA = await signInToApp(bobPage, appA, {
        beforeContinue: async (p) => {
          await p.getByTestId("authorize-username").fill("ADA_01");
          await expect(p.getByTestId("username-status-taken")).toBeVisible();
          await expect(p.getByTestId("authorize-continue-button")).toBeDisabled();
          // Bob picks a unique username @bob_02 on App A -> succeeds!
          await pickUsername("bob_02")(p);
        },
      });
      expect(bobAuthA.user.username).toBe("bob_02");

      // 3) Bob CAN claim @ada_01 on App B (per-app scoping!)
      const bobAuthB = await signInToApp(bobPage, appB, { beforeContinue: pickUsername("ada_01") });
      expect(bobAuthB.user.username).toBe("ada_01");

      // 4) Returning to App A shows locked username @ada_01 (no editable input; immutable once set)
      const aliceAuth2 = await signInToApp(alicePage, appA, {
        beforeContinue: async (p) => {
          await expect(p.getByTestId("authorize-username")).toHaveCount(0);
          await expect(p.getByTestId("authorize-username-locked")).toBeVisible();
          await expect(p.getByTestId("authorize-username-value")).toHaveText("@ada_01");
        },
      });
      expect(aliceAuth2.user.username).toBe("ada_01");

      // Refresh carries the locked username seamlessly
      const aliceRefreshed = await appA.client.refresh({ refreshToken: aliceAuth2.refreshToken! });
      expect(aliceRefreshed.user.username).toBe("ada_01");

      // Bob returning to App A also sees his locked @bob_02 (cannot change username)
      await bobPage.goto((await appA.client.createAuthorizationUrl()).url);
      await expect(bobPage.getByTestId("authorize-username")).toHaveCount(0);
      await expect(bobPage.getByTestId("authorize-username-locked")).toBeVisible();
      await expect(bobPage.getByTestId("authorize-username-value")).toHaveText("@bob_02");

      // 5) A plain app (requestUsername: false) does NOT receive a username...
      const plainAuth = await signInToApp(alicePage, appC, {
        beforeContinue: async (p) => {
          await expect(p.getByTestId("authorize-username-field")).toHaveCount(0);
          await expect(p.getByTestId("authorize-username-locked")).toHaveCount(0);
        },
      });
      expect(plainAuth.user.username).toBeUndefined();
      expect(plainAuth.claims).not.toHaveProperty("preferred_username");

      // ...and when it rolls out requestUsername: true, refresh requires interaction
      await appC.rotate({ requestUsername: true, offlineAccess: true });
      await expect(
        appC.client.refresh({ refreshToken: plainAuth.refreshToken! }),
      ).rejects.toMatchObject({ code: "interaction_required" });
    } finally {
      await aliceCtx.close();
      await bobCtx.close();
    }
  });

  test("16b. Org member listings show each member's username and shared name exactly as their ID tokens carry them", async ({
    browser,
    request,
    local,
  }) => {
    const ts = Date.now();
    const aliceEmail = `om-alice-${ts}@example.test`;
    const bobEmail = `om-bob-${ts}@example.test`;
    const danEmail = `om-dan-${ts}@example.test`;
    const policy = {
      admins: [aliceEmail],
      orgs: true,
      requestUsername: true,
      requestName: true,
      offlineAccess: true,
    };
    const app = await local.app(policy);
    const client = app.client;
    const consent = (first: string, last: string, username: string) => async (p: Page) => {
      await p.getByTestId("authorize-first-name").fill(first);
      await p.getByTestId("authorize-last-name").fill(last);
      await p.getByTestId("authorize-username").fill(username);
      await expect(p.getByTestId("username-status-available")).toContainText(username);
    };

    const aliceCtx = await browser.newContext();
    const bobCtx = await browser.newContext();
    try {
      const alicePage = await aliceCtx.newPage();
      await signInWithMagicLink(alicePage, request, aliceEmail);
      const aliceAuth = await signInToApp(alicePage, app, {
        beforeContinue: consent("Ada", "Lovelace", "ada_om"),
      });
      const bobPage = await bobCtx.newPage();
      await signInWithMagicLink(bobPage, request, bobEmail);
      const bobAuth = await signInToApp(bobPage, app, {
        beforeContinue: consent("Bob", "Babbage", "bob_om"),
      });
      expect(bobAuth.claims.preferred_username).toBe("bob_om");
      expect(bobAuth.claims.name).toBe("Bob Babbage");

      const asAlice = { actSub: aliceAuth.user.sub };
      const org = await client.createOrg({ name: "Members Co" }, asAlice);
      // Adding a member returns their profile too; Dan is invited but has not signed up.
      const bobAdded = await client.addOrgMember(org.id, { email: bobEmail }, asAlice);
      expect(bobAdded).toMatchObject({
        user_sub: bobAuth.user.sub,
        username: "bob_om",
        name: "Bob Babbage",
      });
      await client.addOrgMember(org.id, { email: danEmail }, asAlice);

      const profiles = (members: BouncerOrgMember[]) =>
        members
          .map((m) => ({ user_sub: m.user_sub, username: m.username, name: m.name }))
          .sort((a, b) => String(a.user_sub).localeCompare(String(b.user_sub)));
      const asTokens = [
        { user_sub: null, username: null, name: null },
        ...[aliceAuth, bobAuth].map((auth) => ({
          user_sub: auth.user.sub,
          username: auth.claims.preferred_username,
          name: auth.claims.name,
        })),
      ].sort((a, b) => String(a.user_sub).localeCompare(String(b.user_sub)));

      // The admin, a plain member and the app itself all see what the ID tokens carry, never emails
      for (const options of [asAlice, { actSub: bobAuth.user.sub }, undefined]) {
        const members = await client.listOrgMembers(org.id, options);
        expect(profiles(members)).toEqual(asTokens);
        for (const email of [aliceEmail, bobEmail, danEmail]) {
          expect(JSON.stringify(members)).not.toContain(email);
        }
      }

      // A policy that stops requesting names stops disclosing them; usernames stay
      await app.rotate({ ...policy, requestName: false });
      expect(
        profiles(await app.client.listOrgMembers(org.id, asAlice)).map((m) => [m.username, m.name]),
      ).toEqual(asTokens.map((m) => [m.username, null]));
    } finally {
      await aliceCtx.close();
      await bobCtx.close();
    }
  });

  test("RP-Initiated Logout (/oauth/logout): clears remembered session, revokes tokens, prevents open redirects, and supports GET + POST with Origin: null", async ({
    page,
    request,
    context,
    local,
  }) => {
    const userEmail = `logout-${Date.now()}@example.com`;

    // A real local RP on 127.0.0.1 (distinct origin from the localhost dev server!) so Chromium follows real
    // 302/303 redirects and sends a real Origin: null on Referrer-Policy: no-referrer POSTs.
    const rp = await local.app({ offlineAccess: true }, (url) => {
      if (url.pathname !== "/app-no-referrer") return null;
      return {
        headers: { "Content-Type": "text/html; charset=utf-8", "Referrer-Policy": "no-referrer" },
        body: `<!doctype html><html><body>
          <form id="lo" method="POST" action="${BASE}/oauth/logout">
            <input name="client_id" value="${url.origin}" />
            <input name="post_logout_redirect_uri" value="${url.origin}/post-form-done" />
            <input name="state" value="no_ref_ok" />
            <button type="submit">Sign out</button>
          </form>
        </body></html>`,
      };
    });
    const rpOrigin = rp.origin;

    async function signInAndAuthorize() {
      await signInWithMagicLink(page, request, userEmail, true);
      return signInToApp(page, rp);
    }
    const sessionCookie = async () =>
      (await context.cookies(BASE)).find(isBouncerSessionCookie);

    // 1) Sign in with Remember Me and obtain id_token + access_token + refresh_token
    const auth1 = await signInAndAuthorize();
    expect(auth1.refreshToken).toMatch(/^brt_[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{43}$/);
    expect((await sessionCookie())?.value).toMatch(/.{20,}/);

    // 2) Open-redirect protections MUST reject mismatched or unauthenticated external redirects
    const httpsOrigin = "https://browsish.example.com";
    const evilMismatch = await request.get(
      `${BASE}/oauth/logout?client_id=${encodeURIComponent(httpsOrigin)}&post_logout_redirect_uri=${encodeURIComponent("https://evil.example.com/")}`,
      { maxRedirects: 0 },
    );
    expect(evilMismatch.status()).toBe(400);
    expect((await evilMismatch.json()).error).toBe("invalid_request");

    const evilNoClient = await request.get(
      `${BASE}/oauth/logout?post_logout_redirect_uri=${encodeURIComponent("https://evil.example.com/")}`,
      { maxRedirects: 0 },
    );
    expect(evilNoClient.status()).toBe(400);

    const mismatchedHintAndClient = await request.get(
      `${BASE}/oauth/logout?client_id=${encodeURIComponent("https://other.example.com")}&id_token_hint=${encodeURIComponent(auth1.idToken)}&post_logout_redirect_uri=${encodeURIComponent("https://other.example.com/")}`,
      { maxRedirects: 0 },
    );
    expect(mismatchedHintAndClient.status()).toBe(400);

    // Valid HTTPS RP redirect works (302)
    const validHttpsRedirect = await request.get(
      `${BASE}/oauth/logout?client_id=${encodeURIComponent(httpsOrigin)}&post_logout_redirect_uri=${encodeURIComponent(`${httpsOrigin}/signed-out`)}&state=ok_https`,
      { maxRedirects: 0 },
    );
    expect(validHttpsRedirect.status()).toBe(302);
    expect(validHttpsRedirect.headers()["location"]).toBe(`${httpsOrigin}/signed-out?state=ok_https`);

    // 3) GET RP-Initiated Logout via BouncerClient.logout(): revokes tokens, keeps Bouncer session cookie, redirects back with state
    const { url: logoutUrl } = await rp.client.logout({
      refreshToken: auth1.refreshToken,
      accessToken: auth1.accessToken,
      idTokenHint: auth1.idToken,
      postLogoutRedirectUri: `${rpOrigin}/signed-out`,
      state: "bye_get",
    });

    await page.goto(logoutUrl);
    await page.waitForURL((u) => u.href === `${rpOrigin}/signed-out?state=bye_get`);

    // Bouncer session cookie MUST stay intact, while app tokens are revoked server-side
    expect((await sessionCookie())?.value).toMatch(/.{20,}/);

    const oldUserInfo = await request.get(`${BASE}/oauth/userinfo`, {
      headers: { Authorization: `Bearer ${auth1.accessToken}` },
    });
    expect(oldUserInfo.status()).toBe(401);
    await expect(rp.client.refresh({ refreshToken: auth1.refreshToken! })).rejects.toMatchObject({
      code: "invalid_grant",
    });

    // Visiting /authorize still has the user signed into Bouncer (shows consent screen, not email login)
    await page.goto((await rp.client.createAuthorizationUrl()).url);
    await expect(page.getByTestId("authorize-continue-button")).toContainText(userEmail);

    // 4) POST /oauth/logout with Origin: null (simulating Referrer-Policy: no-referrer form POST)
    const auth2 = await signInToApp(page, rp);
    const cookieVal2 = (await sessionCookie())!.value;

    const postNullOriginRes = await request.post(`${BASE}/oauth/logout`, {
      maxRedirects: 0,
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Origin: "null",
        // The cookie's name from before several accounts per browser, which Bouncer still reads.
        Cookie: `bouncer_session=${encodeURIComponent(cookieVal2)}`,
      },
      data: new URLSearchParams({
        client_id: rpOrigin,
        post_logout_redirect_uri: `${rpOrigin}/after-post`,
        state: "bye_post",
        refresh_token: auth2.refreshToken!,
      }).toString(),
    });
    expect(postNullOriginRes.status()).toBe(303);
    expect(postNullOriginRes.headers()["location"]).toBe(`${rpOrigin}/after-post?state=bye_post`);
    expect(postNullOriginRes.headers()["set-cookie"] ?? "").not.toContain("bouncer_session=");

    // Refresh token passed in POST body must be revoked
    await expect(rp.client.refresh({ refreshToken: auth2.refreshToken! })).rejects.toMatchObject({
      code: "invalid_grant",
    });

    // Server-side Bouncer session stays active (reloading /login redirects back to /)
    await page.goto("/login");
    await page.waitForURL((u) => u.pathname === "/");

    // 5) Real browser HTML <form method="POST"> from a Referrer-Policy: no-referrer page (Chromium sends Origin: null)
    await page.goto(`${rpOrigin}/app-no-referrer`);
    await page.getByRole("button", { name: "Sign out" }).click();
    await page.waitForURL((u) => u.href === `${rpOrigin}/post-form-done?state=no_ref_ok`);
    expect((await sessionCookie())?.value).toMatch(/.{20,}/);
    expect(rp.requests).toContain("/post-form-done?state=no_ref_ok");

    // 6) Cross-origin JSON POST without post_logout_redirect_uri or client_id clears Bouncer's session and returns 200 JSON + CORS credentials
    const cookieVal3 = (await sessionCookie())!.value;
    const jsonLogoutRes = await request.post(`${BASE}/oauth/logout`, {
      headers: {
        "Content-Type": "application/json",
        Origin: httpsOrigin,
        Cookie: `bouncer_session=${encodeURIComponent(cookieVal3)}`,
      },
      data: JSON.stringify({}),
    });
    expect(jsonLogoutRes.status()).toBe(200);
    expect(jsonLogoutRes.headers()["access-control-allow-origin"]).toBe(httpsOrigin);
    expect(jsonLogoutRes.headers()["access-control-allow-credentials"]).toBe("true");
    expect(jsonLogoutRes.headers()["set-cookie"]).toContain("Max-Age=0");
    expect(await jsonLogoutRes.json()).toMatchObject({
      logged_out: true,
      session_cleared: true,
      session_revoked: true,
    });

    // 7) GET /oauth/logout without post_logout_redirect_uri redirects to /login?logged_out=1
    await signInWithMagicLink(page, request, userEmail, false);
    await page.goto(`${BASE}/oauth/logout`);
    await page.waitForURL((u) => u.pathname === "/login");
    await expect(page.getByTestId("logged-out-banner")).toBeVisible();
    expect(await sessionCookie()).toBeUndefined();
  });

  test("17. OAuth 2.1 for MCP: DCR, CIMD SSRF guard, RFC 8707 resources that publish bouncer.json, opaque access tokens, Org Picker, Static Clients API/UI & client_credentials", async ({
    browser,
    page,
    request,
    local,
  }) => {
    const uniq = Date.now();
    const adminEmail = `mcp-admin-${uniq}@example.com`;

    // 1. Validate DCR error handling & custom scheme / loopback redirect URIs
    const badDcrRes = await request.post(`${BASE}/oauth/register`, {
      data: { client_name: "Bad Client", redirect_uris: ["http://evil.example.com/cb"] },
    });
    expect(badDcrRes.status()).toBe(400);
    expect((await badDcrRes.json()).error).toBe("invalid_redirect_uri");

    const ccDcrRes = await request.post(`${BASE}/oauth/register`, {
      data: { client_name: "No CC via DCR", grant_types: ["client_credentials"] },
    });
    expect(ccDcrRes.status()).toBe(400);
    expect((await ccDcrRes.json()).error).toBe("invalid_client_metadata");

    // Register a public MCP client (like Claude Code / Cursor) via RFC 7591
    const dcrRes = await request.post(`${BASE}/oauth/register`, {
      data: {
        client_name: "Claude Code MCP",
        redirect_uris: ["http://127.0.0.1/mcp-callback", "cursor://anysphere.cursor/oauth"],
        grant_types: ["authorization_code", "refresh_token"],
        response_types: ["code"],
        token_endpoint_auth_method: "none",
        scope: "openid offline_access mcp:read mcp:write",
      },
    });
    expect(dcrRes.status()).toBe(201);
    const dcrClient = (await dcrRes.json()) as {
      client_id: string;
      client_name: string;
      redirect_uris: string[];
      token_endpoint_auth_method: string;
      client_id_issued_at: number;
    };
    expect(dcrClient.client_id).toMatch(/^dcr_/);
    expect(dcrClient.client_name).toBe("Claude Code MCP");
    expect(dcrClient.token_endpoint_auth_method).toBe("none");
    expect(typeof dcrClient.client_id_issued_at).toBe("number");

    // 2. Verify CIMD SSRF protection rejects loopback / private / cloud metadata hosts
    const ssrfPkce = await generatePkcePair();
    await page.goto(
      `${BASE}/oauth/authorize?response_type=code&client_id=${encodeURIComponent(
        "https://169.254.169.254/latest/meta-data",
      )}&redirect_uri=${encodeURIComponent(
        "http://127.0.0.1:43210/cb",
      )}&code_challenge=${encodeURIComponent(ssrfPkce.codeChallenge)}&code_challenge_method=S256`,
    );
    await expect(page.getByTestId("authorize-invalid")).toContainText("blocked");

    // 3. The MCP server is an app: it publishes bouncer.json with its policy
    const flamingo = await local.app({
      name: "Flamingo",
      admins: [adminEmail],
      orgs: true,
      // Org features other than auto domain orgs (covered in their own test).
      autoDomainOrgs: false,
      roles: {
        admin: ["org:manage", "mcp:admin", "mcp:read", "mcp:write"],
        member: ["mcp:read"],
      },
      offlineAccess: true,
    });
    const mcpResource = `${flamingo.origin}/mcp`;

    await signInWithMagicLink(page, request, adminEmail, true);
    const webTokens = await signInToApp(page, flamingo);
    const webPairwiseSub = webTokens.user.sub;
    expect(webTokens.user.role).toBe("admin");

    // Create 2 organizations acting for the admin
    const org1 = await flamingo.client.createOrg({ name: "Flamingo Alpha" }, { actSub: webPairwiseSub });
    const org2 = await flamingo.client.createOrg({ name: "Flamingo Beta" }, { actSub: webPairwiseSub });

    const mcpAuthorizeUrl = (params: Record<string, string>) => {
      const url = new URL(`${BASE}/oauth/authorize`);
      url.search = new URLSearchParams({
        response_type: "code",
        client_id: dcrClient.client_id,
        scope: "openid offline_access mcp:read mcp:write",
        code_challenge_method: "S256",
        ...params,
      }).toString();
      return url.toString();
    };

    // 4. Interactive MCP OAuth 2.1 flow with DCR client + RFC 8252 ephemeral port + RFC 8707 resource + Org Picker!
    const mcpPkce = await generatePkcePair();
    const mcpCallback = await local.loopback();
    const mcpRedirectUri = `${mcpCallback.origin}/mcp-callback`;
    await page.goto(
      mcpAuthorizeUrl({
        redirect_uri: mcpRedirectUri,
        state: "mcp_state_1",
        code_challenge: mcpPkce.codeChallenge,
        resource: mcpResource,
      }),
    );

    // Consent UI must display client name, target resource, requested scopes, and Org Picker!
    await expect(page.getByTestId("authorize-hostname")).toContainText("Claude Code MCP");
    await expect(page.getByTestId("authorize-resource")).toContainText(mcpResource);
    await expect(page.getByTestId("authorize-resource-verified")).toBeVisible();
    await expect(page.getByTestId("authorize-scope-mcp:read")).toBeVisible();
    await expect(page.getByTestId("authorize-scope-mcp:write")).toBeVisible();
    await expect(page.getByTestId("org-picker")).toBeVisible();

    // Choose the second organization ("Flamingo Beta")
    await page.getByTestId(`org-option-${org2.id}`).click();
    await page.getByTestId("authorize-continue-button").click();

    await page.waitForURL((u) => u.origin === mcpCallback.origin);
    const [cbUrl] = mcpCallback.callbacks("/mcp-callback");
    expect(cbUrl.searchParams.get("state")).toBe("mcp_state_1");
    const mcpCode = cbUrl.searchParams.get("code")!;

    // Exchange code at /oauth/token with PKCE + resource
    const mcpTokenRes = await postToken(request, {
      grant_type: "authorization_code",
      code: mcpCode,
      redirect_uri: mcpRedirectUri,
      client_id: dcrClient.client_id,
      code_verifier: mcpPkce.codeVerifier,
      resource: mcpResource,
    });
    expect(mcpTokenRes.status).toBe(200);
    const mcpTokens = mcpTokenRes.body as unknown as TokenResponse;
    expect(mcpTokens.token_type).toBe("Bearer");
    expect(mcpTokens.refresh_token).toMatch(/^brt_[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{43}$/);
    // The claims belong to the resource's tenant, not the client's: no ID token addressed to the
    // client may carry them (the access token is for the resource).
    expect(mcpTokens).not.toHaveProperty("id_token");
    // The resource's policy states no format, so the token is opaque, not a ~4.6KB JWT
    expect(mcpTokens.access_token).toMatch(/^bat_[A-Za-z0-9_-]{43}$/);

    // @bouncer/client `verifyAccessToken` introspects opaque tokens with the resource's app token
    const verifiedUserAt = await verifyAccessToken(mcpTokens.access_token, {
      issuer: BASE,
      resource: mcpResource,
      requiredScopes: ["mcp:read", "mcp:write"],
      appToken: () => flamingo.client.getAppToken(),
    });
    expect(verifiedUserAt.iss).toBe(BASE);
    expect(verifiedUserAt.aud).toBe(mcpResource);
    // Pairwise sub MUST match the user's web OIDC sub for Flamingo!
    expect(verifiedUserAt.sub).toBe(webPairwiseSub);
    expect(verifiedUserAt.client_id).toBe(dcrClient.client_id);
    expect(verifiedUserAt.actor_type).toBe("user");
    expect(verifiedUserAt.org_id).toBe(org2.id);
    expect(verifiedUserAt.org_name).toBe("Flamingo Beta");
    // The resource's own policy applies: its admin and its role map
    expect(verifiedUserAt.role).toBe("admin");
    expect(verifiedUserAt.app_role).toBe("admin");
    expect(verifiedUserAt.permissions).toEqual(["mcp:admin", "mcp:read", "mcp:write", "org:manage"]);
    expect(verifiedUserAt).not.toHaveProperty("client_auth");
    expect(verifiedUserAt).not.toHaveProperty("config_id");

    // Refresh preserves the RFC 8707 resource & mints a new opaque access token
    const refreshedRes = await postToken(request, {
      grant_type: "refresh_token",
      refresh_token: mcpTokens.refresh_token!,
      client_id: dcrClient.client_id,
    });
    expect(refreshedRes.status).toBe(200);
    expect(refreshedRes.body).not.toHaveProperty("id_token");
    const verifiedRefreshed = await flamingo.client.verifyAccessToken(
      (refreshedRes.body as unknown as TokenResponse).access_token,
      { resource: mcpResource, requiredScopes: ["mcp:read"] },
    );
    expect(verifiedRefreshed.sub).toBe(webPairwiseSub);
    expect(verifiedRefreshed.org_id).toBe(org2.id);
    expect(verifiedRefreshed.actor_type).toBe("user");

    // 4b. A resource whose origin publishes no bouncer.json is not a valid target
    const deadResource = `${await local.deadOrigin()}/mcp`;
    await page.goto(
      mcpAuthorizeUrl({
        redirect_uri: mcpRedirectUri,
        code_challenge: mcpPkce.codeChallenge,
        resource: deadResource,
      }),
    );
    await expect(page.getByTestId("authorize-invalid")).toContainText("invalid_target");
    await expect(page.getByTestId("authorize-invalid")).toContainText(
      `${new URL(deadResource).origin}/.well-known/bouncer.json: fetch failed`,
    );

    // 4c. Without a resource the DCR client signs users into Bouncer's placeholder app under the
    //     default policy: not Flamingo's admin, and another pairwise sub
    const plainPkce = await generatePkcePair();
    await page.goto(
      mcpAuthorizeUrl({
        redirect_uri: mcpRedirectUri,
        state: "plain",
        scope: "openid",
        code_challenge: plainPkce.codeChallenge,
      }),
    );
    await expect(page.getByTestId("authorize-resource")).toHaveCount(0);
    await page.getByTestId("authorize-continue-button").click();
    await page.waitForURL((u) => u.origin === mcpCallback.origin && u.search.includes("state=plain"));
    const plainCb = mcpCallback.callbacks("/mcp-callback").at(-1)!;
    const plainTokens = await postToken(request, {
      grant_type: "authorization_code",
      code: plainCb.searchParams.get("code")!,
      redirect_uri: mcpRedirectUri,
      client_id: dcrClient.client_id,
      code_verifier: plainPkce.codeVerifier,
    });
    expect(plainTokens.status).toBe(200);
    const plainClaims = await verifyIdToken((plainTokens.body as unknown as TokenResponse).id_token, {
      issuer: BASE,
      audience: dcrClient.client_id,
    });
    expect(plainClaims.role).toBe("member");
    expect(plainClaims.sub).toMatch(/^usr_/);
    expect(plainClaims.sub).not.toBe(webPairwiseSub);

    // 5. Static OAuth Clients REST API (as the app) + `client_credentials` (Basic & Post) + Secret Rotation
    const createdAgent = await flamingo.client.createClient({
      client_name: "Pi Durable Runtime",
      client_type: "confidential",
      org_id: org1.id,
      grant_types: ["client_credentials"],
      scopes: ["mcp:read", "mcp:write"],
      allowed_resources: [mcpResource],
      role: "admin",
      permissions: ["agent:run"],
      agent_name: "Pi Durable",
      agent_kind: "pi-durable",
    });
    expect(createdAgent.client_id).toMatch(/^cli_/);
    expect(createdAgent.client_secret).toMatch(/^bcs_/);
    expect(createdAgent.org_id).toBe(org1.id);

    // An app's agents only get tokens for the app's own resources, never another service's
    await expect(
      flamingo.client.createClient({
        client_name: "Impostor",
        client_type: "confidential",
        grant_types: ["client_credentials"],
        allowed_resources: ["https://other-victim.example.com/mcp"],
      }),
    ).rejects.toMatchObject({
      status: 400,
      code: "invalid_request",
      message: `allowed_resources must be on the app's own origin (${flamingo.origin}): "https://other-victim.example.com/mcp"`,
    });

    // List org-scoped clients via /api/v1/orgs/:orgId/clients; secrets are never echoed back
    const orgClients = await flamingo.client.listClients(org1.id);
    expect(orgClients.map((c) => c.client_id)).toEqual([createdAgent.client_id]);
    expect(orgClients[0]).not.toHaveProperty("client_secret");

    // 5a. client_credentials via HTTP Authorization: Basic (`client_secret_basic`)
    const basicHeader = `Basic ${Buffer.from(
      `${createdAgent.client_id}:${createdAgent.client_secret}`,
    ).toString("base64")}`;
    const ccBasicRes = await request.post(`${BASE}/oauth/token`, {
      headers: { Authorization: basicHeader },
      form: { grant_type: "client_credentials", resource: mcpResource, scope: "mcp:read" },
    });
    expect(ccBasicRes.status()).toBe(200);
    const ccBasicBody = (await ccBasicRes.json()) as Record<string, unknown>;
    expect(ccBasicBody.token_type).toBe("Bearer");
    expect(ccBasicBody.scope).toBe("mcp:read");
    expect(ccBasicBody).not.toHaveProperty("id_token");
    expect(ccBasicBody.access_token).toMatch(/^bat_[A-Za-z0-9_-]{43}$/);

    const verifiedAgentBasic = await flamingo.client.verifyAccessToken(
      ccBasicBody.access_token as string,
      { resource: mcpResource, requiredScopes: ["mcp:read"] },
    );
    expect(verifiedAgentBasic.actor_type).toBe("agent");
    expect(verifiedAgentBasic.sub).toBe(`agt_${createdAgent.client_id}`);
    expect(verifiedAgentBasic.client_id).toBe(createdAgent.client_id);
    expect(verifiedAgentBasic.aud).toBe(mcpResource);
    expect(verifiedAgentBasic.org_id).toBe(org1.id);
    expect(verifiedAgentBasic.org_name).toBe("Flamingo Alpha");
    expect(verifiedAgentBasic.agent_name).toBe("Pi Durable");
    expect(verifiedAgentBasic.agent_kind).toBe("pi-durable");
    // Roles come from the app policy, plus the client's own permissions
    expect(verifiedAgentBasic.role).toBe("admin");
    expect(verifiedAgentBasic.permissions).toEqual([
      "agent:run",
      "mcp:admin",
      "mcp:read",
      "mcp:write",
      "org:manage",
    ]);

    // 5b. client_credentials via form body (`client_secret_post`)
    const ccPost = await postToken(request, {
      grant_type: "client_credentials",
      client_id: createdAgent.client_id,
      client_secret: createdAgent.client_secret!,
      resource: mcpResource,
    });
    expect(ccPost.status).toBe(200);
    expect(ccPost.body.scope).toBe("mcp:read mcp:write");

    // 5c. Reject disallowed cross-origin resource & bad secret
    const badResTarget = await request.post(`${BASE}/oauth/token`, {
      headers: { Authorization: basicHeader },
      form: { grant_type: "client_credentials", resource: "https://other-victim.example.com/mcp" },
    });
    expect(badResTarget.status()).toBe(400);
    expect((await badResTarget.json()).error).toBe("invalid_target");

    const badSecret = await postToken(request, {
      grant_type: "client_credentials",
      client_id: createdAgent.client_id,
      client_secret: "bcs_wrong_secret",
      resource: mcpResource,
    });
    expect(badSecret.status).toBe(401);
    expect(badSecret.body.error).toBe("invalid_client");

    // 5d. Rotate secret via PATCH /api/v1/clients/:clientId -> old secret fails, new secret succeeds
    const rotated = await flamingo.client.updateClient(createdAgent.client_id, { rotate_secret: true });
    expect(rotated.client_secret).toMatch(/^bcs_/);
    expect(rotated.client_secret).not.toBe(createdAgent.client_secret);

    const oldSecretAfterRotate = await request.post(`${BASE}/oauth/token`, {
      headers: { Authorization: basicHeader },
      form: { grant_type: "client_credentials", resource: mcpResource },
    });
    expect(oldSecretAfterRotate.status()).toBe(401);

    const newSecretAfterRotate = await postToken(request, {
      grant_type: "client_credentials",
      client_id: createdAgent.client_id,
      client_secret: rotated.client_secret!,
      resource: mcpResource,
    });
    expect(newSecretAfterRotate.status).toBe(200);

    // 5e. An org-bound client's device login (RFC 8628) stays in its organization
    const deviceClient = await flamingo.client.createClient({
      client_name: "Flamingo TV",
      client_type: "public",
      org_id: org1.id,
      grant_types: [DEVICE_GRANT],
    });
    const otherOrgStart = await request.post(`${BASE}/oauth/device_authorization`, {
      form: { client_id: deviceClient.client_id, organization_id: org2.id },
    });
    expect(otherOrgStart.status()).toBe(400);
    expect(await otherOrgStart.json()).toEqual({
      error: "invalid_request",
      error_description: `This client is bound to organization ${org1.id} and cannot act in another one`,
    });
    const startPinnedDevice = async (): Promise<DeviceAuthorizationResponse> => {
      const res = await request.post(`${BASE}/oauth/device_authorization`, {
        form: { client_id: deviceClient.client_id },
      });
      expect(res.status()).toBe(200);
      return (await res.json()) as DeviceAuthorizationResponse;
    };
    const pinnedDevice = await startPinnedDevice();
    await page.goto(pinnedDevice.verification_uri_complete);
    await page.getByTestId("device-approve-button").click();
    await expect(page.getByTestId("device-approved")).toBeVisible();
    const pinnedTokens = await postToken(request, {
      grant_type: DEVICE_GRANT,
      device_code: pinnedDevice.device_code,
      client_id: deviceClient.client_id,
    });
    expect(pinnedTokens.status).toBe(200);
    const pinnedClaims = await verifyIdToken((pinnedTokens.body as unknown as TokenResponse).id_token, {
      issuer: BASE,
      audience: deviceClient.client_id,
    });
    expect([pinnedClaims.org_id, pinnedClaims.org_name]).toEqual([org1.id, "Flamingo Alpha"]);

    // 6. Console UI `/apps/$appId` OAuth Clients tab can list, create, and delete clients
    await openConsoleApp(page, flamingo.origin);
    await page.getByTestId("app-tab-clients").click();
    await expect(page.getByTestId(`oauth-client-row-${createdAgent.client_id}`)).toBeVisible();

    await page.getByTestId("oauth-client-name-input").fill("UI Created Agent");
    await page.getByTestId("oauth-client-agent-name-input").fill("Console Bot");
    await page.getByTestId("oauth-client-agent-kind-input").fill("console-bot");
    await page.getByTestId("create-oauth-client-button").click();

    await expect(page.getByTestId("oauth-client-secret-banner")).toBeVisible();
    const uiClientId = (await page.getByTestId("revealed-client-id").textContent())!.trim();
    const uiClientSecret = (await page.getByTestId("revealed-client-secret").textContent())!.trim();
    expect(uiClientId).toMatch(/^cli_/);
    expect(uiClientSecret).toMatch(/^bcs_/);

    // Delete via UI
    await page.getByTestId(`delete-oauth-client-${uiClientId}`).click();
    await expect(page.getByTestId(`oauth-client-row-${uiClientId}`)).not.toBeVisible();

    // 7. Someone outside the org-bound client's organization cannot approve its device login
    const outsiderCtx = await browser.newContext();
    try {
      const outsiderPage = await outsiderCtx.newPage();
      await signInWithMagicLink(outsiderPage, request, `mcp-outsider-${uniq}@example.com`);
      const outsiderDevice = await startPinnedDevice();
      await outsiderPage.goto(outsiderDevice.verification_uri_complete);
      // The page says so before anything is approved, and offers no Approve button.
      await expect(outsiderPage.getByTestId("device-org-blocked")).toHaveText(
        "You are not an active member of the organization this device signs in to.",
      );
      await expect(outsiderPage.getByTestId("device-approve-button")).toHaveCount(0);
      const stillPending = await postToken(request, {
        grant_type: DEVICE_GRANT,
        device_code: outsiderDevice.device_code,
        client_id: deviceClient.client_id,
      });
      expect([stillPending.status, stillPending.body.error]).toEqual([400, "authorization_pending"]);
      // They can still turn it down, which ends the device's wait.
      await outsiderPage.getByTestId("device-deny-button").click();
      await expect(outsiderPage.getByTestId("device-denied")).toBeVisible();
      const denied = await postToken(request, {
        grant_type: DEVICE_GRANT,
        device_code: outsiderDevice.device_code,
        client_id: deviceClient.client_id,
      });
      expect([denied.status, denied.body.error]).toEqual([400, "access_denied"]);
    } finally {
      await outsiderCtx.close();
    }
  });

  test("18. App token and management API: client_credentials with a client assertion, app-wide vs Bouncer-Act-Sub permissions, invalid_act_sub, user tokens rejected, and unpublishing the key revokes the token", async ({
    browser,
    request,
    local,
  }) => {
    const ts = Date.now();
    const adminEmail = `mgmt-admin-${ts}@example.com`;
    const crewDomain = `crew-${ts}.test`;
    const memberEmail = `mia@${crewDomain}`;
    const queuedEmail = `mgmt-queued-${ts}@example.com`;
    const policy = {
      name: "Mgmt App",
      waitlist: true,
      waitlistMode: "app" as const,
      admins: [adminEmail],
      orgs: true,
      // Org features other than auto domain orgs (covered in their own test).
      autoDomainOrgs: false,
    };
    const app = await local.app(policy);
    const other = await local.app();

    // 1) client_credentials with the app's client assertion -> a 10-minute app token
    const assertion = await appAssertion(app);
    const cc = await postToken(request, { grant_type: "client_credentials", ...assertion });
    expect(cc).toEqual({
      status: 200,
      body: {
        access_token: expect.stringMatching(/^bapp_[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{43}$/),
        token_type: "Bearer",
        expires_in: 600,
      },
    });
    const appToken = cc.body.access_token as string;

    // Each assertion authenticates exactly one token request: a replay is refused
    expect(await postToken(request, { grant_type: "client_credentials", ...assertion })).toEqual({
      status: 401,
      body: {
        error: "invalid_client",
        error_description:
          "client_assertion has already been used (sign a fresh assertion with a new jti per request)",
      },
    });

    // App tokens are for Bouncer's own API: no RFC 8707 resource, and never without an assertion
    expect(
      await postToken(request, {
        grant_type: "client_credentials",
        resource: `${app.origin}/mcp`,
        ...(await appAssertion(app)),
      }),
    ).toEqual({
      status: 400,
      body: {
        error: "invalid_target",
        error_description: "App tokens are for Bouncer's management API and take no resource parameter",
      },
    });
    expect(
      await postToken(request, { grant_type: "client_credentials", client_id: app.origin }),
    ).toMatchObject({ status: 401, body: { error: "invalid_client" } });

    // 2) The management API accepts nothing but an app token
    expect(await apiGet(request, "/api/v1/orgs")).toMatchObject({
      status: 401,
      body: { error: "unauthorized" },
    });
    expect(await apiGet(request, "/api/v1/orgs", "bapp_forged.c2lnbmF0dXJl")).toMatchObject({
      status: 401,
      body: { error: "unauthorized" },
    });
    expect(await apiGet(request, "/api/v1/orgs", appToken)).toEqual({
      status: 200,
      body: { object: "list", data: [] },
    });

    const removeBypass = await bypassWaitlist(browser, request, [crewDomain]);
    const adminCtx = await browser.newContext();
    const memberCtx = await browser.newContext();
    const queuedCtx = await browser.newContext();
    try {
      const adminPage = await adminCtx.newPage();
      await signInWithMagicLink(adminPage, request, adminEmail);
      const adminAuth = await signInToApp(adminPage, app);
      expect(adminAuth.user.role).toBe("admin");

      const memberPage = await memberCtx.newPage();
      await signInWithMagicLink(memberPage, request, memberEmail);
      const memberAuth = await signInToApp(memberPage, app);
      expect(memberAuth.user.role).toBe("member");
      expect(memberAuth.user.waitlisted).toBe(false);
      const memberOnOther = await signInToApp(memberPage, other);

      const queuedPage = await queuedCtx.newPage();
      await signInWithMagicLink(queuedPage, request, queuedEmail);
      const queuedAuth = await signInToApp(queuedPage, app);
      expect(queuedAuth.user.waitlisted).toBe(true);

      // A user's own access token is not accepted on the management API
      expect(await apiGet(request, "/api/v1/orgs", adminAuth.accessToken)).toEqual({
        status: 401,
        body: { error: "unauthorized", error_description: "Not an app token" },
      });

      // 3) As the app itself: full control of the app's tenant
      const appOrg = await app.client.createOrg({
        name: "App Org",
        domains: [`app-${ts}.test`],
        auto_join_domains: true,
      });
      expect(appOrg.membership).toBeNull();

      // 4) Acting for the policy admin: app admin, so domains are allowed; the creator is org admin
      const asAdmin = { actSub: adminAuth.user.sub };
      const adminOrg = await app.client.createOrg(
        { name: "Admin Org", domains: [`admin-${ts}.test`] },
        asAdmin,
      );
      expect(adminOrg.membership?.roles).toEqual([{ slug: "admin" }]);

      // 5) Acting for a regular member: only their own permissions
      const asMember = { actSub: memberAuth.user.sub };
      await expect(
        app.client.createOrg({ name: "Hijack", domains: ["victim-corp.example"] }, asMember),
      ).rejects.toMatchObject({
        status: 403,
        code: "forbidden",
        message:
          "Only the app itself or app admins can configure organization domains or auto_join_domains",
      });
      const memberOrg = await app.client.createOrg({ name: "Member Org" }, asMember);
      expect(memberOrg.membership?.roles).toEqual([{ slug: "admin" }]);
      expect((await app.client.listOrgs(asMember)).map((o) => o.organization.id)).toEqual([
        memberOrg.id,
      ]);
      await expect(app.client.getOrg(appOrg.id, asMember)).rejects.toMatchObject({
        status: 403,
        code: "forbidden",
      });
      await expect(app.client.listClients(undefined, asMember)).rejects.toMatchObject({
        status: 403,
        code: "forbidden",
      });

      // Without an acting user the app sees every org in its tenant; another app sees none of them
      expect((await app.client.listOrgs()).map((o) => o.organization.id).sort()).toEqual(
        [appOrg.id, adminOrg.id, memberOrg.id].sort(),
      );
      expect(await other.client.listOrgs()).toEqual([]);

      // 6) Bouncer-Act-Sub must be a sub Bouncer issued to THIS app, for a user with access
      const invalidActSub = {
        status: 403,
        code: "invalid_act_sub",
        message: "Bouncer-Act-Sub names a sub Bouncer has not issued to this app",
      };
      await expect(app.client.listOrgs({ actSub: "usr_unknown" })).rejects.toMatchObject(
        invalidActSub,
      );

      // The same user's pairwise sub for another app is unknown here
      expect(memberOnOther.user.sub).not.toBe(memberAuth.user.sub);
      await expect(
        app.client.listOrgs({ actSub: memberOnOther.user.sub }),
      ).rejects.toMatchObject(invalidActSub);
      await expect(app.client.listOrgs({ actSub: queuedAuth.user.sub })).rejects.toMatchObject({
        status: 403,
        code: "forbidden",
        message: "The acting user is waitlisted for this app",
      });

      // 7) Unpublishing the key that authenticated the app token revokes the token
      const oldKid = await app.kid();
      await app.rotate(policy);
      expect(await app.kid()).not.toBe(oldKid);
      expect(await apiGet(request, "/api/v1/orgs", appToken)).toEqual({
        status: 401,
        body: {
          error: "unauthorized",
          error_description: `The key "${oldKid}" that issued this app token is no longer published`,
        },
      });
      // The app's new key gets a working token
      expect(await app.client.listOrgs()).toHaveLength(3);
    } finally {
      await adminCtx.close();
      await memberCtx.close();
      await queuedCtx.close();
      await removeBypass();
    }
  });

  test("19. Native clients need native_clients in the policy: loopback redirects and device login are refused without it, and public refresh tokens stop working once it is turned off", async ({
    page,
    request,
    local,
  }) => {
    const email = `native-off-${Date.now()}@example.com`;
    await signInWithMagicLink(page, request, email);
    const listener = await local.loopback();

    async function expectNativeRefused(app: TestApp) {
      const cli = new BouncerClient({ issuer: BASE, privateApp: false, origin: app.origin, offlineAccess: true });
      const loopReq = await cli.createAuthorizationUrl({ redirectUri: `${listener.origin}/callback` });
      await page.goto(loopReq.url);
      await expect(page.getByTestId("authorize-invalid")).toContainText(
        `Loopback redirect_uris are not enabled for ${app.origin} (set native_clients: true in its policy)`,
      );
      await expect(cli.startDeviceLogin()).rejects.toMatchObject({
        status: 400,
        code: "unauthorized_client",
        message: `Device login is not enabled for ${app.origin} (set native_clients: true in its policy)`,
      });
    }

    // 1) Off by default
    const closed = await local.app({ name: "No Natives" });
    await expectNativeRefused(closed);
    expect(listener.callbacks()).toEqual([]);

    // 2) On: a device login yields a public refresh token; the web app holds a confidential one
    const policy = { name: "Native Toggle", offlineAccess: true };
    const toggled = await local.app({ ...policy, nativeClients: true });
    const cli = new BouncerClient({ issuer: BASE, privateApp: false, origin: toggled.origin, offlineAccess: true });
    const device = await cli.startDeviceLogin();
    const pollPromise = cli.pollDeviceLogin({ deviceCode: device.device_code, intervalSec: 1 });
    await page.goto(device.verification_uri_complete);
    await page.getByTestId("device-approve-button").click();
    await expect(page.getByTestId("device-approved")).toBeVisible();
    const deviceAuth = await pollPromise;
    expect(deviceAuth.claims.client_auth).toBe("none");
    const webAuth = await signInToApp(page, toggled);

    // A web app that signs its exchange stays confidential even with a loopback redirect: its
    // refresh token cannot later be redeemed without the app's key.
    const signedLoopback = await authorizeInBrowser(page, toggled.client, listener, {
      redirectUri: `${listener.origin}/callback`,
    });
    const signedAuth = await toggled.client.exchangeCode(signedLoopback);
    expect(signedAuth.claims).not.toHaveProperty("client_auth");
    await expect(cli.refresh({ refreshToken: signedAuth.refreshToken! })).rejects.toMatchObject({
      status: 401,
      code: "invalid_client",
    });

    // 3) The app turns native clients off
    await toggled.rotate(policy);
    await expect(cli.refresh({ refreshToken: deviceAuth.refreshToken! })).rejects.toMatchObject({
      status: 400,
      code: "unauthorized_client",
      message: `Native clients are not enabled for ${toggled.origin} (set native_clients: true in its policy)`,
    });
    await expectNativeRefused(toggled);

    // ...while its own confidential sessions keep refreshing
    const webRefreshed = await toggled.client.refresh({ refreshToken: webAuth.refreshToken! });
    expect(webRefreshed.user.sub).toBe(deviceAuth.user.sub);
    expect(webRefreshed.claims).not.toHaveProperty("client_auth");
    // A refresh is not a new sign-in: auth_time stays when the user actually authenticated
    expect(webRefreshed.claims.auth_time).toBe(webAuth.claims.auth_time);
  });
  test("20. SDK web layer: handleRequest sign-in, sealed sessions refreshed with an assertion, sign-out revocation, token-mode device login, and MCP challenges", async ({
    page,
    request,
    local,
  }) => {
    const email = `web-layer-${Date.now()}@example.com`;
    await signInWithMagicLink(page, request, email);

    // Apps whose only Bouncer code is handleRequest, getSession and verifyBearerRequest.
    // `fresh` re-checks its session with Bouncer on every request (refreshAfterSec: 0).
    const app = await local.app({
      name: "Web Layer",
      nativeClients: true,
      web: { deviceLogin: true, protectedResource: { resource: "/mcp", scopesSupported: ["openid"] } },
    });
    const fresh = await local.app({ name: "Web Layer Fresh", web: { refreshAfterSec: 0 } });
    const sessionCookie = async (origin: string) =>
      (await page.context().cookies(origin)).find((c) => c.name === "bouncer_session")?.value;
    const me = async (origin: string) => {
      await page.goto(`${origin}/me`);
      return JSON.parse((await page.locator("body").textContent()) ?? "") as { user: { sub: string } | null };
    };

    // 20a. /auth/login -> Bouncer -> /callback (code exchanged with a client assertion) -> return_to
    await page.goto(`${app.origin}/auth/login?return_to=%2Fme`);
    await expect(page.getByTestId("authorize-card")).toBeVisible();
    await page.getByTestId("authorize-continue-button").click();
    await page.waitForURL(`${app.origin}/me`);
    const signedIn = JSON.parse((await page.locator("body").textContent()) ?? "") as {
      user: { sub: string; appRole: string; isAdmin: boolean; waitlisted: boolean };
    };
    expect(signedIn.user).toMatchObject({ appRole: "member", isAdmin: false, waitlisted: false });
    expect(signedIn.user.sub).toMatch(/^usr_/);
    expect(await sessionCookie(app.origin)).toMatch(/^bws1\./);
    await page.goto(`${app.origin}/auth/session`);
    expect(JSON.parse((await page.locator("body").textContent()) ?? "")).toEqual({ user: signedIn.user, actor: null });

    // 20b. Every getSession on `fresh` rotates the refresh token with Bouncer (signed assertion)
    await page.goto(`${fresh.origin}/auth/login?return_to=%2Fme`);
    await page.getByTestId("authorize-continue-button").click();
    await page.waitForURL(`${fresh.origin}/me`);
    const firstCookie = await sessionCookie(fresh.origin);
    expect((await me(fresh.origin)).user?.sub).toMatch(/^usr_/);
    const rotatedCookie = await sessionCookie(fresh.origin);
    expect(rotatedCookie).toMatch(/^bws1\./);
    expect(rotatedCookie).not.toBe(firstCookie);

    // 20c. Sign-out revokes the refresh token and clears the app's cookies without signing out of Bouncer
    await page.goto(`${fresh.origin}/auth/logout`);
    await page.waitForURL(`${fresh.origin}/`);
    expect(await sessionCookie(fresh.origin)).toBeUndefined();
    expect((await me(fresh.origin)).user).toBeNull();
    // The cookie from before sign-out no longer refreshes: its refresh token was revoked
    await page.context().addCookies([{ name: "bouncer_session", value: rotatedCookie!, url: fresh.origin }]);
    expect((await me(fresh.origin)).user).toBeNull();
    // Bouncer's own session is still signed in (no magic link needed for device approval below)
    expect((await page.context().cookies(BASE)).filter(isBouncerSessionCookie)).toHaveLength(1);

    // 20d. Token mode: device login through the app's backend; the device code never leaves it
    const startRes = await request.post(`${app.origin}/auth/device/start`);
    expect(startRes.status()).toBe(200);
    const start = (await startRes.json()) as Record<string, unknown>;
    expect(Object.keys(start).sort()).toEqual([
      "device_token",
      "expires_in",
      "interval",
      "user_code",
      "verification_uri",
      "verification_uri_complete",
    ]);
    const poll = async () =>
      (await (
        await request.post(`${app.origin}/auth/device/poll`, {
          data: { device_token: start.device_token, mode: "token" },
        })
      ).json()) as { status: string; session?: string; user?: { sub: string } };
    expect(await poll()).toEqual({ status: "pending", interval: 5, slow_down: false });
    await page.goto(start.verification_uri_complete as string);
    await page.getByTestId("device-approve-button").click();
    await expect(page.getByTestId("device-approved")).toBeVisible();
    let approved: Awaited<ReturnType<typeof poll>> = { status: "pending" };
    await expect
      .poll(
        async () => {
          if (approved.status !== "approved") approved = await poll();
          return approved.status;
        },
        { timeout: 20_000, intervals: [1_000] },
      )
      .toBe("approved");
    expect(approved.user?.sub).toBe(signedIn.user.sub);
    const bearer = { Authorization: `Bearer ${approved.session}` };
    const meRes = await request.get(`${app.origin}/me`, { headers: bearer });
    expect(await meRes.json()).toEqual({ user: approved.user, actor: null });

    const refreshRes = await request.post(`${app.origin}/auth/refresh`, { headers: bearer });
    expect(refreshRes.status()).toBe(200);
    const refreshed = (await refreshRes.json()) as { session: string; user: { sub: string } };
    expect(refreshed.user.sub).toBe(signedIn.user.sub);
    expect(refreshed.session).not.toBe(approved.session);

    const logoutRes = await request.post(`${app.origin}/auth/logout`, {
      headers: { Authorization: `Bearer ${refreshed.session}` },
    });
    expect(await logoutRes.json()).toEqual({
      logged_out: true,
      logout_url: `${BASE}/oauth/logout?client_id=${encodeURIComponent(app.origin)}&post_logout_redirect_uri=${encodeURIComponent(`${app.origin}/`)}`,
    });
    const afterLogout = await request.post(`${app.origin}/auth/refresh`, {
      headers: { Authorization: `Bearer ${refreshed.session}` },
    });
    expect(afterLogout.status()).toBe(401);

    // 20e. MCP: RFC 9728 metadata and the challenge that points clients at it
    const metadataUrl = `${app.origin}/.well-known/oauth-protected-resource/mcp`;
    const metadata = await request.get(metadataUrl);
    expect(await metadata.json()).toEqual({
      resource: `${app.origin}/mcp`,
      authorization_servers: [BASE],
      scopes_supported: ["openid"],
      bearer_methods_supported: ["header"],
    });
    const mcp = await request.get(`${app.origin}/mcp`);
    expect(mcp.status()).toBe(401);
    expect(mcp.headers()["www-authenticate"]).toBe(`Bearer resource_metadata="${metadataUrl}"`);
  });

  test("21. Opaque access tokens: default format, introspection authenticated by the resource's app token, audience and origin binding, KV-cached misses, revocation, and the policy's JWT opt-out", async ({
    page,
    request,
    local,
  }) => {
    const uniq = Date.now();
    const adminEmail = `opaque-admin-${uniq}@example.com`;
    const roles = { admin: ["mcp:read", "mcp:write"], member: ["mcp:read"] };
    const mcpApp = await local.app({ admins: [adminEmail], roles });
    const mcpResource = `${mcpApp.origin}/mcp`;
    const otherApp = await local.app();

    const introspect = async (
      form: Record<string, string>,
      appToken?: string,
      headers: Record<string, string> = {},
    ) => {
      const res = await request.post(`${BASE}/oauth/introspect`, {
        headers: { ...headers, ...(appToken ? { Authorization: `Bearer ${appToken}` } : {}) },
        form,
      });
      return { status: res.status(), body: (await res.json()) as Record<string, unknown> };
    };
    const mcpAppToken = await mcpApp.client.getAppToken();
    const active = async (token: string, resource: string, appToken = mcpAppToken) => {
      const res = await introspect({ token, resource }, appToken);
      expect(res.status).toBe(200);
      return res.body;
    };

    // 1. Discovery advertises the endpoint and its app-token (Bearer) authentication
    const discovery = await (await request.get(`${BASE}/.well-known/openid-configuration`)).json();
    expect(discovery.introspection_endpoint).toBe(`${BASE}/oauth/introspect`);
    expect(discovery.introspection_endpoint_auth_methods_supported).toEqual(["Bearer"]);

    // 2. Web access tokens are short opaque strings that introspect for the app's own origin
    await signInWithMagicLink(page, request, adminEmail, true);
    const web = await signInToApp(page, mcpApp);
    expect(web.accessToken).toMatch(/^bat_[A-Za-z0-9_-]{43}$/);
    const webClaims = await active(web.accessToken, mcpApp.origin);
    expect(webClaims).toMatchObject({
      active: true,
      token_type: "Bearer",
      iss: BASE,
      sub: web.user.sub,
      aud: mcpApp.origin,
      client_id: mcpApp.origin,
      actor_type: "user",
      app_role: "admin",
      role: "admin",
      roles: ["admin"],
      permissions: ["mcp:read", "mcp:write"],
    });
    for (const retired of ["config_id", "policy_hash", "admin_hash", "client_auth"]) {
      expect(webClaims).not.toHaveProperty(retired);
    }
    expect((await mcpApp.client.verifyAccessToken(web.accessToken)).app_role).toBe("admin");

    // 3. The caller must be an app, and only learns about tokens for audiences on its own origin
    const noAuth = await introspect({ token: web.accessToken, resource: mcpApp.origin });
    expect(noAuth.status).toBe(401);
    expect(noAuth.body.error).toBe("invalid_client");
    const forged = await introspect({ token: web.accessToken, resource: mcpApp.origin }, "bapp_forged.c2lnbmF0dXJl");
    expect(forged.status).toBe(401);
    const userTokenAsCaller = await introspect({ token: web.accessToken, resource: mcpApp.origin }, web.accessToken);
    expect(userTokenAsCaller.status).toBe(401);
    const otherAppToken = await otherApp.client.getAppToken();
    expect(await active(web.accessToken, mcpApp.origin, otherAppToken)).toEqual({ active: false });
    expect(await active(web.accessToken, otherApp.origin, otherAppToken)).toEqual({ active: false });
    expect(await active(web.accessToken, mcpResource)).toEqual({ active: false });
    expect(await active(`bat_${"A".repeat(43)}`, mcpApp.origin)).toEqual({ active: false });
    const missingResource = await introspect({ token: web.accessToken }, mcpAppToken);
    expect([missingResource.status, missingResource.body.error]).toEqual([400, "invalid_request"]);

    // 3b. App tokens (bapp_) and access tokens (bat_) never stand in for each other: the
    //     management API refuses an access token, introspection and userinfo refuse an app token
    expect(mcpAppToken).toMatch(/^bapp_[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{43}$/);
    expect(await apiGet(request, "/api/v1/orgs", web.accessToken)).toEqual({
      status: 401,
      body: { error: "unauthorized", error_description: "Not an app token" },
    });
    expect(await active(mcpAppToken, mcpApp.origin)).toEqual({ active: false });
    expect((await apiGet(request, "/oauth/userinfo", mcpAppToken)).status).toBe(401);

    // 4. KV serves known tokens without touching RegistryDO; only cache misses are rate limited.
    //    Misses spend the per-IP budget until they are refused; hits still pass after that.
    const limited = rateLimited(`203.0.113.${(uniq % 200) + 10}`);
    await expectRateLimited(RATE_LIMIT_BUDGETS.oauthIntrospectMissIp, 200, (i) =>
      request.post(`${BASE}/oauth/introspect`, {
        headers: { ...limited, Authorization: `Bearer ${mcpAppToken}` },
        form: { token: `bat_miss${uniq}${i}`, resource: mcpApp.origin },
      }),
    );
    for (let i = 0; i < 3; i++) {
      const hit = await introspect({ token: web.accessToken, resource: mcpApp.origin }, mcpAppToken, limited);
      expect([hit.status, hit.body.active]).toEqual([200, true]);
    }

    // 5. Agent tokens are opaque too, and introspect for the app's resource
    const agent = await mcpApp.client.createClient({
      client_name: "Opaque Agent",
      client_type: "confidential",
      grant_types: ["client_credentials"],
      scopes: ["mcp:read"],
      allowed_resources: [mcpResource],
      agent_name: "Opaque Bot",
    });
    const agentToken = (app: TestApp, client: { client_id: string; client_secret?: string }) =>
      app.client.getClientCredentialsToken({
        clientId: client.client_id,
        clientSecret: client.client_secret!,
        resource: `${app.origin}/mcp`,
      });
    const opaqueAgent = await agentToken(mcpApp, agent);
    expect(opaqueAgent.accessToken).toMatch(/^bat_[A-Za-z0-9_-]{43}$/);
    expect(opaqueAgent.claims).toMatchObject({
      sub: `agt_${agent.client_id}`,
      aud: mcpResource,
      client_id: agent.client_id,
      actor_type: "agent",
      app_role: "member",
      scope: "mcp:read",
      agent_name: "Opaque Bot",
    });
    // Agent tokens have no user: /oauth/userinfo refuses them
    expect((await apiGet(request, "/oauth/userinfo", opaqueAgent.accessToken)).status).toBe(401);

    // 6. Revocation takes effect for introspection and verifyAccessToken, and is idempotent
    const revoke = async (token: string) =>
      (await request.post(`${BASE}/oauth/revoke`, { form: { token } })).status();
    expect(await revoke(opaqueAgent.accessToken)).toBe(200);
    expect(await active(opaqueAgent.accessToken, mcpResource)).toEqual({ active: false });
    await expect(
      mcpApp.client.verifyAccessToken(opaqueAgent.accessToken, { resource: mcpResource }),
    ).rejects.toMatchObject({ code: "invalid_token", status: 401 });
    expect(await revoke(opaqueAgent.accessToken)).toBe(200);
    expect(await revoke(web.accessToken)).toBe(200);
    expect(await active(web.accessToken, mcpApp.origin)).toEqual({ active: false });

    // 7. An app whose policy sets access_token_format: "jwt" gets ML-DSA-65 at+jwt tokens for its
    //    resources: they still introspect, and verify offline without the origin key
    const jwtApp = await local.app({ accessTokenFormat: "jwt", roles });
    const jwtAgent = await jwtApp.client.createClient({
      client_name: "JWT Agent",
      client_type: "confidential",
      grant_types: ["client_credentials"],
      scopes: ["mcp:read"],
      allowed_resources: [`${jwtApp.origin}/mcp`],
    });
    const jwtToken = await agentToken(jwtApp, jwtAgent);
    const [header] = jwtToken.accessToken.split(".");
    expect(jwtToken.accessToken.split(".")).toHaveLength(3);
    expect(JSON.parse(Buffer.from(header, "base64url").toString("utf8"))).toMatchObject({
      typ: "at+jwt",
      alg: "ML-DSA-65",
    });
    expect(await active(jwtToken.accessToken, `${jwtApp.origin}/mcp`, await jwtApp.client.getAppToken())).toMatchObject({
      active: true,
      sub: `agt_${jwtAgent.client_id}`,
      jti: jwtToken.claims?.jti,
    });
    const resourceServerWithoutKey = new BouncerClient({ issuer: BASE, privateApp: false, origin: jwtApp.origin });
    expect(
      (await resourceServerWithoutKey.verifyAccessToken(jwtToken.accessToken, { resource: `${jwtApp.origin}/mcp` })).sub,
    ).toBe(`agt_${jwtAgent.client_id}`);
  });

  test("22. Global waitlist bypass: the superadmin lists emails and domains that skip every app's waitlist, an admin's denial still wins, and removal stops new users only", async ({
    browser,
    page,
    request,
    local,
  }) => {
    const ts = Date.now();
    const domain = `bypass-${ts}.test`;
    const vipEmail = `vip-${ts}@public.test`;
    const domainEmail = `dev@${domain}`;
    const deniedEmail = `denied@${domain}`;
    const lateEmail = `late@${domain}`;
    const queuedEmail = `queued-${ts}@public.test`;
    const adminEmail = `bypass-admin-${ts}@founder.test`;

    // Two unrelated invite-only apps.
    const first = await local.app({
      waitlist: true,
      waitlistMode: "app",
      admins: [adminEmail],
      offlineAccess: true,
    });
    const second = await local.app({ waitlist: true, waitlistMode: "app" });

    async function signInAs(email: string, app: TestApp) {
      const ctx = await browser.newContext();
      try {
        const userPage = await ctx.newPage();
        await signInWithMagicLink(userPage, request, email);
        return await signInToApp(userPage, app);
      } finally {
        await ctx.close();
      }
    }

    // The superadmin manages the list in the console's Superadmin tab.
    await signInWithMagicLink(page, request, SUPERADMIN);
    // Until the list has loaded, the card never claims it is empty: hold its request back.
    let releaseList!: () => void;
    const listHeld = new Promise<void>((resolve) => (releaseList = resolve));
    let heldRequests = 0;
    await page.route("**/_serverFn/**", async (route) => {
      if (devServerFnExport(route.request().url())?.startsWith("listWaitlistBypassFn")) {
        heldRequests++;
        await listHeld;
      }
      await route.fallback();
    });
    await page.goto(`${BASE}/`);
    await page.getByTestId("tab-superadmin").click();
    const card = page.getByTestId("waitlist-bypass-card");
    await expect.poll(() => heldRequests).toBeGreaterThan(0);
    await expect(card.getByTestId("waitlist-bypass-list-loading")).toBeVisible();
    await expect(card).toContainText("Global waitlist bypass (…)");
    await expect(card.getByTestId("waitlist-bypass-empty")).toHaveCount(0);
    releaseList();
    await expect(card.getByTestId("waitlist-bypass-list-loading")).toHaveCount(0);
    await expect(card).not.toContainText("(…)");
    await page.unrouteAll({ behavior: "wait" });

    const entryInput = card.getByTestId("waitlist-bypass-entry-input");
    async function submitEntry(entry: string, note = "") {
      await entryInput.fill(entry);
      await card.getByTestId("waitlist-bypass-note-input").fill(note);
      await card.getByTestId("waitlist-bypass-add-button").click();
    }
    async function addEntry(entry: string, note = "") {
      await submitEntry(entry, note);
      await expect(entryInput).toHaveValue(""); // cleared once added
    }

    try {
      await submitEntry("com");
      await expect(card.getByTestId("waitlist-bypass-error")).toContainText("public suffix");

      await addEntry(`@${domain.toUpperCase()}`, "e2e partner");
      await addEntry(vipEmail.toUpperCase());
      await expect(card.getByTestId(`waitlist-bypass-row-${domain}`)).toContainText("Domain");
      await expect(card.getByTestId(`waitlist-bypass-row-${domain}`)).toContainText("e2e partner");
      await expect(card.getByTestId(`waitlist-bypass-row-${vipEmail}`)).toContainText("Email");

      // Listed domain and listed email skip both apps' waitlists as members; others still queue.
      for (const app of [first, second]) {
        const byDomain = await signInAs(domainEmail, app);
        expect(byDomain.user.waitlisted).toBe(false);
        expect(byDomain.user.appRole).toBe("member");
        expect((await signInAs(vipEmail, app)).user.waitlisted).toBe(false);
      }
      expect((await signInAs(queuedEmail, first)).user.waitlisted).toBe(true);

      // An app admin's explicit denial beats the global list.
      const denied = await signInAs(deniedEmail, first);
      expect(denied.user.waitlisted).toBe(false);
      const adminCtx = await browser.newContext();
      try {
        const adminPage = await adminCtx.newPage();
        await signInWithMagicLink(adminPage, request, adminEmail);
        await signInToApp(adminPage, first);
        await openConsoleApp(adminPage, first.origin);
        await adminPage.getByTestId(`deny-member-${deniedEmail}`).click();
        await expect(adminPage.getByTestId(`member-status-${deniedEmail}`)).toHaveText("denied");
      } finally {
        await adminCtx.close();
      }
      await expect(first.client.refresh({ refreshToken: denied.refreshToken! })).rejects.toMatchObject({
        code: "access_denied",
      });

      // Removing the domain queues new users from it, and keeps those it already let in.
      await card.getByTestId(`waitlist-bypass-remove-${domain}`).click();
      await expect(card.getByTestId(`waitlist-bypass-row-${domain}`)).toHaveCount(0);
      expect((await signInAs(lateEmail, first)).user.waitlisted).toBe(true);
      expect((await signInAs(domainEmail, first)).user.waitlisted).toBe(false);
    } finally {
      for (const entry of [domain, vipEmail]) {
        const remove = card.getByTestId(`waitlist-bypass-remove-${entry}`);
        if (await remove.count()) await remove.click();
        await expect(card.getByTestId(`waitlist-bypass-row-${entry}`)).toHaveCount(0);
      }
    }
  });

  test("23. Private apps: an origin Bouncer cannot reach registers its document, signs users in as an unverified app, serves its keyless CLI, keeps tenants apart by key, and runs on a non-loopback http origin", async ({
    page,
    request,
    local,
  }) => {
    const email = `private-${Date.now()}@example.com`;
    await signInWithMagicLink(page, request, email);

    // 23a. A private app on loopback: the SDK registers its document; Bouncer never fetches it.
    const app = await local.app({ privateApp: true, name: "Flamingo", nativeClients: true, offlineAccess: true });
    const clientId = await app.client.getClientId();
    expect(clientId).toMatch(/^urn:bouncer:private:[A-Za-z0-9_-]{43}$/);
    const auth = await signInToApp(page, app, {
      beforeContinue: async (p) => {
        await expect(p.getByTestId("unverified-badge")).toBeVisible();
        await expect(p.getByTestId("unverified-notice")).toContainText("“Flamingo”");
        await expect(p.getByTestId("unverified-notice")).toContainText(app.origin);
        await expect(p.getByTestId("unverified-notice")).toContainText("on this device");
        // The title is where it runs, never the name it claims.
        await expect(p.getByTestId("authorize-hostname")).toContainText(new URL(app.origin).hostname);
        await expect(p.getByTestId("authorize-hostname")).not.toContainText("Flamingo");
        await expect(p.getByTestId("unencrypted-notice")).toHaveCount(0);
      },
    });
    expect(app.requests.filter((r) => r.startsWith("/.well-known/bouncer.json"))).toEqual([]);
    expect(auth.claims.aud).toBe(clientId);
    expect(auth.user.sub).toMatch(/^usr_/);
    expect(auth.claims).not.toHaveProperty("client_auth");
    const refreshed = await app.client.refresh({ refreshToken: auth.refreshToken! });
    expect(refreshed.user.sub).toBe(auth.user.sub);
    // Its access tokens are for its client_id, introspected with its own app token.
    const at = await app.client.verifyAccessToken(auth.accessToken);
    expect(at).toMatchObject({ aud: clientId, client_id: clientId, sub: auth.user.sub });
    // The management API works with its app token.
    const org = await app.client.createOrg({ name: "Private Org" }, { actSub: auth.user.sub });
    expect((await app.client.listOrgs({ actSub: auth.user.sub })).map((o) => o.organization.id)).toContain(org.id);

    // 23b. A keyless CLI learns the client_id from the app itself and signs in with device login.
    const cli = new BouncerClient({ issuer: BASE, origin: app.origin, offlineAccess: true });
    expect(await cli.getClientId()).toBe(clientId);
    const device = await cli.startDeviceLogin();
    const polling = cli.pollDeviceLogin({ deviceCode: device.device_code, intervalSec: 1 });
    await page.goto(device.verification_uri_complete);
    await expect(page.getByTestId("device-approve-card")).toBeVisible();
    await expect(page.getByTestId("device-requester-unverified")).toBeVisible();
    await expect(page.getByTestId("device-requester-notice")).toContainText("“Flamingo”");
    await page.getByTestId("device-approve-button").click();
    await expect(page.getByTestId("device-approved")).toBeVisible();
    const deviceAuth = await polling;
    expect(deviceAuth.claims).toMatchObject({ aud: clientId, client_auth: "none" });
    expect(deviceAuth.user.sub).toBe(auth.user.sub);

    // A URL is never a private app's resource, even on the origin it claims.
    const resourceStart = await request.post(`${BASE}/oauth/device_authorization`, {
      form: { client_id: clientId, scope: "openid", resource: `${app.origin}/mcp` },
    });
    expect(resourceStart.status()).toBe(400);
    expect(await resourceStart.json()).toMatchObject({ error: "invalid_target" });

    // A static PKCE client of the private app is named as its client, signs users in to it, and
    // its tokens are for the app's client_id (so the app can introspect them).
    const listener = await local.loopback();
    const desktop = await app.client.createClient({
      client_name: "Flamingo Desktop",
      client_type: "public",
      grant_types: ["authorization_code"],
      redirect_uris: [`${listener.origin}/callback`],
    });
    const pkce = await generatePkcePair();
    const authorizeUrl = new URL(`${BASE}/oauth/authorize`);
    for (const [k, v] of Object.entries({
      response_type: "code",
      client_id: desktop.client_id,
      redirect_uri: `${listener.origin}/callback`,
      scope: "openid",
      state: "desktop-state",
      code_challenge: pkce.codeChallenge,
      code_challenge_method: "S256",
    })) {
      authorizeUrl.searchParams.set(k, v);
    }
    await page.goto(authorizeUrl.toString());
    await expect(page.getByTestId("unverified-badge")).toBeVisible();
    await expect(page.getByTestId("authorize-hostname")).toContainText("Flamingo Desktop (client of Flamingo (unverified app at");
    await page.getByTestId("authorize-continue-button").click();
    await page.waitForURL((u) => u.origin === listener.origin && u.pathname === "/callback");
    const desktopCode = listener.callbacks().at(-1)!.searchParams.get("code")!;
    const desktopToken = await postToken(request, {
      grant_type: "authorization_code",
      client_id: desktop.client_id,
      code: desktopCode,
      redirect_uri: `${listener.origin}/callback`,
      code_verifier: pkce.codeVerifier,
    });
    expect(desktopToken.status).toBe(200);
    const desktopAt = await app.client.verifyAccessToken(String(desktopToken.body.access_token));
    expect(desktopAt).toMatchObject({ aud: clientId, client_id: desktop.client_id, sub: auth.user.sub });

    // 23c. Another key on the same origin is another app: another client_id, another sub, and
    //      no view of the first app's tokens.
    const firstAppToken = await app.client.getAppToken();
    await app.rotate({ privateApp: true, name: "Flamingo", offlineAccess: true });
    const otherId = await app.client.getClientId();
    expect(otherId).not.toBe(clientId);
    const other = await signInToApp(page, app);
    expect(other.claims.aud).toBe(otherId);
    expect(other.user.sub).not.toBe(auth.user.sub);
    const introspect = async (appToken: string, resource: string) =>
      (
        await request.post(`${BASE}/oauth/introspect`, {
          headers: { Authorization: `Bearer ${appToken}` },
          form: { token: auth.accessToken, resource },
        })
      ).json();
    const otherAppToken = await app.client.getAppToken();
    expect(await introspect(otherAppToken, clientId)).toEqual({ active: false });
    expect(await introspect(otherAppToken, otherId)).toEqual({ active: false });
    expect(await introspect(firstAppToken, clientId)).toMatchObject({ active: true, sub: auth.user.sub });

    // 23d. A private app on a non-loopback origin over plain http (insecureHttp), using only the
    //      SDK web layer: Bouncer warns that it is unverified and unencrypted.
    const lan = await local.app({
      privateApp: true,
      insecureHttp: true,
      host: PRIVATE_TEST_HOST,
      name: "LAN Flamingo",
      web: {},
    });
    await page.goto(`${lan.origin}/auth/login`);
    await expect(page.getByTestId("authorize-card")).toBeVisible();
    await expect(page.getByTestId("unverified-notice")).toContainText(lan.origin);
    await expect(page.getByTestId("unverified-notice")).toContainText("cannot reach or check");
    await expect(page.getByTestId("unencrypted-notice")).toBeVisible();
    await page.getByTestId("authorize-continue-button").click();
    await page.waitForURL((u) => u.origin === lan.origin && u.pathname === "/");
    await page.goto(`${lan.origin}/me`);
    const me = JSON.parse((await page.locator("body").textContent()) ?? "{}") as { user: { sub: string } };
    expect(me.user.sub).toMatch(/^usr_/);
    expect(me.user.sub).not.toBe(auth.user.sub);
  });

  test("24. Audit logs: global (superadmin-only) and per-app (superadmin & app admin), plus management API", async ({
    browser,
    request,
    local,
  }) => {
    const uniq = Date.now();
    const appAdminEmail = `audit-admin-${uniq}@example.com`;
    const memberEmail = `audit-member-${uniq}@example.com`;

    const appA = await local.app({
      name: `Audit App A ${uniq}`,
      admins: [appAdminEmail],
    });
    const appB = await local.app({
      name: `Audit App B ${uniq}`,
    });

    // 1. Trigger events on App B (superadmin signs into App B so App B exists with events)
    const superCtx = await browser.newContext();
    const superPage = await superCtx.newPage();
    await signInWithMagicLink(superPage, request, SUPERADMIN);
    await signInToApp(superPage, appB);

    // 2. App Admin signs into App A, regular member signs into App A
    const adminCtx = await browser.newContext();
    const adminPage = await adminCtx.newPage();
    await signInWithMagicLink(adminPage, request, appAdminEmail);
    const adminLoginA = await signInToApp(adminPage, appA);

    const memberCtx = await browser.newContext();
    const memberPage = await memberCtx.newPage();
    await signInWithMagicLink(memberPage, request, memberEmail);
    const memberLoginA = await signInToApp(memberPage, appA);

    // 3. App Admin opens Bouncer Console: must NOT see global Audit Logs tab
    await adminPage.goto(`${BASE}/`);
    await expect(adminPage.getByTestId("tab-apps")).toBeVisible();
    await expect(adminPage.getByTestId("tab-global-audit-logs")).toHaveCount(0);
    await expect(adminPage.getByTestId("tab-superadmin")).toHaveCount(0);

    // 4. App Admin opens App A, changes a member's status, and inspects App A's Audit Log tab
    await openConsoleApp(adminPage, appA.origin);
    const appAId = new URL(adminPage.url()).pathname.split("/").pop()!;

    await expect(adminPage.getByTestId(`member-row-${memberEmail}`)).toBeVisible();
    await adminPage.getByTestId(`deny-member-${memberEmail}`).click();
    await expect(adminPage.getByTestId(`member-status-${memberEmail}`)).toHaveText("denied");
    await adminPage.getByTestId(`approve-member-${memberEmail}`).click();
    await expect(adminPage.getByTestId(`member-status-${memberEmail}`)).toHaveText("approved");

    await adminPage.getByTestId("app-tab-audit-logs").click();
    const appAPanel = adminPage.getByTestId("app-audit-logs-panel");
    await expect(appAPanel).toBeVisible();
    await expect(
      appAPanel.locator('[data-testid="audit-log-row"][data-audit-action="member.status_changed"]').first(),
    ).toContainText(memberEmail);
    await expect(
      appAPanel.locator('[data-testid="audit-log-row"][data-audit-action="oauth.token_issued"]').first(),
    ).toBeVisible();
    // Per-app log must never contain global-only auth events or App B events
    await expect(
      appAPanel.locator('[data-testid="audit-log-row"][data-audit-action="auth.login_magic_link"]'),
    ).toHaveCount(0);
    await expect(appAPanel).not.toContainText(`Audit App B ${uniq}`);

    // 5. Management API: /api/v1/audit-logs allows the app itself and app admins, forbids regular members,
    //    and preserves pairwise identity (no raw user emails, email domains, or platform-wide u_ IDs).
    const appAToken = await appA.client.getAppToken();
    const apiAsApp = await apiGet(request, "/api/v1/audit-logs?limit=20", appAToken);
    expect(apiAsApp.status).toBe(200);
    const rawApiJson = JSON.stringify(apiAsApp.body);
    expect(rawApiJson).not.toContain(appAdminEmail);
    expect(rawApiJson).not.toContain(memberEmail);

    const appAApiEntries = apiAsApp.body.data as Array<{
      action: string;
      app_id: string;
      actor: { type: string; id: string | null; label: string | null; email?: unknown };
      target: { type: string | null; id: string | null; label: string | null } | null;
    }>;
    const statusApiEntry = appAApiEntries.find((e) => e.action === "member.status_changed");
    expect(statusApiEntry).toBeDefined();
    expect(statusApiEntry!.actor.id).toBe(adminLoginA.claims.sub);
    expect(statusApiEntry!.actor.label).toBe(adminLoginA.claims.sub);
    expect("email" in statusApiEntry!.actor).toBe(false);
    expect(statusApiEntry!.target?.label).toBeNull();
    expect(appAApiEntries.every((e) => e.app_id === appAId)).toBe(true);

    // Search must not allow probing hidden user emails via /api/v1/audit-logs
    const emailProbe = await apiGet(
      request,
      `/api/v1/audit-logs?search=${encodeURIComponent(memberEmail)}`,
      appAToken,
    );
    expect(emailProbe.status).toBe(200);
    expect(emailProbe.body.data).toEqual([]);

    // Partial/malformed pagination cursors must be rejected with 400
    const badCursor1 = await apiGet(request, "/api/v1/audit-logs?before_id=aud_1", appAToken);
    expect(badCursor1.status).toBe(400);
    const badCursor2 = await apiGet(
      request,
      "/api/v1/audit-logs?before_created_at=&before_id=aud_1",
      appAToken,
    );
    expect(badCursor2.status).toBe(400);

    const apiAsAdminRes = await request.get(`${BASE}/api/v1/audit-logs?category=member`, {
      headers: {
        Authorization: `Bearer ${appAToken}`,
        "Bouncer-Act-Sub": adminLoginA.claims.sub,
      },
    });
    expect(apiAsAdminRes.status()).toBe(200);
    const adminEntries = ((await apiAsAdminRes.json()) as { data: Array<{ action: string }> }).data;
    expect(adminEntries.some((e) => e.action === "member.status_changed")).toBe(true);

    const apiAsMemberRes = await request.get(`${BASE}/api/v1/audit-logs`, {
      headers: {
        Authorization: `Bearer ${appAToken}`,
        "Bouncer-Act-Sub": memberLoginA.claims.sub,
      },
    });
    expect(apiAsMemberRes.status()).toBe(403);

    // Signing out ends the member's browser session but preserves both sign-in events.
    await memberPage.goto(`${BASE}/oauth/logout`);
    await expect(memberPage.getByTestId("logged-out-banner")).toBeVisible();

    // 6. Superadmin sees Global Audit Logs (including global auth events + both App A and App B)
    await openConsoleApp(superPage, appB.origin);
    const appBId = new URL(superPage.url()).pathname.split("/").pop()!;

    await superPage.goto(`${BASE}/`);
    await superPage.getByTestId("tab-superadmin").click();
    const history = superPage.getByTestId("sign-in-history");
    const signIns = history.getByTestId("sign-in-row");
    const memberSignIns = signIns.filter({ hasText: memberEmail });
    await expect(memberSignIns).toHaveCount(2);
    await expect(memberSignIns.first()).toContainText(appA.origin);
    await expect(memberSignIns.last()).toContainText("Email link");
    await expect(signIns.filter({ hasText: appB.origin })).toContainText(SUPERADMIN);
    const appFilter = history.getByRole("combobox", { name: "Filter by app" });
    await appFilter.selectOption({ label: "App sign-ins only" });
    await expect(memberSignIns).toHaveCount(1);
    await expect(memberSignIns).toContainText(appA.origin);
    await expect(signIns.filter({ hasText: appB.origin })).toContainText(SUPERADMIN);
    await appFilter.selectOption(appAId);
    await expect(signIns).toHaveCount(2);
    await expect(history).toContainText(appAdminEmail);
    await history.getByTestId("audit-log-search").fill(memberEmail);
    await expect(signIns).toHaveCount(1);
    await expect(signIns).toContainText(memberEmail);

    await expect(superPage.getByTestId("tab-global-audit-logs")).toBeVisible();
    await superPage.getByTestId("tab-global-audit-logs").click();

    const globalPanel = superPage.getByTestId("global-audit-logs-panel");
    await expect(globalPanel).toBeVisible();
    await expect(
      globalPanel
        .locator(
          `[data-testid="audit-log-row"][data-audit-action="member.status_changed"][data-audit-app-id="${appAId}"]`,
        )
        .first(),
    ).toContainText(memberEmail);
    await expect(
      globalPanel
        .locator(
          `[data-testid="audit-log-row"][data-audit-action="oauth.token_issued"][data-audit-app-id="${appBId}"]`,
        )
        .first(),
    ).toBeVisible();
    await expect(
      globalPanel.locator('[data-testid="audit-log-row"][data-audit-action="auth.login_magic_link"]').first(),
    ).toBeVisible();

    // Filter global logs to global-only events
    await globalPanel.getByTestId("audit-log-app-filter").selectOption("__global__");
    await expect(
      globalPanel.locator('[data-testid="audit-log-row"][data-audit-action="auth.login_magic_link"]').first(),
    ).toBeVisible();
    await expect(
      globalPanel.locator('[data-testid="audit-log-row"][data-audit-action="member.status_changed"]'),
    ).toHaveCount(0);

    // Filter global logs to App A
    await globalPanel.getByTestId("audit-log-app-filter").selectOption(appAId);
    await expect(
      globalPanel.locator('[data-testid="audit-log-row"][data-audit-action="member.status_changed"]').first(),
    ).toContainText(memberEmail);

    // 7. Superadmin can also open App A and view its per-app Audit Log tab, while App Admin cannot open App B
    await openConsoleApp(superPage, appA.origin);
    await superPage.getByTestId("app-tab-audit-logs").click();
    await expect(
      superPage
        .getByTestId("app-audit-logs-panel")
        .locator('[data-testid="audit-log-row"][data-audit-action="member.status_changed"]')
        .first(),
    ).toContainText(memberEmail);

    // App Admin trying to navigate to App B is blocked
    await adminPage.goto(`${BASE}/apps/${appBId}`);
    await expect(adminPage.getByText(/Forbidden/i)).toBeVisible();
    await expect(adminPage.getByTestId("app-tab-audit-logs")).toHaveCount(0);

    await superCtx.close();
    await adminCtx.close();
    await memberCtx.close();
  });

  test("25. Login bot detection (especially for new users), IP-locked 6-digit codes, and security headers", async ({
    browser,
    request,
  }) => {
    const uniq = Date.now();
    await clearOutbox(request);

    // 1. Auth routes carry strict security headers (clickjacking, nosniff, no-referrer, no-store)
    const loginRes = await request.get(`${BASE}/login`);
    expect(loginRes.headers()["x-frame-options"]).toBe("DENY");
    expect(loginRes.headers()["x-content-type-options"]).toBe("nosniff");
    expect(loginRes.headers()["referrer-policy"]).toBe("no-referrer");
    expect(loginRes.headers()["cache-control"]).toBe("no-store");

    // 2. Disposable email & honeypot are blocked on /login before sending any email
    const ctx = await browser.newContext({
      extraHTTPHeaders: { "cf-connecting-ip": "203.0.113.80" },
    });
    try {
      const page = await ctx.newPage();
      await page.goto(`${BASE}/login`);
      await page.locator('form[data-hydrated="true"]').waitFor({ state: "visible" });

      await page.getByTestId("email-input").fill(`bot-${uniq}@mailinator.com`);
      await page.getByTestId("send-magic-link-button").click();
      await expect(page.getByTestId("magic-start-error")).toContainText(/disposable/i);

      await page.getByTestId("email-input").fill(`honeypot-${uniq}@example.com`);
      await page.getByTestId("login-honeypot").fill("https://spam.example", { force: true });
      await page.getByTestId("send-magic-link-button").click();
      await expect(page.getByTestId("magic-start-error")).toBeVisible();
      await page.getByTestId("login-honeypot").fill("", { force: true });

      // 3. New-user bot heuristics block Playwright (navigator.webdriver=true) when enforced
      const botCtx = await browser.newContext({
        extraHTTPHeaders: {
          "cf-connecting-ip": "203.0.113.81",
          "x-bouncer-enforce-bot-check": "1",
        },
      });
      try {
        const botPage = await botCtx.newPage();
        await botPage.goto(`${BASE}/login`);
        await botPage.locator('form[data-hydrated="true"]').waitFor({ state: "visible" });
        await botPage.getByTestId("email-input").fill(`newbot-${uniq}@example.com`);
        await botPage.getByTestId("send-magic-link-button").click();
        await expect(botPage.getByTestId("magic-start-error")).toBeVisible();
      } finally {
        await botCtx.close();
      }

      // 4. 6-digit sign-in code is locked to the IP address that requested it
      const email = `iplock-${uniq}@example.com`;
      await page.getByTestId("email-input").fill(email);
      await page.getByTestId("send-magic-link-button").click();
      await expect(page.getByTestId("magic-check-email")).toBeVisible();

      const mail = await waitForEmail(request, email, (m) => m.meta?.type === "magic_link");
      const code = mail.meta!.code!;
      expect(code).toMatch(/^\d{6}$/);

      // Switch client IP before typing the 6-digit code -> must be rejected
      await ctx.setExtraHTTPHeaders({ "cf-connecting-ip": "198.51.100.80" });
      await page.getByTestId("magic-code-input").fill(code);
      await expect(page.getByTestId("magic-code-error")).toContainText(/same IP address/i);

      // Switch back to the initiating IP and re-enter the code -> succeeds and sets bouncer_known
      await ctx.setExtraHTTPHeaders({ "cf-connecting-ip": "203.0.113.80" });
      await page.getByTestId("magic-code-input").fill("");
      await page.getByTestId("magic-code-input").fill(code);
      await page.waitForURL((u) => u.pathname === "/");

      const cookies = await ctx.cookies(BASE);
      expect(cookies.find(isBouncerSessionCookie)?.httpOnly).toBe(true);
      expect(cookies.find((c) => c.name === "bouncer_known")?.httpOnly).toBe(true);
    } finally {
      await ctx.close();
    }
  });
});
