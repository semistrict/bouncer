import { createServer } from "node:http";
import { type APIRequestContext, type Page, expect, test } from "@playwright/test";
import jsQR from "jsqr";
import { PNG } from "pngjs";
import {
  BouncerClient,
  BouncerError,
  type DeviceAuthorizationResponse,
  type TokenResponse,
  computeBouncerPolicy,
  generateOriginKeyPair,
  generatePkcePair,
  hashAdminEmail,
  signAppAuthToken,
  verifyAccessToken,
} from "../packages/client/src";
import { BASE } from "./base-url";

const SUPERADMIN = "ramon@echophase.com";

interface DevEmail {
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

async function waitForEmail(
  request: APIRequestContext,
  email: string,
  predicate?: (msg: DevEmail) => boolean,
): Promise<DevEmail> {
  const deadline = Date.now() + 10_000;
  while (Date.now() < deadline) {
    const res = await request.get(`${BASE}/api/dev/outbox?email=${encodeURIComponent(email)}`);
    if (res.ok()) {
      const data = (await res.json()) as { messages: DevEmail[] };
      const found = data.messages.find((m) => (predicate ? predicate(m) : true));
      if (found) return found;
    }
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error(`Timed out waiting for email to ${email}`);
}

async function clearOutbox(request: APIRequestContext) {
  await request.delete(`${BASE}/api/dev/outbox`);
}

/**
 * Decodes the scan sign-in QR code from the pixels on screen, as a phone camera would.
 * A capture that lands while the code is changing is retried.
 */
async function readScanQr(page: Page): Promise<string> {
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

async function signInWithMagicLink(
  page: Page,
  request: APIRequestContext,
  email: string,
  rememberMe = false,
) {
  await clearOutbox(request);
  await page.goto("/login");
  await page.locator('form[data-hydrated="true"]').waitFor({ state: "visible" });
  await page.getByTestId("email-input").fill(email);
  const checkbox = page.getByTestId("remember-me-checkbox");
  const isChecked = await checkbox.getAttribute("data-state");
  if (rememberMe && isChecked !== "checked") {
    await checkbox.click();
  } else if (!rememberMe && isChecked === "checked") {
    await checkbox.click();
  }
  await page.getByTestId("send-magic-link-button").click();
  await expect(page.getByTestId("magic-check-email")).toBeVisible();

  const mail = await waitForEmail(request, email, (m) => m.meta?.type === "magic_link");
  expect(mail.meta?.magicLink).toBeTruthy();
  await page.goto(mail.meta!.magicLink!);
  await page.waitForURL((url) => !url.pathname.startsWith("/magic"));
}

test.describe("Bouncer end-to-end (Drizzle + Durable Objects + Workers RPC)", () => {
  test("1. OIDC discovery and Post-Quantum ML-DSA-65 JWKS endpoints", async ({ request }) => {
    const discRes = await request.get(`${BASE}/.well-known/openid-configuration`);
    expect(discRes.ok()).toBeTruthy();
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
    expect(disc.origin_auth_alg_values_supported).toEqual(["ML-DSA-65"]);
    expect(disc.code_challenge_methods_supported).toEqual(["S256"]);
    expect(disc.scopes_supported).toEqual(["openid", "offline_access"]);
    expect(disc.grant_types_supported).toEqual([
      "authorization_code",
      "refresh_token",
      "client_credentials",
      "urn:ietf:params:oauth:grant-type:device_code",
    ]);
    expect(disc.registration_endpoint).toBe(`${BASE}/oauth/register`);
    expect(disc.token_endpoint_auth_methods_supported).toEqual([
      "none",
      "client_secret_basic",
      "client_secret_post",
    ]);
    expect(disc.client_id_metadata_document_supported).toBe(true);

    // RFC 8414 OAuth Authorization Server Metadata
    const rfc8414Res = await request.get(`${BASE}/.well-known/oauth-authorization-server`);
    expect(rfc8414Res.ok()).toBeTruthy();
    const rfc8414 = (await rfc8414Res.json()) as Record<string, unknown>;
    expect(rfc8414.issuer).toBe(BASE);
    expect(rfc8414.authorization_endpoint).toBe(`${BASE}/oauth/authorize`);
    expect(rfc8414.token_endpoint).toBe(`${BASE}/oauth/token`);
    expect(rfc8414.registration_endpoint).toBe(`${BASE}/oauth/register`);
    expect(rfc8414.jwks_uri).toBe(`${BASE}/.well-known/jwks.json`);
    expect(rfc8414.revocation_endpoint).toBe(`${BASE}/oauth/revoke`);
    expect(rfc8414.grant_types_supported).toEqual([
      "authorization_code",
      "refresh_token",
      "client_credentials",
      "urn:ietf:params:oauth:grant-type:device_code",
    ]);
    expect(rfc8414.code_challenge_methods_supported).toEqual(["S256"]);
    expect(rfc8414.token_endpoint_auth_methods_supported).toEqual([
      "none",
      "client_secret_basic",
      "client_secret_post",
    ]);
    expect(rfc8414.client_id_metadata_document_supported).toBe(true);

    const jwksRes = await request.get(`${BASE}/.well-known/jwks.json`);
    expect(jwksRes.ok()).toBeTruthy();
    const jwks = (await jwksRes.json()) as {
      keys: Array<{ kty: string; alg: string; pub: string; kid: string }>;
    };
    expect(jwks.keys.length).toBeGreaterThanOrEqual(1);
    expect(jwks.keys[0].kty).toBe("AKP");
    expect(jwks.keys[0].alg).toBe("ML-DSA-65");
    expect(jwks.keys[0].pub).toBeTruthy();
    expect(jwks.keys[0].kid).toBeTruthy();
  });

  test("2. Magic link sign-in, session-only cookie, single-use link, and invite-only console gate", async ({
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
    const sessionCookie = cookies.find((c) => c.name === "bouncer_session");
    expect(sessionCookie).toBeTruthy();
    expect(sessionCookie!.httpOnly).toBe(true);
    expect(sessionCookie!.expires).toBe(-1);

    // Reusing the same magic link must fail
    await page.goto(link);
    await expect(page.getByText(/already been used/i)).toBeVisible();
  });

  test("3. 6-digit code auto-submits on 6th digit (no Verify button) and sets persistent Remember Me cookie", async ({
    page,
    request,
    context,
  }) => {
    await clearOutbox(request);
    await page.goto("/login");
    await page.locator('form[data-hydrated="true"]').waitFor({ state: "visible" });
    await page.getByTestId("email-input").fill(SUPERADMIN);
    await page.getByTestId("remember-me-checkbox").click();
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
    const sessionCookie = cookies.find((c) => c.name === "bouncer_session");
    expect(sessionCookie).toBeTruthy();
    expect(sessionCookie!.expires).toBeGreaterThan(Date.now() / 1000 + 25 * 24 * 3600);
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
  }) => {
    const userEmail = `anon-${Date.now()}@example.com`;
    await signInWithMagicLink(page, request, userEmail);

    const originA = "https://alpha.example.com";
    const originB = "https://beta.example.com";
    const clientA = new BouncerClient({
      issuer: BASE,
      origin: originA,
      redirectUri: `${originA}/cb`,
    });
    const clientB = new BouncerClient({
      issuer: BASE,
      origin: originB,
      redirectUri: `${originB}/cb`,
    });

    async function completeOAuth(client: BouncerClient) {
      const authReq = await client.createAuthorizationUrl();
      let capturedUrl = "";
      await page.route(`${client.origin}/**`, async (route) => {
        capturedUrl = route.request().url();
        await route.fulfill({ status: 200, body: "callback ok" });
      });

      await page.goto(authReq.url);
      await page.getByTestId("authorize-continue-button").click();
      await expect.poll(() => capturedUrl).toContain(`${client.origin}/cb`);
      await page.unroute(`${client.origin}/**`);

      const cb = new URL(capturedUrl);
      expect(cb.searchParams.get("state")).toBe(authReq.state);
      const code = cb.searchParams.get("code")!;
      // exchangeCode auto-verifies ML-DSA-65 + policy_hash!
      return client.exchangeCode({ code, codeVerifier: authReq.codeVerifier });
    }

    const resA = await completeOAuth(clientA);
    const resB = await completeOAuth(clientB);

    expect(resA.user.sub).toMatch(/^usr_/);
    expect(resB.user.sub).toMatch(/^usr_/);
    expect(resA.user.sub).not.toBe(resB.user.sub);
    expect((resA.claims as Record<string, unknown>).email).toBeUndefined();

    const uiA = await clientA.getUserInfo(resA.accessToken);
    expect(uiA.sub).toBe(resA.user.sub);
    expect((uiA as unknown as Record<string, unknown>).email).toBeUndefined();

    // Open-redirect attack: redirect_uri on a different origin must be rejected
    const badAuth = await clientA.createAuthorizationUrl({
      redirectUri: "https://evil.example.com/steal",
    });
    await page.goto(badAuth.url);
    await expect(page.getByTestId("authorize-invalid")).toBeVisible();
    await expect(page.getByText(/same origin/i)).toBeVisible();
  });

  test("6. Cryptographic waitlist, hashed admins, approval flow, AND policy tampering rejection", async ({
    browser,
    request,
  }) => {
    const ts = Date.now();
    const adminEmail = `admin-${ts}@example.com`;
    const memberEmail = `member-${ts}@example.com`;
    const origin = `https://waitlist-${ts}.example.com`;

    const client = new BouncerClient({
      issuer: BASE,
      origin,
      redirectUri: `${origin}/callback`,
      waitlist: true,
      admins: [adminEmail],
      offlineAccess: true,
    });

    const authReq = await client.createAuthorizationUrl();
    // Plaintext admin email must NEVER appear in the authorize URL
    expect(authReq.url).not.toContain(adminEmail);

    const memberCtx = await browser.newContext();
    const adminCtx = await browser.newContext();
    try {
      // 1) Regular user tries to sign in -> waitlisted
      const memberPage = await memberCtx.newPage();
      await signInWithMagicLink(memberPage, request, memberEmail);
      await memberPage.goto(authReq.url);
      await memberPage.getByTestId("authorize-continue-button").click();
      await expect(memberPage.getByTestId("authorize-waitlisted")).toBeVisible();

      // 2) Tampering test: attacker strips config_id from authorize URL to try bypassing waitlist
      const tamperedUrl = new URL(authReq.url);
      tamperedUrl.searchParams.delete("config_id");
      let tamperedCbUrl = "";
      await memberPage.route(`${origin}/**`, async (route) => {
        tamperedCbUrl = route.request().url();
        await route.fulfill({ status: 200, body: "tampered cb" });
      });
      await memberPage.goto(tamperedUrl.toString());
      await memberPage.getByTestId("authorize-continue-button").click();
      await expect.poll(() => tamperedCbUrl).toContain(`${origin}/callback`);
      await memberPage.unroute(`${origin}/**`);

      const tamperedCode = new URL(tamperedCbUrl).searchParams.get("code")!;
      // Client MUST automatically reject with config_mismatch!
      let caughtErr: unknown = null;
      try {
        await client.exchangeCode({
          code: tamperedCode,
          codeVerifier: authReq.codeVerifier,
        });
      } catch (err) {
        caughtErr = err;
      }
      expect(caughtErr).toBeInstanceOf(BouncerError);
      expect((caughtErr as BouncerError).code).toBe("config_mismatch");

      // 3) Admin signs into Bouncer directly -> automatically matched by hashed admin_hashes!
      const adminPage = await adminCtx.newPage();
      await signInWithMagicLink(adminPage, request, adminEmail);
      await expect(adminPage.getByText(`waitlist-${ts}.example.com`).first()).toBeVisible();
      await adminPage.getByRole("link", { name: new RegExp(`waitlist-${ts}`) }).first().click();
      await adminPage.waitForURL(/\/apps\//);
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

      // 4) Approved member retries real authorize URL -> succeeds with verified policy_hash & refreshToken!
      const authReq2 = await client.createAuthorizationUrl();
      let goodCbUrl = "";
      await memberPage.route(`${origin}/**`, async (route) => {
        goodCbUrl = route.request().url();
        await route.fulfill({ status: 200, body: "ok" });
      });
      await memberPage.goto(authReq2.url);
      await memberPage.getByTestId("authorize-continue-button").click();
      await expect.poll(() => goodCbUrl).toContain(`${origin}/callback`);
      await memberPage.unroute(`${origin}/**`);

      const memberAuth = await client.exchangeCode({
        code: new URL(goodCbUrl).searchParams.get("code")!,
        codeVerifier: authReq2.codeVerifier,
      });
      expect(memberAuth.user.role).toBe("member");
      expect(memberAuth.user.isAdmin).toBe(false);
      expect(memberAuth.claims.config_id).toBe(authReq2.configId);
      expect(memberAuth.refreshToken).toBeTruthy();

      // 5) Refresh token rotation & single-use enforcement
      const rotated = await client.refresh({ refreshToken: memberAuth.refreshToken! });
      expect(rotated.user.sub).toBe(memberAuth.user.sub);
      expect(rotated.refreshToken).toBeTruthy();
      expect(rotated.refreshToken).not.toBe(memberAuth.refreshToken);

      // Old refresh token cannot be reused
      await expect(
        client.refresh({ refreshToken: memberAuth.refreshToken! }),
      ).rejects.toMatchObject({ code: "invalid_grant" });

      // 6) Admin denies member -> future refresh MUST fail immediately with access_denied
      await adminPage.getByTestId(`deny-member-${memberEmail}`).click();
      await expect(adminPage.getByTestId(`member-status-${memberEmail}`)).toHaveText("denied");
      await expect(
        client.refresh({ refreshToken: rotated.refreshToken! }),
      ).rejects.toMatchObject({ code: "access_denied" });

      // 7) Revoking access token invalidates /oauth/userinfo
      await client.revokeToken(rotated.accessToken);
      await expect(client.getUserInfo(rotated.accessToken)).rejects.toMatchObject({
        code: "userinfo_failed",
      });

      // 8) Admin signing into the app gets role: "admin"
      const adminAuthReq = await client.createAuthorizationUrl();
      let adminCbUrl = "";
      await adminPage.route(`${origin}/**`, async (route) => {
        adminCbUrl = route.request().url();
        await route.fulfill({ status: 200, body: "ok" });
      });
      await adminPage.goto(adminAuthReq.url);
      await adminPage.getByTestId("authorize-continue-button").click();
      await expect.poll(() => adminCbUrl).toContain(`${origin}/callback`);
      await adminPage.unroute(`${origin}/**`);

      const adminAuth = await client.exchangeCode({
        code: new URL(adminCbUrl).searchParams.get("code")!,
        codeVerifier: adminAuthReq.codeVerifier,
      });
      expect(adminAuth.user.role).toBe("admin");
      expect(adminAuth.user.isAdmin).toBe(true);
    } finally {
      await memberCtx.close();
      await adminCtx.close();
    }
  });

  test("7. CLI flows: RFC 8252 localhost loopback ephemeral port AND RFC 8628 Device Code Flow", async ({
    page,
    request,
  }) => {
    const cliEmail = `cli-${Date.now()}@example.com`;
    await signInWithMagicLink(page, request, cliEmail);

    // 7a. Localhost loopback with ephemeral port
    const loopbackClient = new BouncerClient({
      issuer: BASE,
      origin: "http://127.0.0.1",
      offlineAccess: true,
    });
    const ephemeralRedirect = "http://127.0.0.1:54321/callback";
    const loopReq = await loopbackClient.createAuthorizationUrl({
      redirectUri: ephemeralRedirect,
    });

    let loopCbUrl = "";
    await page.route("http://127.0.0.1:54321/**", async (route) => {
      loopCbUrl = route.request().url();
      await route.fulfill({ status: 200, body: "cli ok" });
    });
    await page.goto(loopReq.url);
    await page.getByTestId("authorize-continue-button").click();
    await expect.poll(() => loopCbUrl).toContain(ephemeralRedirect);
    await page.unroute("http://127.0.0.1:54321/**");

    const loopAuth = await loopbackClient.exchangeCode({
      code: new URL(loopCbUrl).searchParams.get("code")!,
      codeVerifier: loopReq.codeVerifier,
      redirectUri: ephemeralRedirect,
    });
    expect(loopAuth.user.sub).toMatch(/^usr_/);
    expect(loopAuth.refreshToken).toBeTruthy();

    // 7b. RFC 8628 Device Code Flow
    const deviceClient = new BouncerClient({
      issuer: BASE,
      origin: "https://mycli.example.com",
      offlineAccess: true,
    });
    const device = await deviceClient.startDeviceLogin();
    expect(device.user_code).toMatch(/^[A-Z0-9]{4}-[A-Z0-9]{4}$/);

    // Start polling in background while user approves in browser
    const pollPromise = deviceClient.pollDeviceLogin({
      deviceCode: device.device_code,
      intervalSec: 0.25,
    });

    await page.goto(device.verification_uri_complete);
    await expect(page.getByTestId("device-approve-card")).toBeVisible();
    await page.getByTestId("device-approve-button").click();
    await expect(page.getByTestId("device-approved")).toBeVisible();

    const deviceAuth = await pollPromise;
    expect(deviceAuth.user.sub).toMatch(/^usr_/);
    expect(deviceAuth.refreshToken).toBeTruthy();
    expect(deviceAuth.claims.aud).toBe("https://mycli.example.com");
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
      expect(text).toContain("POST /oauth/config");
      expect(text.toLowerCase()).not.toContain("cloudflare");
    }

    const fullText = await (await request.get(`${BASE}/llms-full.txt`)).text();
    expect(fullText).toContain("BouncerClient");
    expect(fullText).toContain("LoginCLI");
    expect(fullText).toContain("bouncer_client");
    expect(fullText).toContain("policy_hash");

    const docRoutes = [
      "/docs",
      "/docs/typescript",
      "/docs/cli",
      "/docs/go",
      "/docs/rust",
      "/docs/oidc",
    ];

    for (const path of docRoutes) {
      await page.goto(path);
      const bodyText = (await page.locator("body").textContent()) ?? "";
      expect(bodyText.toLowerCase()).not.toContain("cloudflare");
    }

    // TypeScript docs must not show an `issuer` option
    await page.goto("/docs/typescript");
    const tsOptionsText = (await page.getByTestId("options-reference").textContent()) ?? "";
    expect(tsOptionsText).not.toMatch(/\bissuer\b/);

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
      "/docs/go",
      "/docs/rust",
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
      await laptop.getByTestId("remember-me-checkbox").click();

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
      const sessionCookie = laptopCookies.find((c) => c.name === "bouncer_session");
      expect(sessionCookie).toBeTruthy();
      expect(sessionCookie!.httpOnly).toBe(true);
      expect(sessionCookie!.expires).toBeGreaterThan(Date.now() / 1000 + 25 * 24 * 3600);
    } finally {
      await laptopCtx.close();
      await phoneCtx.close();
    }
  });

  test("9b. Scan-to-sign-in from a signed-out phone keeps the scanned code while signing in", async ({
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
      const scanUrl = await readScanQr(laptop);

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

  test("10. Rate limiting by IP address and normalized redirect_uri returns 429 with Retry-After", async ({
    request,
  }) => {
    const ts = Date.now();
    const redirectBase = `https://rl-${ts}.example.com/auth/callback`;
    const ipOctet = Math.floor(Math.random() * 200) + 10;

    // 10a. Per-redirect_uri limit: vary IP & query params so ONLY redirect_uri bucket triggers 429
    for (let i = 0; i < 3; i++) {
      const res = await request.get(
        `${BASE}/oauth/authorize?client_id=https://rl-${ts}.example.com&redirect_uri=${encodeURIComponent(`${redirectBase}?attempt=${i}`)}`,
        {
          maxRedirects: 0,
          headers: {
            "cf-connecting-ip": `198.51.${ipOctet}.${i + 1}`,
            "x-bouncer-enforce-ratelimit": "1",
            "x-bouncer-test-limit": "3",
          },
        },
      );
      expect(res.status()).toBe(302);
    }
    const blockedRedir = await request.get(
      `${BASE}/oauth/authorize?client_id=https://rl-${ts}.example.com&redirect_uri=${encodeURIComponent(`${redirectBase}?attempt=4`)}`,
      {
        maxRedirects: 0,
        headers: {
          "cf-connecting-ip": `198.51.${ipOctet}.99`,
          "x-bouncer-enforce-ratelimit": "1",
          "x-bouncer-test-limit": "3",
        },
      },
    );
    expect(blockedRedir.status()).toBe(429);
    expect(Number(blockedRedir.headers()["retry-after"])).toBeGreaterThan(0);
    const redirBody = (await blockedRedir.json()) as { error: string };
    expect(redirBody.error).toBe("rate_limit_exceeded");

    // 10b. Per-IP limit on /oauth/token across distinct clients
    const sharedIp = `203.0.${ipOctet}.${(ts % 200) + 10}`;
    for (let i = 0; i < 3; i++) {
      const res = await request.post(`${BASE}/oauth/token`, {
        headers: {
          "cf-connecting-ip": sharedIp,
          "x-bouncer-enforce-ratelimit": "1",
          "x-bouncer-test-limit": "3",
        },
        form: {
          grant_type: "refresh_token",
          refresh_token: `invalid_${i}`,
          client_id: `https://ip-${ts}-${i}.example.com`,
        },
      });
      expect(res.status()).toBe(400);
    }
    const blockedIp = await request.post(`${BASE}/oauth/token`, {
      headers: {
        "cf-connecting-ip": sharedIp,
        "x-bouncer-enforce-ratelimit": "1",
        "x-bouncer-test-limit": "3",
      },
      form: {
        grant_type: "refresh_token",
        refresh_token: "invalid_blocked",
        client_id: `https://ip-${ts}-99.example.com`,
      },
    });
    expect(blockedIp.status()).toBe(429);
    expect(Number(blockedIp.headers()["retry-after"])).toBeGreaterThan(0);
  });

  test("11. Organizations, RBAC, custom org-* roles, invitations, JIT domain auto-join, org picker, and refresh org switching", async ({
    browser,
    request,
  }) => {
    const ts = Date.now();
    const origin = `https://orgs-${ts}.example.com`;
    const redirectUri = `${origin}/auth/callback`;
    const aliceEmail = `alice-${ts}@founder.test`;
    const bobEmail = `bob-${ts}@partner.test`;
    const carolEmail = `carol-${ts}@acme-${ts}.test`;
    const acmeDomain = `acme-${ts}.test`;

    const client = new BouncerClient({
      issuer: BASE,
      origin,
      redirectUri,
      admins: [aliceEmail],
      orgs: true,
      defaultRole: "member",
      multipleRoles: true,
      offlineAccess: true,
      roles: {
        admin: ["org:manage", "org:members:manage", "org:roles:manage", "posts:write", "posts:read"],
        editor: ["posts:write", "posts:read"],
        member: ["posts:read"],
      },
    });

    async function runAuthorize(
      page: Page,
      opts: { organizationId?: string; pickOrgId?: string } = {},
    ) {
      const authReq = await client.createAuthorizationUrl({
        organizationId: opts.organizationId,
      });
      await page.route(`${origin}/**`, (route) =>
        route.fulfill({ status: 200, contentType: "text/plain", body: "ok" }),
      );
      await page.goto(authReq.url);
      await expect(page.getByTestId("authorize-card")).toBeVisible();
      if (opts.pickOrgId) {
        await expect(page.getByTestId("org-picker")).toBeVisible();
        await page.getByTestId(`org-option-${opts.pickOrgId}`).click();
      }
      await page.getByTestId("authorize-continue-button").click();
      await page.waitForURL((u) => u.origin === origin);
      const callbackUrl = new URL(page.url());
      expect(callbackUrl.searchParams.get("state")).toBe(authReq.state);
      const code = callbackUrl.searchParams.get("code")!;
      expect(code).toBeTruthy();
      return client.exchangeCode({ code, codeVerifier: authReq.codeVerifier });
    }

    const aliceCtx = await browser.newContext();
    const bobCtx = await browser.newContext();
    const carolCtx = await browser.newContext();
    try {
      // 1) Alice signs in with 0 orgs (onboarding state: no org_id yet)
      const alicePage = await aliceCtx.newPage();
      await signInWithMagicLink(alicePage, request, aliceEmail);
      const aliceAuth = await runAuthorize(alicePage);
      expect(aliceAuth.user.orgId).toBeUndefined();
      expect(aliceAuth.refreshToken).toBeTruthy();

      // 2) Alice creates Org 1 (Acme with JIT auto_join_domains) and Org 2 (Beta)
      const org1 = await client.createOrg(aliceAuth.accessToken, {
        name: "Acme Corp",
        domains: [acmeDomain],
        auto_join_domains: true,
        metadata: { tier: "enterprise" },
      });
      expect(org1.id).toMatch(/^org_/);
      expect(org1.domains).toEqual([acmeDomain]);
      expect(org1.auto_join_domains).toBe(true);

      const org2 = await client.createOrg(aliceAuth.accessToken, {
        name: "Beta Labs",
      });
      expect(org2.id).toMatch(/^org_/);

      // Verify Alice can list her 2 orgs
      const aliceOrgs = await client.listOrgs(aliceAuth.accessToken);
      expect(aliceOrgs.map((o) => o.organization.id).sort()).toEqual([org1.id, org2.id].sort());

      // 3) Alice creates an org-scoped custom role ("org-billing-auditor") on Org 1
      const billingRole = await client.upsertOrgRole(aliceAuth.accessToken, org1.id, {
        slug: "billing-auditor", // server auto-prefixes with "org-"
        name: "Billing Auditor",
        permissions: ["billing:read"],
      });
      expect(billingRole.slug).toBe("org-billing-auditor");
      expect(billingRole.type).toBe("organization");

      const rolesList = await client.listOrgRoles(aliceAuth.accessToken, org1.id);
      expect(rolesList.multiple_roles).toBe(true);
      expect(rolesList.roles.some((r) => r.slug === "editor" && r.type === "environment")).toBe(true);
      expect(
        rolesList.roles.some((r) => r.slug === "org-billing-auditor" && r.type === "organization"),
      ).toBe(true);

      // 4) Alice invites Bob to Org 1 with multiple roles: ["editor", "org-billing-auditor"]
      await clearOutbox(request);
      const invitation = await client.createOrgInvitation(aliceAuth.accessToken, org1.id, {
        email: bobEmail,
        role_slugs: ["editor", "org-billing-auditor"],
      });
      expect(invitation.state).toBe("pending");
      expect(invitation.invited_hint).not.toBe(bobEmail);
      expect(invitation.invited_hint).toContain("@partner.test");
      expect(invitation.accept_invitation_url).toContain("/invite?token=");

      // Verify invitation email arrived in dev outbox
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
      await bobPage.getByTestId("accept-invitation-button").click();
      await expect(bobPage.getByTestId("invite-accepted-card")).toBeVisible();

      // 6) Bob signs into the app (has 1 org -> auto-selected without picker!)
      const bobAuth1 = await runAuthorize(bobPage);
      expect(bobAuth1.user.orgId).toBe(org1.id);
      expect(bobAuth1.user.orgName).toBe("Acme Corp");
      expect(bobAuth1.user.roles).toEqual(["editor", "org-billing-auditor"]);
      expect(bobAuth1.user.permissions).toEqual(["billing:read", "posts:read", "posts:write"]);
      expect(bobAuth1.user.isAdmin).toBe(false);

      // Verify /oauth/userinfo matches verified claims and never leaks email
      const bobInfo = await client.getUserInfo(bobAuth1.accessToken);
      expect(bobInfo.org_id).toBe(org1.id);
      expect(bobInfo.org_name).toBe("Acme Corp");
      expect(bobInfo.permissions).toEqual(["billing:read", "posts:read", "posts:write"]);
      expect(JSON.stringify(bobInfo)).not.toContain(bobEmail);

      // Verify listOrgMembers returns pairwise user_sub and ZERO raw emails
      const members = await client.listOrgMembers(aliceAuth.accessToken, org1.id);
      expect(members).toHaveLength(2);
      const bobMember = members.find((m) => m.user_sub === bobAuth1.user.sub);
      expect(bobMember).toBeTruthy();
      expect(JSON.stringify(members)).not.toContain(bobEmail);
      expect(JSON.stringify(members)).not.toContain(aliceEmail);

      // 7) Alice adds Bob to Org 2 as "member" -> Bob now has 2 orgs -> Org Picker appears!
      await client.addOrgMember(aliceAuth.accessToken, org2.id, {
        email: bobEmail,
        role_slug: "member",
      });
      const bobAuth2 = await runAuthorize(bobPage, { pickOrgId: org2.id });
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
      const bobRemembered = await client.refresh({
        refreshToken: bobSwitched.refreshToken!,
      });
      expect(bobRemembered.user.orgId).toBe(org1.id);
      expect(bobRemembered.user.roles).toEqual(["editor", "org-billing-auditor"]);

      // 9) Deleting custom role "org-billing-auditor" strips it cleanly from Bob on next refresh
      await client.deleteOrgRole(aliceAuth.accessToken, org1.id, "org-billing-auditor");
      const bobAfterRoleDelete = await client.refresh({
        refreshToken: bobRemembered.refreshToken!,
      });
      expect(bobAfterRoleDelete.user.roles).toEqual(["editor"]);
      expect(bobAfterRoleDelete.user.permissions).toEqual(["posts:read", "posts:write"]);

      // 10) Deactivating Bob's membership ("inactive") immediately blocks refresh with access_denied
      await client.updateOrgMember(aliceAuth.accessToken, org1.id, bobMember!.id, {
        status: "inactive",
      });
      await expect(
        client.refresh({ refreshToken: bobAfterRoleDelete.refreshToken! }),
      ).rejects.toMatchObject({ code: "access_denied" });

      // 11) JIT Domain Auto-Join: Carol (@acme-<ts>.test) signs into app -> automatically joins Org 1!
      const carolPage = await carolCtx.newPage();
      await signInWithMagicLink(carolPage, request, carolEmail);
      const carolAuth = await runAuthorize(carolPage);
      expect(carolAuth.user.orgId).toBe(org1.id);
      expect(carolAuth.user.orgName).toBe("Acme Corp");
      expect(carolAuth.user.roles).toEqual(["member"]);
      expect(carolAuth.user.permissions).toEqual(["posts:read"]);
    } finally {
      await aliceCtx.close();
      await bobCtx.close();
      await carolCtx.close();
    }
  });

  test("12. Waitlist allowedDomains auto-bypass AND waitlistMode: 'app' passthrough vs 'bouncer' hosted queue", async ({
    browser,
    request,
  }) => {
    const ts = Date.now();
    const origin = `https://queue-${ts}.example.com`;
    const redirectUri = `${origin}/auth/callback`;
    const adminEmail = `owner-${ts}@founder.test`;
    const fastDomain = `vip-${ts}.test`;
    const vipEmail = `vip-user@${fastDomain}`;
    const queuedEmail = `queued-${ts}@public.test`;

    // Client with waitlist + allowedDomains + waitlistMode: "app"
    const appModeClient = new BouncerClient({
      issuer: BASE,
      origin,
      redirectUri,
      waitlist: true,
      admins: [adminEmail],
      allowedDomains: [fastDomain],
      waitlistMode: "app",
      offlineAccess: true,
    });

    // Client with waitlist + waitlistMode: "bouncer" (default)
    const hostedModeClient = new BouncerClient({
      issuer: BASE,
      origin: `https://hosted-queue-${ts}.example.com`,
      redirectUri: `https://hosted-queue-${ts}.example.com/cb`,
      waitlist: true,
      admins: [adminEmail],
      allowedDomains: [fastDomain],
      waitlistMode: "bouncer",
    });

    async function authorizeAndExchange(page: Page, client: BouncerClient) {
      const req = await client.createAuthorizationUrl();
      await page.route(`${client.origin}/**`, (route) =>
        route.fulfill({ status: 200, contentType: "text/plain", body: "ok" }),
      );
      await page.goto(req.url);
      await expect(page.getByTestId("authorize-card")).toBeVisible();
      await page.getByTestId("authorize-continue-button").click();
      await page.waitForURL((u) => u.origin === client.origin);
      const cb = new URL(page.url());
      return client.exchangeCode({ code: cb.searchParams.get("code")!, codeVerifier: req.codeVerifier });
    }

    const adminCtx = await browser.newContext();
    const vipCtx = await browser.newContext();
    const queuedCtx = await browser.newContext();
    try {
      // 1) VIP domain user skips the waitlist queue automatically in BOTH modes (role: "member", waitlisted: false)
      const vipPage = await vipCtx.newPage();
      await signInWithMagicLink(vipPage, request, vipEmail);

      const vipAuth = await authorizeAndExchange(vipPage, appModeClient);
      expect(vipAuth.user.role).toBe("member");
      expect(vipAuth.user.isAdmin).toBe(false);
      expect(vipAuth.user.waitlisted).toBe(false);

      const vipHostedAuth = await authorizeAndExchange(vipPage, hostedModeClient);
      expect(vipHostedAuth.user.role).toBe("member");
      expect(vipHostedAuth.user.waitlisted).toBe(false);

      // 2) Public user under waitlistMode: "bouncer" is held on Bouncer's waitlist page
      const queuedPage = await queuedCtx.newPage();
      await signInWithMagicLink(queuedPage, request, queuedEmail);

      const hostedReq = await hostedModeClient.createAuthorizationUrl();
      await queuedPage.goto(hostedReq.url);
      await expect(queuedPage.getByTestId("authorize-card")).toBeVisible();
      await queuedPage.getByTestId("authorize-continue-button").click();
      await expect(queuedPage.getByTestId("authorize-waitlisted")).toBeVisible();

      // 3) Same public user under waitlistMode: "app" IS returned authenticated with waitlisted: true!
      const queuedAuth = await authorizeAndExchange(queuedPage, appModeClient);
      expect(queuedAuth.user.sub).toMatch(/^usr_/);
      expect(queuedAuth.user.waitlisted).toBe(true);
      expect(queuedAuth.claims.waitlisted).toBe(true);
      expect(queuedAuth.refreshToken).toBeTruthy();

      // /oauth/userinfo also reflects waitlisted: true, while org API rejects waitlisted user with 403
      const queuedInfo = await appModeClient.getUserInfo(queuedAuth.accessToken);
      expect(queuedInfo.waitlisted).toBe(true);
      await expect(appModeClient.listOrgs(queuedAuth.accessToken)).rejects.toMatchObject({
        status: 403,
      });

      // Refresh while still queued succeeds and keeps waitlisted: true
      const stillQueued = await appModeClient.refresh({ refreshToken: queuedAuth.refreshToken! });
      expect(stillQueued.user.waitlisted).toBe(true);

      // 4) Admin signs in, approves the queued user in Bouncer console, AND explicitly denies the VIP user
      const adminPage = await adminCtx.newPage();
      await signInWithMagicLink(adminPage, request, adminEmail);
      await authorizeAndExchange(adminPage, appModeClient);
      await adminPage.goto(`${BASE}/`);
      const appCardText = adminPage.getByText(origin, { exact: true });
      await expect(appCardText).toBeVisible();
      await appCardText.click();
      await adminPage.waitForURL(/\/apps\//);

      await expect(adminPage.getByTestId(`member-row-${queuedEmail}`)).toBeVisible();
      await adminPage.getByTestId(`approve-member-${queuedEmail}`).click();
      await expect(adminPage.getByTestId(`member-status-${queuedEmail}`)).toHaveText("approved");

      // Explicitly deny the VIP domain user -> explicit admin denial must override allowedDomains!
      await expect(adminPage.getByTestId(`member-row-${vipEmail}`)).toBeVisible();
      await adminPage.getByTestId(`deny-member-${vipEmail}`).click();
      await expect(adminPage.getByTestId(`member-status-${vipEmail}`)).toHaveText("denied");

      // 5) Queued user refreshes -> immediately flips to waitlisted: false!
      const nowApproved = await appModeClient.refresh({ refreshToken: stillQueued.refreshToken! });
      expect(nowApproved.user.waitlisted).toBe(false);
      const approvedInfo = await appModeClient.getUserInfo(nowApproved.accessToken);
      expect(approvedInfo.waitlisted).toBe(false);

      // 6) Explicitly denied VIP user is blocked on refresh with access_denied despite matching allowedDomains
      await expect(
        appModeClient.refresh({ refreshToken: vipAuth.refreshToken! }),
      ).rejects.toMatchObject({ code: "access_denied" });
    } finally {
      await adminCtx.close();
      await vipCtx.close();
      await queuedCtx.close();
    }
  });

  test("13. Server-side config_id: cached config IDs, severe creation rate limit, zero token breakage on config changes, and tamper rejection", async ({
    browser,
    request,
  }) => {
    const ts = Date.now();
    const origin = `https://cfg-${ts}.example.com`;
    const redirectUri = `${origin}/cb`;
    const aliceEmail = `alice-${ts}@corp.test`;
    const bobEmail = `bob-${ts}@corp.test`;
    const memberEmail = `member-${ts}@corp.test`;
    const malloryEmail = `mallory-${ts}@evil.test`;

    // 13a) POST /oauth/config idempotency + severe rate limit on NEW config creation
    const ipOctet = Math.floor(Math.random() * 200) + 10;
    const rlIp = `198.51.${ipOctet}.77`;
    const cfgPayload = { origin: `https://rl-cfg-${ts}.example.com`, waitlist: true, admins: [aliceEmail] };

    const firstCreate = await request.post(`${BASE}/oauth/config`, {
      data: cfgPayload,
      headers: {
        "cf-connecting-ip": rlIp,
        "x-bouncer-enforce-ratelimit": "1",
        "x-bouncer-test-limit": "2",
      },
    });
    expect(firstCreate.status()).toBe(201);
    const firstJson = (await firstCreate.json()) as { config_id: string; created: boolean };
    expect(firstJson.config_id).toMatch(/^cfg_/);
    expect(firstJson.created).toBe(true);

    // Repeating the exact same config returns 200 (cache hit) and does NOT consume creation quota!
    for (let i = 0; i < 3; i++) {
      const hit = await request.post(`${BASE}/oauth/config`, {
        data: cfgPayload,
        headers: {
          "cf-connecting-ip": rlIp,
          "x-bouncer-enforce-ratelimit": "1",
          "x-bouncer-test-limit": "2",
        },
      });
      expect(hit.status()).toBe(200);
      const hitJson = (await hit.json()) as { config_id: string; created: boolean };
      expect(hitJson.config_id).toBe(firstJson.config_id);
      expect(hitJson.created).toBe(false);
    }

    // Creating a 2nd NEW config succeeds, 3rd NEW config hits 429 rate limit!
    const secondCreate = await request.post(`${BASE}/oauth/config`, {
      data: { ...cfgPayload, admins: [aliceEmail, bobEmail] },
      headers: {
        "cf-connecting-ip": rlIp,
        "x-bouncer-enforce-ratelimit": "1",
        "x-bouncer-test-limit": "2",
      },
    });
    expect(secondCreate.status()).toBe(201);

    const thirdCreate = await request.post(`${BASE}/oauth/config`, {
      data: { ...cfgPayload, admins: [aliceEmail, bobEmail, memberEmail] },
      headers: {
        "cf-connecting-ip": rlIp,
        "x-bouncer-enforce-ratelimit": "1",
        "x-bouncer-test-limit": "2",
      },
    });
    expect(thirdCreate.status()).toBe(429);
    expect(Number(thirdCreate.headers()["retry-after"])).toBeGreaterThan(0);

    // 13b) Seamless config updates without breaking existing tokens
    const clientV1 = new BouncerClient({
      issuer: BASE,
      origin,
      redirectUri,
      waitlist: false,
      admins: [aliceEmail],
      offlineAccess: true,
    });
    const clientV2 = new BouncerClient({
      issuer: BASE,
      origin,
      redirectUri,
      waitlist: false,
      admins: [aliceEmail, bobEmail],
      allowedDomains: ["partner.test"],
      offlineAccess: true,
    });
    const malloryClient = new BouncerClient({
      issuer: BASE,
      origin,
      redirectUri,
      waitlist: false,
      admins: [malloryEmail],
      offlineAccess: true,
    });

    const [cfgId1, cfgId2] = await Promise.all([clientV1.getConfigId(), clientV2.getConfigId()]);
    expect(cfgId1).toMatch(/^cfg_/);
    expect(cfgId2).toMatch(/^cfg_/);
    expect(cfgId1).not.toBe(cfgId2);

    async function loginAndExchange(page: Page, client: BouncerClient) {
      const req = await client.createAuthorizationUrl();
      await page.route(`${origin}/**`, (route) =>
        route.fulfill({ status: 200, contentType: "text/plain", body: "ok" }),
      );
      await page.goto(req.url);
      await expect(page.getByTestId("authorize-card")).toBeVisible();
      await page.getByTestId("authorize-continue-button").click();
      await page.waitForURL((u) => u.origin === origin);
      const cb = new URL(page.url());
      return client.exchangeCode({ code: cb.searchParams.get("code")!, codeVerifier: req.codeVerifier });
    }

    const aliceCtx = await browser.newContext();
    const bobCtx = await browser.newContext();
    const memberCtx = await browser.newContext();
    const malloryCtx = await browser.newContext();
    try {
      // 1) Alice (admin) and Member sign in under v1 config
      const alicePage = await aliceCtx.newPage();
      await signInWithMagicLink(alicePage, request, aliceEmail);
      const aliceAuth = await loginAndExchange(alicePage, clientV1);
      expect(aliceAuth.user.isAdmin).toBe(true);
      expect(aliceAuth.claims.config_id).toBe(cfgId1);

      const memberPage = await memberCtx.newPage();
      await signInWithMagicLink(memberPage, request, memberEmail);
      const memberAuth = await loginAndExchange(memberPage, clientV1);
      expect(memberAuth.user.isAdmin).toBe(false);
      expect(memberAuth.claims.config_id).toBe(cfgId1);

      // 2) Deploy v2 (added Bob to admins + allowedDomains):
      //    - Existing stored id_tokens STILL verify under clientV2!
      //    - Existing refresh tokens seamlessly upgrade to cfgId2!
      await expect(clientV2.verifyIdToken(memberAuth.idToken)).resolves.toMatchObject({
        sub: memberAuth.user.sub,
      });
      await expect(clientV2.verifyIdToken(aliceAuth.idToken)).resolves.toMatchObject({
        sub: aliceAuth.user.sub,
      });
      const memberRefreshed = await clientV2.refresh({ refreshToken: memberAuth.refreshToken! });
      expect(memberRefreshed.user.isAdmin).toBe(false);
      expect(memberRefreshed.claims.config_id).toBe(cfgId2);

      const aliceRefreshed = await clientV2.refresh({ refreshToken: aliceAuth.refreshToken! });
      expect(aliceRefreshed.user.isAdmin).toBe(true);
      expect(aliceRefreshed.claims.config_id).toBe(cfgId2);

      // 3) Newly-added Bob logs in immediately under clientV2 as admin
      const bobPage = await bobCtx.newPage();
      await signInWithMagicLink(bobPage, request, bobEmail);
      const bobAuth = await loginAndExchange(bobPage, clientV2);
      expect(bobAuth.user.isAdmin).toBe(true);
      expect(bobAuth.claims.config_id).toBe(cfgId2);

      // 4) Remove Bob (back to clientV1):
      //    - Alice & Member tokens STILL verify & refresh cleanly to cfgId1!
      //    - Bob's refresh against clientV1 seamlessly downgrades him from admin -> member!
      const aliceStillGood = await clientV1.refresh({ refreshToken: aliceRefreshed.refreshToken! });
      expect(aliceStillGood.user.isAdmin).toBe(true);
      expect(aliceStillGood.claims.config_id).toBe(cfgId1);

      const bobDowngraded = await clientV1.refresh({ refreshToken: bobAuth.refreshToken! });
      expect(bobDowngraded.user.isAdmin).toBe(false);
      expect(bobDowngraded.user.role).toBe("member");
      expect(bobDowngraded.claims.config_id).toBe(cfgId1);

      // 5) Mallory creates cfg_mallory claiming herself as admin:
      //    - Real app's clientV1 rejects Mallory's token immediately (config_mismatch)!
      //    - Mallory does NOT see the app in Bouncer's admin console!
      const malloryPage = await malloryCtx.newPage();
      await signInWithMagicLink(malloryPage, request, malloryEmail);
      const tamperedReq = await malloryClient.createAuthorizationUrl();
      await malloryPage.route(`${origin}/**`, (route) =>
        route.fulfill({ status: 200, contentType: "text/plain", body: "ok" }),
      );
      await malloryPage.goto(tamperedReq.url);
      await expect(malloryPage.getByTestId("authorize-card")).toBeVisible();
      await malloryPage.getByTestId("authorize-continue-button").click();
      await malloryPage.waitForURL((u) => u.origin === origin);
      const tamperedCode = new URL(malloryPage.url()).searchParams.get("code")!;

      await expect(
        clientV1.exchangeCode({ code: tamperedCode, codeVerifier: tamperedReq.codeVerifier }),
      ).rejects.toMatchObject({ code: "config_mismatch" });

      await malloryPage.goto(`${BASE}/`);
      await expect(malloryPage.getByText(origin, { exact: true })).toHaveCount(0);
    } finally {
      await aliceCtx.close();
      await bobCtx.close();
      await memberCtx.close();
      await malloryCtx.close();
    }
  });

  test("14. Full hostname & URL display (PSL shared hosts) and organization_id validation/UX", async ({
    browser,
    request,
  }) => {
    const ts = Date.now();
    const userEmail = `psl-user-${ts}@example.test`;

    const ctx = await browser.newContext({ viewport: { width: 390, height: 844 } });
    try {
      const page = await ctx.newPage();
      await signInWithMagicLink(page, request, userEmail);

      // 1) Long subdomain shows full untruncated hostname + full redirect URL on mobile
      const subOrigin = `https://very-long-workspace.d7.semistrict.com`;
      const subRedirect = `${subOrigin}/api/auth/callback`;
      const subClient = new BouncerClient({
        issuer: BASE,
        origin: subOrigin,
        redirectUri: subRedirect,
      });
      const subAuth = await subClient.createAuthorizationUrl();
      await page.goto(subAuth.url);
      await expect(page.getByTestId("authorize-hostname")).toContainText(
        "very-long-workspace.d7.semistrict.com",
      );
      await expect(page.getByTestId("authorize-full-url")).toHaveText(subRedirect);
      await expect(page.getByTestId("shared-host-badge")).toHaveCount(0);

      // Verify zero horizontal overflow on 390px mobile
      const overflowSub = await page.evaluate(
        () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
      );
      expect(overflowSub).toBeLessThanOrEqual(1);

      // 2) Public Suffix List private shared host (*.herokuapp.com) displays shared-host badge + full host/URL
      const herokuOrigin = `https://acme-demo-${ts}.herokuapp.com`;
      const herokuRedirect = `${herokuOrigin}/oauth/callback`;
      const herokuClient = new BouncerClient({
        issuer: BASE,
        origin: herokuOrigin,
        redirectUri: herokuRedirect,
      });
      const herokuAuth = await herokuClient.createAuthorizationUrl();
      await page.goto(herokuAuth.url);
      await expect(page.getByTestId("shared-host-badge")).toContainText("herokuapp.com");
      await expect(page.getByTestId("authorize-hostname")).toContainText(
        `acme-demo-${ts}.herokuapp.com`,
      );
      await expect(page.getByTestId("authorize-full-url")).toHaveText(herokuRedirect);

      // 3) Syntactically invalid organization_id (e.g. legacy slug) -> immediate invalid_request
      const badOrgUrl = new URL(subAuth.url);
      badOrgUrl.searchParams.set("organization_id", "semistrict");
      await page.goto(badOrgUrl.toString());
      await expect(page.getByTestId("authorize-invalid")).toBeVisible();
      await expect(page.getByTestId("authorize-invalid")).toContainText("invalid_request");

      // 4) Valid-format org_... ID the user isn't a member of -> blocked without looping Continue button
      const unknownOrgUrl = new URL(subAuth.url);
      unknownOrgUrl.searchParams.set("organization_id", "org_nonexistent1234");
      await page.goto(unknownOrgUrl.toString());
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
  }) => {
    const ts = Date.now();
    const ageAppOrigin = `https://agegate-${ts}.example.test`;
    const ageAppRedirect = `${ageAppOrigin}/callback`;
    const plainAppOrigin = `https://plain-${ts}.example.test`;
    const plainAppRedirect = `${plainAppOrigin}/callback`;

    const minorEmail = `minor-${ts}@example.test`;
    const adultEmail = `adult-${ts}@example.test`;

    const nowYear = new Date().getUTCFullYear();
    const minorDob = `${nowYear - 15}-06-15`;
    const adultDob = `${nowYear - 25}-04-10`;

    const age18Client = new BouncerClient({
      issuer: BASE,
      origin: ageAppOrigin,
      redirectUri: ageAppRedirect,
      requestName: true,
      minAge: 18,
      offlineAccess: true,
    });
    const age30Client = new BouncerClient({
      issuer: BASE,
      origin: ageAppOrigin,
      redirectUri: ageAppRedirect,
      requestName: true,
      minAge: 30,
      offlineAccess: true,
    });
    const plainClient = new BouncerClient({
      issuer: BASE,
      origin: plainAppOrigin,
      redirectUri: plainAppRedirect,
      offlineAccess: true,
    });
    const plainUpgradedNameClient = new BouncerClient({
      issuer: BASE,
      origin: plainAppOrigin,
      redirectUri: plainAppRedirect,
      requestName: true,
      offlineAccess: true,
    });
    const plainUpgradedAgeClient = new BouncerClient({
      issuer: BASE,
      origin: plainAppOrigin,
      redirectUri: plainAppRedirect,
      minAge: 18,
      offlineAccess: true,
    });

    const minorCtx = await browser.newContext();
    const adultCtx = await browser.newContext();
    try {
      // 1) Underage user (15) enters name & DOB -> blocked, DOB locked on revisit
      const minorPage = await minorCtx.newPage();
      await signInWithMagicLink(minorPage, request, minorEmail);
      const minorReq = await age18Client.createAuthorizationUrl();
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

      // 2) Adult user (25) enters Ada Lovelace + DOB -> succeeds with name & age_verified (no DOB/email)
      const adultPage = await adultCtx.newPage();
      await signInWithMagicLink(adultPage, request, adultEmail);
      const adultReq = await age18Client.createAuthorizationUrl();
      await adultPage.route(`${ageAppOrigin}/**`, (route) =>
        route.fulfill({ status: 200, contentType: "text/plain", body: "ok" }),
      );
      await adultPage.goto(adultReq.url);

      await adultPage.getByTestId("authorize-first-name").fill("Ada");
      await adultPage.getByTestId("authorize-last-name").fill("Lovelace");
      await adultPage.getByTestId("authorize-dob").fill(adultDob);
      await adultPage.getByTestId("authorize-continue-button").click();
      await adultPage.waitForURL((u) => u.origin === ageAppOrigin);

      const code = new URL(adultPage.url()).searchParams.get("code")!;
      const auth = await age18Client.exchangeCode({ code, codeVerifier: adultReq.codeVerifier });

      expect(auth.user.firstName).toBe("Ada");
      expect(auth.user.lastName).toBe("Lovelace");
      expect(auth.user.name).toBe("Ada Lovelace");
      expect(auth.user.ageVerified).toBe(true);
      expect(auth.user.minAgeVerified).toBe(18);
      expect(JSON.stringify(auth.claims)).not.toContain(adultEmail);
      expect(JSON.stringify(auth.claims)).not.toContain(adultDob);
      expect(auth.claims.birthdate).toBeUndefined();

      const info = await age18Client.getUserInfo(auth.accessToken);
      expect(info.given_name).toBe("Ada");
      expect(info.family_name).toBe("Lovelace");
      expect(info.name).toBe("Ada Lovelace");
      expect(info.age_verified).toBe(true);
      expect(info.min_age_verified).toBe(18);
      expect(JSON.stringify(info)).not.toContain(adultEmail);
      expect(JSON.stringify(info)).not.toContain(adultDob);

      // 3) Returning to an 18+ app shows pre-verified age pill (no DOB input!) and pre-filled name
      const adultReq2 = await age18Client.createAuthorizationUrl();
      await adultPage.goto(adultReq2.url);
      await expect(adultPage.getByTestId("authorize-dob")).toHaveCount(0);
      await expect(adultPage.getByTestId("authorize-age-verified-pill")).toBeVisible();
      await expect(adultPage.getByTestId("authorize-first-name")).toHaveValue("Ada");
      await expect(adultPage.getByTestId("authorize-last-name")).toHaveValue("Lovelace");

      // 4) Plain app (requestName: false, no minAge) does NOT receive name or age claims
      const plainReq = await plainClient.createAuthorizationUrl();
      await adultPage.route(`${plainAppOrigin}/**`, (route) =>
        route.fulfill({ status: 200, contentType: "text/plain", body: "ok" }),
      );
      await adultPage.goto(plainReq.url);
      await expect(adultPage.getByTestId("authorize-name-fields")).toHaveCount(0);
      await expect(adultPage.getByTestId("authorize-dob-field")).toHaveCount(0);
      await adultPage.getByTestId("authorize-continue-button").click();
      await adultPage.waitForURL((u) => u.origin === plainAppOrigin);
      const plainCode = new URL(adultPage.url()).searchParams.get("code")!;
      const plainAuth = await plainClient.exchangeCode({
        code: plainCode,
        codeVerifier: plainReq.codeVerifier,
      });
      expect(plainAuth.user.firstName).toBeUndefined();
      expect(plainAuth.user.lastName).toBeUndefined();
      expect(plainAuth.user.name).toBeUndefined();
      expect(plainAuth.user.ageVerified).toBeUndefined();
      expect(plainAuth.claims.given_name).toBeUndefined();
      expect(plainAuth.claims.age_verified).toBeUndefined();

      // 4b) Upgrading plainApp from requestName: false -> true MUST NOT silently leak the name
      //     the user saved for ageApp; refresh returns interaction_required!
      await expect(
        plainUpgradedNameClient.refresh({ refreshToken: plainAuth.refreshToken! }),
      ).rejects.toMatchObject({ code: "interaction_required" });

      // 4c) A brand-new user with NO DOB saved yet refreshing against minAge: 18 gets interaction_required
      //     (distinct from underage access_denied)
      const noDobEmail = `nodob-${ts}@example.test`;
      const noDobCtx = await browser.newContext();
      try {
        const noDobPage = await noDobCtx.newPage();
        await signInWithMagicLink(noDobPage, request, noDobEmail);
        const noDobReq = await plainClient.createAuthorizationUrl();
        await noDobPage.route(`${plainAppOrigin}/**`, (route) =>
          route.fulfill({ status: 200, contentType: "text/plain", body: "ok" }),
        );
        await noDobPage.goto(noDobReq.url);
        await noDobPage.getByTestId("authorize-continue-button").click();
        await noDobPage.waitForURL((u) => u.origin === plainAppOrigin);
        const noDobCode = new URL(noDobPage.url()).searchParams.get("code")!;
        const noDobAuth = await plainClient.exchangeCode({
          code: noDobCode,
          codeVerifier: noDobReq.codeVerifier,
        });
        await expect(
          plainUpgradedAgeClient.refresh({ refreshToken: noDobAuth.refreshToken! }),
        ).rejects.toMatchObject({ code: "interaction_required" });
      } finally {
        await noDobCtx.close();
      }

      // 5) Raising minAge to 30 immediately rejects 25-year-old user's refresh token with access_denied
      await expect(
        age30Client.refresh({ refreshToken: auth.refreshToken! }),
      ).rejects.toMatchObject({ code: "access_denied" });
    } finally {
      await minorCtx.close();
      await adultCtx.close();
    }
  });

  test("16. requestUsername: per-app unique usernames (KV cache + Member DO strong consistency)", async ({
    browser,
    request,
  }) => {
    const ts = Date.now();
    const appAOrigin = `https://uname-a-${ts}.example.test`;
    const appARedirect = `${appAOrigin}/callback`;
    const appBOrigin = `https://uname-b-${ts}.example.test`;
    const appBRedirect = `${appBOrigin}/callback`;

    const aliceEmail = `uname-alice-${ts}@example.test`;
    const bobEmail = `uname-bob-${ts}@example.test`;

    const appAClient = new BouncerClient({
      issuer: BASE,
      origin: appAOrigin,
      redirectUri: appARedirect,
      requestUsername: true,
      offlineAccess: true,
    });
    const appAPlainClient = new BouncerClient({
      issuer: BASE,
      origin: appAOrigin,
      redirectUri: appARedirect,
      offlineAccess: true,
    });
    const appBClient = new BouncerClient({
      issuer: BASE,
      origin: appBOrigin,
      redirectUri: appBRedirect,
      requestUsername: true,
    });

    const aliceCtx = await browser.newContext();
    const bobCtx = await browser.newContext();
    try {
      // 1) Alice claims @ada_01 on App A
      const alicePage = await aliceCtx.newPage();
      await signInWithMagicLink(alicePage, request, aliceEmail);
      await alicePage.route(`${appAOrigin}/**`, (route) =>
        route.fulfill({ status: 200, contentType: "text/plain", body: "ok" }),
      );
      const aliceReq = await appAClient.createAuthorizationUrl();
      await alicePage.goto(aliceReq.url);
      await expect(alicePage.getByTestId("request-username-badge")).toBeVisible();
      await alicePage.getByTestId("authorize-username").fill("Ada_01");
      await expect(alicePage.getByTestId("username-status-available")).toContainText("ada_01");
      await alicePage.getByTestId("authorize-continue-button").click();
      await alicePage.waitForURL((u) => u.origin === appAOrigin);
      const aliceCode = new URL(alicePage.url()).searchParams.get("code")!;
      const aliceAuth = await appAClient.exchangeCode({
        code: aliceCode,
        codeVerifier: aliceReq.codeVerifier,
      });
      expect(aliceAuth.user.username).toBe("ada_01");
      expect(aliceAuth.claims.preferred_username).toBe("ada_01");
      expect(JSON.stringify(aliceAuth.claims)).not.toContain(aliceEmail);

      const aliceInfo = await appAClient.getUserInfo(aliceAuth.accessToken);
      expect(aliceInfo.preferred_username).toBe("ada_01");

      // 2) Bob tries @ADA_01 (case-insensitive) on App A -> blocked by KV + DO uniqueness check!
      const bobPage = await bobCtx.newPage();
      await signInWithMagicLink(bobPage, request, bobEmail);
      await bobPage.route(`${appAOrigin}/**`, (route) =>
        route.fulfill({ status: 200, contentType: "text/plain", body: "ok" }),
      );
      await bobPage.route(`${appBOrigin}/**`, (route) =>
        route.fulfill({ status: 200, contentType: "text/plain", body: "ok" }),
      );
      const bobReqA = await appAClient.createAuthorizationUrl();
      await bobPage.goto(bobReqA.url);
      await bobPage.getByTestId("authorize-username").fill("ADA_01");
      await expect(bobPage.getByTestId("username-status-taken")).toBeVisible();
      await expect(bobPage.getByTestId("authorize-continue-button")).toBeDisabled();

      // Bob picks a unique username @bob_02 on App A -> succeeds!
      await bobPage.getByTestId("authorize-username").fill("bob_02");
      await expect(bobPage.getByTestId("username-status-available")).toContainText("bob_02");
      await bobPage.getByTestId("authorize-continue-button").click();
      await bobPage.waitForURL((u) => u.origin === appAOrigin);
      const bobCodeA = new URL(bobPage.url()).searchParams.get("code")!;
      const bobAuthA = await appAClient.exchangeCode({
        code: bobCodeA,
        codeVerifier: bobReqA.codeVerifier,
      });
      expect(bobAuthA.user.username).toBe("bob_02");

      // 3) Bob CAN claim @ada_01 on App B (per-app scoping!)
      const bobReqB = await appBClient.createAuthorizationUrl();
      await bobPage.goto(bobReqB.url);
      await bobPage.getByTestId("authorize-username").fill("ada_01");
      await expect(bobPage.getByTestId("username-status-available")).toContainText("ada_01");
      await bobPage.getByTestId("authorize-continue-button").click();
      await bobPage.waitForURL((u) => u.origin === appBOrigin);
      const bobCodeB = new URL(bobPage.url()).searchParams.get("code")!;
      const bobAuthB = await appBClient.exchangeCode({
        code: bobCodeB,
        codeVerifier: bobReqB.codeVerifier,
      });
      expect(bobAuthB.user.username).toBe("ada_01");

      // 4) Alice renames @ada_01 -> @ada_new on App A; @ada_01 becomes available again!
      const aliceReq2 = await appAClient.createAuthorizationUrl();
      await alicePage.goto(aliceReq2.url);
      await expect(alicePage.getByTestId("authorize-username")).toHaveValue("ada_01");
      await alicePage.getByTestId("authorize-username").fill("ada_new");
      await expect(alicePage.getByTestId("username-status-available")).toContainText("ada_new");
      await alicePage.getByTestId("authorize-continue-button").click();
      await alicePage.waitForURL((u) => u.origin === appAOrigin);
      const aliceCode2 = new URL(alicePage.url()).searchParams.get("code")!;
      const aliceAuth2 = await appAClient.exchangeCode({
        code: aliceCode2,
        codeVerifier: aliceReq2.codeVerifier,
      });
      expect(aliceAuth2.user.username).toBe("ada_new");

      // Refresh carries updated username seamlessly
      const aliceRefreshed = await appAClient.refresh({
        refreshToken: aliceAuth2.refreshToken!,
      });
      expect(aliceRefreshed.user.username).toBe("ada_new");

      // Bob now sees @ada_01 as available on App A!
      const bobReqA2 = await appAClient.createAuthorizationUrl();
      await bobPage.goto(bobReqA2.url);
      await bobPage.getByTestId("authorize-username").fill("ada_01");
      await expect(bobPage.getByTestId("username-status-available")).toContainText("ada_01");

      // 5) Plain app (requestUsername: false) does NOT receive username, and upgrading -> true requires interaction
      const plainReq = await appAPlainClient.createAuthorizationUrl();
      await alicePage.goto(plainReq.url);
      await expect(alicePage.getByTestId("authorize-username-field")).toHaveCount(0);
      await alicePage.getByTestId("authorize-continue-button").click();
      await alicePage.waitForURL((u) => u.origin === appAOrigin);
      const plainCode = new URL(alicePage.url()).searchParams.get("code")!;
      const plainAuth = await appAPlainClient.exchangeCode({
        code: plainCode,
        codeVerifier: plainReq.codeVerifier,
      });
      expect(plainAuth.user.username).toBeUndefined();
      await expect(
        appAClient.refresh({ refreshToken: plainAuth.refreshToken! }),
      ).rejects.toMatchObject({ code: "interaction_required" });
    } finally {
      await aliceCtx.close();
      await bobCtx.close();
    }
  });

  test("RP-Initiated Logout (/oauth/logout): clears remembered session, revokes tokens, prevents open redirects, and supports GET + POST with Origin: null", async ({
    page,
    request,
    context,
  }) => {
    const userEmail = `logout-${Date.now()}@example.com`;
    const receivedPaths: string[] = [];

    // Spin up a real local RP server on 127.0.0.1 (distinct origin from localhost!)
    // so Chromium follows real 302/303 redirects and sends real Origin: null on Referrer-Policy: no-referrer POSTs.
    const rpServer = createServer((req, res) => {
      const reqUrl = req.url || "/";
      receivedPaths.push(reqUrl);
      if (reqUrl.startsWith("/app-no-referrer")) {
        res.writeHead(200, {
          "Content-Type": "text/html; charset=utf-8",
          "Referrer-Policy": "no-referrer",
        });
        res.end(`<!doctype html><html><body>
          <form id="lo" method="POST" action="${BASE}/oauth/logout">
            <input name="client_id" value="${rpOrigin}" />
            <input name="post_logout_redirect_uri" value="${rpOrigin}/post-form-done" />
            <input name="state" value="no_ref_ok" />
            <button type="submit">Sign out</button>
          </form>
        </body></html>`);
        return;
      }
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end(`<!doctype html><html><body>RP OK: ${reqUrl}</body></html>`);
    });

    await new Promise<void>((resolve) => rpServer.listen(0, "127.0.0.1", resolve));
    const rpPort = (rpServer.address() as { port: number }).port;
    const rpOrigin = `http://127.0.0.1:${rpPort}`;

    try {
      const client = new BouncerClient({
        issuer: BASE,
        origin: rpOrigin,
        redirectUri: `${rpOrigin}/auth/callback`,
        offlineAccess: true,
      });

      async function signInAndAuthorize() {
        await signInWithMagicLink(page, request, userEmail, true);
        const authReq = await client.createAuthorizationUrl();
        await page.goto(authReq.url);
        await page.getByTestId("authorize-continue-button").click();
        await page.waitForURL((u) => u.origin === rpOrigin && u.pathname === "/auth/callback");
        const code = new URL(page.url()).searchParams.get("code")!;
        return client.exchangeCode({ code, codeVerifier: authReq.codeVerifier });
      }

      // 1) Sign in with Remember Me and obtain id_token + access_token + refresh_token
      const auth1 = await signInAndAuthorize();
      expect(auth1.refreshToken).toBeTruthy();

      const cookiesBefore = await context.cookies(BASE);
      const sessionCookieBefore = cookiesBefore.find((c) => c.name === "bouncer_session");
      expect(sessionCookieBefore?.value).toBeTruthy();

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
      expect(validHttpsRedirect.headers()["set-cookie"]).toContain("Max-Age=0");

      // 3) GET RP-Initiated Logout via BouncerClient.logout(): revokes tokens, clears Bouncer session cookie, redirects back with state
      const { url: logoutUrl } = await client.logout({
        refreshToken: auth1.refreshToken,
        accessToken: auth1.accessToken,
        idTokenHint: auth1.idToken,
        postLogoutRedirectUri: `${rpOrigin}/signed-out`,
        state: "bye_get",
      });

      await page.goto(logoutUrl);
      await page.waitForURL((u) => u.href === `${rpOrigin}/signed-out?state=bye_get`);

      // Remembered cookie MUST be gone from browser AND tokens revoked server-side
      const cookiesAfterGet = await context.cookies(BASE);
      expect(cookiesAfterGet.find((c) => c.name === "bouncer_session")).toBeUndefined();

      const oldUserInfo = await request.get(`${BASE}/oauth/userinfo`, {
        headers: { Authorization: `Bearer ${auth1.accessToken}` },
      });
      expect(oldUserInfo.status()).toBe(401);
      await expect(client.refresh({ refreshToken: auth1.refreshToken! })).rejects.toMatchObject({
        code: "invalid_grant",
      });

      // Visiting /authorize now must prompt for email login (not remembered account)
      const reAuthReq = await client.createAuthorizationUrl();
      await page.goto(reAuthReq.url);
      await expect(page.getByTestId("email-input")).toBeVisible();

      // 4) POST /oauth/logout with Origin: null (simulating Referrer-Policy: no-referrer form POST)
      const auth2 = await signInAndAuthorize();
      const cookieVal2 = (await context.cookies(BASE)).find((c) => c.name === "bouncer_session")!.value;
      expect(cookieVal2).toBeTruthy();

      const postNullOriginRes = await request.post(`${BASE}/oauth/logout`, {
        maxRedirects: 0,
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
          Origin: "null",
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
      expect(postNullOriginRes.headers()["set-cookie"]).toContain("bouncer_session=");
      expect(postNullOriginRes.headers()["set-cookie"]).toContain("Max-Age=0");

      // Refresh token passed in POST body must be revoked
      await expect(client.refresh({ refreshToken: auth2.refreshToken! })).rejects.toMatchObject({
        code: "invalid_grant",
      });

      // Server-side Bouncer session from cookieVal2 must also be revoked (reloading /login shows login form, not redirect to /)
      await page.goto("/login");
      await expect(page.getByTestId("email-input")).toBeVisible();

      // 5) Real browser HTML <form method="POST"> from a Referrer-Policy: no-referrer page (Chromium sends Origin: null)
      await signInWithMagicLink(page, request, userEmail, true);
      await page.goto(`${rpOrigin}/app-no-referrer`);
      await page.getByRole("button", { name: "Sign out" }).click();
      await page.waitForURL((u) => u.href === `${rpOrigin}/post-form-done?state=no_ref_ok`);
      expect((await context.cookies(BASE)).find((c) => c.name === "bouncer_session")).toBeUndefined();

      // 6) Cross-origin JSON POST without post_logout_redirect_uri returns 200 JSON + CORS credentials
      await signInWithMagicLink(page, request, userEmail, false);
      const cookieVal3 = (await context.cookies(BASE)).find((c) => c.name === "bouncer_session")!.value;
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
      expect((await context.cookies(BASE)).find((c) => c.name === "bouncer_session")).toBeUndefined();
      expect(receivedPaths.some((p) => p.startsWith("/post-form-done?state=no_ref_ok"))).toBe(true);
    } finally {
      rpServer.close();
    }
  });

  test("15. OAuth 2.1 for MCP: DCR, CIMD SSRF guard, RFC 8707 opaque access tokens, Org Picker, Static Clients API/UI & client_credentials", async ({
    page,
    request,
  }) => {
    const uniq = Date.now();
    const adminEmail = `mcp-admin-${uniq}@example.com`;
    const mcpServerOrigin = `https://flamingo-${uniq}.example.com`;
    const mcpResource = `${mcpServerOrigin}/mcp`;

    // 1. Validate DCR error handling & custom scheme / loopback redirect URIs
    const badDcrRes = await request.post(`${BASE}/oauth/register`, {
      data: {
        client_name: "Bad Client",
        redirect_uris: ["http://evil.example.com/cb"],
      },
    });
    expect(badDcrRes.status()).toBe(400);
    expect((await badDcrRes.json()).error).toBe("invalid_redirect_uri");

    const ccDcrRes = await request.post(`${BASE}/oauth/register`, {
      data: {
        client_name: "No CC via DCR",
        grant_types: ["client_credentials"],
      },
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
    await expect(page.getByTestId("authorize-invalid")).toBeVisible();
    await expect(page.getByTestId("authorize-invalid")).toContainText("blocked");

    // 3. Establish the app (`mcpServerOrigin`) via normal BouncerClient web OIDC login & create 2 orgs
    const webClient = new BouncerClient({
      issuer: BASE,
      origin: mcpServerOrigin,
      redirectUri: `${mcpServerOrigin}/auth/callback`,
      admins: [adminEmail],
      orgs: true,
      roles: {
        admin: ["org:manage", "mcp:admin", "mcp:read", "mcp:write"],
        member: ["mcp:read"],
      },
      offlineAccess: true,
    });

    await signInWithMagicLink(page, request, adminEmail, true);

    // Intercept redirect to fake https origin so browser doesn't make external request
    let webCallbackUrl = "";
    await page.route(`${mcpServerOrigin}/**`, async (route) => {
      webCallbackUrl = route.request().url();
      await route.fulfill({ status: 200, contentType: "text/html", body: "<html>ok</html>" });
    });

    const webAuth = await webClient.createAuthorizationUrl();
    await page.goto(webAuth.url);
    await expect(page.getByTestId("authorize-continue-button")).toBeVisible();
    await page.getByTestId("authorize-continue-button").click();
    await page.waitForURL((u) => u.origin === mcpServerOrigin);

    const webCode = new URL(webCallbackUrl).searchParams.get("code")!;
    expect(webCode).toBeTruthy();
    const webTokens = await webClient.exchangeCode({
      code: webCode,
      codeVerifier: webAuth.codeVerifier,
    });
    const webPairwiseSub = webTokens.user.sub;

    // Create 2 organizations inside the app using the web access token
    const org1 = await webClient.createOrg(webTokens.accessToken, { name: "Flamingo Alpha" });
    const org2 = await webClient.createOrg(webTokens.accessToken, { name: "Flamingo Beta" });

    // 4. Interactive MCP OAuth 2.1 flow with DCR client + RFC 8252 ephemeral port + RFC 8707 resource + Org Picker!
    const mcpPkce = await generatePkcePair();
    const mcpCallback = createServer((req, res) => {
      res.writeHead(200, { "Content-Type": "text/plain" });
      res.end("mcp callback ok");
    });
    await new Promise<void>((resolve) => mcpCallback.listen(0, "127.0.0.1", resolve));
    const mcpPort = (mcpCallback.address() as { port: number }).port;
    const mcpRedirectUri = `http://127.0.0.1:${mcpPort}/mcp-callback`;

    try {
      const mcpAuthUrl = new URL(`${BASE}/oauth/authorize`);
      mcpAuthUrl.searchParams.set("response_type", "code");
      mcpAuthUrl.searchParams.set("client_id", dcrClient.client_id);
      mcpAuthUrl.searchParams.set("redirect_uri", mcpRedirectUri);
      mcpAuthUrl.searchParams.set("scope", "openid offline_access mcp:read mcp:write");
      mcpAuthUrl.searchParams.set("state", "mcp_state_1");
      mcpAuthUrl.searchParams.set("code_challenge", mcpPkce.codeChallenge);
      mcpAuthUrl.searchParams.set("code_challenge_method", "S256");
      mcpAuthUrl.searchParams.set("resource", mcpResource);

      await page.goto(mcpAuthUrl.toString());

      // Consent UI must display client name, target resource, requested scopes, and Org Picker!
      await expect(page.getByTestId("authorize-hostname")).toContainText("Claude Code MCP");
      await expect(page.getByTestId("authorize-resource")).toContainText(mcpResource);
      await expect(page.getByTestId("authorize-scope-mcp:read")).toBeVisible();
      await expect(page.getByTestId("authorize-scope-mcp:write")).toBeVisible();
      await expect(page.getByTestId("org-picker")).toBeVisible();

      // Choose the second organization ("Flamingo Beta")
      await page.getByTestId(`org-option-${org2.id}`).click();
      await page.getByTestId("authorize-continue-button").click();

      await page.waitForURL((u) => u.origin === `http://127.0.0.1:${mcpPort}`);
      const cbUrl = new URL(page.url());
      expect(cbUrl.searchParams.get("state")).toBe("mcp_state_1");
      const mcpCode = cbUrl.searchParams.get("code")!;
      expect(mcpCode).toBeTruthy();

      // Exchange code at /oauth/token with PKCE + resource
      const mcpTokenRes = await request.post(`${BASE}/oauth/token`, {
        form: {
          grant_type: "authorization_code",
          code: mcpCode,
          redirect_uri: mcpRedirectUri,
          client_id: dcrClient.client_id,
          code_verifier: mcpPkce.codeVerifier,
          resource: mcpResource,
        },
      });
      expect(mcpTokenRes.status()).toBe(200);
      const mcpTokens = (await mcpTokenRes.json()) as {
        access_token: string;
        token_type: string;
        expires_in: number;
        scope: string;
        id_token?: string;
        refresh_token?: string;
      };
      expect(mcpTokens.token_type).toBe("Bearer");
      expect(mcpTokens.refresh_token).toBeTruthy();
      // The resource publishes no format preference, so the token is opaque, not a ~4.6KB JWT
      expect(mcpTokens.access_token).toMatch(/^bat_[A-Za-z0-9_-]{43}$/);

      // @bouncer/client `verifyAccessToken` introspects opaque tokens
      const verifiedUserAt = await verifyAccessToken(mcpTokens.access_token, {
        issuer: BASE,
        resource: mcpResource,
        requiredScopes: ["mcp:read", "mcp:write"],
      });
      expect(verifiedUserAt.iss).toBe(BASE);
      expect(verifiedUserAt.aud).toBe(mcpResource);
      // Pairwise sub MUST match the user's web OIDC sub for Flamingo!
      expect(verifiedUserAt.sub).toBe(webPairwiseSub);
      expect(verifiedUserAt.client_id).toBe(dcrClient.client_id);
      expect(verifiedUserAt.actor_type).toBe("user");
      expect(verifiedUserAt.org_id).toBe(org2.id);
      expect(verifiedUserAt.org_name).toBe("Flamingo Beta");
      expect(verifiedUserAt.role).toBe("admin");
      expect(verifiedUserAt.permissions).toContain("mcp:admin");

      // Also verify refresh token preserves RFC 8707 `resource` & mints a new opaque access token
      // A requester-chosen config_id must not rewrite the policy of a third-party resource grant
      const refreshedRes = await request.post(`${BASE}/oauth/token`, {
        form: {
          grant_type: "refresh_token",
          refresh_token: mcpTokens.refresh_token!,
          client_id: dcrClient.client_id,
          config_id: await webClient.getConfigId(),
        },
      });
      expect(refreshedRes.status()).toBe(200);
      const refreshedTokens = (await refreshedRes.json()) as { access_token: string };
      const verifiedRefreshed = await webClient.verifyAccessToken(refreshedTokens.access_token, {
        resource: mcpResource,
        requiredScopes: ["mcp:read"],
      });
      expect(verifiedRefreshed.sub).toBe(webPairwiseSub);
      expect(verifiedRefreshed.config_id).toBeUndefined();
      expect(verifiedRefreshed.org_id).toBe(org2.id);
      expect(verifiedRefreshed.actor_type).toBe("user");
    } finally {
      mcpCallback.close();
    }

    // 5. Static OAuth Clients REST API + `client_credentials` (Basic & Post) + Secret Rotation
    const createdAgent = await webClient.createClient(webTokens.accessToken, {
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

    // List org-scoped clients via /api/v1/orgs/:orgId/clients
    const orgClients = await webClient.listClients(webTokens.accessToken, org1.id);
    expect(orgClients.some((c) => c.client_id === createdAgent.client_id)).toBe(true);
    // Secret must never be echoed back on GET/list
    expect(orgClients.find((c) => c.client_id === createdAgent.client_id)?.client_secret).toBeUndefined();

    // 5a. client_credentials via HTTP Authorization: Basic (`client_secret_basic`)
    const basicHeader = `Basic ${Buffer.from(
      `${createdAgent.client_id}:${createdAgent.client_secret}`,
    ).toString("base64")}`;
    const ccBasicRes = await request.post(`${BASE}/oauth/token`, {
      headers: { Authorization: basicHeader },
      form: {
        grant_type: "client_credentials",
        resource: mcpResource,
        scope: "mcp:read",
      },
    });
    expect(ccBasicRes.status()).toBe(200);
    const ccBasicBody = (await ccBasicRes.json()) as {
      access_token: string;
      token_type: string;
      scope: string;
      id_token?: string;
    };
    expect(ccBasicBody.token_type).toBe("Bearer");
    expect(ccBasicBody.scope).toBe("mcp:read");
    expect(ccBasicBody.id_token).toBeUndefined();
    expect(ccBasicBody.access_token).toMatch(/^bat_[A-Za-z0-9_-]{43}$/);

    const verifiedAgentBasic = await webClient.verifyAccessToken(ccBasicBody.access_token, {
      resource: mcpResource,
      requiredScopes: ["mcp:read"],
    });
    expect(verifiedAgentBasic.actor_type).toBe("agent");
    expect(verifiedAgentBasic.sub).toBe(`agt_${createdAgent.client_id}`);
    expect(verifiedAgentBasic.client_id).toBe(createdAgent.client_id);
    expect(verifiedAgentBasic.aud).toBe(mcpResource);
    expect(verifiedAgentBasic.org_id).toBe(org1.id);
    expect(verifiedAgentBasic.org_name).toBe("Flamingo Alpha");
    expect(verifiedAgentBasic.agent_name).toBe("Pi Durable");
    expect(verifiedAgentBasic.agent_kind).toBe("pi-durable");
    expect(verifiedAgentBasic.permissions).toContain("agent:run");

    // 5b. client_credentials via form body (`client_secret_post`)
    const ccPostRes = await request.post(`${BASE}/oauth/token`, {
      form: {
        grant_type: "client_credentials",
        client_id: createdAgent.client_id,
        client_secret: createdAgent.client_secret!,
        resource: mcpResource,
      },
    });
    expect(ccPostRes.status()).toBe(200);
    const ccPostBody = (await ccPostRes.json()) as { access_token: string; scope: string };
    expect(ccPostBody.scope).toBe("mcp:read mcp:write");

    // 5c. Reject disallowed cross-origin resource & bad secret
    const badResTarget = await request.post(`${BASE}/oauth/token`, {
      headers: { Authorization: basicHeader },
      form: {
        grant_type: "client_credentials",
        resource: "https://other-victim.example.com/mcp",
      },
    });
    expect(badResTarget.status()).toBe(400);
    expect((await badResTarget.json()).error).toBe("invalid_target");

    const badSecretRes = await request.post(`${BASE}/oauth/token`, {
      form: {
        grant_type: "client_credentials",
        client_id: createdAgent.client_id,
        client_secret: "bcs_wrong_secret",
        resource: mcpResource,
      },
    });
    expect(badSecretRes.status()).toBe(401);
    expect((await badSecretRes.json()).error).toBe("invalid_client");

    // 5d. Rotate secret via PATCH /api/v1/clients/:clientId -> old secret fails, new secret succeeds
    const rotated = await webClient.updateClient(webTokens.accessToken, createdAgent.client_id, {
      rotate_secret: true,
    });
    expect(rotated.client_secret).toMatch(/^bcs_/);
    expect(rotated.client_secret).not.toBe(createdAgent.client_secret);

    const oldSecretAfterRotate = await request.post(`${BASE}/oauth/token`, {
      headers: { Authorization: basicHeader },
      form: { grant_type: "client_credentials", resource: mcpResource },
    });
    expect(oldSecretAfterRotate.status()).toBe(401);

    const newSecretAfterRotate = await request.post(`${BASE}/oauth/token`, {
      form: {
        grant_type: "client_credentials",
        client_id: createdAgent.client_id,
        client_secret: rotated.client_secret!,
        resource: mcpResource,
      },
    });
    expect(newSecretAfterRotate.status()).toBe(200);

    // 6. Verify Console UI `/apps/$appId` OAuth Clients tab can list, create, and delete clients
    await page.goto("/");
    await page.getByRole("link", { name: new RegExp(`flamingo-${uniq}\\.example\\.com`) }).click();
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
  });

  test("16. Post-Quantum (ML-DSA-65) origin verification, Bouncer-PQ headless management, replay/tamper defense & API token isolation", async ({
    page,
    request,
  }) => {
    const uniq = Date.now();
    const regularUser = `pq-user-${uniq}@example.com`;
    const kp = await generateOriginKeyPair({ kid: `pq_${uniq}` });

    let requirePqAppAuth = false;
    let wellKnownDoc: Record<string, unknown> = {};

    const originServer = createServer((req, res) => {
      if (req.url === "/.well-known/bouncer.json") {
        res.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store" });
        res.end(JSON.stringify(wellKnownDoc));
        return;
      }
      res.writeHead(200, { "Content-Type": "text/plain" });
      res.end("ok");
    });
    await new Promise<void>((resolve) => originServer.listen(0, "127.0.0.1", resolve));
    const port = (originServer.address() as { port: number }).port;
    const origin = `http://127.0.0.1:${port}`;
    const mcpResource = `${origin}/mcp`;

    const pqClient = new BouncerClient({
      issuer: BASE,
      origin,
      redirectUri: `${origin}/callback`,
      orgs: true,
      offlineAccess: true,
      originKey: { kid: kp.kid, seed: kp.seed },
    });

    wellKnownDoc = await pqClient.getWellKnownBouncerJson({ requirePqAppAuth });

    try {
      // 1. Cryptographically verify & claim the origin using FIPS 204 ML-DSA-65
      const verified = await pqClient.verifyOrigin({ name: "PQ Flamingo" });
      expect(verified.verified).toBe(true);
      expect(verified.algorithm).toBe("ML-DSA-65");
      expect(verified.origin).toBe(origin);
      expect(verified.kid).toBe(kp.kid);
      expect(verified.verification_method).toBe("well_known");

      // 2. Replay protection: reusing the exact same Bouncer-PQ token must be rejected
      const replayBody = JSON.stringify({ name: "Replay Org" });
      const replayToken = await signAppAuthToken({
        origin,
        issuer: BASE,
        originKey: { kid: kp.kid, seed: kp.seed },
        method: "POST",
        url: `${BASE}/api/v1/orgs`,
        body: replayBody,
      });
      const firstReq = await request.post(`${BASE}/api/v1/orgs`, {
        headers: {
          Authorization: `Bouncer-PQ ${replayToken}`,
          "Content-Type": "application/json",
        },
        data: replayBody,
      });
      expect(firstReq.status()).toBe(201);

      const secondReq = await request.post(`${BASE}/api/v1/orgs`, {
        headers: {
          Authorization: `Bouncer-PQ ${replayToken}`,
          "Content-Type": "application/json",
        },
        data: replayBody,
      });
      expect(secondReq.status()).toBe(401);
      expect((await secondReq.json()).error).toBe("replay_detected");

      // 3. Body tampering defense: signing one body and sending another must fail (401)
      const tamperToken = await signAppAuthToken({
        origin,
        issuer: BASE,
        originKey: { kid: kp.kid, seed: kp.seed },
        method: "POST",
        url: `${BASE}/api/v1/orgs`,
        body: JSON.stringify({ name: "Original" }),
      });
      const tamperRes = await request.post(`${BASE}/api/v1/orgs`, {
        headers: {
          Authorization: `Bouncer-PQ ${tamperToken}`,
          "Content-Type": "application/json",
        },
        data: JSON.stringify({ name: "Tampered" }),
      });
      expect(tamperRes.status()).toBe(401);

      // 4. Headless org + domain auto-join + static agent client provisioning via Bouncer-PQ (no user token!)
      const pqOrg = await pqClient.createOrg(null, {
        name: "Quantum Workspace",
        domains: [`pq-${uniq}.example`],
        auto_join_domains: true,
      });
      expect(pqOrg.id).toMatch(/^org_/);
      expect(pqOrg.auto_join_domains).toBe(true);

      const allOrgs = await pqClient.listOrgs(null);
      expect(allOrgs.some((o) => o.organization.id === pqOrg.id)).toBe(true);

      const pqAgent = await pqClient.createClient(null, {
        client_name: "PQ Provisioned Agent",
        client_type: "confidential",
        org_id: pqOrg.id,
        grant_types: ["client_credentials"],
        scopes: ["mcp:read"],
        allowed_resources: [mcpResource],
        agent_name: "Pi Quantum",
        agent_kind: "pi-durable",
      });
      expect(pqAgent.client_id).toMatch(/^cli_/);
      expect(pqAgent.client_secret).toMatch(/^bcs_/);

      // 5. Security isolation checks on user tokens:
      // 5a. Regular user signs in via web OIDC -> cannot hijack `auto_join_domains` (403)
      await signInWithMagicLink(page, request, regularUser, true);
      const webAuth = await pqClient.createAuthorizationUrl();
      await page.goto(webAuth.url);
      await page.getByTestId("authorize-continue-button").click();
      await page.waitForURL((u) => u.origin === origin);
      const webCode = new URL(page.url()).searchParams.get("code")!;
      const webTokens = await pqClient.exchangeCode({
        code: webCode,
        codeVerifier: webAuth.codeVerifier,
      });

      const hijackRes = await request.post(`${BASE}/api/v1/orgs`, {
        headers: { Authorization: `Bearer ${webTokens.accessToken}` },
        data: {
          name: "Hijack Org",
          domains: ["victim-corp.example"],
          auto_join_domains: true,
        },
      });
      expect(hijackRes.status()).toBe(403);

      // 5b. Device Code Flow token must be rejected (403) on /api/v1/orgs
      const devStart = await pqClient.startDeviceLogin();
      await page.goto(devStart.verification_uri_complete);
      await page.getByTestId("device-approve-button").click();
      await expect(page.getByTestId("device-approved")).toBeVisible();
      const devTokens = await pqClient.pollDeviceLogin({
        deviceCode: devStart.device_code,
        intervalSec: 1,
      });
      const devOrgRes = await request.get(`${BASE}/api/v1/orgs`, {
        headers: { Authorization: `Bearer ${devTokens.accessToken}` },
      });
      expect(devOrgRes.status()).toBe(403);

      // 5c. Third-party DCR MCP resource token must be rejected (403) on /api/v1/orgs & /api/v1/clients
      const dcrRes = await request.post(`${BASE}/oauth/register`, {
        data: {
          client_name: "Third Party MCP",
          redirect_uris: [`${origin}/mcp-cb`],
        },
      });
      const dcr = (await dcrRes.json()) as { client_id: string };
      const mcpPkce = await generatePkcePair();
      const mcpUrl = new URL(`${BASE}/oauth/authorize`);
      mcpUrl.searchParams.set("response_type", "code");
      mcpUrl.searchParams.set("client_id", dcr.client_id);
      mcpUrl.searchParams.set("redirect_uri", `${origin}/mcp-cb`);
      mcpUrl.searchParams.set("scope", "openid mcp:read");
      mcpUrl.searchParams.set("code_challenge", mcpPkce.codeChallenge);
      mcpUrl.searchParams.set("code_challenge_method", "S256");
      mcpUrl.searchParams.set("resource", mcpResource);
      await page.goto(mcpUrl.toString());
      await page.getByTestId("authorize-continue-button").click();
      await page.waitForURL((u) => u.pathname === "/mcp-cb");
      const mcpCode = new URL(page.url()).searchParams.get("code")!;
      const mcpTokRes = await request.post(`${BASE}/oauth/token`, {
        form: {
          grant_type: "authorization_code",
          code: mcpCode,
          redirect_uri: `${origin}/mcp-cb`,
          client_id: dcr.client_id,
          code_verifier: mcpPkce.codeVerifier,
          resource: mcpResource,
        },
      });
      const mcpTok = (await mcpTokRes.json()) as { access_token: string };
      const confusedDeputyRes = await request.get(`${BASE}/api/v1/orgs`, {
        headers: { Authorization: `Bearer ${mcpTok.access_token}` },
      });
      expect(confusedDeputyRes.status()).toBe(403);

      // 6. Strict `require_pq_app_auth: true`: once enabled in /.well-known/bouncer.json & verified,
      // even first-party user Bearer tokens are rejected on /api/v1/orgs while Bouncer-PQ succeeds!
      requirePqAppAuth = true;
      wellKnownDoc = await pqClient.getWellKnownBouncerJson({ requirePqAppAuth: true });
      const strictVerified = await pqClient.verifyOrigin();
      expect(strictVerified.require_pq_app_auth).toBe(true);

      const bearerBlocked = await request.get(`${BASE}/api/v1/orgs`, {
        headers: { Authorization: `Bearer ${webTokens.accessToken}` },
      });
      expect(bearerBlocked.status()).toBe(403);

      const pqAllowed = await pqClient.listOrgs(null);
      expect(pqAllowed.length).toBeGreaterThanOrEqual(2);
    } finally {
      originServer.close();
    }
  });

  test("17. admin_hash for configured admins in ID tokens, RFC 8707 access tokens, and userinfo, bound to the owner's config (config_id and bouncer_policy device grants)", async ({
    page,
    request,
  }) => {
    const ts = Date.now();
    const adminEmail = `admin-hash-${ts}@example.com`;
    await signInWithMagicLink(page, request, adminEmail);

    async function approveDeviceGrant(form: Record<string, string>): Promise<TokenResponse> {
      const startRes = await request.post(`${BASE}/oauth/device_authorization`, { form });
      expect(startRes.status()).toBe(200);
      const start = (await startRes.json()) as DeviceAuthorizationResponse;
      await page.goto(start.verification_uri_complete);
      await page.getByTestId("device-approve-button").click();
      await expect(page.getByTestId("device-approved")).toBeVisible();
      const tokenRes = await request.post(`${BASE}/oauth/token`, {
        form: {
          grant_type: "urn:ietf:params:oauth:grant-type:device_code",
          device_code: start.device_code,
          client_id: form.client_id,
        },
      });
      expect(tokenRes.status()).toBe(200);
      return (await tokenRes.json()) as TokenResponse;
    }

    // 17a. config_id device grant for a same-origin MCP resource
    const cfgOrigin = `https://admin-hash-cfg-${ts}.example.com`;
    const cfgResource = `${cfgOrigin}/mcp`;
    const cfgAdminHash = await hashAdminEmail(cfgOrigin, adminEmail);
    const cfgClient = new BouncerClient({ issuer: BASE, origin: cfgOrigin, admins: [adminEmail] });
    const configId = await cfgClient.getConfigId();

    const cfgTokens = await approveDeviceGrant({
      client_id: cfgOrigin,
      scope: "openid offline_access",
      config_id: configId,
      resource: cfgResource,
    });
    const cfgIdClaims = await cfgClient.verifyIdToken(cfgTokens.id_token, {
      expectedConfigId: configId,
    });
    expect(cfgIdClaims.admin_hash).toBe(cfgAdminHash);
    const cfgAtClaims = await cfgClient.verifyAccessToken(cfgTokens.access_token, {
      resource: cfgResource,
    });
    expect(cfgAtClaims.admin_hash).toBe(cfgAdminHash);
    expect(cfgAtClaims.config_id).toBe(configId);
    expect(cfgAtClaims.policy_hash).toBe(cfgIdClaims.policy_hash);
    expect((await cfgClient.getUserInfo(cfgTokens.access_token)).admin_hash).toBe(cfgAdminHash);

    // 17b. Refreshing against a config that no longer lists the admin drops admin_hash
    const demotedClient = new BouncerClient({ issuer: BASE, origin: cfgOrigin });
    const demoted = await demotedClient.refresh({ refreshToken: cfgTokens.refresh_token! });
    expect(demoted.claims.config_id).toBe(await demotedClient.getConfigId());
    expect(demoted.claims.admin_hash).toBeUndefined();
    const demotedAtClaims = await demotedClient.verifyAccessToken(demoted.accessToken, {
      resource: cfgResource,
    });
    expect(demotedAtClaims.admin_hash).toBeUndefined();
    expect((await demotedClient.getUserInfo(demoted.accessToken)).admin_hash).toBeUndefined();

    // 17c. Legacy bouncer_policy device grant for a same-origin MCP resource
    const policyOrigin = `https://admin-hash-policy-${ts}.example.com`;
    const policyResource = `${policyOrigin}/mcp`;
    const policyAdminHash = await hashAdminEmail(policyOrigin, adminEmail);
    const policy = await computeBouncerPolicy({ origin: policyOrigin, admins: [adminEmail] });
    const policyClient = new BouncerClient({ issuer: BASE, origin: policyOrigin });

    const policyTokens = await approveDeviceGrant({
      client_id: policyOrigin,
      scope: "openid offline_access",
      bouncer_policy: policy.encoded,
      resource: policyResource,
    });
    const policyIdClaims = await policyClient.verifyIdToken(policyTokens.id_token);
    expect(policyIdClaims.admin_hash).toBe(policyAdminHash);
    // The server carries admin_hash and policy_hash in the access token...
    const policyAtClaims = await policyClient.introspectToken(policyTokens.access_token, {
      resource: policyResource,
    });
    expect(policyAtClaims).toMatchObject({
      active: true,
      admin_hash: policyAdminHash,
      policy_hash: policy.policyHash,
    });
    // ...but whoever started the grant chose that policy (policy_hash leaves out admins), so a
    // same-origin token without this client's config_id is refused.
    await expect(
      policyClient.verifyAccessToken(policyTokens.access_token, { resource: policyResource }),
    ).rejects.toMatchObject({ code: "config_mismatch" });
    expect((await policyClient.getUserInfo(policyTokens.access_token)).admin_hash).toBe(
      policyAdminHash,
    );

    // 17d. The 17a config was registered by the signed-in user, listing themselves as admin.
    // The origin's real owner binds tokens to its own config and admins, and rejects it.
    const ownerEmail = `admin-hash-owner-${ts}@example.com`;
    const ownerClient = new BouncerClient({ issuer: BASE, origin: cfgOrigin, admins: [ownerEmail] });
    const ownerConfigId = await ownerClient.getConfigId();
    await expect(
      ownerClient.verifyAccessToken(cfgTokens.access_token, {
        resource: cfgResource,
        expectedConfigId: ownerConfigId,
      }),
    ).rejects.toMatchObject({ code: "config_mismatch" });
    await expect(
      ownerClient.verifyAccessToken(cfgTokens.access_token, {
        resource: cfgResource,
        expectedAdminHashes: [await hashAdminEmail(cfgOrigin, ownerEmail)],
      }),
    ).rejects.toMatchObject({ code: "policy_mismatch" });
    await expect(
      ownerClient.verifyIdToken(cfgTokens.id_token, { expectedConfigId: ownerConfigId }),
    ).rejects.toMatchObject({ code: "config_mismatch" });
  });

  test("18. Opaque access tokens: default format, KV-cached introspection, audience binding, revocation & JWT opt-out", async ({
    page,
    request,
  }) => {
    const uniq = Date.now();
    const adminEmail = `opaque-admin-${uniq}@example.com`;

    // A local resource server whose RFC 9728 metadata picks the access token format.
    let accessTokenFormat: "opaque" | "jwt" | undefined;
    let mcpResource = "";
    const resourceServer = createServer((req, res) => {
      if (req.url === "/.well-known/oauth-protected-resource/mcp") {
        res.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store" });
        res.end(
          JSON.stringify({
            resource: mcpResource,
            authorization_servers: [BASE],
            bouncer: accessTokenFormat ? { access_token_format: accessTokenFormat } : {},
          }),
        );
        return;
      }
      res.writeHead(200, { "Content-Type": "text/plain" });
      res.end("ok");
    });
    await new Promise<void>((resolve) => resourceServer.listen(0, "127.0.0.1", resolve));
    const origin = `http://127.0.0.1:${(resourceServer.address() as { port: number }).port}`;
    mcpResource = `${origin}/mcp`;

    const introspect = async (token: string, resource: string) => {
      const res = await request.post(`${BASE}/oauth/introspect`, { form: { token, resource } });
      expect(res.status()).toBe(200);
      return (await res.json()) as Record<string, unknown>;
    };

    const client = new BouncerClient({
      issuer: BASE,
      origin,
      redirectUri: `${origin}/callback`,
      admins: [adminEmail],
      roles: { admin: ["mcp:read", "mcp:write"], member: ["mcp:read"] },
    });

    try {
      // 1. Discovery advertises the introspection endpoint
      const discovery = await (await request.get(`${BASE}/.well-known/openid-configuration`)).json();
      expect(discovery.introspection_endpoint).toBe(`${BASE}/oauth/introspect`);
      expect(discovery.introspection_endpoint_auth_methods_supported).toEqual(["none"]);

      // 2. Web OIDC access tokens are short opaque strings that introspect for the client's origin
      await signInWithMagicLink(page, request, adminEmail, true);
      const webAuth = await client.createAuthorizationUrl();
      await page.goto(webAuth.url);
      await page.getByTestId("authorize-continue-button").click();
      await page.waitForURL((u) => u.origin === origin);
      const webTokens = await client.exchangeCode({
        code: new URL(page.url()).searchParams.get("code")!,
        codeVerifier: webAuth.codeVerifier,
      });
      expect(webTokens.accessToken).toMatch(/^bat_[A-Za-z0-9_-]{43}$/);

      const webIntrospection = await introspect(webTokens.accessToken, origin);
      expect(webIntrospection).toMatchObject({
        active: true,
        token_type: "Bearer",
        iss: BASE,
        sub: webTokens.user.sub,
        aud: origin,
        client_id: origin,
        actor_type: "user",
        role: "admin",
        roles: ["admin"],
        permissions: ["mcp:read", "mcp:write"],
        config_id: webAuth.configId,
      });
      // Audience binding: another resource server learns nothing from this token
      expect(await introspect(webTokens.accessToken, "https://other.example.com")).toEqual({
        active: false,
      });
      expect(await introspect(`bat_${"A".repeat(43)}`, origin)).toEqual({ active: false });

      // KV serves known tokens without touching RegistryDO; only cache misses are rate limited.
      // With a limit of 1 per IP, repeated hits all pass while a second miss is refused.
      const limitedHeaders = {
        "cf-connecting-ip": `203.0.113.${(uniq % 200) + 10}`,
        "x-bouncer-enforce-ratelimit": "1",
        "x-bouncer-test-limit": "1",
      };
      for (let i = 0; i < 3; i++) {
        const hit = await request.post(`${BASE}/oauth/introspect`, {
          headers: limitedHeaders,
          form: { token: webTokens.accessToken, resource: origin },
        });
        expect(hit.status()).toBe(200);
        expect((await hit.json()).active).toBe(true);
      }
      const missStatuses: number[] = [];
      for (let i = 0; i < 2; i++) {
        const miss = await request.post(`${BASE}/oauth/introspect`, {
          headers: limitedHeaders,
          form: { token: `bat_miss${uniq}${i}`, resource: origin },
        });
        missStatuses.push(miss.status());
      }
      expect(missStatuses).toEqual([200, 429]);

      const missingResource = await request.post(`${BASE}/oauth/introspect`, {
        form: { token: webTokens.accessToken },
      });
      expect(missingResource.status()).toBe(400);
      expect((await missingResource.json()).error).toBe("invalid_request");

      // 2b. Tokens issued to this origin carry roles from the requested config_id, which anyone
      // can register, so verifyAccessToken accepts them only under the client's own config.
      expect((await client.verifyAccessToken(webTokens.accessToken)).config_id).toBe(webAuth.configId);
      const otherConfigClient = new BouncerClient({
        issuer: BASE,
        origin,
        redirectUri: `${origin}/callback`,
        admins: [adminEmail],
        roles: { admin: ["everything:delete"] },
      });
      const otherAuth = await otherConfigClient.createAuthorizationUrl();
      expect(otherAuth.configId).not.toBe(webAuth.configId);
      await page.goto(otherAuth.url);
      await page.getByTestId("authorize-continue-button").click();
      await page.waitForURL((u) => u.origin === origin);
      const otherTokens = await otherConfigClient.exchangeCode({
        code: new URL(page.url()).searchParams.get("code")!,
        codeVerifier: otherAuth.codeVerifier,
      });
      expect(await introspect(otherTokens.accessToken, origin)).toMatchObject({
        active: true,
        config_id: otherAuth.configId,
        permissions: ["everything:delete"],
      });
      const configErr = await client.verifyAccessToken(otherTokens.accessToken).catch((e: unknown) => e);
      expect(configErr).toBeInstanceOf(BouncerError);
      expect((configErr as BouncerError).code).toBe("config_mismatch");

      // 3. Agent tokens default to opaque when the resource server states no preference
      const agent = await client.createClient(webTokens.accessToken, {
        client_name: "Opaque Agent",
        client_type: "confidential",
        grant_types: ["client_credentials"],
        scopes: ["mcp:read"],
        allowed_resources: [mcpResource],
        agent_name: "Opaque Bot",
      });
      const agentToken = async () =>
        client.getClientCredentialsToken({
          clientId: agent.client_id,
          clientSecret: agent.client_secret!,
          resource: mcpResource,
        });

      // An app's agent can never hold tokens for another tenant's resource, even if listed
      const crossTenantAgent = await client.createClient(webTokens.accessToken, {
        client_name: "Cross-tenant Agent",
        client_type: "confidential",
        grant_types: ["client_credentials"],
        scopes: ["mcp:read"],
        allowed_resources: ["https://other-tenant.example.com/mcp"],
      });
      for (const resource of ["https://other-tenant.example.com/mcp", undefined]) {
        const crossRes = await request.post(`${BASE}/oauth/token`, {
          form: {
            grant_type: "client_credentials",
            client_id: crossTenantAgent.client_id,
            client_secret: crossTenantAgent.client_secret!,
            ...(resource ? { resource } : {}),
          },
        });
        expect(crossRes.status()).toBe(400);
        expect((await crossRes.json()).error).toBe("invalid_target");
      }

      const opaqueAgent = await agentToken();
      expect(opaqueAgent.accessToken).toMatch(/^bat_[A-Za-z0-9_-]{43}$/);
      expect(opaqueAgent.claims).toMatchObject({
        sub: `agt_${agent.client_id}`,
        aud: mcpResource,
        client_id: agent.client_id,
        actor_type: "agent",
        scope: "mcp:read",
        agent_name: "Opaque Bot",
      });
      // Agent tokens have no user: /oauth/userinfo refuses them
      const agentUserInfo = await request.get(`${BASE}/oauth/userinfo`, {
        headers: { Authorization: `Bearer ${opaqueAgent.accessToken}` },
      });
      expect(agentUserInfo.status()).toBe(401);

      // 4. Revocation takes effect for introspection and verifyAccessToken
      const revokeRes = await request.post(`${BASE}/oauth/revoke`, {
        form: { token: opaqueAgent.accessToken },
      });
      expect(revokeRes.status()).toBe(200);
      expect(await introspect(opaqueAgent.accessToken, mcpResource)).toEqual({ active: false });
      const revokedErr = await client
        .verifyAccessToken(opaqueAgent.accessToken, { resource: mcpResource })
        .catch((e: unknown) => e);
      expect(revokedErr).toBeInstanceOf(BouncerError);
      expect((revokedErr as BouncerError).code).toBe("invalid_token");
      // Revoking again is harmless (and rewrites the cache tombstone)
      expect(
        (await request.post(`${BASE}/oauth/revoke`, { form: { token: opaqueAgent.accessToken } })).status(),
      ).toBe(200);

      // Revoking the web token also stops it introspecting
      await request.post(`${BASE}/oauth/revoke`, { form: { token: webTokens.accessToken } });
      expect(await introspect(webTokens.accessToken, origin)).toEqual({ active: false });

      // 5. A resource server that opts out gets ML-DSA-65 at+jwt tokens, which still introspect
      accessTokenFormat = "jwt";
      const jwtAgent = await agentToken();
      expect(jwtAgent.accessToken.split(".")).toHaveLength(3);
      const jwtHeader = JSON.parse(
        Buffer.from(jwtAgent.accessToken.split(".")[0], "base64url").toString("utf8"),
      ) as { typ: string; alg: string };
      expect(jwtHeader).toEqual(expect.objectContaining({ typ: "at+jwt", alg: "ML-DSA-65" }));
      expect(jwtAgent.claims?.sub).toBe(`agt_${agent.client_id}`);
      expect(await introspect(jwtAgent.accessToken, mcpResource)).toMatchObject({
        active: true,
        sub: `agt_${agent.client_id}`,
        jti: jwtAgent.claims?.jti,
      });

      // 6. Explicit opaque works too
      accessTokenFormat = "opaque";
      expect((await agentToken()).accessToken).toMatch(/^bat_/);
    } finally {
      resourceServer.close();
    }
  });
});
