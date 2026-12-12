import { env } from "cloudflare:workers";
import { beforeEach, describe, expect, it } from "vitest";
import { installTestEnv } from "@/do/testing/harness";
import { REGISTRY_DO_NAME } from "@/do/types";
import {
  approveLoginTransferByToken,
  cancelPushTransferByClaimer,
  claimLoginTransfer,
  decidePushLoginTransfer,
  lookupLoginTransferByToken,
  pollLoginTransferStatus,
  pollMagicChallengeStatus,
  pollPushLoginTransferStatus,
  pollPushTransferForClaimer,
  startLoginTransfer,
  startMagicLinkChallenge,
  startPushLoginTransfer,
  updatePushTransferClaimerRememberMe,
  upsertUserByEmail,
  verifyMagicCode,
  verifyMagicLinkToken,
} from "./auth";
import { BrowserAccounts } from "./accounts";
import { sessionCookieName } from "./accounts-core";
import { createSession, revokeSessionById } from "./sessions";
import {
  KNOWN_BROWSER_COOKIE_NAME,
  getTurnstileConfig,
  issueLoginChallenge,
} from "./bot-guard";
import { solvePowChallenge } from "./bot-guard-core";
import { RATE_LIMITS } from "./rate-limit-core";

function allowAllRateLimits() {
  const binding: RateLimit = {
    async limit() {
      return { success: true };
    },
  };
  for (const name of Object.values(RATE_LIMITS)) {
    Object.assign(env, { [name]: binding });
  }
}

function makeRequest(ip: string, extraHeaders: Record<string, string> = {}): Request {
  return new Request("https://bouncer.semistrict.com/login", {
    method: "POST",
    headers: {
      "cf-connecting-ip": ip,
      origin: "https://bouncer.semistrict.com",
      "sec-fetch-site": "same-origin",
      "user-agent": "Mozilla/5.0 (Macintosh) AppleWebKit/537.36 Chrome/131.0.0.0",
      ...extraHeaders,
    },
  });
}

async function createBotProof(request: Request) {
  const cfg = await issueLoginChallenge(request);
  const powNonce = await solvePowChallenge(cfg.powSalt, cfg.powBits);
  return {
    challengeToken: cfg.challengeToken,
    powNonce,
  };
}

describe("auth login security (IP-locked codes, bot detection, superseding, scanner guard)", () => {
  let sentEmails: Array<{ to: string; code?: string; magicLink?: string }> = [];
  let testEnv: ReturnType<typeof installTestEnv>;

  beforeEach(() => {
    testEnv = installTestEnv();
    allowAllRateLimits();
    sentEmails = [];
    // DEV_MODE=true stores emails in dev_outbox so we can read the issued code & magicLink
    Object.assign(env, {
      DEV_MODE: "true",
      EMAIL: {
        async send(msg: { to: string }) {
          sentEmails.push({ to: msg.to });
        },
      },
    });
  });

  async function latestMagicEmail(email: string): Promise<{ code: string; token: string }> {
    const outbox = await testEnv.REGISTRY.getByName(REGISTRY_DO_NAME).listDevOutbox(email);
    const meta = outbox[0]?.meta as { code?: string; magicLink?: string } | null;
    if (!meta?.code || !meta.magicLink) {
      throw new Error("Missing magic email in dev outbox");
    }
    const token = new URL(meta.magicLink).searchParams.get("token")!;
    return { code: meta.code, token };
  }

  it("locks the 6-digit sign-in code and magic polling to the initiating IP address", async () => {
    const email = "locked@example.com";
    const startReq = makeRequest("203.0.113.10");
    const botProof = await createBotProof(startReq);

    const ch = await startMagicLinkChallenge({
      email,
      rememberMe: false,
      botProof,
      request: startReq,
    });
    const { code } = await latestMagicEmail(email);

    // Different IP cannot redeem the 6-digit sign-in code, even with the exact code and pollToken
    await expect(
      verifyMagicCode({
        challengeId: ch.challengeId,
        pollToken: ch.pollToken,
        code,
        request: makeRequest("198.51.100.77"),
      }),
    ).rejects.toThrow(/same IP address/i);

    // Different IP cannot poll the challenge either
    expect(
      await pollMagicChallengeStatus({
        challengeId: ch.challengeId,
        pollToken: ch.pollToken,
        request: makeRequest("198.51.100.77"),
      }),
    ).toEqual({ status: "expired" });

    // Original IP succeeds and receives both session and returning-browser trust cookies
    const verified = await verifyMagicCode({
      challengeId: ch.challengeId,
      pollToken: ch.pollToken,
      code,
      request: makeRequest("203.0.113.10"),
    });
    expect(verified.user.email).toBe(email);
    expect(verified.setCookies).toContainEqual(
      expect.stringContaining(`bouncer_session_${verified.user.id}=`),
    );
    expect(verified.setCookies).toContainEqual(
      expect.stringContaining(`${KNOWN_BROWSER_COOKIE_NAME}=`),
    );
  });

  it("allows IPv6 /64 privacy-address rotation on the same subscriber network while rejecting another /64", async () => {
    const email = "ipv6@example.com";
    const startReq = makeRequest("2606:4700:10:20::1");
    const botProof = await createBotProof(startReq);

    const ch = await startMagicLinkChallenge({
      email,
      rememberMe: false,
      botProof,
      request: startReq,
    });
    const { code } = await latestMagicEmail(email);

    // Different /64 is rejected
    await expect(
      verifyMagicCode({
        challengeId: ch.challengeId,
        pollToken: ch.pollToken,
        code,
        request: makeRequest("2606:4700:10:99::1"),
      }),
    ).rejects.toThrow(/same IP address/i);

    // Same /64 with rotated host identifier succeeds
    const verified = await verifyMagicCode({
      challengeId: ch.challengeId,
      pollToken: ch.pollToken,
      code,
      request: makeRequest("2606:4700:10:20:abcd:1234:5678:9abc"),
    });
    expect(verified.user.email).toBe(email);
  });

  it("rejects replaying a solved bot-challenge nonce across multiple sign-in requests", async () => {
    const req = makeRequest("203.0.113.20");
    const botProof = await createBotProof(req);

    await startMagicLinkChallenge({
      email: "first@example.com",
      rememberMe: false,
      botProof,
      request: req,
    });

    await expect(
      startMagicLinkChallenge({
        email: "second@example.com",
        rememberMe: false,
        botProof,
        request: req,
      }),
    ).rejects.toThrow(/already used/i);
  });

  it("blocks disposable email domains and honeypot fills before sending email", async () => {
    const req = makeRequest("203.0.113.21");
    const proof1 = await createBotProof(req);
    await expect(
      startMagicLinkChallenge({
        email: "burner@mailinator.com",
        rememberMe: false,
        botProof: proof1,
        request: req,
      }),
    ).rejects.toThrow(/disposable/i);

    const proof2 = await createBotProof(req);
    await expect(
      startMagicLinkChallenge({
        email: "real@example.com",
        rememberMe: false,
        botProof: { ...proof2, honeypot: "https://bot.example" },
        request: req,
      }),
    ).rejects.toThrow(/Unable to complete sign-in/i);

    expect(sentEmails).toHaveLength(0);
  });

  it("supersedes older pending magic links/codes when a newer one is requested for the same email", async () => {
    const email = "resend@example.com";
    const req = makeRequest("203.0.113.22");

    const ch1 = await startMagicLinkChallenge({
      email,
      rememberMe: false,
      botProof: await createBotProof(req),
      request: req,
    });
    const first = await latestMagicEmail(email);

    const ch2 = await startMagicLinkChallenge({
      email,
      rememberMe: false,
      botProof: await createBotProof(req),
      request: req,
    });
    const second = await latestMagicEmail(email);

    // First code & link are superseded
    await expect(
      verifyMagicCode({
        challengeId: ch1.challengeId,
        pollToken: ch1.pollToken,
        code: first.code,
        request: req,
      }),
    ).rejects.toThrow(/newer sign-in code/i);
    await expect(
      verifyMagicLinkToken({ token: first.token, request: req }),
    ).rejects.toThrow(/newer sign-in link/i);

    // Second code works
    const ok = await verifyMagicCode({
      challengeId: ch2.challengeId,
      pollToken: ch2.pollToken,
      code: second.code,
      request: req,
    });
    expect(ok.user.email).toBe(email);
  });

  it("locks a challenge permanently after 5 failed code attempts", async () => {
    const email = "brute@example.com";
    const req = makeRequest("203.0.113.23");
    const ch = await startMagicLinkChallenge({
      email,
      rememberMe: false,
      botProof: await createBotProof(req),
      request: req,
    });
    const { code, token } = await latestMagicEmail(email);
    const wrongCode = code === "000000" ? "111111" : "000000";

    for (let i = 0; i < 5; i++) {
      await expect(
        verifyMagicCode({
          challengeId: ch.challengeId,
          pollToken: ch.pollToken,
          code: wrongCode,
          request: req,
        }),
      ).rejects.toThrow(/Incorrect code/i);
    }

    // Even the real code and magic link are now locked out
    await expect(
      verifyMagicCode({
        challengeId: ch.challengeId,
        pollToken: ch.pollToken,
        code,
        request: req,
      }),
    ).rejects.toThrow(/Too many incorrect attempts/i);
    await expect(verifyMagicLinkToken({ token, request: req })).rejects.toThrow(/locked/i);
  });

  it("blocks email scanners and prefetchers from consuming magic link tokens", async () => {
    const email = "scanner@example.com";
    const req = makeRequest("203.0.113.24");
    await startMagicLinkChallenge({
      email,
      rememberMe: false,
      botProof: await createBotProof(req),
      request: req,
    });
    const { token } = await latestMagicEmail(email);

    // Scanner request is rejected without burning the token
    await expect(
      verifyMagicLinkToken({
        token,
        request: makeRequest("198.51.100.1", { "user-agent": "Proofpoint URL Defense" }),
      }),
    ).rejects.toThrow(/directly in your browser/i);

    // Human browser can still click and sign in with the exact same link
    const ok = await verifyMagicLinkToken({
      token,
      request: makeRequest("198.51.100.2"),
    });
    expect(ok.user.email).toBe(email);
  });

  it("locks Scan-to-Sign-In polling to the desktop IP while letting the phone approve from cellular IP", async () => {
    const desktopReq = makeRequest("203.0.113.50");
    const transfer = await startLoginTransfer({
      rememberMe: false,
      request: desktopReq,
    });

    // Phone on a completely different cellular IP scans and approves
    const phoneReq = makeRequest("198.51.100.99");
    expect(await claimLoginTransfer({ token: transfer.code.token, request: phoneReq })).toEqual({
      valid: true,
      direction: "pull",
    });
    const user = await env.REGISTRY.getByName(REGISTRY_DO_NAME).upsertUserByEmail("phone@example.com");
    await approveLoginTransferByToken({
      token: transfer.code.token,
      approve: true,
      user: {
        ...user,
        firstName: null,
        lastName: null,
        dateOfBirth: null,
        isSuperadmin: false,
      },
      request: phoneReq,
    });

    // Third-party attacker IP cannot steal the approved session by polling
    expect(
      await pollLoginTransferStatus({
        transferId: transfer.transferId,
        pollToken: transfer.pollToken,
        request: makeRequest("192.0.2.88"),
      }),
    ).toEqual({ status: "expired" });

    // Original desktop IP claims the session
    const polled = await pollLoginTransferStatus({
      transferId: transfer.transferId,
      pollToken: transfer.pollToken,
      request: desktopReq,
    });
    expect(polled.status).toBe("authenticated");
  });

  it("supports push QR sign-in (computer -> phone) with single-claim, IP binding, confirmation code, and multi-account preservation", async () => {
    const alice = await upsertUserByEmail("alice@example.com");
    const bob = await upsertUserByEmail("bob@example.com");
    const desktopSession = await createSession({
      user: alice,
      rememberMe: true,
      authMethod: "email_link",
    });
    const desktopCookie = `${sessionCookieName(alice.id)}=${encodeURIComponent(desktopSession.rawToken)}`;
    const desktopReq = () => makeRequest("203.0.113.60", { cookie: desktopCookie });

    // Phone is ALREADY signed in as bob before scanning alice's push QR code
    const phoneExistingSession = await createSession({
      user: bob,
      rememberMe: true,
      authMethod: "email_code",
    });
    const phoneCookie = `${sessionCookieName(bob.id)}=${encodeURIComponent(phoneExistingSession.rawToken)}`;
    const phoneReq = (extra: Record<string, string> = {}) =>
      makeRequest("198.51.100.42", {
        cookie: phoneCookie,
        "user-agent": "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 Safari/604.1",
        "cf-ipcountry": "US",
        ...extra,
      });

    // 1) Signed-in computer creates a push QR transfer
    const push = await startPushLoginTransfer({
      user: alice,
      session: desktopSession.session,
      request: desktopReq(),
    });

    // Pull endpoints reject push transfers
    expect(
      await pollLoginTransferStatus({
        transferId: push.transferId,
        pollToken: push.pollToken,
        request: desktopReq(),
      }),
    ).toEqual({ status: "expired" });

    // Link prefetcher cannot burn the push QR token
    expect(
      await claimLoginTransfer({
        token: push.code.token,
        request: phoneReq({ "user-agent": "Proofpoint URL Defense" }),
      }),
    ).toEqual({ valid: false, error: "Please open this sign-in link directly in your browser." });

    // 2) Phone scans and claims once: gets private poll token + confirm code, NEVER alice's email
    const claimed = await claimLoginTransfer({
      token: push.code.token,
      rememberMe: false,
      request: phoneReq(),
    });
    expect(claimed.valid).toBe(true);
    if (!claimed.valid || claimed.direction !== "push") throw new Error("Expected push claim");
    expect(claimed.transferId).toBe(push.transferId);
    expect(claimed.confirmCode).toMatch(/^\d{2}-\d{2}$/);
    expect(JSON.stringify(claimed)).not.toContain("alice@example.com");

    // Second scan of the exact same QR token is strictly rejected as used
    expect(
      await claimLoginTransfer({ token: push.code.token, request: phoneReq() }),
    ).toEqual({ valid: false, error: "This sign-in code was already used." });

    // Pull lookup cannot inspect a claimed push transfer
    expect(
      await lookupLoginTransferByToken({ token: push.code.token, request: phoneReq() }),
    ).toEqual({ valid: false, error: "This sign-in code is invalid, expired, or already used." });

    // Phone toggles Remember Me on while waiting
    await updatePushTransferClaimerRememberMe({
      transferId: claimed.transferId,
      claimerPollToken: claimed.claimerPollToken,
      rememberMe: true,
      request: phoneReq(),
    });

    // 3) Computer polls and sees phone device + matching confirm code + updated rememberMe
    const desktopPoll = await pollPushLoginTransferStatus({
      transferId: push.transferId,
      pollToken: push.pollToken,
      browser: BrowserAccounts.fromRequest(desktopReq()),
      request: desktopReq(),
    });
    expect(desktopPoll).toEqual({
      status: "scanned",
      appName: null,
      targetDevice: "iOS · Safari",
      targetCountry: "US",
      confirmCode: claimed.confirmCode,
      rememberMe: true,
    });

    // Attacker IP cannot approve on behalf of the computer
    await expect(
      decidePushLoginTransfer({
        transferId: push.transferId,
        pollToken: push.pollToken,
        approve: true,
        browser: BrowserAccounts.fromRequest(desktopReq()),
        request: makeRequest("192.0.2.99", { cookie: desktopCookie }),
      }),
    ).rejects.toThrow(/invalid, expired, or already used/i);

    // 4) Computer approves
    const decision = await decidePushLoginTransfer({
      transferId: push.transferId,
      pollToken: push.pollToken,
      approve: true,
      browser: BrowserAccounts.fromRequest(desktopReq()),
      request: desktopReq(),
    });
    expect(decision).toEqual({ status: "approved" });

    // Attacker IP cannot steal the approved session by polling as the phone
    expect(
      await pollPushTransferForClaimer({
        transferId: claimed.transferId,
        claimerPollToken: claimed.claimerPollToken,
        request: makeRequest("192.0.2.77"),
      }),
    ).toEqual({ status: "expired" });

    // 5) Real phone polls, receives alice's session cookie AND keeps bob's session intact!
    const phoneResult = await pollPushTransferForClaimer({
      transferId: claimed.transferId,
      claimerPollToken: claimed.claimerPollToken,
      request: phoneReq(),
    });
    expect(phoneResult.status).toBe("authenticated");
    if (phoneResult.status !== "authenticated") throw new Error("Expected authenticated");
    expect(phoneResult.user.email).toBe("alice@example.com");
    expect(phoneResult.session.authMethod).toBe("transfer");
    expect(phoneResult.session.rememberMe).toBe(true);
    expect(phoneResult.setCookies).toContainEqual(
      expect.stringContaining(`${sessionCookieName(alice.id)}=`),
    );
    // Bob's existing cookie was NOT cleared
    expect(phoneResult.setCookies.some((c) => c.startsWith(`${sessionCookieName(bob.id)}=;`))).toBe(false);
    // Transfer is now consumed: computer sees consumed, replay returns consumed
    expect(
      await pollPushLoginTransferStatus({
        transferId: push.transferId,
        pollToken: push.pollToken,
        browser: BrowserAccounts.fromRequest(desktopReq()),
        request: desktopReq(),
      }),
    ).toEqual({ status: "consumed" });
  });

  it("blocks push QR approval if the initiator session is revoked and supports phone-side cancel", async () => {
    const alice = await upsertUserByEmail("alice-revoked@example.com");
    const desktopSession = await createSession({
      user: alice,
      rememberMe: false,
      authMethod: "email_link",
    });
    const desktopCookie = `${sessionCookieName(alice.id)}=${encodeURIComponent(desktopSession.rawToken)}`;
    const desktopReq = () => makeRequest("203.0.113.61", { cookie: desktopCookie });
    const phoneReq = () => makeRequest("198.51.100.43");

    // 1) Phone-side cancel transitions scanned -> denied
    const push1 = await startPushLoginTransfer({
      user: alice,
      session: desktopSession.session,
      request: desktopReq(),
    });
    const claim1 = await claimLoginTransfer({ token: push1.code.token, request: phoneReq() });
    if (!claim1.valid || claim1.direction !== "push") throw new Error("Expected push claim");
    await cancelPushTransferByClaimer({
      transferId: claim1.transferId,
      claimerPollToken: claim1.claimerPollToken,
      request: phoneReq(),
    });
    expect(
      await pollPushLoginTransferStatus({
        transferId: push1.transferId,
        pollToken: push1.pollToken,
        browser: BrowserAccounts.fromRequest(desktopReq()),
        request: desktopReq(),
      }),
    ).toEqual({ status: "denied" });

    // 2) Revoking the computer's session invalidates approval
    const push2 = await startPushLoginTransfer({
      user: alice,
      session: desktopSession.session,
      request: desktopReq(),
    });
    await claimLoginTransfer({ token: push2.code.token, request: phoneReq() });
    await revokeSessionById(alice.id, desktopSession.session.id);

    await expect(
      decidePushLoginTransfer({
        transferId: push2.transferId,
        pollToken: push2.pollToken,
        approve: true,
        browser: BrowserAccounts.fromRequest(desktopReq()),
        request: desktopReq(),
      }),
    ).rejects.toThrow(/session ended/i);
  });

  it("refuses a pull QR code when expectedDirection is push without burning it, and preserves returnTo/appName on push claim", async () => {
    const desktopReq = makeRequest("203.0.113.70");
    const phoneReq = makeRequest("198.51.100.70");

    // 1) A pull QR code scanned by the sign-in camera tab (expectedDirection: "push") is refused cleanly without burning it
    const pull = await startLoginTransfer({ rememberMe: true, request: desktopReq });
    const wrongDir = await claimLoginTransfer({
      token: pull.code.token,
      expectedDirection: "push",
      request: phoneReq,
    });
    expect(wrongDir).toEqual({
      valid: false,
      error:
        "That QR code is for signing in another device. To sign in here, open Scan on a device where you are already signed in.",
    });
    // The pull transfer is still intact and claimable normally
    expect(await claimLoginTransfer({ token: pull.code.token, request: phoneReq })).toEqual({
      valid: true,
      direction: "pull",
    });

    // 2) A push QR code claimed from an /authorize returnTo carries appName to the computer and returns returnTo on auth
    const alice = await upsertUserByEmail("alice-app-push@example.com");
    const ses = await createSession({ user: alice, rememberMe: true, authMethod: "email_link" });
    const cookie = `${sessionCookieName(alice.id)}=${encodeURIComponent(ses.rawToken)}`;
    const authDesktopReq = () => makeRequest("203.0.113.71", { cookie });

    const push = await startPushLoginTransfer({
      user: alice,
      session: ses.session,
      request: authDesktopReq(),
    });
    const returnTo = "/authorize?client_id=https%3A%2F%2Fapp.example.com&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcb";
    const claimed = await claimLoginTransfer({
      token: push.code.token,
      rememberMe: true,
      returnTo,
      resolveAppName: async () => "Acme App",
      expectedDirection: "push",
      request: phoneReq,
    });
    if (!claimed.valid || claimed.direction !== "push") throw new Error("Expected push claim");

    const desktopPoll = await pollPushLoginTransferStatus({
      transferId: push.transferId,
      pollToken: push.pollToken,
      browser: BrowserAccounts.fromRequest(authDesktopReq()),
      request: authDesktopReq(),
    });
    expect(desktopPoll.status).toBe("scanned");
    if (desktopPoll.status !== "scanned") throw new Error("Expected scanned");
    expect(desktopPoll.appName).toBe("Acme App");

    await decidePushLoginTransfer({
      transferId: push.transferId,
      pollToken: push.pollToken,
      approve: true,
      browser: BrowserAccounts.fromRequest(authDesktopReq()),
      request: authDesktopReq(),
    });
    const authed = await pollPushTransferForClaimer({
      transferId: claimed.transferId,
      claimerPollToken: claimed.claimerPollToken,
      request: phoneReq,
    });
    expect(authed.status).toBe("authenticated");
    if (authed.status !== "authenticated") throw new Error("Expected authenticated");
    expect(authed.returnTo).toBe(returnTo);
  });

  it("enables Turnstile fail-closed in production while staying inert in DEV_MODE without a secret", () => {
    Object.assign(env, {
      DEV_MODE: "true",
      TURNSTILE_SITE_KEY: "0x4AAAAAAGjr3UD5sushZ5Vq",
      TURNSTILE_SECRET_KEY: undefined,
    });
    expect(getTurnstileConfig()).toEqual({ siteKey: null, secretKey: null, configured: false });

    Object.assign(env, { DEV_MODE: "false" });
    expect(getTurnstileConfig()).toEqual({
      siteKey: "0x4AAAAAAGjr3UD5sushZ5Vq",
      secretKey: null,
      configured: true,
    });

    Object.assign(env, { DEV_MODE: "true", TURNSTILE_SECRET_KEY: "1x0000000000000000000000000000000AA" });
    expect(getTurnstileConfig()).toEqual({
      siteKey: "0x4AAAAAAGjr3UD5sushZ5Vq",
      secretKey: "1x0000000000000000000000000000000AA",
      configured: true,
    });
  });
});
