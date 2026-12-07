import { env } from "cloudflare:workers";
import { beforeEach, describe, expect, it } from "vitest";
import { installTestEnv } from "@/do/testing/harness";
import { REGISTRY_DO_NAME } from "@/do/types";
import {
  approveLoginTransferByToken,
  claimLoginTransfer,
  pollLoginTransferStatus,
  pollMagicChallengeStatus,
  startLoginTransfer,
  startMagicLinkChallenge,
  verifyMagicCode,
  verifyMagicLinkToken,
} from "./auth";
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
