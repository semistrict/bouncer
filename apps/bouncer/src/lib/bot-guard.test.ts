import { describe, expect, it } from "vitest";
import {
  POW_BITS_ELEVATED_RISK,
  POW_BITS_KNOWN_BROWSER,
  POW_BITS_NEW_BROWSER,
  TURNSTILE_LOGIN_ACTION,
  assessLoginBotRisk,
  choosePowDifficulty,
  extractEdgeSignals,
  isPrefetchOrScannerRequest,
  isSameOriginRequest,
  parseExpectedHostnames,
  sha256Sync,
  signKnownBrowserToken,
  signLoginChallengeToken,
  solvePowChallenge,
  verifyKnownBrowserToken,
  verifyLoginChallengeToken,
  verifyPowSolution,
  verifyTurnstileSiteverify,
} from "./bot-guard-core";

describe("bot-guard-core", () => {
  it("matches Web Crypto SHA-256 exactly", async () => {
    for (const sample of ["", "abc", "bouncer:pow:12345", "a".repeat(200)]) {
      const syncDigest = sha256Sync(sample);
      const subtleDigest = new Uint8Array(
        await crypto.subtle.digest("SHA-256", new TextEncoder().encode(sample)),
      );
      expect(Array.from(syncDigest)).toEqual(Array.from(subtleDigest));
    }
  });

  it("solves and verifies SHA-256 Proof-of-Work challenges", async () => {
    const salt = "test-salt-123";
    const nonce = await solvePowChallenge(salt, 10);
    expect(verifyPowSolution(salt, nonce, 10)).toBe(true);
    expect(verifyPowSolution("other-salt", nonce, 10)).toBe(false);
    expect(verifyPowSolution(salt, "", 10)).toBe(false);
  });

  it("signs, verifies, and rejects tampered or expired login challenge tokens", async () => {
    const secret = "test-pairwise-secret";
    const now = 1_700_000_000_000;
    const token = await signLoginChallengeToken(
      { v: 1, n: "nonce1234567890", iat: now, ip: "iphash_abc", bits: 14, kb: false },
      secret,
    );

    const parsed = await verifyLoginChallengeToken(token, secret, now + 5_000);
    expect(parsed).toEqual({
      v: 1,
      n: "nonce1234567890",
      iat: now,
      ip: "iphash_abc",
      bits: 14,
      kb: false,
    });

    // Tampered token fails
    expect(await verifyLoginChallengeToken(`${token}x`, secret, now + 5_000)).toBeNull();
    // Wrong secret fails
    expect(await verifyLoginChallengeToken(token, "wrong-secret", now + 5_000)).toBeNull();
    // Expired token (>10 min) fails
    expect(await verifyLoginChallengeToken(token, secret, now + 11 * 60 * 1000)).toBeNull();
  });

  it("signs and verifies returning-browser trust cookies", async () => {
    const secret = "test-secret";
    const now = 1_700_000_000_000;
    const token = await signKnownBrowserToken(secret, now);
    expect(await verifyKnownBrowserToken(token, secret, now + 1000)).toBe(true);
    expect(await verifyKnownBrowserToken(`${token}tamper`, secret, now + 1000)).toBe(false);
    expect(await verifyKnownBrowserToken(token, "other", now + 1000)).toBe(false);
    expect(await verifyKnownBrowserToken(token, secret, now + 200 * 24 * 3600 * 1000)).toBe(false);
  });

  it("scales PoW difficulty for known browsers vs new browsers vs elevated edge risk", () => {
    const cleanBrowser = extractEdgeSignals(
      new Request("https://bouncer.semistrict.com/login", {
        headers: { "user-agent": "Mozilla/5.0 Chrome/131.0.0.0" },
      }),
    );
    expect(choosePowDifficulty(cleanBrowser, true)).toBe(POW_BITS_KNOWN_BROWSER);
    expect(choosePowDifficulty(cleanBrowser, false)).toBe(POW_BITS_NEW_BROWSER);

    const torRequest = extractEdgeSignals(
      new Request("https://bouncer.semistrict.com/login", {
        headers: { "user-agent": "Mozilla/5.0 Chrome/131.0.0.0", "cf-ipcountry": "T1" },
      }),
    );
    expect(choosePowDifficulty(torRequest, true)).toBe(POW_BITS_ELEVATED_RISK);
  });

  it("applies stricter bot risk enforcement to new users than returning users", () => {
    const normalSignals = extractEdgeSignals(
      new Request("https://bouncer.semistrict.com/login", {
        headers: { "user-agent": "Mozilla/5.0 (Macintosh) AppleWebKit/537.36 Chrome/131.0.0.0" },
      }),
    );

    // Clean new user passes
    expect(
      assessLoginBotRisk({
        email: "newuser@example.com",
        isExistingUser: false,
        knownBrowser: false,
        signals: normalSignals,
        webdriver: false,
        dwellMs: 2500,
        turnstilePassed: false,
        enforceHeuristics: true,
      }).allowed,
    ).toBe(true);

    // Honeypot always blocks
    expect(
      assessLoginBotRisk({
        email: "existing@example.com",
        isExistingUser: true,
        knownBrowser: true,
        signals: normalSignals,
        honeypot: "https://spam.example",
        dwellMs: 5000,
        turnstilePassed: true,
        enforceHeuristics: true,
      }).allowed,
    ).toBe(false);

    // Disposable email always blocks
    expect(
      assessLoginBotRisk({
        email: "bot@mailinator.com",
        isExistingUser: false,
        knownBrowser: false,
        signals: normalSignals,
        dwellMs: 5000,
        turnstilePassed: true,
        enforceHeuristics: true,
      }).allowed,
    ).toBe(false);

    // Webdriver blocks new users without Turnstile, while allowing existing known browsers
    expect(
      assessLoginBotRisk({
        email: "bot@example.com",
        isExistingUser: false,
        knownBrowser: false,
        signals: normalSignals,
        webdriver: true,
        dwellMs: 3000,
        turnstilePassed: false,
        enforceHeuristics: true,
      }).allowed,
    ).toBe(false);
    expect(
      assessLoginBotRisk({
        email: "existing@example.com",
        isExistingUser: true,
        knownBrowser: true,
        signals: normalSignals,
        webdriver: true,
        dwellMs: 3000,
        turnstilePassed: false,
        enforceHeuristics: true,
      }).allowed,
    ).toBe(true);

    // Fast submit (<500ms) blocks new users
    expect(
      assessLoginBotRisk({
        email: "fastbot@example.com",
        isExistingUser: false,
        knownBrowser: false,
        signals: normalSignals,
        webdriver: false,
        dwellMs: 120,
        turnstilePassed: false,
        enforceHeuristics: true,
      }).allowed,
    ).toBe(false);

    // Automated UA blocks immediately
    const curlSignals = extractEdgeSignals(
      new Request("https://bouncer.semistrict.com/login", {
        headers: { "user-agent": "curl/8.7.1" },
      }),
    );
    expect(
      assessLoginBotRisk({
        email: "user@example.com",
        isExistingUser: true,
        knownBrowser: true,
        signals: curlSignals,
        dwellMs: 3000,
        turnstilePassed: false,
        enforceHeuristics: true,
      }).allowed,
    ).toBe(false);

    // Cloudflare Bot Management score < 30 blocks new users without Turnstile
    const lowCfScoreSignals = { ...normalSignals, botScore: 22 };
    expect(
      assessLoginBotRisk({
        email: "new@example.com",
        isExistingUser: false,
        knownBrowser: false,
        signals: lowCfScoreSignals,
        dwellMs: 3000,
        turnstilePassed: false,
        enforceHeuristics: true,
      }).allowed,
    ).toBe(false);
    // Passing Turnstile clears borderline score 22
    expect(
      assessLoginBotRisk({
        email: "new@example.com",
        isExistingUser: false,
        knownBrowser: false,
        signals: lowCfScoreSignals,
        dwellMs: 3000,
        turnstilePassed: true,
        enforceHeuristics: true,
      }).allowed,
    ).toBe(true);
  });

  it("validates Same-Origin requests and blocks email link scanners / prefetchers", () => {
    const sameOrigin = new Request("https://bouncer.semistrict.com/login", {
      method: "POST",
      headers: {
        origin: "https://bouncer.semistrict.com",
        "sec-fetch-site": "same-origin",
      },
    });
    expect(isSameOriginRequest(sameOrigin, "https://bouncer.semistrict.com", true)).toBe(true);

    const crossSite = new Request("https://bouncer.semistrict.com/login", {
      method: "POST",
      headers: {
        origin: "https://evil.example",
        "sec-fetch-site": "cross-site",
      },
    });
    expect(isSameOriginRequest(crossSite, "https://bouncer.semistrict.com", false)).toBe(false);

    const bareScript = new Request("https://bouncer.semistrict.com/login", { method: "POST" });
    expect(isSameOriginRequest(bareScript, "https://bouncer.semistrict.com", true)).toBe(false);

    expect(
      isPrefetchOrScannerRequest(
        new Request("https://bouncer.semistrict.com/magic", {
          headers: { "sec-purpose": "prefetch" },
        }),
      ),
    ).toBe(true);
    expect(
      isPrefetchOrScannerRequest(
        new Request("https://bouncer.semistrict.com/magic", {
          headers: { "user-agent": "Mozilla/5.0 Proofpoint URL Defense" },
        }),
      ),
    ).toBe(true);
    expect(
      isPrefetchOrScannerRequest(
        new Request("https://bouncer.semistrict.com/magic", {
          headers: { "user-agent": "Mozilla/5.0 Chrome/131.0.0.0" },
        }),
      ),
    ).toBe(false);
  });

  it("verifies Cloudflare Turnstile siteverify (success, action, hostname, fail-closed)", async () => {
    const hosts = parseExpectedHostnames(undefined, "https://bouncer.semistrict.com", false);
    expect([...hosts]).toEqual(["bouncer.semistrict.com"]);
    expect([...parseExpectedHostnames("localhost,bouncer.semistrict.com", "https://bouncer.semistrict.com", false)]).toEqual([
      "bouncer.semistrict.com",
    ]);

    const okFetch = (async () =>
      new Response(
        JSON.stringify({
          success: true,
          action: TURNSTILE_LOGIN_ACTION,
          hostname: "bouncer.semistrict.com",
        }),
        { status: 200 },
      )) as typeof fetch;

    expect(
      (
        await verifyTurnstileSiteverify({
          secret: "secret",
          token: "valid-token",
          remoteIp: "203.0.113.5",
          expectedAction: TURNSTILE_LOGIN_ACTION,
          expectedHostnames: hosts,
          fetchImpl: okFetch,
        })
      ).ok,
    ).toBe(true);

    // Wrong action rejected
    const wrongActionFetch = (async () =>
      new Response(
        JSON.stringify({
          success: true,
          action: "other-action",
          hostname: "bouncer.semistrict.com",
        }),
        { status: 200 },
      )) as typeof fetch;
    expect(
      (
        await verifyTurnstileSiteverify({
          secret: "secret",
          token: "valid-token",
          expectedAction: TURNSTILE_LOGIN_ACTION,
          expectedHostnames: hosts,
          fetchImpl: wrongActionFetch,
        })
      ).reason,
    ).toBe("action_mismatch");

    // Wrong hostname rejected
    const wrongHostFetch = (async () =>
      new Response(
        JSON.stringify({
          success: true,
          action: TURNSTILE_LOGIN_ACTION,
          hostname: "evil.example",
        }),
        { status: 200 },
      )) as typeof fetch;
    expect(
      (
        await verifyTurnstileSiteverify({
          secret: "secret",
          token: "valid-token",
          expectedAction: TURNSTILE_LOGIN_ACTION,
          expectedHostnames: hosts,
          fetchImpl: wrongHostFetch,
        })
      ).reason,
    ).toBe("hostname_mismatch");

    // Network failure fails closed
    const failingFetch = (async () => {
      throw new Error("network down");
    }) as typeof fetch;
    expect(
      (
        await verifyTurnstileSiteverify({
          secret: "secret",
          token: "valid-token",
          expectedAction: TURNSTILE_LOGIN_ACTION,
          expectedHostnames: hosts,
          fetchImpl: failingFetch,
        })
      ).ok,
    ).toBe(false);
  });
});
