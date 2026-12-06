import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { env } from "cloudflare:workers";
import ts from "typescript";
import { beforeEach, describe, expect, it } from "vitest";
import { installTestEnv } from "@/do/testing/harness";
import { RATE_LIMITS, RATE_LIMIT_PERIOD_SEC, getClientIp, normalizeRedirectUrlKey } from "./rate-limit-core";
import { RateLimitError, enforceAuthorizeRateLimits, enforceIpRateLimit } from "./rate-limit";

describe("rate-limit helpers", () => {
  it("normalizes redirect URLs by stripping query params, hash, and trailing slashes", () => {
    expect(
      normalizeRedirectUrlKey("https://MyApp.Example.com/auth/callback/?code=1&state=abc#frag"),
    ).toBe("https://myapp.example.com/auth/callback");
    expect(normalizeRedirectUrlKey("https://myapp.example.com/auth/callback")).toBe(
      "https://myapp.example.com/auth/callback",
    );
    expect(normalizeRedirectUrlKey("http://127.0.0.1:54321/callback?x=1")).toBe(
      "http://127.0.0.1:54321/callback",
    );
    expect(normalizeRedirectUrlKey("not-a-url")).toBeNull();
  });

  it("extracts client IP preferring cf-connecting-ip over x-forwarded-for", () => {
    const req1 = new Request("https://bouncer.semistrict.com/oauth/token", {
      headers: {
        "cf-connecting-ip": "203.0.113.5",
        "x-forwarded-for": "198.51.100.1, 10.0.0.1",
      },
    });
    expect(getClientIp(req1)).toBe("203.0.113.5");

    const req2 = new Request("https://bouncer.semistrict.com/oauth/token", {
      headers: {
        "x-forwarded-for": "198.51.100.9, 10.0.0.1",
      },
    });
    expect(getClientIp(req2)).toBe("198.51.100.9");
  });
});

/** A rate limiting binding that allows `budget` calls per key, recording each call. */
function fakeBinding(budget: number) {
  const calls: string[] = [];
  const binding: RateLimit = {
    async limit({ key }) {
      calls.push(key);
      return { success: calls.filter((k) => k === key).length <= budget };
    },
  };
  return { binding, calls };
}

function requestFrom(ip: string, headers: Record<string, string> = {}): Request {
  return new Request("https://bouncer.semistrict.com/oauth/token", {
    headers: { "cf-connecting-ip": ip, ...headers },
  });
}

describe("rate limits on Workers Rate Limiting bindings", () => {
  beforeEach(() => {
    installTestEnv();
  });

  it("counts each request against its binding by key, and refuses past the budget for a whole period", async () => {
    const token = fakeBinding(2);
    Object.assign(env, { [RATE_LIMITS.oauthTokenIp]: token.binding });

    await enforceIpRateLimit(requestFrom("203.0.113.5"), RATE_LIMITS.oauthTokenIp);
    await enforceIpRateLimit(requestFrom("203.0.113.5"), RATE_LIMITS.oauthTokenIp);
    await enforceIpRateLimit(requestFrom("203.0.113.6"), RATE_LIMITS.oauthTokenIp);
    const refused = enforceIpRateLimit(requestFrom("203.0.113.5"), RATE_LIMITS.oauthTokenIp, "Slow down.");

    await expect(refused).rejects.toBeInstanceOf(RateLimitError);
    await expect(refused).rejects.toMatchObject({ retryAfterSec: RATE_LIMIT_PERIOD_SEC, message: "Slow down." });
    expect(token.calls).toEqual(["203.0.113.5", "203.0.113.5", "203.0.113.6", "203.0.113.5"]);
  });

  it("limits an authorization request per IP, normalized redirect URL and client origin", async () => {
    const ip = fakeBinding(10);
    const redirect = fakeBinding(10);
    const origin = fakeBinding(10);
    Object.assign(env, {
      [RATE_LIMITS.oauthAuthorizeIp]: ip.binding,
      [RATE_LIMITS.redirectUriAuthorize]: redirect.binding,
      [RATE_LIMITS.originAuthorize]: origin.binding,
    });

    await enforceAuthorizeRateLimits(requestFrom("198.51.100.7"), {
      clientId: "https://App.Example.com",
      redirectUri: "https://app.example.com/callback/?state=1",
    });

    expect([ip.calls, redirect.calls, origin.calls]).toEqual([
      ["198.51.100.7"],
      ["https://app.example.com/callback"],
      ["https://app.example.com"],
    ]);
  });

  it("applies in development only to requests asking for it", async () => {
    const token = fakeBinding(0);
    Object.assign(env, { DEV_MODE: "true", [RATE_LIMITS.oauthTokenIp]: token.binding });

    await enforceIpRateLimit(requestFrom("203.0.113.5"), RATE_LIMITS.oauthTokenIp);
    const enforced = enforceIpRateLimit(
      requestFrom("203.0.113.5", { "x-bouncer-enforce-ratelimit": "1" }),
      RATE_LIMITS.oauthTokenIp,
    );

    await expect(enforced).rejects.toBeInstanceOf(RateLimitError);
    expect(token.calls).toEqual(["203.0.113.5"]);
  });

  it("declares exactly one binding per limit in wrangler.jsonc, each with the period Retry-After reports", () => {
    const path = resolve(import.meta.dirname, "../../wrangler.jsonc");
    const { config, error } = ts.parseConfigFileTextToJson(path, readFileSync(path, "utf8"));
    expect(error).toBeUndefined();
    const declared = (config as {
      ratelimits: Array<{ name: string; namespace_id: string; simple: { limit: number; period: number } }>;
    }).ratelimits;

    expect(declared.map((r) => r.name).sort()).toEqual(Object.values(RATE_LIMITS).sort());
    expect(new Set(declared.map((r) => r.namespace_id)).size).toBe(declared.length);
    expect(declared.filter((r) => r.simple.period !== RATE_LIMIT_PERIOD_SEC)).toEqual([]);
  });
});
