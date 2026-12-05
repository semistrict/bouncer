import { describe, expect, it } from "vitest";
import { getClientIp, normalizeRedirectUrlKey } from "./rate-limit-core";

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
