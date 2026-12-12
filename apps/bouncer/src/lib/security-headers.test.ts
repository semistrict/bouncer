import { describe, expect, it } from "vitest";
import { withSecurityHeaders } from "./security-headers";

describe("withSecurityHeaders", () => {
  it("sets strict security, no-referrer, and no-store headers on auth routes", () => {
    const req = new Request("https://bouncer.semistrict.com/magic?token=secret");
    const res = withSecurityHeaders(req, new Response("ok"));
    expect(res.headers.get("X-Content-Type-Options")).toBe("nosniff");
    expect(res.headers.get("X-Frame-Options")).toBe("DENY");
    expect(res.headers.get("Permissions-Policy")).toBe("camera=(self), microphone=(), geolocation=()");
    expect(res.headers.get("Referrer-Policy")).toBe("no-referrer");
    expect(res.headers.get("Cache-Control")).toBe("no-store");
    expect(res.headers.get("Strict-Transport-Security")).toContain("max-age=31536000");
  });

  it("uses strict-origin-when-cross-origin and preserves explicit Cache-Control on non-auth routes", () => {
    const req = new Request("http://localhost:3000/docs");
    const res = withSecurityHeaders(
      req,
      new Response("ok", { headers: { "Cache-Control": "public, max-age=60" } }),
    );
    expect(res.headers.get("Referrer-Policy")).toBe("strict-origin-when-cross-origin");
    expect(res.headers.get("Cache-Control")).toBe("public, max-age=60");
    expect(res.headers.get("Strict-Transport-Security")).toBeNull();
  });
});
