import { describe, expect, it } from "vitest";
import {
  computePairwiseSub,
  generateSigningKeyPair,
  randomNumericCode,
  sha256Base64Url,
  signEs256Jwt,
  timingSafeEqual,
  verifyEs256Jwt,
  verifyPkceS256,
} from "./crypto";

describe("bouncer crypto", () => {
  it("generates uniform 6-digit numeric codes", () => {
    for (let i = 0; i < 20; i++) {
      expect(randomNumericCode(6)).toMatch(/^\d{6}$/);
    }
  });

  it("verifies timingSafeEqual and PKCE S256", async () => {
    expect(timingSafeEqual("abc", "abc")).toBe(true);
    expect(timingSafeEqual("abc", "abd")).toBe(false);
    expect(timingSafeEqual("abc", "abcd")).toBe(false);

    const verifier = "a".repeat(64);
    const challenge = await sha256Base64Url(verifier);
    expect(await verifyPkceS256(verifier, challenge)).toBe(true);
    expect(await verifyPkceS256("b".repeat(64), challenge)).toBe(false);
  });

  it("computes deterministic, app-isolated pairwise subject IDs", async () => {
    const secret = "test-pairwise-secret";
    const subA1 = await computePairwiseSub(secret, "https://app-a.example", "u_1");
    const subA2 = await computePairwiseSub(secret, "https://app-a.example", "u_1");
    const subB1 = await computePairwiseSub(secret, "https://app-b.example", "u_1");
    expect(subA1).toBe(subA2);
    expect(subA1).not.toBe(subB1);
    expect(subA1).toMatch(/^usr_/);
  });

  it("generates ES256 keypairs and signs/verifies JWTs", async () => {
    const kp = await generateSigningKeyPair();
    const jwt = await signEs256Jwt({ sub: "u_1", aud: "bnc_1" }, kp.privateJwk);
    const claims = await verifyEs256Jwt(jwt, kp.publicJwk);
    expect(claims.sub).toBe("u_1");
    expect(claims.aud).toBe("bnc_1");
  });
});
