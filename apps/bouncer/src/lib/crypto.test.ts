import { describe, expect, it } from "vitest";
import {
  ML_DSA_65_PUBLIC_KEY_LEN,
  ML_DSA_65_SEED_LEN,
  base64UrlDecode,
  computePairwiseSub,
  generateSigningKeyPair,
  randomNumericCode,
  sha256Base64Url,
  signJwt,
  timingSafeEqual,
  verifyJwt,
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

  it("generates Post-Quantum ML-DSA-65 AKP keypairs and signs/verifies JWTs", async () => {
    const kp = await generateSigningKeyPair();
    expect(kp.publicJwk.kty).toBe("AKP");
    expect(kp.publicJwk.alg).toBe("ML-DSA-65");
    expect(base64UrlDecode(kp.publicJwk.pub).length).toBe(ML_DSA_65_PUBLIC_KEY_LEN);
    expect(base64UrlDecode(kp.privateJwk.priv).length).toBe(ML_DSA_65_SEED_LEN);

    const jwt = await signJwt({ sub: "u_1", aud: "bnc_1" }, kp.privateJwk);
    const claims = await verifyJwt(jwt, kp.publicJwk);
    expect(claims.sub).toBe("u_1");
    expect(claims.aud).toBe("bnc_1");

    // Wrong key or tampered payload must fail
    const kp2 = await generateSigningKeyPair();
    await expect(verifyJwt(jwt, kp2.publicJwk)).rejects.toThrow(/Invalid JWT signature/);
    const parts = jwt.split(".");
    await expect(verifyJwt(`${parts[0]}.${parts[1]}x.${parts[2]}`, kp.publicJwk)).rejects.toThrow();
  });
});
