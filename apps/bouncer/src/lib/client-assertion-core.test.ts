import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { describe, expect, it } from "vitest";
import {
  assertionAcceptanceEndMs,
  isWithinAcceptance,
  parseClientAssertion,
  validateClientAssertionClaims,
  verifyClientAssertionSignature,
} from "./client-assertion-core";
import { base64UrlEncode } from "./crypto";

const ORIGIN = "https://app.example.com";
const AUDIENCE = "https://bouncer.semistrict.com/oauth/token";
const keyPair = ml_dsa65.keygen(new Uint8Array(32).fill(3));
const publicKey = base64UrlEncode(keyPair.publicKey);
const encoder = new TextEncoder();

function sign(header: Record<string, unknown>, payload: Record<string, unknown>): string {
  const h = base64UrlEncode(encoder.encode(JSON.stringify(header)));
  const p = base64UrlEncode(encoder.encode(JSON.stringify(payload)));
  const sig = ml_dsa65.sign(encoder.encode(`${h}.${p}`), keyPair.secretKey);
  return `${h}.${p}.${base64UrlEncode(sig)}`;
}

const NOW = 1_800_000_000;
const goodPayload = { iss: ORIGIN, sub: ORIGIN, aud: AUDIENCE, iat: NOW, exp: NOW + 60, jti: "j1" };
const goodHeader = { alg: "ML-DSA-65", typ: "JWT", kid: "pq_1" };

describe("RFC 7523 client assertions (ML-DSA-65)", () => {
  it("parses, validates and verifies a well-formed assertion", () => {
    const parsed = parseClientAssertion(sign(goodHeader, goodPayload));
    expect(parsed.kid).toBe("pq_1");
    expect(parsed.claims).toEqual(goodPayload);
    validateClientAssertionClaims(parsed.claims, {
      clientId: ORIGIN,
      audience: AUDIENCE,
      nowMs: (NOW + 10) * 1000,
    });
    expect(verifyClientAssertionSignature(parsed, publicKey)).toBe(true);
  });

  it("rejects a signature from another key", () => {
    const parsed = parseClientAssertion(sign(goodHeader, goodPayload));
    const other = base64UrlEncode(ml_dsa65.keygen(new Uint8Array(32).fill(4)).publicKey);
    expect(verifyClientAssertionSignature(parsed, other)).toBe(false);
  });

  it("rejects wrong algorithms and malformed tokens", () => {
    expect(() => parseClientAssertion("a.b")).toThrow(
      "client_assertion must be a compact JWS (header.payload.signature)",
    );
    expect(() => parseClientAssertion(sign({ ...goodHeader, alg: "RS256" }, goodPayload))).toThrow(
      'client_assertion alg must be "ML-DSA-65"',
    );
    expect(() => parseClientAssertion(sign({ alg: "ML-DSA-65" }, goodPayload))).toThrow(
      "client_assertion header needs a kid",
    );
  });

  it("enforces issuer, audience and lifetime", () => {
    const check = (payload: Record<string, unknown>, nowSec = NOW) =>
      validateClientAssertionClaims(parseClientAssertion(sign(goodHeader, payload)).claims, {
        clientId: ORIGIN,
        audience: AUDIENCE,
        nowMs: nowSec * 1000,
      });

    expect(() => check({ ...goodPayload, iss: "https://evil.example.com" })).toThrow(
      "client_assertion iss and sub must both equal client_id",
    );
    expect(() => check({ ...goodPayload, aud: "https://bouncer.semistrict.com" })).toThrow(
      `client_assertion aud must be "${AUDIENCE}"`,
    );
    expect(() => check({ ...goodPayload, exp: NOW + 600 })).toThrow(
      "client_assertion lifetime (exp - iat) must be 1–120 seconds",
    );
    expect(() => check(goodPayload, NOW + 200)).toThrow("client_assertion has expired");
    expect(() => check(goodPayload, NOW - 200)).toThrow("client_assertion was issued in the future");
    check({ ...goodPayload, aud: [AUDIENCE, "https://other"] });
  });

  it("accepts an assertion until exp plus the 30 s skew, exclusive", () => {
    const claims = parseClientAssertion(sign(goodHeader, goodPayload)).claims;
    const end = assertionAcceptanceEndMs(claims.exp);
    expect(end).toBe((NOW + 90) * 1000);
    const check = (nowMs: number) =>
      validateClientAssertionClaims(claims, { clientId: ORIGIN, audience: AUDIENCE, nowMs });

    expect(isWithinAcceptance(end, end - 1)).toBe(true);
    expect(isWithinAcceptance(end, end)).toBe(false);
    expect(() => check(end - 1)).not.toThrow();
    expect(() => check(end)).toThrow("client_assertion has expired");
  });

  it("refuses an iat more than 30 s ahead, to the millisecond", () => {
    const claims = parseClientAssertion(sign(goodHeader, goodPayload)).claims;
    const check = (nowMs: number) =>
      validateClientAssertionClaims(claims, { clientId: ORIGIN, audience: AUDIENCE, nowMs });
    expect(() => check((NOW - 30) * 1000)).not.toThrow();
    expect(() => check((NOW - 30) * 1000 - 1)).toThrow("client_assertion was issued in the future");
  });
});
