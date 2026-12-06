import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { BouncerError } from "../src/index.js";
import { normalizePrivacyPolicyUri } from "../src/policy.js";
import { isolatedClient } from "./helpers.js";

/** docs/testdata/privacy-policy-uri-v1.json: what every implementation must accept and reject. */
const vector = JSON.parse(
  readFileSync(new URL("../../../docs/testdata/privacy-policy-uri-v1.json", import.meta.url), "utf8"),
) as {
  max_length: number;
  cases: Array<{ origin: string; input: string; valid: boolean; normalized?: string }>;
};

const ORIGIN = "https://myapp.example.com";

describe("privacyPolicyUri", () => {
  it("accepts and normalizes exactly the cross-language vector's valid cases", () => {
    for (const c of vector.cases) {
      if (c.valid) {
        expect(normalizePrivacyPolicyUri(c.input, c.origin), c.input).toBe(c.normalized);
      } else {
        expect(() => normalizePrivacyPolicyUri(c.input, c.origin), c.input).toThrow(BouncerError);
      }
    }
  });

  it("caps the length as written and as normalized", () => {
    const prefix = `${ORIGIN}/`;
    const longest = prefix + "a".repeat(vector.max_length - prefix.length);
    expect(normalizePrivacyPolicyUri(longest, ORIGIN)).toBe(longest);
    expect(() => normalizePrivacyPolicyUri(`${longest}a`, ORIGIN)).toThrow("at most 2048 characters");
    expect(() => normalizePrivacyPolicyUri(prefix + "ü".repeat(1000), ORIGIN)).toThrow(
      "at most 2048 characters once normalized",
    );
  });

  it("is sealed into the policy, normalized, right after the name", () => {
    const client = isolatedClient({
      origin: ORIGIN,
      name: "My App",
      privacyPolicyUri: "https://Legal.Vendor.example/myapp/privacy",
      requestName: true,
    });
    expect(JSON.stringify(client.policy)).toBe(
      '{"v":1,"name":"My App","privacy_policy_uri":"https://legal.vendor.example/myapp/privacy","request_name":true}',
    );
    expect(isolatedClient({ origin: ORIGIN }).policy).toEqual({ v: 1 });
    // null means unset, as Bouncer reads it in the policy plaintext.
    const unset = { origin: ORIGIN, privacyPolicyUri: null } as unknown as { origin: string };
    expect(isolatedClient(unset).policy).toEqual({ v: 1 });
  });

  it("allows plain http only on the app's own http origin", () => {
    const local = "http://localhost:8787";
    expect(isolatedClient({ origin: local, privacyPolicyUri: `${local}/privacy` }).policy).toEqual({
      v: 1,
      privacy_policy_uri: `${local}/privacy`,
    });
    expect(() => isolatedClient({ origin: local, privacyPolicyUri: "http://localhost:8788/privacy" })).toThrow(
      "privacyPolicyUri must be an https:// URL (or on the app's own origin http://localhost:8787)",
    );
    expect(() => isolatedClient({ origin: ORIGIN, privacyPolicyUri: `http://myapp.example.com/privacy` })).toThrow(
      "privacyPolicyUri must be an https:// URL",
    );
  });

  it("rejects an invalid link when the client is built, as invalid_config", () => {
    for (const privacyPolicyUri of ["javascript:alert(1)", "", "/privacy", "https://u:p@myapp.example.com/"]) {
      let err: unknown;
      try {
        isolatedClient({ origin: ORIGIN, privacyPolicyUri });
      } catch (e) {
        err = e;
      }
      expect(err, privacyPolicyUri).toBeInstanceOf(BouncerError);
      expect((err as BouncerError).code).toBe("invalid_config");
    }
  });
});
