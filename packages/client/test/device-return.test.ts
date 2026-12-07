import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { BouncerError } from "../src/index.js";
import { normalizeDeviceReturnUri } from "../src/policy.js";
import { isolatedClient } from "./helpers.js";

/** docs/testdata/device-return-uri-v1.json: what every implementation must accept and reject. */
const vector = JSON.parse(
  readFileSync(new URL("../../../docs/testdata/device-return-uri-v1.json", import.meta.url), "utf8"),
) as {
  max_length: number;
  cases: Array<{ origin: string; input: string; valid: boolean; normalized?: string }>;
};

const ORIGIN = "https://myapp.example.com";

describe("deviceReturnUris", () => {
  it("accepts and normalizes exactly the cross-language vector's valid cases", () => {
    for (const c of vector.cases) {
      if (c.valid) {
        expect(normalizeDeviceReturnUri(c.input, c.origin), c.input).toBe(c.normalized);
      } else {
        expect(() => normalizeDeviceReturnUri(c.input, c.origin), c.input).toThrow(BouncerError);
      }
    }
  });

  it("caps the length as written and as normalized", () => {
    const prefix = "myapp://signed-in/";
    const longest = prefix + "a".repeat(vector.max_length - prefix.length);
    expect(normalizeDeviceReturnUri(longest, ORIGIN)).toBe(longest);
    expect(() => normalizeDeviceReturnUri(`${longest}a`, ORIGIN)).toThrow("at most 2048 characters");
    expect(() => normalizeDeviceReturnUri(prefix + "ü".repeat(1000), ORIGIN)).toThrow(
      "at most 2048 characters once normalized",
    );
  });

  it("is sealed into the policy, normalized and deduplicated, right after native_clients", () => {
    const client = isolatedClient({
      origin: ORIGIN,
      nativeClients: true,
      deviceReturnUris: ["MyApp://signed-in", "myapp://signed-in", `${ORIGIN}/signed-in`],
      accessTokenFormat: "jwt",
    });
    expect(JSON.stringify(client.policy)).toBe(
      `{"v":1,"native_clients":true,"device_return_uris":["myapp://signed-in","${ORIGIN}/signed-in"],"access_token_format":"jwt"}`,
    );
    expect(isolatedClient({ origin: ORIGIN, nativeClients: true, deviceReturnUris: [] }).policy).toEqual({
      v: 1,
      native_clients: true,
    });
  });

  it("needs nativeClients, at most 10 entries, and refuses what Bouncer refuses", () => {
    expect(() => isolatedClient({ origin: ORIGIN, deviceReturnUris: ["myapp://signed-in"] })).toThrow(
      "deviceReturnUris needs nativeClients: true",
    );
    const many = Array.from({ length: 11 }, (_, i) => `myapp://${i}`);
    expect(() => isolatedClient({ origin: ORIGIN, nativeClients: true, deviceReturnUris: many })).toThrow(
      "at most 10 entries",
    );
    expect(() =>
      isolatedClient({ origin: ORIGIN, nativeClients: true, deviceReturnUris: ["javascript:alert(1)"] }),
    ).toThrow("not use javascript:");
    expect(() =>
      isolatedClient({ origin: ORIGIN, nativeClients: true, deviceReturnUris: ["https://elsewhere.example/done"] }),
    ).toThrow(`be on the app's own origin ${ORIGIN}`);
    // A malformed value is refused, never silently left out of the policy.
    for (const malformed of [{}, "myapp://signed-in", 42]) {
      const config = { origin: ORIGIN, nativeClients: true, deviceReturnUris: malformed } as unknown as { origin: string };
      expect(() => isolatedClient(config), JSON.stringify(malformed)).toThrow("deviceReturnUris must be an array of strings");
    }
    const unset = { origin: ORIGIN, nativeClients: true, deviceReturnUris: null } as unknown as { origin: string };
    expect(isolatedClient(unset).policy).toEqual({ v: 1, native_clients: true });
  });
});
