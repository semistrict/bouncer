import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { base64UrlDecode } from "./crypto";
import {
  derivePrivateClientId,
  isPrivateClientId,
  isUnencryptedOrigin,
  parsePrivateAppDocument,
  parsePrivateAppOrigin,
  privateClientFingerprint,
} from "./private-app-core";

/** docs/testdata/private-app-v1.json: the derivation every implementation must reproduce. */
const vector = JSON.parse(
  readFileSync(resolve(import.meta.dirname, "../../../../docs/testdata/private-app-v1.json"), "utf8"),
) as { cases: Array<{ origin: string; public_key: string; client_id: string }> };

const ISSUER_ORIGIN = "https://bouncer.semistrict.com";

describe("private app client_id", () => {
  it("derives every client_id of the cross-language vector from its origin and key", async () => {
    for (const c of vector.cases) {
      expect(await derivePrivateClientId(c.origin, base64UrlDecode(c.public_key))).toBe(c.client_id);
      expect(isPrivateClientId(c.client_id)).toBe(true);
    }
  });

  it("gives another client_id for the same key on another origin", async () => {
    const [c] = vector.cases;
    const key = base64UrlDecode(c.public_key);
    expect(await derivePrivateClientId("http://localhost:8788", key)).not.toBe(c.client_id);
  });

  it("recognizes only the exact URN shape", () => {
    const [c] = vector.cases;
    expect(isPrivateClientId(`${c.client_id}x`)).toBe(false);
    expect(isPrivateClientId("urn:bouncer:private:short")).toBe(false);
    expect(isPrivateClientId("http://localhost:8787")).toBe(false);
    expect(privateClientFingerprint(c.client_id)).toBe(c.client_id.slice(20, 28));
  });
});

describe("private app origins", () => {
  it("accepts any exact http(s) origin but Bouncer's own", () => {
    for (const origin of [
      "http://localhost:8787",
      "http://10.0.0.5:8080",
      "http://flamingo.lan",
      "https://box.tail1234.ts.net",
      "https://app.example.com",
      "http://[::1]:3000",
    ]) {
      expect(parsePrivateAppOrigin(origin, ISSUER_ORIGIN)).toBe(origin);
    }
    for (const bad of [
      ISSUER_ORIGIN,
      "http://localhost:8787/",
      "http://localhost:8787/app",
      "http://user@localhost:8787",
      "HTTP://LOCALHOST:8787",
      "ftp://localhost",
      "localhost:8787",
      "",
      42,
    ]) {
      expect(() => parsePrivateAppOrigin(bad, ISSUER_ORIGIN)).toThrow();
    }
  });

  it("flags plain http off loopback as unencrypted", () => {
    expect(isUnencryptedOrigin("http://10.0.0.5:8080")).toBe(true);
    expect(isUnencryptedOrigin("http://localhost:8787")).toBe(false);
    expect(isUnencryptedOrigin("http://127.0.0.1:8787")).toBe(false);
    expect(isUnencryptedOrigin("https://box.tail1234.ts.net")).toBe(false);
  });
});

describe("private app documents", () => {
  const [c] = vector.cases;
  const key = { kid: "pq_test", alg: "ML-DSA-65", public_key: c.public_key };

  it("validates a document and derives its client_id", async () => {
    expect(await parsePrivateAppDocument({ origin: c.origin, keys: [key] }, ISSUER_ORIGIN)).toEqual({
      clientId: c.client_id,
      origin: c.origin,
      keys: [key],
      sealedPolicy: null,
    });
  });

  it("refuses a document without exactly one ML-DSA-65 key", async () => {
    await expect(parsePrivateAppDocument({ origin: c.origin, keys: [] }, ISSUER_ORIGIN)).rejects.toThrow();
    await expect(
      parsePrivateAppDocument({ origin: c.origin, keys: [key, { ...key, kid: "pq_two" }] }, ISSUER_ORIGIN),
    ).rejects.toThrow("exactly one");
    await expect(parsePrivateAppDocument("nope", ISSUER_ORIGIN)).rejects.toThrow();
  });
});
