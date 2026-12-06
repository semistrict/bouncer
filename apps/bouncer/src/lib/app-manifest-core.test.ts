import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { describe, expect, it } from "vitest";
import {
  MANIFEST_MAX_BYTES,
  fetchManifestDocument,
  isManifestOrigin,
  manifestTtlSec,
  parseManifestDocument,
  readBodyWithLimit,
} from "./app-manifest-core";
import { base64UrlEncode } from "./crypto";

const ORIGIN = "https://app.example.com";
const publicKey = base64UrlEncode(ml_dsa65.keygen(new Uint8Array(32).fill(1)).publicKey);
const validDoc = {
  origin: ORIGIN,
  keys: [{ kid: "pq_1", alg: "ML-DSA-65", use: "sig", public_key: publicKey }],
};

function jsonFetch(body: unknown, init: ResponseInit = {}): typeof fetch {
  return async (input) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    expect(url).toBe(`${ORIGIN}/.well-known/bouncer.json`);
    return new Response(typeof body === "string" ? body : JSON.stringify(body), {
      status: 200,
      ...init,
      headers: { "Content-Type": "application/json", ...(init.headers ?? {}) },
    });
  };
}

describe("app manifest (/.well-known/bouncer.json)", () => {
  it("only fetches public https origins on port 443 (loopback http in development)", () => {
    expect(isManifestOrigin("https://app.example.com", false)).toBe(true);
    expect(isManifestOrigin("https://app.example.com:8443", false)).toBe(false);
    expect(isManifestOrigin("https://127.0.0.1", false)).toBe(false);
    expect(isManifestOrigin("https://app.example.com/path", false)).toBe(false);
    expect(isManifestOrigin("http://app.example.com", false)).toBe(false);
    expect(isManifestOrigin("http://localhost:3000", false)).toBe(false);
    expect(isManifestOrigin("http://localhost:3000", true)).toBe(true);
  });

  it("clamps the cache lifetime to 60–3600 seconds", () => {
    expect(manifestTtlSec(null)).toBe(300);
    expect(manifestTtlSec("public, max-age=600")).toBe(600);
    expect(manifestTtlSec("max-age=5")).toBe(60);
    expect(manifestTtlSec("max-age=86400")).toBe(3600);
    expect(manifestTtlSec("no-store")).toBe(60);
  });

  it("fetches and validates a manifest", async () => {
    const result = await fetchManifestDocument(ORIGIN, {
      fetchImpl: jsonFetch(validDoc, { headers: { "Cache-Control": "max-age=120" } }),
      allowLoopbackHttp: false,
    });
    expect(result).toEqual({
      ok: true,
      doc: {
        clientId: ORIGIN,
        origin: ORIGIN,
        keys: [{ kid: "pq_1", alg: "ML-DSA-65", public_key: publicKey }],
        sealedPolicy: null,
      },
      ttlSec: 120,
    });
  });

  it("reports why a manifest is unusable", async () => {
    const fail = async (fetchImpl: typeof fetch) =>
      fetchManifestDocument(ORIGIN, { fetchImpl, allowLoopbackHttp: false });

    expect(await fail(async () => new Response("nope", { status: 404 }))).toEqual({
      ok: false,
      error: `${ORIGIN}/.well-known/bouncer.json: returned HTTP 404`,
      ttlSec: 60,
      absent: true,
    });
    expect(await fail(async () => new Response("oops", { status: 500 }))).toEqual({
      ok: false,
      error: `${ORIGIN}/.well-known/bouncer.json: returned HTTP 500`,
      ttlSec: 60,
    });
    expect(
      await fail(async () => new Response(null, { status: 302, headers: { Location: "/x" } })),
    ).toEqual({
      ok: false,
      error: `${ORIGIN}/.well-known/bouncer.json: must not redirect`,
      ttlSec: 60,
    });
    expect(
      await fail(
        async () =>
          new Response(JSON.stringify(validDoc), { headers: { "Content-Type": "text/html" } }),
      ),
    ).toEqual({
      ok: false,
      error: `${ORIGIN}/.well-known/bouncer.json: must be served as application/json (got "text/html")`,
      ttlSec: 60,
    });
    expect(await fail(jsonFetch({ ...validDoc, origin: "https://other.example.com" }))).toEqual({
      ok: false,
      error: `${ORIGIN}/.well-known/bouncer.json: bouncer.json "origin" must be exactly "${ORIGIN}"`,
      ttlSec: 60,
    });
  });

  it("remembers a body that fails mid-read as a failure, like any other", async () => {
    const result = await fetchManifestDocument(ORIGIN, {
      allowLoopbackHttp: false,
      fetchImpl: async () => {
        const body = new ReadableStream<Uint8Array>({
          start(controller) {
            controller.enqueue(new TextEncoder().encode('{"origin":'));
            controller.error(new Error("The operation timed out."));
          },
        });
        return new Response(body, { headers: { "Content-Type": "application/json" } });
      },
    });
    expect(result).toEqual({
      ok: false,
      error: `${ORIGIN}/.well-known/bouncer.json: body could not be read (The operation timed out.)`,
      ttlSec: 60,
    });
  });

  it("stops reading a body as soon as it exceeds the size limit", async () => {
    let pulled = 0;
    const chunk = new Uint8Array(16 * 1024);
    const body = new ReadableStream<Uint8Array>({
      pull(controller) {
        pulled++;
        controller.enqueue(chunk);
        if (pulled > 100) controller.close();
      },
    });
    expect(await readBodyWithLimit(new Response(body), MANIFEST_MAX_BYTES)).toBeNull();
    expect(pulled).toBe(5);
  });

  it("validates the published keys", () => {
    expect(() => parseManifestDocument(ORIGIN, { origin: ORIGIN, keys: [] })).toThrow(
      '"keys" must be a non-empty array',
    );
    expect(() =>
      parseManifestDocument(ORIGIN, {
        origin: ORIGIN,
        keys: [{ kid: "pq_1", alg: "ML-DSA-65", public_key: "AAAA" }],
      }),
    ).toThrow('Key "pq_1" public_key must be 1952 bytes (ML-DSA-65)');
    expect(() =>
      parseManifestDocument(ORIGIN, {
        origin: ORIGIN,
        keys: [{ kid: "rsa", alg: "RS256", public_key: "AAAA" }],
      }),
    ).toThrow('"keys" lists no ML-DSA-65 key');
  });
});
