import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { describe, expect, it } from "vitest";
import { base64UrlDecode, base64UrlEncode } from "./crypto";
import {
  DeviceKeysError,
  canonicalizeJson,
  parseDeviceKeys,
  parseDeviceKeysParam,
  parseDeviceName,
  parseStrictJson,
  verifyDeviceProof,
} from "./device-keys-core";

/** docs/testdata/device-keys-v1.json: what every implementation must reproduce. */
const vector = JSON.parse(
  readFileSync(resolve(import.meta.dirname, "../../../../docs/testdata/device-keys-v1.json"), "utf8"),
) as {
  submitted: string;
  canonical: string;
  sha256: string;
  fingerprint: string;
  sig_seed: string;
  proof_client_id: string;
  proof_audience: string;
  proof_now: number;
  proof: string;
};

const encoder = new TextEncoder();
const { secretKey } = ml_dsa87.keygen(base64UrlDecode(vector.sig_seed));

function signProof(payload: Record<string, unknown>, header: Record<string, unknown> = {}): string {
  const h = base64UrlEncode(
    encoder.encode(JSON.stringify({ alg: "ML-DSA-87", typ: "bouncer-device-proof+jwt", ...header })),
  );
  const p = base64UrlEncode(encoder.encode(JSON.stringify(payload)));
  return `${h}.${p}.${base64UrlEncode(ml_dsa87.sign(encoder.encode(`${h}.${p}`), secretKey))}`;
}

function proofPayload(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    iss: vector.proof_client_id,
    aud: vector.proof_audience,
    iat: vector.proof_now,
    exp: vector.proof_now + 60,
    jti: "jti_abcdefghijklmnop",
    device_keys_sha256: vector.sha256,
    ...overrides,
  };
}

describe("device keys", () => {
  it("reproduces the cross-language vector's canonical form, hash and fingerprint", async () => {
    const parsed = await parseDeviceKeysParam(vector.submitted);
    expect(parsed.canonical).toBe(vector.canonical);
    expect(parsed.sha256).toBe(vector.sha256);
    expect(parsed.fingerprint).toBe(vector.fingerprint);
    expect(parsed.fingerprint).toMatch(/^[0-9a-f]{4}(-[0-9a-f]{4}){4}$/);
    // The object form canonicalizes the same as its JSON text, whatever the member order.
    expect((await parseDeviceKeys(JSON.parse(vector.submitted))).canonical).toBe(vector.canonical);
  });

  it("sorts members by UTF-16 code units and escapes like JSON.stringify", () => {
    expect(canonicalizeJson({ b: 1, a: [true, null, "é\n"], "\u{1F600}": 0, "￿": 0 })).toBe(
      '{"a":[true,null,"é\\n"],"b":1,"\u{1F600}":0,"￿":0}',
    );
  });

  it("refuses values that canonicalize differently across languages", () => {
    expect(() => canonicalizeJson({ x: 1.5 })).toThrow(DeviceKeysError);
    expect(() => canonicalizeJson({ x: 2 ** 60 })).toThrow(DeviceKeysError);
    expect(() => canonicalizeJson({ x: "\ud800" })).toThrow(DeviceKeysError);
    let deep: unknown = 1;
    for (let i = 0; i < 9; i++) deep = [deep];
    expect(() => canonicalizeJson(deep)).toThrow(/nested/);
  });

  it("parses device_keys text strictly", async () => {
    expect(parseStrictJson(' {"a": [1, -2, 0, true, null, "x\\u00e9"], "b": {}} ')).toEqual({
      a: [1, -2, 0, true, null, "xé"],
      b: {},
    });
    for (const text of [
      '{"a": 1, "a": 2}',
      '{"a": {"b": 1, "b": 1}}',
      '{"a": 1.0}',
      '{"a": 1e3}',
      '{"a": 01}',
      '{"a": 9007199254740992}',
      '{"a": NaN}',
      '{"a": "\u0001"}',
      '{"a": 1,}',
      '{"a": 1} x',
      '{"a": 1',
      "[[[[[[[[[1]]]]]]]]]",
    ]) {
      expect(() => parseStrictJson(text), text).toThrow(DeviceKeysError);
    }
    // -0 is an integer lexeme, canonicalized as 0.
    const negZero = parseStrictJson('{"a": -0}') as { a: number };
    expect(Object.is(negZero.a, 0)).toBe(true);
    expect(canonicalizeJson(negZero)).toBe('{"a":0}');
    // A "__proto__" member is an ordinary member.
    const parsed = parseStrictJson('{"__proto__": {"x": 1}}') as Record<string, unknown>;
    expect(Object.getPrototypeOf(parsed)).toBe(Object.prototype);
    expect(Object.keys(parsed)).toEqual(["__proto__"]);
    // Only text is accepted on the wire.
    await expect(parseDeviceKeysParam(JSON.parse(vector.submitted))).rejects.toThrow(/JSON text/);
    await expect(parseDeviceKeysParam('{"suite": "a", "suite": "b"}')).rejects.toThrow(/duplicate/);
  });

  it("requires suite, key_id and a well-formed ML-DSA sig key", async () => {
    const keys = JSON.parse(vector.submitted) as Record<string, unknown>;
    const sig = keys.sig as { alg: string; pub: string };
    const bad = async (patch: Record<string, unknown>) =>
      expect(parseDeviceKeys({ ...keys, ...patch })).rejects.toThrow(DeviceKeysError);
    await bad({ suite: "" });
    await bad({ suite: "tab\there" });
    expect((await parseDeviceKeys({ ...keys, suite: "Suite A" })).keys.suite).toBe("Suite A");
    await bad({ key_id: undefined });
    await bad({ sig: undefined });
    await bad({ sig: { ...sig, alg: "Ed25519" } });
    // An ML-DSA-87 key is not an ML-DSA-65 key.
    await bad({ sig: { ...sig, alg: "ML-DSA-65" } });
    await bad({ sig: { ...sig, pub: `${sig.pub}A` } });
    await bad({ sig: { ...sig, pub: `${sig.pub.slice(0, -1)}=` } });
    await expect(parseDeviceKeys([keys])).rejects.toThrow(/object/);
    await expect(parseDeviceKeysParam("{not json")).rejects.toThrow(/JSON/);
    await expect(parseDeviceKeysParam("[]")).rejects.toThrow(/object/);
  });

  it("caps the canonical form at 12 KiB", async () => {
    const keys = JSON.parse(vector.submitted) as Record<string, unknown>;
    await expect(parseDeviceKeys({ ...keys, pad: "x".repeat(12 * 1024) })).rejects.toThrow(/larger/);
  });
});

describe("device names", () => {
  it("trims and accepts ordinary Unicode", () => {
    expect(parseDeviceName("  Ramón’s MacBook 💻 ")).toBe("Ramón’s MacBook 💻");
    expect(parseDeviceName("x".repeat(128))).toHaveLength(128);
  });

  it("refuses empty, overlong, control and bidirectional text", () => {
    for (const name of ["", "   ", "x".repeat(129), "a\nb", "a\u0007", "evil‮gnp.exe", "a⁦b", "a‏b"]) {
      expect(() => parseDeviceName(name)).toThrow(DeviceKeysError);
    }
    expect(() => parseDeviceName(42)).toThrow(DeviceKeysError);
  });
});

describe("device proof", () => {
  const verify = async (proof: string, nowSec = vector.proof_now) =>
    verifyDeviceProof({
      proof,
      keys: await parseDeviceKeysParam(vector.submitted),
      clientId: vector.proof_client_id,
      audience: vector.proof_audience,
      nowSec,
    });

  it("accepts the vector's proof and returns its jti", async () => {
    expect((await verify(vector.proof)).jti).toBe("proof_0123456789abcdef");
  });

  it("accepts a fresh proof signed by device_keys.sig", async () => {
    expect((await verify(signProof(proofPayload()))).jti).toBe("jti_abcdefghijklmnop");
  });

  it("refuses a proof for other keys, another client or another audience", async () => {
    await expect(verify(signProof(proofPayload({ device_keys_sha256: "x" })))).rejects.toThrow(/device_keys_sha256/);
    await expect(verify(signProof(proofPayload({ iss: "https://other.example.com" })))).rejects.toThrow(/iss/);
    await expect(verify(signProof(proofPayload({ aud: "https://bouncer.example.com/oauth/token" })))).rejects.toThrow(/aud/);
  });

  it("refuses a proof signed by another key", async () => {
    const other = ml_dsa87.keygen(new Uint8Array(32).fill(9)).secretKey;
    const [h, p] = signProof(proofPayload()).split(".");
    const forged = `${h}.${p}.${base64UrlEncode(ml_dsa87.sign(encoder.encode(`${h}.${p}`), other))}`;
    await expect(verify(forged)).rejects.toThrow(/does not verify/);
  });

  it("refuses the wrong typ or alg, crit, and malformed tokens", async () => {
    await expect(verify(signProof(proofPayload(), { typ: "JWT" }))).rejects.toThrow(/typ/);
    await expect(verify(signProof(proofPayload(), { alg: "ML-DSA-65" }))).rejects.toThrow(/signed with/);
    await expect(verify(signProof(proofPayload(), { crit: ["x"] }))).rejects.toThrow(/crit/);
    await expect(verify("a.b")).rejects.toThrow(/compact JWS/);
    await expect(verify("!!.e30.AA")).rejects.toThrow(/header/);
  });

  it("enforces the lifetime, clock skew and jti shape", async () => {
    const now = vector.proof_now;
    await expect(verify(signProof(proofPayload({ exp: now + 121 })))).rejects.toThrow(/expire within/);
    await expect(verify(signProof(proofPayload({ exp: now })))).rejects.toThrow(/expire within/);
    await expect(verify(signProof(proofPayload()), now + 60 + 61)).rejects.toThrow(/expired/);
    await expect(verify(signProof(proofPayload()), now - 61)).rejects.toThrow(/future/);
    await expect(verify(signProof(proofPayload({ iat: "now" })))).rejects.toThrow(/integer/);
    await expect(verify(signProof(proofPayload({ jti: "short" })))).rejects.toThrow(/jti/);
  });
});
