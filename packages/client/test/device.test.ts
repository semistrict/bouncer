import { readFileSync } from "node:fs";
import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { describe, expect, it } from "vitest";
import {
  BouncerDeviceClient,
  BouncerError,
  type DeviceKeys,
  base64UrlDecode,
  canonicalizeDeviceKeys,
  deviceKeysFingerprint,
  mlDsaDeviceProofSigner,
  signDeviceProof,
  verifyDeviceCertWithJwks,
} from "../src/index.js";
import * as slim from "../src/device-entry.js";
import {
  type FakeRoute,
  decodeVerifiedJws,
  fakeBouncer,
  formOf,
  generateTestKeyPair,
  isolatedClient,
  json,
  signJwt,
} from "./helpers.js";

/** docs/testdata/device-keys-v1.json: what every implementation must reproduce. */
const vector = JSON.parse(
  readFileSync(new URL("../../../docs/testdata/device-keys-v1.json", import.meta.url), "utf8"),
) as { submitted: string; canonical: string; sha256: string; fingerprint: string; sig_seed: string };

const ISSUER = "https://bouncer.test";
const APP = "https://loopin.example.com";
const KEYS = JSON.parse(vector.submitted) as DeviceKeys;
const { secretKey: SIG_SECRET, publicKey: SIG_PUBLIC } = ml_dsa87.keygen(base64UrlDecode(vector.sig_seed));
const SIGNER = mlDsaDeviceProofSigner("ML-DSA-87", SIG_SECRET);
const DEVICE_ID = "dev_0123456789abcdefghijklmnopqr";

async function rejection(promise: Promise<unknown>): Promise<{ code: string; message: string }> {
  const err = await promise.then(
    () => {
      throw new Error("expected a rejection");
    },
    (e: unknown) => e,
  );
  expect(err).toBeInstanceOf(BouncerError);
  return { code: (err as BouncerError).code, message: (err as BouncerError).message };
}

describe("device keys", () => {
  it("reproduces the cross-language vector's canonical form and fingerprint", async () => {
    expect(canonicalizeDeviceKeys(KEYS)).toBe(vector.canonical);
    expect(await deviceKeysFingerprint(KEYS)).toBe(vector.fingerprint);
  });

  it("validates like Bouncer before anything is sent", () => {
    expect(() => canonicalizeDeviceKeys({ ...KEYS, suite: "tab\there" })).toThrow(BouncerError);
    expect(() => canonicalizeDeviceKeys({ ...KEYS, suite: "Suite A" })).not.toThrow();
    // Only the canonical spelling of the key: the last character's unused bits must be zero.
    const sig65 = { alg: "ML-DSA-65" as const, pub: `${"A".repeat(2602)}B` };
    expect(() => canonicalizeDeviceKeys({ ...KEYS, sig: sig65 })).toThrow(/sig.pub/);
    expect(() => canonicalizeDeviceKeys({ ...KEYS, sig: { ...sig65, pub: "A".repeat(2603) } })).not.toThrow();
    expect(() => canonicalizeDeviceKeys({ ...KEYS, sig: { alg: "ML-DSA-65", pub: KEYS.sig.pub } })).toThrow(/ML-DSA-65/);
    expect(() => canonicalizeDeviceKeys({ ...KEYS, n: 1.5 })).toThrow(/safe integers/);
  });

  it("signs a proof Bouncer can verify with device_keys.sig", async () => {
    const proof = await signDeviceProof({
      issuer: `${ISSUER}/`,
      clientId: APP,
      deviceKeys: KEYS,
      sign: SIGNER,
      nowSec: 1_800_000_000,
    });
    const [h, p, sig] = proof.split(".");
    expect(ml_dsa87.verify(base64UrlDecode(sig), new TextEncoder().encode(`${h}.${p}`), SIG_PUBLIC)).toBe(true);
    const decode = (s: string) => JSON.parse(new TextDecoder().decode(base64UrlDecode(s)));
    expect(decode(h)).toEqual({ alg: "ML-DSA-87", typ: "bouncer-device-proof+jwt" });
    expect(decode(p)).toEqual({
      iss: APP,
      aud: `${ISSUER}/oauth/device_authorization`,
      iat: 1_800_000_000,
      exp: 1_800_000_060,
      jti: expect.stringMatching(/^[A-Za-z0-9_-]{24,}$/),
      device_keys_sha256: vector.sha256,
    });
  });
});

/** A Bouncer signing key, and device certificates and ID tokens signed with it. */
async function issuer() {
  const { publicJwk, privateKey } = await generateTestKeyPair();
  const now = Math.floor(Date.now() / 1000);
  const cert = (overrides: Record<string, unknown> = {}, typ = "bouncer-device-cert+jwt") =>
    signJwt(
      {
        iss: ISSUER,
        sub: "usr_me",
        client_id: APP,
        device_id: DEVICE_ID,
        device_name: "laptop",
        device_keys: KEYS,
        iat: now,
        exp: now + 86400,
        ...overrides,
      },
      privateKey,
      "test-key-1",
      typ,
    );
  const idToken = (overrides: Record<string, unknown> = {}) =>
    signJwt(
      { iss: ISSUER, sub: "usr_me", aud: APP, iat: now, exp: now + 600, role: "member", device_id: DEVICE_ID, ...overrides },
      privateKey,
    );
  return { jwks: { keys: [publicJwk] }, cert, idToken, now };
}

describe("verifyDeviceCert", () => {
  it("returns the certified device for this app and user", async () => {
    const { jwks, cert } = await issuer();
    expect(
      await verifyDeviceCertWithJwks(await cert(), jwks, { issuer: ISSUER, clientId: APP, expectedSub: "usr_me" }),
    ).toEqual({
      sub: "usr_me",
      clientId: APP,
      deviceId: DEVICE_ID,
      deviceName: "laptop",
      deviceKeys: KEYS,
      fingerprint: vector.fingerprint,
      privateApp: false,
      iat: expect.any(Number),
      exp: expect.any(Number),
    });
  });

  it("refuses another user's device, another app's, other token kinds, and stale certificates", async () => {
    const { jwks, cert, idToken, now } = await issuer();
    const verify = async (token: Promise<string>, extra: { maxAgeSec?: number; expectedSub?: string } = {}) =>
      rejection(
        verifyDeviceCertWithJwks(await token, jwks, { issuer: ISSUER, clientId: APP, expectedSub: "usr_me", ...extra }),
      );
    expect((await verify(cert(), { expectedSub: "usr_other" })).code).toBe("invalid_subject");
    expect((await verify(cert({ client_id: "https://other.example.com" }))).code).toBe("invalid_audience");
    expect((await verify(cert({ iss: "https://evil.test" }))).code).toBe("invalid_issuer");
    expect((await verify(cert({ exp: now - 120 }))).code).toBe("token_expired");
    expect((await verify(cert({ iat: now - 7200 }), { maxAgeSec: 3600 })).code).toBe("token_expired");
    expect((await verify(cert({ device_id: "dev_short" }))).message).toMatch(/device_id/);
    // An ID token (typ JWT) is not a device certificate, nor is an access token.
    expect((await verify(idToken())).message).toMatch(/Not a device certificate/);
    expect((await verify(cert({}, "at+jwt"))).message).toMatch(/Not a device certificate/);
    // expectedSub is not optional.
    await expect(
      verifyDeviceCertWithJwks(await cert(), jwks, { issuer: ISSUER, clientId: APP, expectedSub: "" }),
    ).rejects.toThrow(/expectedSub/);
  });
});

/** A fake Bouncer serving a keyed device login: authorization, polling, refresh and revocation. */
async function keyedBouncer(tokenOverride?: FakeRoute) {
  const iss = await issuer();
  const credentials: Array<RequestCredentials | undefined> = [];
  const { fetchImpl, requests } = fakeBouncer(ISSUER, {
    "GET /.well-known/jwks.json": () => json(iss.jwks),
    "POST /oauth/device_authorization": async (req) => {
      const form = formOf(req);
      return json({
        device_code: "dc_1",
        user_code: "ABCD-EFGH",
        verification_uri: `${ISSUER}/device`,
        expires_in: 600,
        interval: 1,
        ...(form.device_keys
          ? { device_fingerprint: await deviceKeysFingerprint(JSON.parse(form.device_keys) as DeviceKeys) }
          : {}),
      });
    },
    "POST /oauth/token":
      tokenOverride ??
      (async (_req, call) => {
        if (call === 1) return json({ error: "authorization_pending" }, 400);
        return json({
          access_token: "bat_1",
          token_type: "Bearer",
          expires_in: 3600,
          scope: "openid offline_access",
          id_token: await iss.idToken(),
          refresh_token: `brt_${call}`,
          device_cert: await iss.cert(),
        });
      }),
    "POST /oauth/revoke": () => json({ revoked: true }),
  });
  const recordingFetch: typeof fetch = (input, init) => {
    credentials.push(init?.credentials);
    return fetchImpl(input, init);
  };
  return { ...iss, fetchImpl: recordingFetch, requests, credentials };
}

function keyedTokenResponse(idToken: string, cert?: string) {
  return json({
    access_token: "bat_1",
    token_type: "Bearer",
    expires_in: 3600,
    scope: "openid offline_access",
    id_token: idToken,
    ...(cert ? { device_cert: cert } : {}),
  });
}

describe("BouncerDeviceClient", () => {
  it("is exported by the slim @bouncer/client/device entry", () => {
    expect(slim.BouncerDeviceClient).toBe(BouncerDeviceClient);
    expect(slim.verifyDeviceCert).toBeTypeOf("function");
  });

  it("logs in with certified keys, refreshes, revokes, and never sends cookies", async () => {
    const b = await keyedBouncer();
    const client = new BouncerDeviceClient({ clientId: APP, issuer: ISSUER, fetch: b.fetchImpl });
    const start = await client.startDeviceLogin({ deviceName: "laptop", deviceKeys: KEYS, signDeviceProof: SIGNER });
    expect(start).toMatchObject({ device_code: "dc_1", user_code: "ABCD-EFGH", device_fingerprint: vector.fingerprint });
    const authForm = formOf(b.requests[0]);
    expect(authForm).toMatchObject({ client_id: APP, scope: "openid offline_access", device_name: "laptop" });
    expect(canonicalizeDeviceKeys(JSON.parse(authForm.device_keys) as DeviceKeys)).toBe(vector.canonical);
    expect(authForm.device_proof.split(".")).toHaveLength(3);

    expect(await client.pollDeviceLoginOnce({ deviceCode: "dc_1", deviceKeys: KEYS })).toEqual({
      status: "pending",
      intervalSec: 5,
      slowDown: false,
    });
    const auth = await client.pollDeviceLogin({ deviceCode: "dc_1", intervalSec: 0.01, deviceKeys: KEYS });
    expect(auth.user.sub).toBe("usr_me");
    expect(auth.deviceCert).toEqual(expect.any(String));
    expect(auth.device).toMatchObject({ deviceId: DEVICE_ID, fingerprint: vector.fingerprint, sub: "usr_me" });

    const refreshed = await client.refresh({ refreshToken: auth.refreshToken!, deviceKeys: KEYS });
    expect(refreshed.device?.deviceId).toBe(DEVICE_ID);
    await client.revoke(refreshed.refreshToken!);
    // Every call, JWKS included.
    expect(b.requests.some((r) => r.method === "GET")).toBe(true);
    expect(b.credentials.length).toBeGreaterThanOrEqual(6);
    expect(new Set(b.credentials)).toEqual(new Set(["omit"]));
  });

  it("refuses a certificate it cannot check, or one for other keys", async () => {
    const b = await keyedBouncer();
    const client = new BouncerDeviceClient({ clientId: APP, issuer: ISSUER, fetch: b.fetchImpl });
    await client.pollDeviceLoginOnce({ deviceCode: "dc_1" });
    // A restarted worker that forgot its keys cannot skip the check.
    expect((await rejection(client.pollDeviceLoginOnce({ deviceCode: "dc_1" }))).code).toBe("missing_device_keys");
    const otherKeys = { ...KEYS, key_id: "k_other" };
    expect(
      (await rejection(client.refresh({ refreshToken: "brt_2", deviceKeys: otherKeys }))).message,
    ).toMatch(/other keys/);
  });

  it("refuses a certificate for another device than the ID token's", async () => {
    let mismatched: Awaited<ReturnType<typeof issuer>> | null = null;
    const b = await keyedBouncer(async () =>
      keyedTokenResponse(await mismatched!.idToken({ device_id: "dev_zzzzzzzzzzzzzzzzzzzzzzzzzzzz" }), await mismatched!.cert()),
    );
    mismatched = b;
    const client = new BouncerDeviceClient({ clientId: APP, issuer: ISSUER, fetch: b.fetchImpl });
    expect((await rejection(client.refresh({ refreshToken: "brt_1", deviceKeys: KEYS }))).message).toMatch(
      /another device/,
    );
  });

  it("requires a signer and offline access for keys, and a certificate for a keyed caller", async () => {
    let iss: Awaited<ReturnType<typeof issuer>> | null = null;
    const b = await keyedBouncer(async () => keyedTokenResponse(await iss!.idToken()));
    iss = b;
    const client = new BouncerDeviceClient({ clientId: APP, issuer: ISSUER, fetch: b.fetchImpl });
    expect((await rejection(client.startDeviceLogin({ deviceKeys: KEYS }))).message).toMatch(/signDeviceProof/);
    expect(
      (await rejection(client.startDeviceLogin({ deviceKeys: KEYS, offlineAccess: false, signDeviceProof: SIGNER })))
        .message,
    ).toMatch(/offlineAccess/);
    expect((await rejection(client.refresh({ refreshToken: "brt_1", deviceKeys: KEYS }))).message).toMatch(
      /no device_cert/,
    );
  });

  it("refuses a device_fingerprint that does not match the keys sent", async () => {
    const { fetchImpl } = fakeBouncer(ISSUER, {
      "POST /oauth/device_authorization": () =>
        json({
          device_code: "dc",
          user_code: "U",
          verification_uri: `${ISSUER}/device`,
          expires_in: 600,
          device_fingerprint: "0000-0000-0000-0000-0000",
        }),
    });
    const client = new BouncerDeviceClient({ clientId: APP, issuer: ISSUER, fetch: fetchImpl });
    expect((await rejection(client.startDeviceLogin({ deviceKeys: KEYS, signDeviceProof: SIGNER }))).message).toMatch(
      /device_fingerprint/,
    );
  });
});

describe("BouncerClient device certificates", () => {
  it("logs a native client in with keys and checks peers' certificates", async () => {
    const b = await keyedBouncer();
    const client = isolatedClient({ issuer: ISSUER, origin: APP, fetch: b.fetchImpl });
    const start = await client.startDeviceLogin({ deviceName: "laptop", deviceKeys: KEYS, signDeviceProof: SIGNER });
    expect(start.device_fingerprint).toBe(vector.fingerprint);
    const auth = await client.pollDeviceLogin({ deviceCode: start.device_code, intervalSec: 0.01, deviceKeys: KEYS });
    expect(auth.device?.deviceId).toBe(DEVICE_ID);
    const peer = await client.verifyDeviceCert(auth.deviceCert!, { expectedSub: auth.user.sub });
    expect(peer.fingerprint).toBe(vector.fingerprint);
    expect(decodeVerifiedJws(auth.deviceCert!, b.jwks.keys[0].pub).header.typ).toBe("bouncer-device-cert+jwt");
  });
});
