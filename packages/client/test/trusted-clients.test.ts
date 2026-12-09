import { readFileSync } from "node:fs";
import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { describe, expect, it } from "vitest";
import {
  BouncerClient,
  BouncerDeviceClient,
  BouncerError,
  type DeviceKeys,
  base64UrlDecode,
  deviceKeysFingerprint,
  generateOriginKeyPair,
  mlDsaDeviceProofSigner,
  normalizeTrustedClientOrigin,
} from "../src/index.js";
import * as slim from "../src/device-entry.js";
import { fakeBouncer, formOf, generateTestKeyPair, json, signJwt } from "./helpers.js";

const trustedVector = JSON.parse(
  readFileSync(new URL("../../../docs/testdata/trusted-client-origin-v1.json", import.meta.url), "utf8"),
) as {
  max_length: number;
  max_entries: number;
  cases: Array<{ origin: string; input: string; valid: boolean; normalized?: string }>;
};

const deviceVector = JSON.parse(
  readFileSync(new URL("../../../docs/testdata/device-keys-v1.json", import.meta.url), "utf8"),
) as { submitted: string; sig_seed: string };

const ISSUER = "https://bouncer.test";
const LOOPIN = "https://loopin.semistrict.com";
const BROWSISH = "https://browsish.semistrict.com";
const KEYS = JSON.parse(deviceVector.submitted) as DeviceKeys;
const { secretKey: SIG_SECRET } = ml_dsa87.keygen(base64UrlDecode(deviceVector.sig_seed));
const SIGNER = mlDsaDeviceProofSigner("ML-DSA-87", SIG_SECRET);

describe("trustedClients policy config", () => {
  it("matches every case in docs/testdata/trusted-client-origin-v1.json", () => {
    for (const c of trustedVector.cases) {
      if (c.valid) {
        expect(normalizeTrustedClientOrigin(c.input, c.origin), c.input).toBe(c.normalized);
      } else {
        expect(() => normalizeTrustedClientOrigin(c.input, c.origin), c.input).toThrow(BouncerError);
      }
    }
  });

  it("emits normalized, deduplicated trusted_clients without self-entry in BouncerClient.policy", () => {
    const client = new BouncerClient({
      origin: BROWSISH,
      trustedClients: [
        "HTTPS://Loopin.Semistrict.com",
        LOOPIN,
        BROWSISH,
        "https://companion.semistrict.com:443",
      ],
    });
    expect(client.policy.trusted_clients).toEqual([LOOPIN, "https://companion.semistrict.com"]);

    const selfOnly = new BouncerClient({
      origin: BROWSISH,
      trustedClients: [BROWSISH],
    });
    expect(selfOnly.policy.trusted_clients).toBeUndefined();
  });

  it("rejects invalid trustedClients config early", () => {
    expect(
      () => new BouncerClient({ origin: BROWSISH, trustedClients: ["https://*.semistrict.com"] }),
    ).toThrow(/wildcards/);
    expect(
      () =>
        new BouncerClient({
          origin: BROWSISH,
          trustedClients: Array.from({ length: 21 }, (_, i) => `https://a${i}.example.com`),
        }),
    ).toThrow(/at most 20/);
  });
});

describe("BouncerDeviceClient & BouncerClient cross-app delegation helpers", () => {
  it("sends additional_resources alongside device_keys and exchanges refresh token via RFC 8693", async () => {
    const { publicJwk, privateKey } = await generateTestKeyPair();
    const now = Math.floor(Date.now() / 1000);
    const browsishAtJwt = await signJwt(
      {
        iss: ISSUER,
        sub: "usr_browsish_pairwise",
        aud: BROWSISH,
        client_id: LOOPIN,
        client_auth: "none",
        scope: "openid",
        iat: now,
        exp: now + 3600,
        jti: "at_delegated_1",
        actor_type: "user",
        app_role: "admin",
        role: "admin",
        roles: ["admin"],
        permissions: ["sessions:handoff"],
      },
      privateKey,
      "test-key-1",
      "at+jwt",
    );

    const { fetchImpl, requests } = fakeBouncer(ISSUER, {
      "GET /.well-known/jwks.json": () => json({ keys: [publicJwk] }),
      "POST /oauth/device_authorization": async (req) => {
        const form = formOf(req);
        return json({
          device_code: "dc_delegated",
          user_code: "WXYZ-1234",
          verification_uri: `${ISSUER}/device`,
          expires_in: 600,
          interval: 2,
          device_fingerprint: await deviceKeysFingerprint(JSON.parse(form.device_keys) as DeviceKeys),
        });
      },
      "POST /oauth/token": async (req) => {
        const form = formOf(req);
        if (form.grant_type === "urn:ietf:params:oauth:grant-type:token-exchange") {
          return json({
            access_token: browsishAtJwt,
            issued_token_type: "urn:ietf:params:oauth:token-type:access_token",
            token_type: "Bearer",
            expires_in: 3600,
            scope: "openid",
          });
        }
        return json({ error: "unsupported_grant_type" }, 400);
      },
    });

    // Works from both main entry and slim `@bouncer/client/device` entry
    const deviceClient = new slim.BouncerDeviceClient({
      clientId: LOOPIN,
      issuer: ISSUER,
      fetch: fetchImpl,
    });
    expect(deviceClient).toBeInstanceOf(BouncerDeviceClient);

    const started = await deviceClient.startDeviceLogin({
      deviceName: "Loopin Chrome Extension",
      deviceKeys: KEYS,
      signDeviceProof: SIGNER,
      additionalResources: [BROWSISH],
    });
    expect(started.device_code).toBe("dc_delegated");
    const startForm = formOf(requests[0]);
    expect(startForm.client_id).toBe(LOOPIN);
    expect(startForm.device_keys).toBeTruthy();
    expect(startForm.device_proof).toBeTruthy();
    expect(startForm.additional_resources).toBe(BROWSISH);

    // Requires offlineAccess when additionalResources is set
    await expect(
      deviceClient.startDeviceLogin({
        offlineAccess: false,
        additionalResources: [BROWSISH],
      }),
    ).rejects.toMatchObject({ code: "invalid_request" });

    // Exchange Loopin refresh token for Browsish access token
    const exchanged = await deviceClient.exchangeForApp({
      refreshToken: "brt_loopin_live",
      resource: BROWSISH,
    });
    expect(exchanged).toEqual({
      accessToken: browsishAtJwt,
      tokenType: "Bearer",
      issuedTokenType: "urn:ietf:params:oauth:token-type:access_token",
      expiresIn: 3600,
      scope: "openid",
    });
    const exForm = formOf(requests[1]);
    expect(exForm).toEqual({
      grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
      client_id: LOOPIN,
      subject_token: "brt_loopin_live",
      subject_token_type: "urn:ietf:params:oauth:token-type:refresh_token",
      resource: BROWSISH,
    });

    // Target app (Browsish) verifies the delegated token natively with verifyAccessToken!
    const browsishClient = new BouncerClient({
      origin: BROWSISH,
      issuer: ISSUER,
      fetch: fetchImpl,
    });
    const verified = await browsishClient.verifyAccessToken(exchanged.accessToken);
    expect(verified).toMatchObject({
      sub: "usr_browsish_pairwise",
      aud: BROWSISH,
      client_id: LOOPIN,
      app_role: "admin",
      role: "admin",
    });

    // Another app rejects the same token (wrong audience)
    const otherApp = new BouncerClient({
      origin: "https://other.semistrict.com",
      issuer: ISSUER,
      fetch: fetchImpl,
    });
    await expect(otherApp.verifyAccessToken(exchanged.accessToken)).rejects.toMatchObject({
      code: "invalid_audience",
    });
  });

  it("supports additionalResources in createAuthorizationUrl and client_assertion in BouncerClient.exchangeForApp", async () => {
    const originKey = await generateOriginKeyPair();
    const { fetchImpl, requests } = fakeBouncer(ISSUER, {
      "POST /oauth/token": async () =>
        json({
          access_token: "bat_delegated_opaque",
          issued_token_type: "urn:ietf:params:oauth:token-type:access_token",
          token_type: "Bearer",
          expires_in: 3600,
          scope: "handoff:write",
        }),
    });

    const loopinWeb = new BouncerClient({
      origin: LOOPIN,
      originKey: { seed: originKey.seed, kid: originKey.kid },
      redirectUri: `${LOOPIN}/auth/callback`,
      offlineAccess: true,
      issuer: ISSUER,
      fetch: fetchImpl,
    });

    const auth = await loopinWeb.createAuthorizationUrl({
      additionalResources: [BROWSISH],
    });
    const url = new URL(auth.url);
    expect(url.searchParams.get("additional_resources")).toBe(BROWSISH);

    const res = await loopinWeb.exchangeForApp({
      refreshToken: "brt_web_live",
      resource: `${BROWSISH}/api/handoff`,
      scope: ["handoff:write"],
    });
    expect(res.accessToken).toBe("bat_delegated_opaque");
    expect(res.scope).toBe("handoff:write");

    const form = formOf(requests[0]);
    expect(form.grant_type).toBe("urn:ietf:params:oauth:grant-type:token-exchange");
    expect(form.client_id).toBe(LOOPIN);
    expect(form.client_assertion_type).toBe(
      "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
    );
    expect(form.client_assertion).toBeTruthy();
    expect(form.resource).toBe(`${BROWSISH}/api/handoff`);
    expect(form.scope).toBe("handoff:write");
  });
});
