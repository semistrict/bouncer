import type { APIRequestContext, Page } from "@playwright/test";
// The SDK's own dependency (the e2e suite has none of its own for ML-DSA).
import { ml_dsa87 } from "../packages/client/node_modules/@noble/post-quantum/ml-dsa.js";
import {
  BouncerDeviceClient,
  type DeviceKeys,
  base64UrlEncode,
  deviceKeysFingerprint,
  mlDsaDeviceProofSigner,
  signDeviceProof,
  verifyAccessToken,
  verifyDeviceCert,
  verifyIdToken,
} from "../packages/client/src";
import { BASE, signInWithMagicLink } from "./support/bouncer";
import { expect, test } from "./support/fixtures";

/**
 * Device certificates (docs/app-protocol.md, "Device certificates"): a native client's keys,
 * certified during the device flow; CORS on the endpoints a browser extension calls directly.
 */

const DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code";

/** A device's fresh ML-DSA-87 signing key and the bundle around it. */
function newDevice(label: string) {
  const { publicKey, secretKey } = ml_dsa87.keygen(crypto.getRandomValues(new Uint8Array(32)));
  const keys: DeviceKeys = {
    suite: "lp2",
    key_id: `k_${label}`,
    sig: { alg: "ML-DSA-87", pub: base64UrlEncode(publicKey) },
    kem: { alg: "ML-KEM-1024+P-384", pub: base64UrlEncode(crypto.getRandomValues(new Uint8Array(1665))) },
  };
  return { keys, sign: mlDsaDeviceProofSigner("ML-DSA-87", secretKey) };
}

/** Approves a device code on Bouncer's page, after checking and confirming its fingerprint. */
async function approveKeyed(page: Page, verificationUri: string, fingerprint: string, name: string) {
  await page.goto(verificationUri);
  await expect(page.getByTestId("device-keys-panel")).toBeVisible();
  await expect(page.getByTestId("device-fingerprint")).toHaveText(fingerprint);
  await expect(page.getByTestId("device-name-claimed")).toHaveText(name);
  // Approval waits for the explicit fingerprint confirmation.
  await expect(page.getByTestId("device-approve-button")).toBeDisabled();
  await page.getByTestId("device-fingerprint-confirm").click();
  await page.getByTestId("device-approve-button").click();
  await expect(page.getByTestId("device-approved")).toBeVisible();
}

async function postForm(request: APIRequestContext, path: string, form: Record<string, string>) {
  const res = await request.post(`${BASE}${path}`, { form });
  return { status: res.status(), body: (await res.json()) as Record<string, unknown> };
}

test.describe("Device certificates", () => {
  test("CORS: the endpoints a browser extension calls answer any origin, never with credentials", async ({
    request,
  }) => {
    for (const path of [
      "/oauth/device_authorization",
      "/oauth/token",
      "/oauth/revoke",
      "/.well-known/openid-configuration",
      "/.well-known/jwks.json",
    ]) {
      const preflight = await request.fetch(`${BASE}${path}`, {
        method: "OPTIONS",
        headers: {
          Origin: "chrome-extension://abcdefghijklmnop",
          "Access-Control-Request-Method": "POST",
          "Access-Control-Request-Headers": "content-type",
        },
      });
      expect(preflight.status(), path).toBe(204);
      const headers = preflight.headers();
      expect(headers["access-control-allow-origin"], path).toBe("*");
      expect(headers["access-control-allow-headers"], path).toContain("Content-Type");
      expect(headers["access-control-max-age"], path).toBe("7200");
      expect(headers, path).not.toHaveProperty("access-control-allow-credentials");
    }
    // Errors carry CORS too, and expose Retry-After for 429s.
    const error = await request.post(`${BASE}/oauth/token`, {
      headers: { Origin: "chrome-extension://abcdefghijklmnop" },
      form: { grant_type: DEVICE_GRANT, device_code: "nope" },
    });
    expect(error.status()).toBe(400);
    expect(error.headers()["access-control-allow-origin"]).toBe("*");
    expect(error.headers()["access-control-expose-headers"]).toContain("Retry-After");
    expect(error.headers()).not.toHaveProperty("access-control-allow-credentials");
  });

  test("A native client's keys are certified at device login, renewed on refresh, listed and removable on Bouncer", async ({
    page,
    request,
    local,
  }) => {
    await signInWithMagicLink(page, request, `devcert-${Date.now()}@example.com`);
    const app = await local.app({ name: "Loopin", nativeClients: true, offlineAccess: true });
    const laptop = newDevice("laptop");
    const cli = new BouncerDeviceClient({ clientId: app.origin, issuer: BASE });

    // Bouncer refuses keys it cannot certify: no proof, a proof over other keys, a replayed
    // proof, a third-party client, without offline_access.
    const proof = await signDeviceProof({ issuer: BASE, clientId: app.origin, deviceKeys: laptop.keys, sign: laptop.sign });
    const base = { client_id: app.origin, scope: "openid offline_access", device_keys: JSON.stringify(laptop.keys) };
    expect(await postForm(request, "/oauth/device_authorization", base)).toMatchObject({
      status: 400,
      body: { error: "invalid_request", error_description: "device_proof is required with device_keys" },
    });
    const otherKeysProof = await signDeviceProof({
      issuer: BASE,
      clientId: app.origin,
      deviceKeys: newDevice("other").keys,
      sign: laptop.sign,
    });
    expect(
      await postForm(request, "/oauth/device_authorization", { ...base, device_proof: otherKeysProof }),
    ).toMatchObject({ status: 400, body: { error: "invalid_request" } });
    for (const scope of ["openid", "offline_access"]) {
      expect(
        await postForm(request, "/oauth/device_authorization", { ...base, scope, device_proof: proof }),
        scope,
      ).toMatchObject({ status: 400, body: { error: "invalid_scope" } });
    }
    const first = await postForm(request, "/oauth/device_authorization", { ...base, device_proof: proof });
    expect(first.status).toBe(200);
    expect(first.body.device_fingerprint).toBe(await deviceKeysFingerprint(laptop.keys));
    expect(await postForm(request, "/oauth/device_authorization", { ...base, device_proof: proof })).toMatchObject({
      status: 400,
      body: { error: "invalid_request", error_description: "device_proof was already used: sign a new one" },
    });
    expect(
      await postForm(request, "/oauth/device_authorization", {
        ...base,
        device_keys: '{"suite":"a","suite":"b"}',
        device_proof: proof,
      }),
    ).toMatchObject({ status: 400, body: { error: "invalid_request" } });

    // 1. Device login with keys: the page shows the name and fingerprint, which must be confirmed.
    const start = await cli.startDeviceLogin({ deviceName: "Ramón’s laptop", deviceKeys: laptop.keys, signDeviceProof: laptop.sign });
    expect(start.device_fingerprint).toMatch(/^[0-9a-f]{4}(-[0-9a-f]{4}){4}$/);
    const polling = cli.pollDeviceLogin({ deviceCode: start.device_code, intervalSec: 1, deviceKeys: laptop.keys });
    await approveKeyed(page, start.verification_uri_complete, start.device_fingerprint!, "Ramón’s laptop");
    const auth = await polling;

    const sub = auth.user.sub;
    expect(auth.device).toMatchObject({
      sub,
      clientId: app.origin,
      deviceName: "Ramón’s laptop",
      deviceKeys: laptop.keys,
      fingerprint: start.device_fingerprint,
      privateApp: false,
    });
    const deviceId = auth.device!.deviceId;
    expect(deviceId).toMatch(/^dev_[A-Za-z0-9_-]{28}$/);
    expect(auth.claims.device_id).toBe(deviceId);
    expect(auth.device!.exp - auth.device!.iat).toBe(86400);

    // 2. Any other device of the user verifies it offline; nobody else's sub matches.
    const peerView = await verifyDeviceCert(auth.deviceCert!, { issuer: BASE, clientId: app.origin, expectedSub: sub });
    expect(peerView.deviceId).toBe(deviceId);
    await expect(
      verifyDeviceCert(auth.deviceCert!, { issuer: BASE, clientId: app.origin, expectedSub: "usr_someone_else" }),
    ).rejects.toMatchObject({ code: "invalid_subject" });
    // It is never an ID token: it has no aud, and its typ is its own.
    await expect(verifyIdToken(auth.deviceCert!, { issuer: BASE, audience: app.origin })).rejects.toMatchObject({
      code: "invalid_token",
    });
    // The app's backend sees which device the grant was issued to.
    const at = await verifyAccessToken(auth.accessToken, {
      issuer: BASE,
      audience: app.origin,
      appToken: () => app.client.getAppToken(),
    });
    expect(at.device_id).toBe(deviceId);

    // 3. Every refresh mints a new certificate for the same device.
    const refreshed = await cli.refresh({ refreshToken: auth.refreshToken!, deviceKeys: laptop.keys });
    expect(refreshed.device?.deviceId).toBe(deviceId);
    expect(refreshed.deviceCert).not.toBe(auth.deviceCert);

    // 4. The same keys signing in again are the same device; a revoked grant mints no more.
    const again = await cli.startDeviceLogin({ deviceName: "Ramón’s laptop", deviceKeys: laptop.keys, signDeviceProof: laptop.sign });
    const pollingAgain = cli.pollDeviceLogin({ deviceCode: again.device_code, intervalSec: 1, deviceKeys: laptop.keys });
    await approveKeyed(page, again.verification_uri_complete, again.device_fingerprint!, "Ramón’s laptop");
    const second = await pollingAgain;
    expect(second.device?.deviceId).toBe(deviceId);

    // 5. "Your devices" lists it once; Remove revokes every sign-in of it.
    await page.goto(`${BASE}/`);
    await expect(page.getByTestId("my-device")).toHaveCount(1);
    await expect(page.getByTestId("my-device-fingerprint")).toHaveText(start.device_fingerprint!);
    await page.getByTestId("my-device-remove").click();
    await expect(page.getByTestId("my-devices")).toHaveCount(0);
    for (const refreshToken of [refreshed.refreshToken!, second.refreshToken!]) {
      expect(
        await postForm(request, "/oauth/token", { grant_type: "refresh_token", refresh_token: refreshToken, client_id: app.origin }),
      ).toMatchObject({ status: 400, body: { error: "invalid_grant" } });
    }

    // 6. /oauth/revoke on a keyed refresh token stops its certificates too.
    const third = await cli.startDeviceLogin({ deviceKeys: laptop.keys, signDeviceProof: laptop.sign });
    const pollingThird = cli.pollDeviceLogin({ deviceCode: third.device_code, intervalSec: 1, deviceKeys: laptop.keys });
    await page.goto(third.verification_uri_complete);
    await page.getByTestId("device-fingerprint-confirm").click();
    await page.getByTestId("device-approve-button").click();
    await expect(page.getByTestId("device-approved")).toBeVisible();
    const thirdAuth = await pollingThird;
    await cli.revoke(thirdAuth.refreshToken!);
    await expect(cli.refresh({ refreshToken: thirdAuth.refreshToken!, deviceKeys: laptop.keys })).rejects.toMatchObject({
      code: "invalid_grant",
    });
  });

  test("Removing a device also voids a sign-in approved but not yet redeemed", async ({ page, request, local }) => {
    await signInWithMagicLink(page, request, `devcert-rm-${Date.now()}@example.com`);
    const app = await local.app({ name: "Loopin", nativeClients: true, offlineAccess: true });
    const phone = newDevice("phone");
    const cli = new BouncerDeviceClient({ clientId: app.origin, issuer: BASE });

    const enrol = async () => {
      const start = await cli.startDeviceLogin({ deviceName: "phone", deviceKeys: phone.keys, signDeviceProof: phone.sign });
      await approveKeyed(page, start.verification_uri_complete, start.device_fingerprint!, "phone");
      return start;
    };
    const firstStart = await enrol();
    await cli.pollDeviceLogin({ deviceCode: firstStart.device_code, intervalSec: 1, deviceKeys: phone.keys });

    // Approved, not yet redeemed...
    const pending = await enrol();
    // ...then the user removes the device.
    await page.goto(`${BASE}/`);
    await page.getByTestId("my-device-remove").click();
    await expect(page.getByTestId("my-devices")).toHaveCount(0);

    expect(
      await postForm(request, "/oauth/token", { grant_type: DEVICE_GRANT, device_code: pending.device_code, client_id: app.origin }),
    ).toMatchObject({
      status: 400,
      body: {
        error: "invalid_grant",
        error_description: "This device was removed after its sign-in was approved — start the login again",
      },
    });
  });

  test("Keys are refused for registered clients, and a confidential device client authenticates to start and redeem", async ({
    page,
    request,
    local,
  }) => {
    await signInWithMagicLink(page, request, `devcert-reg-${Date.now()}@example.com`);
    const app = await local.app({ name: "Loopin TV", nativeClients: true, offlineAccess: true });
    const tv = await app.client.createClient({
      client_name: "Loopin TV",
      client_type: "confidential",
      grant_types: [DEVICE_GRANT],
    });
    const device = newDevice("tv");
    const proof = await signDeviceProof({ issuer: BASE, clientId: tv.client_id, deviceKeys: device.keys, sign: device.sign });
    expect(
      await postForm(request, "/oauth/device_authorization", {
        client_id: tv.client_id,
        client_secret: tv.client_secret!,
        device_keys: JSON.stringify(device.keys),
        device_proof: proof,
      }),
    ).toMatchObject({
      status: 400,
      body: {
        error: "invalid_request",
        error_description: "device_keys is only for native clients of an app (client_id an app with native_clients)",
      },
    });

    // RFC 8628 §3.1: a confidential client authenticates to start, as to redeem.
    expect(await postForm(request, "/oauth/device_authorization", { client_id: tv.client_id })).toMatchObject({
      status: 401,
      body: { error: "invalid_client" },
    });
    const basic = `Basic ${btoa(`${encodeURIComponent(tv.client_id)}:${encodeURIComponent(tv.client_secret!)}`)}`;
    const startRes = await request.post(`${BASE}/oauth/device_authorization`, {
      headers: { Authorization: basic },
      form: {},
    });
    expect(startRes.status()).toBe(200);
    const deviceCode = ((await startRes.json()) as { device_code: string }).device_code;
    // A public poll must name its client.
    expect(await postForm(request, "/oauth/token", { grant_type: DEVICE_GRANT, device_code: deviceCode })).toMatchObject({
      status: 400,
      body: { error: "invalid_request", error_description: "Missing client_id" },
    });
    // Without its secret the client learns nothing about the code...
    expect(
      await postForm(request, "/oauth/token", { grant_type: DEVICE_GRANT, device_code: deviceCode, client_id: tv.client_id }),
    ).toMatchObject({ status: 401, body: { error: "invalid_client" } });
    // ...with it, polling works as usual.
    expect(
      await postForm(request, "/oauth/token", {
        grant_type: DEVICE_GRANT,
        device_code: deviceCode,
        client_id: tv.client_id,
        client_secret: tv.client_secret!,
      }),
    ).toMatchObject({ status: 400, body: { error: "authorization_pending" } });
  });
});
