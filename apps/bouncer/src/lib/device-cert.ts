import type { DeviceBinding } from "@/do/types";
import { type PrivateJwk, signJwt } from "./crypto";
import { parseStrictJson } from "./device-keys-core";

/**
 * Device certificates (docs/app-protocol.md, "Device certificates"): Bouncer's signed statement
 * that a device's keys belong to a user (pairwise `sub`) of an app (`client_id`).
 */

export const DEVICE_CERT_TYP = "bouncer-device-cert+jwt";

/**
 * Offline verification cannot see revocation, so the lifetime bounds how long peers keep trusting a
 * removed device; active devices refresh (and get a new certificate) hourly.
 */
export const DEVICE_CERT_TTL_SEC = 24 * 60 * 60;

/**
 * Signs a device certificate. It carries no `aud`, so no ID-token verifier (which requires one)
 * can mistake it for an ID token, whatever its age: it is public, and signed by the same key.
 */
export async function mintDeviceCert(params: {
  issuer: string;
  sub: string;
  clientId: string;
  device: DeviceBinding;
  iat: number;
  signingJwk: PrivateJwk;
}): Promise<string> {
  return signJwt(
    {
      iss: params.issuer,
      sub: params.sub,
      client_id: params.clientId,
      device_id: params.device.deviceId,
      ...(params.device.deviceName !== null ? { device_name: params.device.deviceName } : {}),
      device_keys: parseStrictJson(params.device.deviceKeys),
      iat: params.iat,
      exp: params.iat + DEVICE_CERT_TTL_SEC,
    },
    params.signingJwk,
    DEVICE_CERT_TYP,
  );
}
