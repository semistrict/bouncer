import { ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import {
  type StandaloneJwksOptions,
  normalizeIssuer,
  standaloneJwksLoader,
  verifyBouncerJws,
  verifyWithJwksRefresh,
} from "./jwt.js";
import { base64UrlDecode, base64UrlEncode, generateRandomString } from "./pkce.js";
import {
  BouncerError,
  DEFAULT_BOUNCER_ISSUER,
  type DeviceKeys,
  type DeviceProofSigner,
  type DeviceSigAlg,
  type JwksDocument,
  type VerifiedDeviceCert,
} from "./types.js";

export type {
  DeviceKeys,
  DeviceKeysValue,
  DeviceProofSigner,
  DeviceSigAlg,
  VerifiedDeviceCert,
} from "./types.js";

/**
 * Device certificates (docs/app-protocol.md, "Device certificates"): a native client's public
 * keys, certified by Bouncer during the device flow, so two devices of one user on one app can
 * trust each other's keys without trusting the app's backend.
 *
 * Imports nothing server-side: `@bouncer/client/device` runs in Node, browsers and MV3 service
 * workers (`fetch`, WebCrypto and `@noble/post-quantum` only).
 */

export const DEVICE_CERT_TYP = "bouncer-device-cert+jwt";
export const DEVICE_PROOF_TYP = "bouncer-device-proof+jwt";
/** How long a device proof is valid (Bouncer accepts at most 120 seconds). */
const DEVICE_PROOF_LIFETIME_SEC = 60;
const DEVICE_KEYS_MAX_BYTES = 12 * 1024;
const MAX_DEPTH = 8;
const DEVICE_ID_PATTERN = /^dev_[A-Za-z0-9_-]{28}$/;
const PRINTABLE_ASCII = /^[\x20-\x7e]+$/;
const LONE_SURROGATE = /\p{Surrogate}/u;
const SIG_KEY_LENGTHS: Record<DeviceSigAlg, number> = { "ML-DSA-65": 1952, "ML-DSA-87": 2592 };

const encoder = new TextEncoder();

function invalidKeys(message: string): never {
  throw new BouncerError("invalid_device_keys", message);
}

function canonicalize(value: unknown, depth: number): string {
  if (value === null || typeof value === "boolean") return JSON.stringify(value);
  if (typeof value === "string") {
    if (LONE_SURROGATE.test(value)) invalidKeys("device keys hold an invalid string");
    return JSON.stringify(value);
  }
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) invalidKeys("device keys numbers must be safe integers");
    return JSON.stringify(value);
  }
  if (depth >= MAX_DEPTH) invalidKeys(`device keys are nested deeper than ${MAX_DEPTH}`);
  if (Array.isArray(value)) return `[${value.map((v) => canonicalize(v, depth + 1)).join(",")}]`;
  if (typeof value === "object") {
    const record = value as Record<string, unknown>;
    return `{${Object.keys(record)
      .sort()
      .map((k) => `${canonicalize(k, depth + 1)}:${canonicalize(record[k], depth + 1)}`)
      .join(",")}}`;
  }
  return invalidKeys("device keys hold a value that is not JSON");
}

function checkLabel(value: unknown, name: string, maxLen: number): void {
  if (typeof value !== "string" || value.length > maxLen || !PRINTABLE_ASCII.test(value)) {
    invalidKeys(`device keys "${name}" must be 1–${maxLen} printable ASCII characters`);
  }
}

/**
 * The RFC 8785 (JCS) canonical form of `keys`, after checking them as Bouncer does: the hash,
 * fingerprint and proof all cover this exact string.
 */
export function canonicalizeDeviceKeys(keys: DeviceKeys): string {
  if (!keys || typeof keys !== "object" || Array.isArray(keys)) invalidKeys("device keys must be an object");
  checkLabel(keys.suite, "suite", 64);
  checkLabel(keys.key_id, "key_id", 128);
  const sig = keys.sig as unknown;
  if (!sig || typeof sig !== "object") invalidKeys('device keys "sig" must be { alg, pub }');
  const { alg, pub } = sig as { alg?: unknown; pub?: unknown };
  if (alg !== "ML-DSA-65" && alg !== "ML-DSA-87") invalidKeys('device keys "sig.alg" must be ML-DSA-65 or ML-DSA-87');
  // Canonical unpadded base64url, as Bouncer checks it: re-encoding gives the same text.
  let pubLen = -1;
  if (typeof pub === "string" && /^[A-Za-z0-9_-]+$/.test(pub) && pub.length % 4 !== 1) {
    const bytes = base64UrlDecode(pub);
    if (base64UrlEncode(bytes) === pub) pubLen = bytes.length;
  }
  if (pubLen !== SIG_KEY_LENGTHS[alg]) {
    invalidKeys(`device keys "sig.pub" must be a base64url ${alg} public key (${SIG_KEY_LENGTHS[alg]} bytes)`);
  }
  const canonical = canonicalize(keys, 0);
  if (encoder.encode(canonical).length > DEVICE_KEYS_MAX_BYTES) {
    invalidKeys(`device keys are larger than ${DEVICE_KEYS_MAX_BYTES} bytes`);
  }
  return canonical;
}

async function deviceKeysDigest(keys: DeviceKeys): Promise<Uint8Array> {
  return new Uint8Array(
    await crypto.subtle.digest("SHA-256", encoder.encode(canonicalizeDeviceKeys(keys))),
  );
}

/**
 * The short fingerprint Bouncer's approval page shows for `keys`, e.g. `3f9a-1c07-b2e4-90dd-5a61`
 * (the first 80 bits of SHA-256 of the canonical form). Show it on the device so the user can
 * compare.
 */
export async function deviceKeysFingerprint(keys: DeviceKeys): Promise<string> {
  const digest = await deviceKeysDigest(keys);
  const hex = Array.from(digest.subarray(0, 10), (b) => b.toString(16).padStart(2, "0")).join("");
  return hex.match(/.{4}/g)!.join("-");
}

/**
 * The `device_proof` for `/oauth/device_authorization`: a JWS, signed by the device's own signing
 * key, that it holds the private key of `deviceKeys.sig` (so nobody can get someone else's
 * public keys certified as their device).
 */
export async function signDeviceProof(params: {
  issuer: string;
  clientId: string;
  deviceKeys: DeviceKeys;
  sign: DeviceProofSigner;
  nowSec?: number;
}): Promise<string> {
  const digest = await deviceKeysDigest(params.deviceKeys);
  const iat = params.nowSec ?? Math.floor(Date.now() / 1000);
  const header = { alg: params.deviceKeys.sig.alg, typ: DEVICE_PROOF_TYP };
  const payload = {
    iss: params.clientId,
    aud: `${normalizeIssuer(params.issuer)}/oauth/device_authorization`,
    iat,
    exp: iat + DEVICE_PROOF_LIFETIME_SEC,
    jti: generateRandomString(24),
    device_keys_sha256: base64UrlEncode(digest),
  };
  const input = `${base64UrlEncode(encoder.encode(JSON.stringify(header)))}.${base64UrlEncode(
    encoder.encode(JSON.stringify(payload)),
  )}`;
  const signature = await params.sign(encoder.encode(input));
  return `${input}.${base64UrlEncode(signature)}`;
}

/**
 * A {@link DeviceProofSigner} over an ML-DSA secret key held in memory (`@noble/post-quantum`'s
 * expanded secret key for `alg`).
 */
export function mlDsaDeviceProofSigner(alg: DeviceSigAlg, secretKey: Uint8Array): DeviceProofSigner {
  const dsa = alg === "ML-DSA-87" ? ml_dsa87 : ml_dsa65;
  return (data) => dsa.sign(data, secretKey);
}

export interface VerifyDeviceCertOptions {
  /** Your app's `client_id` (its origin, or a private app's `urn:bouncer:private:…`). */
  clientId: string;
  /**
   * Your own `sub`, from your own verified sign-in: a peer's certificate must belong to the same
   * user (an app-only check would accept another user's device).
   */
  expectedSub: string;
  /** Reject certificates issued longer ago than this many seconds (by `iat`). */
  maxAgeSec?: number;
  clockSkewSec?: number;
  nowSec?: number;
}

export interface StandaloneVerifyDeviceCertOptions extends VerifyDeviceCertOptions, StandaloneJwksOptions {
  /** Expected issuer (default `https://bouncer.semistrict.com`). */
  issuer?: string;
}

/**
 * Checks a device certificate against a JWKS document: `typ`, the ML-DSA-65 signature, `iss`,
 * `client_id`, `sub` (= `expectedSub`), `exp`/`iat`, `maxAgeSec`, and that the claims are
 * well-formed.
 */
export async function verifyDeviceCertWithJwks(
  cert: string,
  jwks: JwksDocument,
  options: VerifyDeviceCertOptions & { issuer: string },
): Promise<VerifiedDeviceCert> {
  if (!options.clientId) {
    throw new BouncerError("invalid_config", "verifyDeviceCert requires your app's clientId");
  }
  if (typeof options.expectedSub !== "string" || !options.expectedSub) {
    throw new BouncerError("invalid_config", "verifyDeviceCert requires expectedSub (your own verified sub)");
  }
  const { header, payload } = verifyBouncerJws(cert, jwks, "Device certificate");
  if (header.typ !== DEVICE_CERT_TYP) {
    throw new BouncerError("invalid_token", `Not a device certificate (typ "${String(header.typ ?? "")}")`);
  }
  if (typeof payload.iss !== "string" || normalizeIssuer(payload.iss) !== normalizeIssuer(options.issuer)) {
    throw new BouncerError("invalid_issuer", "Device certificate issuer mismatch");
  }
  if (payload.client_id !== options.clientId) {
    throw new BouncerError("invalid_audience", `Device certificate is for another app (expected "${options.clientId}")`);
  }
  const { sub, device_id, device_name, device_keys, iat, exp } = payload;
  if (sub !== options.expectedSub) {
    throw new BouncerError("invalid_subject", "Device certificate belongs to another user");
  }
  if (typeof device_id !== "string" || !DEVICE_ID_PATTERN.test(device_id)) {
    throw new BouncerError("invalid_token", "Device certificate has no valid device_id");
  }
  if (device_name !== undefined && typeof device_name !== "string") {
    throw new BouncerError("invalid_token", "Device certificate has an invalid device_name");
  }
  if (typeof iat !== "number" || typeof exp !== "number") {
    throw new BouncerError("invalid_token", "Device certificate is missing iat or exp");
  }
  const nowSec = options.nowSec ?? Math.floor(Date.now() / 1000);
  const skew = options.clockSkewSec ?? 60;
  if (exp + skew < nowSec) throw new BouncerError("token_expired", "Device certificate has expired");
  if (iat - skew > nowSec) throw new BouncerError("invalid_token", "Device certificate issued in the future");
  if (options.maxAgeSec !== undefined && nowSec - iat > options.maxAgeSec + skew) {
    throw new BouncerError("token_expired", "Device certificate is older than maxAgeSec");
  }
  const deviceKeys = device_keys as DeviceKeys;
  return {
    sub: options.expectedSub,
    clientId: options.clientId,
    deviceId: device_id,
    deviceName: device_name ?? null,
    deviceKeys,
    fingerprint: await deviceKeysFingerprint(deviceKeys),
    privateApp: options.clientId.startsWith("urn:bouncer:private:"),
    iat,
    exp,
  };
}

/**
 * Verifies a device certificate from Bouncer (fetching and caching its JWKS unless `jwks` is
 * given): use it on every certificate a peer device presents, with your app's `clientId` and your
 * own `sub` as `expectedSub`.
 */
export async function verifyDeviceCert(
  cert: string,
  options: StandaloneVerifyDeviceCertOptions,
): Promise<VerifiedDeviceCert> {
  const issuer = normalizeIssuer(options.issuer ?? DEFAULT_BOUNCER_ISSUER);
  return verifyWithJwksRefresh(standaloneJwksLoader(issuer, options), (jwks) =>
    verifyDeviceCertWithJwks(cert, jwks, { ...options, issuer }),
  );
}

/** Whether two device-key bundles are the same keys (equal canonical forms). */
export function sameDeviceKeys(a: DeviceKeys, b: DeviceKeys): boolean {
  return canonicalizeDeviceKeys(a) === canonicalizeDeviceKeys(b);
}
