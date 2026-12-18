import { deviceKeysFingerprint, sameDeviceKeys, signDeviceProof } from "./device.js";
import { claimsToUser } from "./user.js";
import {
  type BouncerAuthResult,
  BouncerError,
  type BouncerIdTokenClaims,
  type CreateHandoffCodeParams,
  type CreateHandoffCodeResult,
  type DeviceAuthorizationResponse,
  type DeviceKeys,
  type DeviceLoginPollResult,
  type ExchangeForAppParams,
  type ExchangeForAppResult,
  type StartDeviceLoginOptions,
  type TokenResponse,
  type VerifiedDeviceCert,
} from "./types.js";

/**
 * What every native client does at Bouncer's own endpoints (device login, polling, refresh),
 * whether it is `BouncerClient` or the slim `BouncerDeviceClient`: environment-neutral, `fetch`
 * only.
 */

/** RFC 8628 §3.2: clients poll every 5 seconds when the server sends no `interval`. */
export const DEFAULT_DEVICE_POLL_INTERVAL_SEC = 5;

export const DEVICE_CODE_GRANT = "urn:ietf:params:oauth:grant-type:device_code";
export const TOKEN_EXCHANGE_GRANT = "urn:ietf:params:oauth:grant-type:token-exchange";
export const HANDOFF_CODE_GRANT = "urn:bouncer:grant-type:handoff_code";
export const REFRESH_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:refresh_token";
export const ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token";
export const HANDOFF_CODE_TOKEN_TYPE = "urn:bouncer:token-type:handoff_code";

/** Turns a failed Bouncer response's OAuth-style error body into a `BouncerError`. */
export async function errorFromResponse(res: Response, fallbackCode: string, what: string): Promise<BouncerError> {
  const data = (await res.json().catch(() => ({}))) as Record<string, unknown>;
  return new BouncerError(
    typeof data.error === "string" ? data.error : fallbackCode,
    typeof data.error_description === "string" ? data.error_description : `${what} failed (${res.status})`,
    res.status,
    data,
  );
}

/**
 * POSTs a form to a Bouncer endpoint, never with ambient credentials (cookies), and throws a
 * `BouncerError` carrying the OAuth error on failure.
 */
export async function postBouncerForm(
  fetchImpl: (input: string, init: RequestInit) => Promise<Response>,
  url: string,
  body: URLSearchParams,
  fallbackError: string,
  options: { headers?: Record<string, string>; signal?: AbortSignal } = {},
): Promise<Record<string, unknown>> {
  const res = await fetchImpl(url, {
    method: "POST",
    credentials: "omit",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
      Accept: "application/json",
      ...options.headers,
    },
    body: body.toString(),
    ...(options.signal ? { signal: options.signal } : {}),
  });
  if (!res.ok) {
    throw await errorFromResponse(res, fallbackError, new URL(url).pathname);
  }
  return (await res.json().catch(() => ({}))) as Record<string, unknown>;
}

/**
 * The `/oauth/device_authorization` form for `clientId`, with the device's name, keys and proof
 * when it asks for a certificate. Returns the fingerprint Bouncer must echo.
 */
export async function deviceAuthorizationForm(params: {
  issuer: string;
  clientId: string;
  options: StartDeviceLoginOptions;
}): Promise<{ body: URLSearchParams; expectedFingerprint: string | null }> {
  const { options } = params;
  const offline = options.offlineAccess ?? true;
  const body = new URLSearchParams({
    client_id: params.clientId,
    scope: offline ? "openid offline_access" : "openid",
  });
  if (options.deviceName !== undefined) body.set("device_name", options.deviceName);
  if (options.organizationId) body.set("organization_id", options.organizationId);
  if (options.returnUri !== undefined) body.set("return_uri", options.returnUri);
  const additionalResources = (options.additionalResources ?? [])
    .map((r) => r.trim())
    .filter(Boolean);
  if (additionalResources.length > 0) {
    if (!offline) {
      throw new BouncerError(
        "invalid_request",
        "additionalResources requires offlineAccess (delegated token exchange uses the refresh token)",
      );
    }
    body.set("additional_resources", additionalResources.join(" "));
  }
  if (!options.deviceKeys) {
    if (options.signDeviceProof) {
      throw new BouncerError("invalid_request", "signDeviceProof is only used with deviceKeys");
    }
    return { body, expectedFingerprint: null };
  }
  if (!offline) {
    throw new BouncerError("invalid_request", "A keyed device login needs offlineAccess (certificates renew on refresh)");
  }
  if (!options.signDeviceProof) {
    throw new BouncerError("invalid_request", "deviceKeys needs signDeviceProof (the device proves it holds sig's key)");
  }
  const [proof, expectedFingerprint] = await Promise.all([
    signDeviceProof({
      issuer: params.issuer,
      clientId: params.clientId,
      deviceKeys: options.deviceKeys,
      sign: options.signDeviceProof,
    }),
    deviceKeysFingerprint(options.deviceKeys),
  ]);
  body.set("device_keys", JSON.stringify(options.deviceKeys));
  body.set("device_proof", proof);
  return { body, expectedFingerprint };
}

/**
 * Validates a device authorization response, filling the fields RFC 8628 makes optional, and
 * checks Bouncer echoed the fingerprint of the keys sent.
 */
export function parseDeviceAuthorizationResponse(
  data: Record<string, unknown>,
  expectedFingerprint: string | null = null,
): DeviceAuthorizationResponse {
  const { device_code, user_code, verification_uri, expires_in } = data;
  if (
    typeof device_code !== "string" ||
    !device_code ||
    typeof user_code !== "string" ||
    !user_code ||
    typeof verification_uri !== "string" ||
    !verification_uri ||
    typeof expires_in !== "number"
  ) {
    throw new BouncerError(
      "device_authorization_failed",
      "Device authorization response is missing device_code, user_code, verification_uri, or expires_in",
      undefined,
      data,
    );
  }
  if (expectedFingerprint !== null && data.device_fingerprint !== expectedFingerprint) {
    throw new BouncerError(
      "device_authorization_failed",
      "Bouncer's device_fingerprint does not match the keys sent",
      undefined,
      data,
    );
  }
  let verificationUriComplete = data.verification_uri_complete;
  if (typeof verificationUriComplete !== "string" || !verificationUriComplete) {
    const url = new URL(verification_uri);
    url.searchParams.set("user_code", user_code);
    verificationUriComplete = url.toString();
  }
  return {
    device_code,
    user_code,
    verification_uri,
    verification_uri_complete: verificationUriComplete as string,
    expires_in,
    interval:
      typeof data.interval === "number" && data.interval > 0
        ? data.interval
        : DEFAULT_DEVICE_POLL_INTERVAL_SEC,
    ...(expectedFingerprint !== null ? { device_fingerprint: expectedFingerprint } : {}),
  };
}

/**
 * One device-code poll: `pending` (with the interval to wait, raised by 5 on `slow_down`, RFC 8628
 * §3.5) or the token response.
 */
export async function pollDeviceCodeOnce(
  postToken: () => Promise<TokenResponse>,
  intervalSec: number,
): Promise<{ status: "pending"; intervalSec: number; slowDown: boolean } | { status: "approved"; tokenRes: TokenResponse }> {
  try {
    return { status: "approved", tokenRes: await postToken() };
  } catch (err) {
    if (err instanceof BouncerError && err.code === "authorization_pending") {
      return { status: "pending", intervalSec, slowDown: false };
    }
    if (err instanceof BouncerError && err.code === "slow_down") {
      return { status: "pending", intervalSec: intervalSec + 5, slowDown: true };
    }
    throw err;
  }
}

/** A poll result whose approval is turned into a verified auth result. */
export async function toDeviceLoginPollResult(
  poll: Awaited<ReturnType<typeof pollDeviceCodeOnce>>,
  build: (tokenRes: TokenResponse) => Promise<BouncerAuthResult>,
): Promise<DeviceLoginPollResult> {
  if (poll.status === "pending") return poll;
  return { status: "approved", result: await build(poll.tokenRes) };
}

/**
 * Verifies a token response and builds the auth result: the ID token (by `verifyIdToken`) and,
 * when there is one, the device certificate — for the ID token's user and `device_id`, and for
 * exactly the caller's `deviceKeys`. A certificate the caller cannot check (no `deviceKeys`), or a
 * keyed caller without a certificate, is an error: a restarted device never skips the check.
 */
export async function buildAuthResult(params: {
  tokenRes: TokenResponse;
  verifyIdToken: (idToken: string) => Promise<BouncerIdTokenClaims>;
  verifyDeviceCert: (cert: string, expectedSub: string) => Promise<VerifiedDeviceCert>;
  deviceKeys?: DeviceKeys;
}): Promise<BouncerAuthResult> {
  const { tokenRes } = params;
  if (typeof tokenRes.id_token !== "string" || !tokenRes.id_token) {
    throw new BouncerError("invalid_token_response", "Token response has no id_token", undefined, tokenRes);
  }
  if (typeof tokenRes.access_token !== "string" || !tokenRes.access_token) {
    throw new BouncerError("invalid_token_response", "Token response has no access_token", undefined, tokenRes);
  }
  const claims = await params.verifyIdToken(tokenRes.id_token);
  const device = await verifyIssuedDeviceCert({
    cert: tokenRes.device_cert,
    claims,
    deviceKeys: params.deviceKeys,
    verify: params.verifyDeviceCert,
  });
  return {
    user: claimsToUser(claims),
    claims,
    idToken: tokenRes.id_token,
    accessToken: tokenRes.access_token,
    ...(tokenRes.refresh_token ? { refreshToken: tokenRes.refresh_token } : {}),
    expiresIn: tokenRes.expires_in,
    scope: tokenRes.scope,
    ...(device ? { deviceCert: tokenRes.device_cert, device } : {}),
  };
}

async function verifyIssuedDeviceCert(params: {
  cert: string | undefined;
  claims: BouncerIdTokenClaims;
  deviceKeys: DeviceKeys | undefined;
  verify: (cert: string, expectedSub: string) => Promise<VerifiedDeviceCert>;
}): Promise<VerifiedDeviceCert | null> {
  const { cert, claims, deviceKeys } = params;
  if (cert === undefined) {
    if (deviceKeys) {
      throw new BouncerError("invalid_token_response", "A keyed device login got no device_cert");
    }
    return null;
  }
  if (typeof cert !== "string" || !cert) {
    throw new BouncerError("invalid_token_response", "device_cert is not a JWS");
  }
  if (!deviceKeys) {
    throw new BouncerError(
      "missing_device_keys",
      "This grant certifies device keys: pass deviceKeys to poll or refresh it, so the certificate is checked against them",
    );
  }
  const device = await params.verify(cert, claims.sub);
  if (device.deviceId !== claims.device_id) {
    throw new BouncerError("invalid_token_response", "device_cert is for another device than the ID token");
  }
  if (!sameDeviceKeys(device.deviceKeys, deviceKeys)) {
    throw new BouncerError("invalid_token_response", "device_cert certifies other keys than this device's");
  }
  return device;
}

/** Builds the RFC 8693 token exchange form body for `exchangeForApp`. */
export function tokenExchangeForm(params: ExchangeForAppParams): URLSearchParams {
  const refreshToken = params.refreshToken?.trim();
  const resource = params.resource?.trim();
  if (!refreshToken) {
    throw new BouncerError("invalid_request", "exchangeForApp requires a refreshToken");
  }
  if (!resource) {
    throw new BouncerError("invalid_request", "exchangeForApp requires a target resource");
  }
  const body = new URLSearchParams({
    grant_type: TOKEN_EXCHANGE_GRANT,
    subject_token: refreshToken,
    subject_token_type: REFRESH_TOKEN_TYPE,
    resource,
  });
  if (params.organizationId) body.set("organization_id", params.organizationId);
  if (params.scope !== undefined) {
    const scope = Array.isArray(params.scope) ? params.scope.join(" ") : params.scope;
    if (scope.trim()) body.set("scope", scope.trim());
  }
  return body;
}

/** Parses an RFC 8693 token exchange response from `/oauth/token`. */
export function parseTokenExchangeResponse(data: Record<string, unknown>): ExchangeForAppResult {
  if (typeof data.access_token !== "string" || !data.access_token) {
    throw new BouncerError(
      "invalid_token_response",
      "Token exchange response has no access_token",
      undefined,
      data,
    );
  }
  return {
    accessToken: data.access_token,
    tokenType: "Bearer",
    issuedTokenType:
      typeof data.issued_token_type === "string" && data.issued_token_type
        ? data.issued_token_type
        : ACCESS_TOKEN_TYPE,
    expiresIn: typeof data.expires_in === "number" ? data.expires_in : 3600,
    scope: typeof data.scope === "string" ? data.scope : "",
  };
}

/** Builds the RFC 8693 token exchange form body requesting a single-use web session handoff code. */
export function handoffCodeExchangeForm(params: CreateHandoffCodeParams): URLSearchParams {
  const body = tokenExchangeForm(params);
  body.set("requested_token_type", HANDOFF_CODE_TOKEN_TYPE);
  return body;
}

/** Parses an RFC 8693 handoff code exchange response from `/oauth/token`. */
export function parseHandoffCodeResponse(data: Record<string, unknown>): CreateHandoffCodeResult {
  if (typeof data.access_token !== "string" || !data.access_token) {
    throw new BouncerError(
      "invalid_token_response",
      "Handoff code exchange response has no access_token",
      undefined,
      data,
    );
  }
  if (data.issued_token_type !== HANDOFF_CODE_TOKEN_TYPE) {
    throw new BouncerError(
      "invalid_token_response",
      "Handoff code exchange response had unexpected issued_token_type",
      undefined,
      data,
    );
  }
  return {
    code: data.access_token,
    expiresIn: typeof data.expires_in === "number" ? data.expires_in : 60,
    scope: typeof data.scope === "string" ? data.scope : "",
  };
}
