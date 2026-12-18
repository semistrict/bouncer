import { normalizeShortAccessToken } from "./access-token.js";
import { verifyDeviceCertWithJwks } from "./device.js";
import {
  bouncerJwksUri,
  fetchJwks,
  normalizeIssuer,
  verifyIdTokenWithJwks,
  verifyWithJwksRefresh,
} from "./jwt.js";
import {
  DEFAULT_DEVICE_POLL_INTERVAL_SEC,
  DEVICE_CODE_GRANT,
  buildAuthResult,
  deviceAuthorizationForm,
  handoffCodeExchangeForm,
  parseDeviceAuthorizationResponse,
  parseHandoffCodeResponse,
  parseTokenExchangeResponse,
  pollDeviceCodeOnce,
  postBouncerForm,
  toDeviceLoginPollResult,
  tokenExchangeForm,
} from "./native-flow.js";
import { sleep } from "./sleep.js";
import { runCreateTemporaryAccount } from "./temporary.js";
import { claimsToUser } from "./user.js";
import {
  type BouncerAuthResult,
  BouncerError,
  type CreateHandoffCodeParams,
  type CreateHandoffCodeResult,
  type CreateTemporaryAccountOptions,
  DEFAULT_BOUNCER_ISSUER,
  type DeviceAuthorizationResponse,
  type DeviceKeys,
  type DeviceLoginPollResult,
  type ExchangeForAppParams,
  type ExchangeForAppResult,
  type JwksCacheEntry,
  type JwksDocument,
  type PollDeviceLoginParams,
  type RefreshAccessTokenResult,
  type RefreshTokenParams,
  type StartDeviceLoginOptions,
  type TemporaryAccountResult,
  type TokenResponse,
  type VerifiedDeviceCert,
} from "./types.js";

export interface BouncerDeviceClientOptions {
  /** The app's `client_id`: its https origin, or a private app's `urn:bouncer:private:…`. */
  clientId: string;
  /** Bouncer's issuer (default `https://bouncer.semistrict.com`). */
  issuer?: string;
  /** Custom `fetch` (default: the global `fetch`, looked up on every call). */
  fetch?: typeof fetch;
}

/**
 * A native client (CLI, desktop app, browser extension) that talks to Bouncer itself: device login
 * with certified keys, polling, refresh, revocation, and checking other devices' certificates.
 * It holds no state between calls (the device keeps its device code, tokens and keys), so an MV3
 * service worker suspended mid-login resumes by polling again.
 *
 * `BouncerClient` does the same for an app's native clients; this one carries none of the web
 * app, server or policy code (`@bouncer/client/device`).
 */
export class BouncerDeviceClient {
  readonly clientId: string;
  readonly issuer: string;
  private readonly customFetch?: typeof fetch;
  private readonly jwksCache = new Map<string, JwksCacheEntry>();

  constructor(options: BouncerDeviceClientOptions) {
    if (!options.clientId) {
      throw new BouncerError("invalid_config", "BouncerDeviceClient requires the app's clientId");
    }
    this.clientId = options.clientId;
    this.issuer = normalizeIssuer(options.issuer ?? DEFAULT_BOUNCER_ISSUER);
    this.customFetch = options.fetch;
  }

  private fetchImpl = (input: string | URL | Request, init?: RequestInit): Promise<Response> =>
    (this.customFetch ?? globalThis.fetch)(input, init);

  private loadJwks = (forceRefresh: boolean): Promise<JwksDocument> =>
    fetchJwks(bouncerJwksUri(this.issuer), { fetch: this.fetchImpl, cache: this.jwksCache, forceRefresh });

  private post(path: string, body: URLSearchParams, fallbackError: string, signal?: AbortSignal) {
    return postBouncerForm(this.fetchImpl, `${this.issuer}${path}`, body, fallbackError, { signal });
  }

  private postToken(body: URLSearchParams, signal?: AbortSignal): Promise<TokenResponse> {
    body.set("client_id", this.clientId);
    return this.post("/oauth/token", body, "token_exchange_failed", signal) as Promise<unknown> as Promise<TokenResponse>;
  }

  private build(tokenRes: TokenResponse, deviceKeys: DeviceKeys | undefined, clockSkewSec?: number) {
    return buildAuthResult({
      tokenRes,
      deviceKeys,
      verifyIdToken: (idToken) =>
        verifyWithJwksRefresh(this.loadJwks, (jwks) =>
          verifyIdTokenWithJwks(idToken, jwks, { issuer: this.issuer, audience: this.clientId, clockSkewSec }),
        ),
      verifyDeviceCert: (cert, expectedSub) => this.verifyDeviceCert(cert, { expectedSub, clockSkewSec }),
    });
  }

  /**
   * Starts an RFC 8628 device login. With `deviceKeys` (and `signDeviceProof`), Bouncer certifies
   * the keys once the user approves: show `user_code` and `device_fingerprint` to the user.
   */
  async startDeviceLogin(options: StartDeviceLoginOptions = {}): Promise<DeviceAuthorizationResponse> {
    const { body, expectedFingerprint } = await deviceAuthorizationForm({
      issuer: this.issuer,
      clientId: this.clientId,
      options,
    });
    const data = await this.post("/oauth/device_authorization", body, "device_authorization_failed");
    return parseDeviceAuthorizationResponse(data, expectedFingerprint);
  }

  /** Polls once. A keyed login passes its `deviceKeys`, which the certificate must certify. */
  async pollDeviceLoginOnce(params: {
    deviceCode: string;
    intervalSec?: number;
    deviceKeys?: DeviceKeys;
    signal?: AbortSignal;
    clockSkewSec?: number;
  }): Promise<DeviceLoginPollResult> {
    const intervalSec = params.intervalSec ?? DEFAULT_DEVICE_POLL_INTERVAL_SEC;
    const poll = await pollDeviceCodeOnce(
      () => this.postToken(new URLSearchParams({ grant_type: DEVICE_CODE_GRANT, device_code: params.deviceCode }), params.signal),
      intervalSec,
    );
    return toDeviceLoginPollResult(poll, (tokenRes) => this.build(tokenRes, params.deviceKeys, params.clockSkewSec));
  }

  /** Polls until the user approves (or denies, or the code expires). */
  async pollDeviceLogin(params: PollDeviceLoginParams): Promise<BouncerAuthResult> {
    let intervalSec = Math.max(1, params.intervalSec ?? DEFAULT_DEVICE_POLL_INTERVAL_SEC);
    while (true) {
      if (params.signal?.aborted) throw new BouncerError("aborted", "Device login polling aborted");
      const poll = await this.pollDeviceLoginOnce({ ...params, intervalSec });
      if (poll.status === "approved") return poll.result;
      intervalSec = poll.intervalSec;
      await sleep(intervalSec * 1000, params.signal);
    }
  }

  /** Rotates the refresh token; a keyed grant gets a fresh certificate for its `deviceKeys`. */
  async refresh(params: RefreshTokenParams): Promise<BouncerAuthResult> {
    const body = new URLSearchParams({ grant_type: "refresh_token", refresh_token: params.refreshToken });
    if (params.organizationId) body.set("organization_id", params.organizationId);
    if (params.resource) body.set("resource", params.resource);
    return this.build(await this.postToken(body), params.deviceKeys, params.clockSkewSec);
  }

  /**
   * Rotates a refresh token when `id_token` may be absent (for example, an unclaimed personal-mode
   * temporary account). Verifies `id_token` and populates `claims` + `user` whenever present.
   */
  async refreshAccessToken(params: RefreshTokenParams): Promise<RefreshAccessTokenResult> {
    const body = new URLSearchParams({ grant_type: "refresh_token", refresh_token: params.refreshToken });
    if (params.organizationId) body.set("organization_id", params.organizationId);
    if (params.resource) body.set("resource", params.resource);
    const tokenRes = await this.postToken(body);
    if (typeof tokenRes.access_token !== "string" || !tokenRes.access_token) {
      throw new BouncerError("invalid_token_response", "Token response has no access_token", undefined, tokenRes);
    }
    const idToken =
      typeof tokenRes.id_token === "string" && tokenRes.id_token ? tokenRes.id_token : undefined;
    const claims = idToken
      ? await verifyWithJwksRefresh(this.loadJwks, (jwks) =>
          verifyIdTokenWithJwks(idToken, jwks, {
            issuer: this.issuer,
            audience: this.clientId,
            clockSkewSec: params.clockSkewSec,
          }),
        )
      : undefined;
    return {
      accessToken: tokenRes.access_token,
      tokenType: "Bearer",
      expiresIn: tokenRes.expires_in,
      scope: tokenRes.scope,
      ...(typeof tokenRes.refresh_token === "string" && tokenRes.refresh_token
        ? { refreshToken: tokenRes.refresh_token }
        : {}),
      ...(idToken ? { idToken } : {}),
      ...(claims ? { claims, user: claimsToUser(claims) } : {}),
    };
  }

  /**
   * Exchanges this app's live refresh token (from a login that requested `additionalResources`)
   * for an access token for an allowlisted target app (whose policy lists this app in
   * `trusted_clients`). Does not rotate `refreshToken`.
   */
  async exchangeForApp(params: ExchangeForAppParams): Promise<ExchangeForAppResult> {
    const body = tokenExchangeForm(params);
    body.set("client_id", this.clientId);
    const data = await this.post("/oauth/token", body, "token_exchange_failed", params.signal);
    return parseTokenExchangeResponse(data);
  }

  /**
   * Exchanges this app's live refresh token (from a login that requested `additionalResources`)
   * for a short-lived, single-use web session handoff code (`bhc_...`) redeemable only by the
   * target app's backend (at `<basePath>/handoff?code=...`). Does not rotate `refreshToken`.
   */
  async createHandoffCode(params: CreateHandoffCodeParams): Promise<CreateHandoffCodeResult> {
    const body = handoffCodeExchangeForm(params);
    body.set("client_id", this.clientId);
    const data = await this.post("/oauth/token", body, "token_exchange_failed", params.signal);
    return parseHandoffCodeResponse(data);
  }

  /**
   * Requests a PoW challenge, solves it locally, and provisions a temporary ("burner") account
   * for this app. Returns OAuth 2.1 tokens and a single-use `claimUrl` for a human to claim later.
   */
  async createTemporaryAccount(
    options: Omit<CreateTemporaryAccountOptions, "issuer" | "clientId" | "fetch"> = {},
  ): Promise<TemporaryAccountResult> {
    return runCreateTemporaryAccount({
      issuer: this.issuer,
      clientId: this.clientId,
      options,
      fetchImpl: this.fetchImpl,
      loadJwks: this.loadJwks,
    });
  }

  /** Revokes an access token, or a refresh token with its whole family (signing the device out). */
  async revoke(token: string): Promise<void> {
    const normalizedToken = normalizeShortAccessToken(token) ?? token.trim();
    await this.post("/oauth/revoke", new URLSearchParams({ token: normalizedToken }), "revoke_failed");
  }

  /**
   * Checks another device's certificate: issued by Bouncer for this app, to `expectedSub` (your own
   * `sub`, from your own verified sign-in), unexpired.
   */
  verifyDeviceCert(
    cert: string,
    options: { expectedSub: string; maxAgeSec?: number; clockSkewSec?: number; nowSec?: number },
  ): Promise<VerifiedDeviceCert> {
    return verifyWithJwksRefresh(this.loadJwks, (jwks) =>
      verifyDeviceCertWithJwks(cert, jwks, { ...options, issuer: this.issuer, clientId: this.clientId }),
    );
  }
}
