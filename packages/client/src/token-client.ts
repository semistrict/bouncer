import { sleep } from "./sleep.js";
import {
  BouncerError,
  type BouncerUser,
  type DevicePollResponse,
  type DeviceStartResponse,
  type TokenLogoutResponse,
  type TokenSessionResponse,
} from "./types.js";

export interface BouncerTokenClientOptions {
  /** The web app's origin, whose `handleRequest` serves the routes (e.g. `"https://myapp.com"`). */
  appOrigin: string;
  /** The web app's `web.basePath` (default `"/auth"`). */
  basePath?: string;
  /** Custom `fetch` (default: the global `fetch`, looked up on every call). */
  fetch?: typeof fetch;
}

/** A signed-in token-mode session. */
export interface TokenSession {
  user: BouncerUser;
  /** The sealed session: send it as `Authorization: Bearer <token>` to the app. */
  token: string;
  /** Unix seconds after which the app stops accepting `token`: call `refresh` before then. */
  refreshAt: number;
}

/** A device login started through the app: show `userCode`, open `verificationUriComplete`. */
export interface TokenDeviceLogin {
  userCode: string;
  verificationUri: string;
  verificationUriComplete: string;
  expiresIn: number;
  /** Seconds to wait between polls. */
  interval: number;
  /** The sealed device code, only the app can use. */
  deviceToken: string;
}

export type TokenDevicePoll =
  | { status: "pending"; interval: number; slowDown: boolean }
  | { status: "approved"; session: TokenSession };

// What a token-mode client needs from the package, so it can import `@bouncer/client/token` alone.
export {
  BouncerError,
  type BouncerUser,
  type DevicePollResponse,
  type DeviceStartResponse,
  type TokenLogoutResponse,
  type TokenSessionResponse,
} from "./types.js";

function toSession(body: TokenSessionResponse): TokenSession {
  return { user: body.user, token: body.session, refreshAt: body.refresh_at };
}

/**
 * The client side of the web layer's token mode, for clients without cookies (browser
 * extensions, native apps): device login, refresh, org switching, and sign-out through the
 * app's `handleRequest` routes. Fetch only, no crypto and no secrets: it runs in a browser.
 * Import it alone from `@bouncer/client/token`.
 */
export class BouncerTokenClient {
  private readonly base: string;
  private readonly customFetch?: typeof fetch;

  constructor(options: BouncerTokenClientOptions) {
    const origin = new URL(options.appOrigin).origin;
    const basePath = (options.basePath ?? "/auth").replace(/\/+$/, "");
    if (!basePath.startsWith("/")) {
      throw new BouncerError("invalid_config", `basePath must start with "/", got "${options.basePath}"`);
    }
    this.base = `${origin}${basePath}`;
    this.customFetch = options.fetch;
  }

  private async call<T>(path: string, init: { token?: string; body?: Record<string, string | number> }): Promise<{ status: number; body: T }> {
    const headers: Record<string, string> = { Accept: "application/json" };
    if (init.token !== undefined) {
      // Without a token the app would fall back to a cookie session the browser holds.
      if (!init.token) throw new BouncerError("invalid_request", "A session token is required");
      headers.Authorization = `Bearer ${init.token}`;
    }
    if (init.body) headers["Content-Type"] = "application/json";
    const res = await (this.customFetch ?? globalThis.fetch)(`${this.base}${path}`, {
      method: path === "/session" ? "GET" : "POST",
      headers,
      // Token mode only: never send (or accept) the browser's cookies, even on the app's origin.
      credentials: "omit",
      ...(init.body ? { body: JSON.stringify(init.body) } : {}),
    });
    const body = (await res.json().catch(() => ({}))) as T;
    return { status: res.status, body };
  }

  /** Throws the route's `{ error, error_description }` as a `BouncerError`. */
  private fail(status: number, body: unknown, what: string): never {
    const data = (body ?? {}) as { error?: unknown; error_description?: unknown };
    throw new BouncerError(
      typeof data.error === "string" ? data.error : "request_failed",
      typeof data.error_description === "string" ? data.error_description : `${what} failed (${status})`,
      status,
      body,
    );
  }

  /**
   * Starts a device login; the app keeps the device code sealed. `returnUri` (one of the app's
   * `deviceReturnUris`) makes Bouncer's approved card link back to the app; `deviceName` is shown
   * on its approval page.
   */
  async startDeviceLogin(options: { returnUri?: string; deviceName?: string } = {}): Promise<TokenDeviceLogin> {
    const { status, body } = await this.call<DeviceStartResponse>("/device/start", {
      body: {
        ...(options.returnUri !== undefined ? { return_uri: options.returnUri } : {}),
        ...(options.deviceName !== undefined ? { device_name: options.deviceName } : {}),
      },
    });
    if (status !== 200) this.fail(status, body, "Device login start");
    return {
      userCode: body.user_code,
      verificationUri: body.verification_uri,
      verificationUriComplete: body.verification_uri_complete,
      expiresIn: body.expires_in,
      interval: body.interval,
      deviceToken: body.device_token,
    };
  }

  /**
   * Polls once. Wait `interval` seconds before the next poll (raised after `slowDown`).
   * Throws a `BouncerError` when the login was denied or expired (`access_denied`, `expired_token`).
   */
  async pollDeviceLoginOnce(params: { deviceToken: string; interval?: number }): Promise<TokenDevicePoll> {
    const { status, body } = await this.call<DevicePollResponse>("/device/poll", {
      body: {
        device_token: params.deviceToken,
        mode: "token",
        ...(params.interval !== undefined ? { interval: params.interval } : {}),
      },
    });
    if (status === 200 && body.status === "pending") {
      return { status: "pending", interval: body.interval, slowDown: body.slow_down };
    }
    if (status === 200 && body.status === "approved" && "session" in body) {
      return { status: "approved", session: toSession(body) };
    }
    this.fail(status, body, "Device login poll");
  }

  /** Polls until the user approves (or `signal` aborts), honoring the interval and `slowDown`. */
  async pollDeviceLogin(params: { deviceToken: string; interval: number; signal?: AbortSignal }): Promise<TokenSession> {
    let interval = Math.max(1, params.interval);
    while (true) {
      await sleep(interval * 1000, params.signal);
      const poll = await this.pollDeviceLoginOnce({ deviceToken: params.deviceToken, interval });
      if (poll.status === "approved") return poll.session;
      interval = poll.interval;
    }
  }

  /**
   * Rotates the session (call before `refreshAt`). Throws `BouncerError("session_ended")` (401)
   * once Bouncer refuses it: sign in again. `temporarily_unavailable` (503) is worth a retry.
   */
  async refresh(token: string): Promise<TokenSession> {
    const { status, body } = await this.call<TokenSessionResponse>("/refresh", { token });
    if (status !== 200) this.fail(status, body, "Session refresh");
    return toSession(body);
  }

  /** Re-scopes the session to an organization the user belongs to. */
  async switchOrganization(token: string, organizationId: string): Promise<TokenSession> {
    const { status, body } = await this.call<TokenSessionResponse>("/switch-org", {
      token,
      body: { organization_id: organizationId },
    });
    if (status !== 200) this.fail(status, body, "Organization switch");
    return toSession(body);
  }

  /** The session's user, or `null` once it needs a refresh or has ended. */
  async getUser(token: string): Promise<BouncerUser | null> {
    const { status, body } = await this.call<{ user: BouncerUser | null }>("/session", { token });
    if (status === 200 || status === 401) return body.user ?? null;
    this.fail(status, body, "Session lookup");
  }

  /** Revokes the session. `logoutUrl` also ends a Bouncer browser session, if the client has one. */
  async logout(token: string): Promise<{ logoutUrl: string }> {
    const { status, body } = await this.call<TokenLogoutResponse>("/logout", { token });
    if (status !== 200) this.fail(status, body, "Sign-out");
    return { logoutUrl: body.logout_url };
  }
}
