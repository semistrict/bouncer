import type { BouncerClient } from "./server.js";
import { claimsToUser } from "./user.js";
import { WebSealer } from "./web-seal.js";
import {
  type BearerRequestResult,
  type BouncerAuthResult,
  BouncerError,
  type BouncerSessionResult,
  type BouncerUser,
  type BouncerWebOptions,
  type GetSessionOptions,
  type VerifyBearerRequestOptions,
} from "./types.js";

const DEFAULT_BASE_PATH = "/auth";
const DEFAULT_SESSION_MAX_AGE_SEC = 30 * 24 * 60 * 60;
const DEFAULT_REFRESH_AFTER_SEC = 300;
/** A sign-in started with `<basePath>/login` must finish within this many seconds. */
const STATE_TTL_SEC = 600;
/** Browsers drop cookies over 4096 bytes (name, value, and attributes together). */
const MAX_COOKIE_BYTES = 4096;
const PROTECTED_RESOURCE_PATH = "/.well-known/oauth-protected-resource";
/** Query parameter a token-mode session may come in when `allowQueryToken` is set. */
const SESSION_QUERY_PARAM = "session_token";
/** Query parameter `return_to` gets when sign-in fails, naming Bouncer's error code. */
const ERROR_QUERY_PARAM = "bouncer_error";
const SEALED_PREFIX = "bws1.";

/** What a sign-in state cookie holds while the browser is at Bouncer. */
interface StatePayload {
  state: string;
  codeVerifier: string;
  returnTo: string;
  exp: number;
}

/** What a session holds: never raw JWTs (an ML-DSA-65 JWT alone is ~4.5 KB, over a cookie's limit). */
interface SessionPayload {
  /** The rotating refresh token (absent when Bouncer issued none). */
  refreshToken?: string;
  user: BouncerUser;
  /** When the claims in `user` were verified (Unix seconds). */
  verifiedAt: number;
  /** When the ID token they came from expires (Unix seconds). */
  claimsExp: number;
  exp: number;
}

interface DevicePayload {
  deviceCode: string;
  exp: number;
}

/** Where a request's session came from: the cookie (refreshed in place) or a bearer token. */
type SessionSource = { mode: "cookie" | "token"; session: SessionPayload };

type RefreshOutcome =
  | { status: "ok"; session: SessionPayload }
  | { status: "ended" }
  | { status: "unavailable"; error: unknown };

function nowSec(): number {
  return Math.floor(Date.now() / 1000);
}

function json(body: unknown, status = 200, headers: HeadersInit = {}): Response {
  const res = new Response(JSON.stringify(body), { status, headers });
  res.headers.set("Content-Type", "application/json");
  res.headers.set("Cache-Control", "no-store");
  return res;
}

function redirect(location: string, status: 302 | 303, setCookie: string[] = []): Response {
  const headers = new Headers({ Location: location, "Cache-Control": "no-store" });
  for (const cookie of setCookie) headers.append("Set-Cookie", cookie);
  return new Response(null, { status, headers });
}

function withCookies(res: Response, setCookie: string[]): Response {
  for (const cookie of setCookie) res.headers.append("Set-Cookie", cookie);
  return res;
}

function readCookie(request: Request, name: string): string | null {
  const header = request.headers.get("Cookie");
  if (!header) return null;
  for (const part of header.split(";")) {
    const eq = part.indexOf("=");
    if (eq !== -1 && part.slice(0, eq).trim() === name) return part.slice(eq + 1).trim();
  }
  return null;
}

/** The token of `Authorization: Bearer <token>`, if any. */
function bearerToken(request: Request): string | null {
  const match = /^Bearer\s+(\S+)\s*$/i.exec(request.headers.get("Authorization") ?? "");
  return match ? match[1] : null;
}

/** Reads a POST body's fields, JSON or form-encoded. */
async function readFields(request: Request): Promise<Record<string, string>> {
  const type = request.headers.get("Content-Type") ?? "";
  if (type.includes("application/json")) {
    const body = (await request.json().catch(() => null)) as unknown;
    if (!body || typeof body !== "object" || Array.isArray(body)) return {};
    return Object.fromEntries(
      Object.entries(body).flatMap(([k, v]) =>
        typeof v === "string" ? [[k, v]] : typeof v === "number" ? [[k, String(v)]] : [],
      ),
    );
  }
  return Object.fromEntries(new URLSearchParams(await request.text()));
}

function quote(value: string): string {
  return `"${value.replace(/["\\]/g, "\\$&")}"`;
}

/**
 * The web layer behind `BouncerClient.handleRequest` / `getSession` / `verifyBearerRequest`:
 * sign-in routes, sealed sessions (cookie or bearer), device-login proxy, and resource-server
 * helpers, built only from the client's public API plus its origin seed.
 */
export class BouncerWeb {
  private readonly sealer: WebSealer;
  private readonly basePath: string;
  private readonly callbackPath: string;
  private readonly redirectUri: string;
  private readonly secure: boolean;
  private readonly cookieDomain?: string;
  private readonly sessionCookieName: string;
  private readonly sessionMaxAgeSec: number;
  private readonly refreshAfterSec: number;
  private readonly afterLoginPath: string;
  private readonly afterLogoutPath: string;

  constructor(
    private readonly client: BouncerClient,
    seed: Uint8Array,
    private readonly options: BouncerWebOptions,
  ) {
    const origin = new URL(client.origin);
    this.sealer = new WebSealer(seed, client.origin);
    this.secure = origin.protocol === "https:";
    this.basePath = (options.basePath ?? DEFAULT_BASE_PATH).replace(/\/+$/, "");
    if (!this.basePath.startsWith("/")) {
      throw new BouncerError("invalid_config", `web.basePath must start with "/", got "${options.basePath}"`);
    }
    if (client.redirectUri) {
      const redirect = new URL(client.redirectUri);
      if (redirect.origin !== client.origin) {
        throw new BouncerError("invalid_config", "redirectUri must be on the app's origin for the web layer");
      }
      this.callbackPath = redirect.pathname;
      this.redirectUri = client.redirectUri;
    } else {
      this.callbackPath = `${this.basePath}/callback`;
      this.redirectUri = `${client.origin}${this.callbackPath}`;
    }
    if (options.cookieDomain !== undefined) {
      const domain = options.cookieDomain.trim().toLowerCase().replace(/^\./, "");
      if (!this.secure || (origin.hostname !== domain && !origin.hostname.endsWith(`.${domain}`))) {
        throw new BouncerError(
          "invalid_config",
          `web.cookieDomain must be the https origin's host or a parent of it, got "${options.cookieDomain}"`,
        );
      }
      this.cookieDomain = domain;
    }
    this.sessionCookieName = !this.secure
      ? "bouncer_session"
      : this.cookieDomain
        ? "__Secure-bouncer_session"
        : "__Host-bouncer_session";
    this.sessionMaxAgeSec = options.sessionMaxAgeSec ?? DEFAULT_SESSION_MAX_AGE_SEC;
    this.refreshAfterSec = options.refreshAfterSec ?? DEFAULT_REFRESH_AFTER_SEC;
    this.afterLoginPath = options.afterLoginPath ?? "/";
    this.afterLogoutPath = options.afterLogoutPath ?? "/";
  }

  // -------------------------------------------------------------------------
  // Routing
  // -------------------------------------------------------------------------

  async handle(request: Request): Promise<Response | null> {
    const wellKnown = await this.client.handleWellKnownRequest(request);
    if (wellKnown) return wellKnown;

    const { pathname } = new URL(request.url);
    const metadata = this.protectedResourceResponse(request, pathname);
    if (metadata) return metadata;

    if (pathname === this.callbackPath) return this.only(request, ["GET"], () => this.callback(request));
    if (!pathname.startsWith(`${this.basePath}/`)) return null;
    switch (pathname.slice(this.basePath.length)) {
      case "/login":
        return this.only(request, ["GET"], () => this.login(request));
      case "/logout":
        return this.only(request, ["GET", "POST"], () => this.logout(request));
      case "/session":
        return this.only(request, ["GET"], () => this.sessionRoute(request));
      case "/refresh":
        return this.only(request, ["POST"], () => this.refreshRoute(request));
      case "/switch-org":
        return this.only(request, ["POST"], () => this.switchOrg(request));
      case "/device/start":
        return this.options.deviceLogin ? this.only(request, ["POST"], () => this.deviceStart()) : null;
      case "/device/poll":
        return this.options.deviceLogin ? this.only(request, ["POST"], () => this.devicePoll(request)) : null;
      default:
        return null;
    }
  }

  private only(request: Request, methods: string[], handler: () => Promise<Response>): Promise<Response> {
    if (methods.includes(request.method)) return handler();
    return Promise.resolve(new Response(null, { status: 405, headers: { Allow: methods.join(", ") } }));
  }

  /**
   * Whether a cookie-authenticated request may change state. `SameSite=Lax` keeps cross-site
   * requests from carrying the cookie, but sibling subdomains are the same site, so the request
   * must also come from this origin (or a `cookieDomain` host): by `Origin`, else by
   * `Sec-Fetch-Site`. A request with neither header is not from a browser page.
   */
  private fromOwnPage(request: Request, allowNavigation: boolean): boolean {
    const origin = request.headers.get("Origin");
    if (origin !== null) return origin === this.client.origin || this.isCookieDomainOrigin(origin);
    const site = request.headers.get("Sec-Fetch-Site");
    if (site === null) return true;
    return site === "same-origin" || (allowNavigation && site === "none");
  }

  private isCookieDomainOrigin(value: string): boolean {
    if (!this.cookieDomain) return false;
    try {
      const url = new URL(value);
      return (
        url.protocol === "https:" &&
        url.origin === value &&
        (url.hostname === this.cookieDomain || url.hostname.endsWith(`.${this.cookieDomain}`))
      );
    } catch {
      return false;
    }
  }

  // -------------------------------------------------------------------------
  // Sign-in
  // -------------------------------------------------------------------------

  private async login(request: Request): Promise<Response> {
    const params = new URL(request.url).searchParams;
    const prompt = params.get("prompt");
    const auth = await this.client.createAuthorizationUrl({
      redirectUri: this.redirectUri,
      offlineAccess: true,
      ...(prompt === "login" ? { prompt } : {}),
      ...(params.get("login_hint") ? { loginHint: params.get("login_hint")! } : {}),
      ...(params.get("organization_id") ? { organizationId: params.get("organization_id")! } : {}),
    });
    const stateCookie = async (returnTo: string) => {
      const payload = { state: auth.state, codeVerifier: auth.codeVerifier, returnTo };
      const sealed = await this.sealer.seal("state", payload, nowSec() + STATE_TTL_SEC);
      return this.cookie(this.stateCookieName(auth.state), sealed, STATE_TTL_SEC, false);
    };
    let cookie = await stateCookie(this.returnTo(params.get("return_to")));
    // A browser drops a cookie over the limit, which would fail the sign-in at the callback:
    // a return_to too long to carry lands on the default instead.
    if (cookie.length > MAX_COOKIE_BYTES) cookie = await stateCookie(this.returnTo(null));
    return redirect(auth.url, 302, [cookie]);
  }

  private async callback(request: Request): Promise<Response> {
    const params = new URL(request.url).searchParams;
    const state = params.get("state");
    const cookieName = state ? this.stateCookieName(state) : null;
    const sealed = cookieName ? readCookie(request, cookieName) : null;
    const signIn = sealed ? await this.sealer.open<StatePayload>("state", sealed, nowSec()) : null;
    if (!cookieName || !signIn || signIn.state !== state) {
      return new Response("This sign-in expired or was started in another browser. Please sign in again.", {
        status: 400,
        headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" },
      });
    }
    const clearState = this.clearCookie(cookieName, false);

    const error = params.get("error");
    const code = params.get("code");
    if (error || !code) {
      return redirect(this.withError(signIn.returnTo, error ?? "invalid_request"), 302, [clearState]);
    }
    let auth: BouncerAuthResult;
    try {
      auth = await this.client.exchangeCode({
        code,
        codeVerifier: signIn.codeVerifier,
        redirectUri: this.redirectUri,
      });
    } catch (err) {
      if (!(err instanceof BouncerError)) throw err;
      return redirect(this.withError(signIn.returnTo, err.code), 302, [clearState]);
    }
    const session = this.sessionFromAuth(auth);
    return redirect(signIn.returnTo, 302, [clearState, await this.sessionCookie(session)]);
  }

  /** Sign-in state cookies are per sign-in, so two tabs signing in at once do not collide. */
  private stateCookieName(state: string): string {
    const id = state.replace(/[^A-Za-z0-9_-]/g, "").slice(0, 16);
    return `${this.secure ? "__Host-" : ""}bouncer_state_${id}`;
  }

  /**
   * A safe place to land, as an absolute URL: a path on the origin, or an https URL on
   * `cookieDomain`. Always absolute, because a normalized path alone can start with `//` (e.g.
   * `/a/..//evil.com`), which a browser follows to another host.
   */
  private returnTo(raw: string | null): string {
    const fallback = new URL(this.afterLoginPath, this.client.origin).toString();
    if (!raw) return fallback;
    let url: URL;
    try {
      url = raw.startsWith("/") && !raw.startsWith("//") && !raw.startsWith("/\\")
        ? new URL(raw, this.client.origin)
        : new URL(raw);
    } catch {
      return fallback;
    }
    return url.origin === this.client.origin || this.isCookieDomainOrigin(url.origin) ? url.toString() : fallback;
  }

  private withError(returnTo: string, code: string): string {
    const url = new URL(returnTo);
    url.searchParams.set(ERROR_QUERY_PARAM, code);
    return url.toString();
  }

  // -------------------------------------------------------------------------
  // Sessions
  // -------------------------------------------------------------------------

  private sessionFromAuth(auth: BouncerAuthResult): SessionPayload {
    const now = nowSec();
    return {
      ...(auth.refreshToken ? { refreshToken: auth.refreshToken } : {}),
      user: auth.user,
      verifiedAt: now,
      claimsExp: auth.claims.exp,
      exp: auth.refreshToken ? now + this.sessionMaxAgeSec : auth.claims.exp,
    };
  }

  private isFresh(session: SessionPayload, now: number): boolean {
    return now < session.verifiedAt + this.refreshAfterSec && now < session.claimsExp;
  }

  /**
   * The request's session: a token-mode session if it presents one (header, or query with
   * `allowQueryToken`), else the cookie. `badCookie` says the cookie itself was presented and
   * did not open, the only case in which clearing it is right: a bad token says nothing about it.
   */
  private async readSession(
    request: Request,
    options: GetSessionOptions,
  ): Promise<{ source: SessionSource | null; badCookie: boolean }> {
    const token =
      bearerToken(request) ??
      (options.allowQueryToken ? new URL(request.url).searchParams.get(SESSION_QUERY_PARAM) : null);
    if (token?.startsWith(SEALED_PREFIX)) {
      const session = await this.sealer.open<SessionPayload>("session", token, nowSec());
      return { source: session ? { mode: "token", session } : null, badCookie: false };
    }
    const cookie = readCookie(request, this.sessionCookieName);
    if (!cookie) return { source: null, badCookie: false };
    const session = await this.sealer.open<SessionPayload>("session", cookie, nowSec());
    return { source: session ? { mode: "cookie", session } : null, badCookie: !session };
  }

  /**
   * Rotates a session's refresh token. Bouncer refusing the grant (a 4xx: revoked, expired,
   * waitlisted, consent needed) ends the session; Bouncer being unreachable or failing (5xx)
   * does not, and is reported as `unavailable` with the error.
   */
  private async refreshSession(session: SessionPayload, organizationId?: string): Promise<RefreshOutcome> {
    if (!session.refreshToken) return { status: "ended" };
    try {
      const auth = await this.client.refresh({
        refreshToken: session.refreshToken,
        ...(organizationId ? { organizationId } : {}),
      });
      return { status: "ok", session: this.sessionFromAuth(auth) };
    } catch (err) {
      if (err instanceof BouncerError && err.status !== undefined && err.status < 500) return { status: "ended" };
      if (err instanceof BouncerError && err.status === undefined) throw err;
      return { status: "unavailable", error: err };
    }
  }

  async getSession(request: Request, options: GetSessionOptions & { refresh?: boolean } = {}): Promise<BouncerSessionResult> {
    const { source, badCookie } = await this.readSession(request, options);
    if (!source) return { user: null, setCookie: badCookie ? [this.clearSessionCookie()] : [] };
    const { mode, session } = source;
    const now = nowSec();
    if (this.isFresh(session, now)) return { user: session.user, setCookie: [] };
    if (options.refresh === false) {
      return { user: now < session.claimsExp ? session.user : null, setCookie: [] };
    }
    // A token-mode client refreshes its own session with `<basePath>/refresh`.
    if (mode === "token") return { user: null, setCookie: [] };

    const outcome = await this.refreshSession(session);
    if (outcome.status === "ok") return { user: outcome.session.user, setCookie: [await this.sessionCookie(outcome.session)] };
    if (outcome.status === "ended") return { user: null, setCookie: [this.clearSessionCookie()] };
    // The refresh may have taken long enough for the claims to expire meanwhile.
    if (nowSec() < session.claimsExp) return { user: session.user, setCookie: [] };
    throw outcome.error;
  }

  private async sessionRoute(request: Request): Promise<Response> {
    const { user, setCookie } = await this.getSession(request);
    return withCookies(json({ user }, user ? 200 : 401), setCookie);
  }

  /** `{ user, session, refresh_at }` for a token-mode client. */
  private async tokenSessionBody(session: SessionPayload): Promise<Record<string, unknown>> {
    return {
      user: session.user,
      session: await this.sealer.seal("session", session, session.exp),
      refresh_at: Math.min(session.verifiedAt + this.refreshAfterSec, session.claimsExp),
    };
  }

  private async refreshRoute(request: Request): Promise<Response> {
    const token = bearerToken(request);
    const session = token?.startsWith(SEALED_PREFIX)
      ? await this.sealer.open<SessionPayload>("session", token, nowSec())
      : null;
    if (!session) return json({ error: "session_ended" }, 401);
    const outcome = await this.refreshSession(session);
    if (outcome.status === "ok") return json(await this.tokenSessionBody(outcome.session));
    if (outcome.status === "ended") return json({ error: "session_ended" }, 401);
    return json({ error: "temporarily_unavailable" }, 503);
  }

  private async switchOrg(request: Request): Promise<Response> {
    const { source } = await this.readSession(request, {});
    if (source?.mode === "cookie" && !this.fromOwnPage(request, false)) return json({ error: "forbidden" }, 403);
    const fields = await readFields(request);
    const organizationId = fields.organization_id?.trim();
    if (!organizationId) return json({ error: "invalid_request", error_description: "organization_id is required" }, 400);
    if (!source) return json({ error: "session_ended" }, 401);

    const outcome = await this.refreshSession(source.session, organizationId);
    if (outcome.status === "unavailable") return json({ error: "temporarily_unavailable" }, 503);
    if (outcome.status === "ended") {
      return withCookies(
        json({ error: "session_ended" }, 401),
        source.mode === "cookie" ? [this.clearSessionCookie()] : [],
      );
    }
    if (source.mode === "token") return json(await this.tokenSessionBody(outcome.session));
    const setCookie = [await this.sessionCookie(outcome.session)];
    if (fields.return_to !== undefined) return redirect(this.returnTo(fields.return_to), 303, setCookie);
    return withCookies(json({ user: outcome.session.user }), setCookie);
  }

  private async logout(request: Request): Promise<Response> {
    const { source } = await this.readSession(request, {});
    // A browser sign-out clears the cookie and Bouncer's session, so it must come from the
    // origin's own pages even when no cookie came along (a cross-site POST leaves it out).
    if (source?.mode !== "token" && !this.fromOwnPage(request, request.method === "GET")) {
      return json({ error: "forbidden" }, 403);
    }
    if (source?.session.refreshToken) {
      // Sign-out completes locally even when the revocation call fails: the cookie is cleared
      // and Bouncer's /oauth/logout below ends the Bouncer session either way.
      await this.client.revokeToken(source.session.refreshToken).catch(() => undefined);
    }
    const logoutUrl = this.client.createLogoutUrl({
      postLogoutRedirectUri: new URL(this.afterLogoutPath, this.client.origin).toString(),
    });
    if (source?.mode === "token") return json({ logged_out: true, logout_url: logoutUrl });
    return redirect(logoutUrl, 303, [this.clearSessionCookie()]);
  }

  // -------------------------------------------------------------------------
  // Device login (proxied for a browser or extension)
  // -------------------------------------------------------------------------

  private async deviceStart(): Promise<Response> {
    const device = await this.client.startDeviceLogin({ offlineAccess: true });
    return json({
      user_code: device.user_code,
      verification_uri: device.verification_uri,
      verification_uri_complete: device.verification_uri_complete,
      expires_in: device.expires_in,
      interval: device.interval,
      device_token: await this.sealer.seal(
        "device",
        { deviceCode: device.device_code },
        nowSec() + device.expires_in,
      ),
    });
  }

  private async devicePoll(request: Request): Promise<Response> {
    const fields = await readFields(request);
    // Setting a session cookie from another site's form would sign this browser in as whoever
    // approved that device code; only token mode (no cookie) may be polled from elsewhere.
    if (fields.mode !== "token" && !this.fromOwnPage(request, false)) return json({ error: "forbidden" }, 403);
    const device = fields.device_token
      ? await this.sealer.open<DevicePayload>("device", fields.device_token, nowSec())
      : null;
    if (!device) return json({ status: "error", error: "expired_token" }, 400);
    const interval = Number(fields.interval);
    let poll;
    try {
      poll = await this.client.pollDeviceLoginOnce({
        deviceCode: device.deviceCode,
        ...(Number.isFinite(interval) && interval > 0 ? { intervalSec: interval } : {}),
      });
    } catch (err) {
      if (!(err instanceof BouncerError) || err.status === undefined || err.status >= 500) throw err;
      return json({ status: "error", error: err.code, error_description: err.message }, 400);
    }
    if (poll.status === "pending") {
      return json({ status: "pending", interval: poll.intervalSec, slow_down: poll.slowDown });
    }
    const session = this.sessionFromAuth(poll.result);
    if (fields.mode === "token") return json({ status: "approved", ...(await this.tokenSessionBody(session)) });
    return withCookies(json({ status: "approved", user: session.user }), [await this.sessionCookie(session)]);
  }

  // -------------------------------------------------------------------------
  // Resource servers (MCP)
  // -------------------------------------------------------------------------

  /** Where RFC 9728 metadata for `resource` lives: the well-known path plus the resource's path. */
  private metadataUrl(resource: string): string {
    const path = new URL(resource).pathname.replace(/\/+$/, "");
    return `${this.client.origin}${PROTECTED_RESOURCE_PATH}${path}`;
  }

  private protectedResourceResponse(request: Request, pathname: string): Response | null {
    const resource = this.options.protectedResource;
    if (!resource) return null;
    const own = new URL(this.metadataUrl(resource.resource)).pathname;
    if (pathname !== PROTECTED_RESOURCE_PATH && pathname !== own) return null;
    const cors = {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, OPTIONS",
      "Access-Control-Allow-Headers": "Authorization, Content-Type, MCP-Protocol-Version",
    };
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: cors });
    if (request.method !== "GET" && request.method !== "HEAD") {
      return new Response(null, { status: 405, headers: { ...cors, Allow: "GET, HEAD, OPTIONS" } });
    }
    const body = JSON.stringify(this.client.getProtectedResourceMetadata(resource));
    return new Response(request.method === "HEAD" ? null : body, {
      headers: { ...cors, "Content-Type": "application/json", "Cache-Control": "public, max-age=300" },
    });
  }

  async verifyBearerRequest(request: Request, options: VerifyBearerRequestOptions): Promise<BearerRequestResult> {
    const metadata = this.metadataUrl(options.resource);
    // The challenge carries only fixed text: a verification error can quote the token itself,
    // which may hold characters a header cannot (the JSON body gets the details instead).
    const deny = (
      status: 401 | 403,
      error: string | null,
      description: string | null,
      extra = "",
      detail?: string,
    ): BearerRequestResult => {
      const params = [
        ...(error ? [`error=${quote(error)}`] : []),
        ...(description ? [`error_description=${quote(description)}`] : []),
        ...(extra ? [extra] : []),
        `resource_metadata=${quote(metadata)}`,
      ];
      const body = error
        ? { error, ...(description ? { error_description: detail ?? description } : {}) }
        : { error: "unauthorized" };
      const res = json(body, status, {
        "WWW-Authenticate": `Bearer ${params.join(", ")}`,
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Expose-Headers": "WWW-Authenticate",
      });
      return { ok: false, response: res };
    };

    const token = bearerToken(request);
    if (!token) return deny(401, null, null);
    let claims;
    try {
      claims = await this.client.verifyAccessToken(token, {
        resource: options.resource,
        ...(options.requiredScopes ? { requiredScopes: options.requiredScopes } : {}),
      });
    } catch (err) {
      if (!(err instanceof BouncerError)) throw err;
      if (err.code === "insufficient_scope") {
        const scope = options.requiredScopes?.length ? `scope=${quote(options.requiredScopes.join(" "))}` : "";
        return deny(403, "insufficient_scope", "The access token lacks a required scope", scope, err.message);
      }
      return deny(401, "invalid_token", "The access token is invalid or expired", "", err.message);
    }
    const user = claimsToUser(claims);
    if (user.waitlisted) return deny(403, "insufficient_scope", "The user is on the waitlist");
    return { ok: true, user, claims };
  }

  // -------------------------------------------------------------------------
  // Cookies
  // -------------------------------------------------------------------------

  private cookie(name: string, value: string, maxAgeSec: number, shared: boolean): string {
    const parts = [`${name}=${value}`, "Path=/", `Max-Age=${maxAgeSec}`, "HttpOnly", "SameSite=Lax"];
    if (this.secure) parts.push("Secure");
    if (shared && this.cookieDomain) parts.push(`Domain=${this.cookieDomain}`);
    return parts.join("; ");
  }

  private clearCookie(name: string, shared: boolean): string {
    return this.cookie(name, "", 0, shared);
  }

  private clearSessionCookie(): string {
    return this.clearCookie(this.sessionCookieName, true);
  }

  private async sessionCookie(session: SessionPayload): Promise<string> {
    const sealed = await this.sealer.seal("session", session, session.exp);
    const cookie = this.cookie(this.sessionCookieName, sealed, session.exp - nowSec(), true);
    if (cookie.length > MAX_COOKIE_BYTES) {
      throw new BouncerError(
        "session_too_large",
        `The session cookie is ${cookie.length} bytes, over the ${MAX_COOKIE_BYTES}-byte cookie limit (too many roles or permissions?)`,
      );
    }
    return cookie;
  }
}
