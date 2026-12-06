import { generateRandomString } from "./pkce.js";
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
  type DevicePollResponse,
  type DeviceStartResponse,
  type GetSessionOptions,
  type TokenLogoutResponse,
  type TokenSessionResponse,
  type VerifyBearerRequestOptions,
  WELL_KNOWN_BOUNCER_PATH,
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
/** Query parameter carrying the sign-in's intended landing when it fails on `errorPath`. */
const RETURN_TO_QUERY_PARAM = "return_to";

/**
 * OAuth errors that are Bouncer's verdict on the user's grant: they end a session. Anything
 * else from a refresh (e.g. `invalid_client` while a new origin key propagates) is the app's or
 * Bouncer's problem, not the user's, and must not sign everyone out.
 */
const GRANT_VERDICTS = new Set([
  "invalid_grant",
  "access_denied",
  "waitlist_pending",
  "interaction_required",
  "consent_required",
  "login_required",
]);

/** What a sign-in state cookie holds while the browser is at Bouncer. */
interface StatePayload {
  state: string;
  codeVerifier: string;
  returnTo: string;
  exp: number;
}

/** What a session holds: never raw JWTs (an ML-DSA-65 JWT alone is ~4.5 KB, over a cookie's limit). */
interface SessionPayload {
  /** Stable for the life of the session: set at sign-in, kept across refreshes and org switches. */
  sessionId: string;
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
  | { status: "ended"; error: string }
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
  private sealerInstance: WebSealer | null = null;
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
  private readonly cookieSessions: boolean;
  private readonly offlineAccess: boolean;
  private readonly corsOrigins: ReadonlySet<string>;

  constructor(
    private readonly client: BouncerClient,
    /** The origin key's seed, read on first use; throws (naming `operation`) without one. */
    private readonly seed: (operation: string) => Uint8Array,
    private readonly options: BouncerWebOptions,
  ) {
    const origin = new URL(client.origin);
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
    this.cookieSessions = options.cookieSessions ?? true;
    this.offlineAccess = options.offlineAccess ?? true;
    this.corsOrigins = new Set(options.corsOrigins ?? []);
  }

  /** Seals with keys from the origin seed, which only a route or session that needs it reads. */
  private sealerFor(operation: string): WebSealer {
    // A public app's sessions stay bound to its origin; a private app's to its client_id, so one
    // seed used both ways on one origin never mixes the two tenants' sessions.
    this.sealerInstance ??= new WebSealer(
      this.seed(operation),
      this.client.privateApp ? this.client.getClientId() : Promise.resolve(this.client.origin),
    );
    return this.sealerInstance;
  }

  private get sealer(): WebSealer {
    return this.sealerFor("handleRequest");
  }

  // -------------------------------------------------------------------------
  // Routing
  // -------------------------------------------------------------------------

  async handle(request: Request): Promise<Response | null> {
    const { pathname } = new URL(request.url);
    if (pathname === WELL_KNOWN_BOUNCER_PATH) return this.client.handleWellKnownRequest(request);
    const metadata = this.protectedResourceResponse(request, pathname);
    if (metadata) return metadata;

    if (this.cookieSessions && pathname === this.callbackPath) {
      return this.only(request, ["GET"], () => this.callback(request));
    }
    if (!pathname.startsWith(`${this.basePath}/`)) return null;
    const route = this.routeFor(pathname.slice(this.basePath.length));
    // Anything else under basePath is the app's own: not served, not even preflighted.
    if (!route) return null;
    const corsOrigin = request.headers.get("Origin");
    const cors =
      corsOrigin !== null && this.corsOrigins.has(corsOrigin)
        ? {
            "Access-Control-Allow-Origin": corsOrigin,
            "Access-Control-Allow-Methods": route.methods.join(", "),
            "Access-Control-Allow-Headers": "Authorization, Content-Type",
            "Access-Control-Max-Age": "600",
            Vary: "Origin",
          }
        : null;
    if (cors && request.method === "OPTIONS") return new Response(null, { status: 204, headers: cors });
    const res = route.methods.includes(request.method)
      ? await route.run(request)
      : new Response(null, { status: 405, headers: { Allow: route.methods.join(", ") } });
    if (cors) for (const [name, value] of Object.entries(cors)) res.headers.set(name, value);
    return res;
  }

  /** The route at `<basePath><sub>`, if this configuration serves one there. */
  private routeFor(sub: string): { methods: string[]; run: (request: Request) => Promise<Response> } | null {
    switch (sub) {
      case "/login":
        return this.cookieSessions ? { methods: ["GET"], run: (r) => this.login(r) } : null;
      case "/logout":
        return { methods: ["GET", "POST"], run: (r) => this.logout(r) };
      case "/session":
        return { methods: ["GET"], run: (r) => this.sessionRoute(r) };
      case "/refresh":
        return { methods: ["POST"], run: (r) => this.refreshRoute(r) };
      case "/switch-org":
        return { methods: ["POST"], run: (r) => this.switchOrg(r) };
      case "/device/start":
        return this.options.deviceLogin ? { methods: ["POST"], run: () => this.deviceStart() } : null;
      case "/device/poll":
        return this.options.deviceLogin ? { methods: ["POST"], run: (r) => this.devicePoll(r) } : null;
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
    // `Origin: null` (e.g. a no-referrer page) says nothing either way: fall back to Sec-Fetch-Site.
    if (origin !== null && origin !== "null") return origin === this.client.origin || this.isCookieDomainOrigin(origin);
    const site = request.headers.get("Sec-Fetch-Site");
    if (origin === "null" && site === null) return false;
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
      offlineAccess: this.offlineAccess,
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
      // Expired, or started in another browser: return_to went with the state, so land on the default.
      return redirect(this.withError(this.returnTo(null), "invalid_state"), 302);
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
      // A BouncerError is Bouncer's answer; a TypeError is fetch failing to reach it at all.
      if (!(err instanceof BouncerError) && !(err instanceof TypeError)) throw err;
      const code = err instanceof BouncerError ? err.code : "temporarily_unavailable";
      return redirect(this.withError(signIn.returnTo, code), 302, [clearState]);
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

  /** Where a failed sign-in lands: `errorPath` (naming the intended `return_to`), else `return_to`. */
  private withError(returnTo: string, code: string): string {
    const errorPath = this.options.errorPath;
    const url = new URL(errorPath ?? returnTo, this.client.origin);
    url.searchParams.set(ERROR_QUERY_PARAM, code);
    if (errorPath !== undefined) url.searchParams.set(RETURN_TO_QUERY_PARAM, returnTo);
    return url.toString();
  }

  // -------------------------------------------------------------------------
  // Sessions
  // -------------------------------------------------------------------------

  /** A session from a verified sign-in or refresh; a refresh keeps the session's id. */
  private sessionFromAuth(auth: BouncerAuthResult, sessionId = generateRandomString(16)): SessionPayload {
    const now = nowSec();
    return {
      sessionId,
      ...(auth.refreshToken ? { refreshToken: auth.refreshToken } : {}),
      user: auth.user,
      verifiedAt: now,
      claimsExp: auth.claims.exp,
      exp: auth.refreshToken ? now + this.sessionMaxAgeSec : auth.claims.exp,
    };
  }

  /** A session sealed before it carried an id does not open, so no two users share an undefined id. */
  private validSession(session: SessionPayload | null): SessionPayload | null {
    return session && typeof session.sessionId === "string" && session.sessionId ? session : null;
  }

  /** When verified claims are due for a refresh: never past their ID token, nor (with no refresh token to use) before it. */
  private refreshDue(session: SessionPayload): number {
    return session.refreshToken
      ? Math.min(session.verifiedAt + this.refreshAfterSec, session.claimsExp)
      : session.claimsExp;
  }

  private isFresh(session: SessionPayload, now: number): boolean {
    return now < this.refreshDue(session);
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
      const session = this.validSession(await this.sealer.open<SessionPayload>("session", token, nowSec()));
      return { source: session ? { mode: "token", session } : null, badCookie: false };
    }
    const cookie = this.cookieSessions ? readCookie(request, this.sessionCookieName) : null;
    if (!cookie) return { source: null, badCookie: false };
    const session = this.validSession(await this.sealer.open<SessionPayload>("session", cookie, nowSec()));
    return { source: session ? { mode: "cookie", session } : null, badCookie: !session };
  }

  /**
   * Rotates a session's refresh token. Bouncer refusing the grant (a 4xx: revoked, expired,
   * waitlisted, consent needed) ends the session; Bouncer being unreachable or failing (5xx)
   * does not, and is reported as `unavailable` with the error.
   */
  private async refreshSession(session: SessionPayload, organizationId?: string): Promise<RefreshOutcome> {
    if (!session.refreshToken) return { status: "ended", error: "session_ended" };
    try {
      const auth = await this.client.refresh({
        refreshToken: session.refreshToken,
        ...(organizationId ? { organizationId } : {}),
      });
      return { status: "ok", session: this.sessionFromAuth(auth, session.sessionId) };
    } catch (err) {
      if (err instanceof BouncerError && GRANT_VERDICTS.has(err.code)) return { status: "ended", error: err.code };
      if (err instanceof BouncerError && err.status === undefined) throw err;
      return { status: "unavailable", error: err };
    }
  }

  async getSession(request: Request, options: GetSessionOptions = {}): Promise<BouncerSessionResult> {
    const signedOut = (setCookie: string[] = [], ended = false): BouncerSessionResult => ({
      user: null,
      sessionId: null,
      ended,
      setCookie,
    });
    const signedIn = (session: SessionPayload, setCookie: string[] = []): BouncerSessionResult => ({
      user: session.user,
      sessionId: session.sessionId,
      ended: false,
      setCookie,
    });
    this.sealerFor("getSession");
    const { source, badCookie } = await this.readSession(request, options);
    if (!source) return signedOut(badCookie ? [this.clearSessionCookie()] : []);
    const { mode, session } = source;
    const now = nowSec();
    if (this.isFresh(session, now)) return signedIn(session);
    if (options.refresh === false) return now < session.claimsExp ? signedIn(session) : signedOut();
    // A token-mode client refreshes its own session with `<basePath>/refresh`.
    if (mode === "token") return signedOut();

    const outcome = await this.refreshSession(session);
    if (outcome.status === "ok") return signedIn(outcome.session, [await this.sessionCookie(outcome.session)]);
    if (outcome.status === "ended") return signedOut([this.clearSessionCookie()], true);
    // The refresh may have taken long enough for the claims to expire meanwhile.
    if (nowSec() < session.claimsExp) return signedIn(session);
    throw outcome.error;
  }

  /**
   * Re-scopes the request's cookie session to `organizationId` (one the user belongs to) from
   * server code. A refusal leaves the session as it was and throws a `BouncerError`: Bouncer
   * checks the organization before it spends the refresh token.
   */
  async switchOrganization(request: Request, organizationId: string): Promise<BouncerSessionResult> {
    this.sealerFor("switchOrganization");
    const { source } = await this.readSession(request, {});
    if (!source) return { user: null, sessionId: null, ended: false, setCookie: [] };
    if (source.mode === "token") {
      throw new BouncerError(
        "invalid_request",
        `A token-mode session switches organization with POST ${this.basePath}/switch-org`,
      );
    }
    const outcome = await this.refreshSession(source.session, organizationId);
    if (outcome.status === "unavailable") throw outcome.error;
    if (outcome.status === "ended") throw new BouncerError(outcome.error, `Switching to organization ${organizationId} was refused`, 403);
    return {
      user: outcome.session.user,
      sessionId: outcome.session.sessionId,
      ended: false,
      setCookie: [await this.sessionCookie(outcome.session)],
    };
  }

  private async sessionRoute(request: Request): Promise<Response> {
    let result: BouncerSessionResult;
    try {
      result = await this.getSession(request);
    } catch (err) {
      if (!(err instanceof BouncerError) && !(err instanceof TypeError)) throw err;
      return json({ error: "temporarily_unavailable" }, 503);
    }
    return withCookies(json({ user: result.user }, result.user ? 200 : 401), result.setCookie);
  }

  /** `{ user, session, refresh_at }` for a token-mode client. */
  private async tokenSessionBody(session: SessionPayload): Promise<TokenSessionResponse> {
    return {
      user: session.user,
      session: await this.sealer.seal("session", session, session.exp),
      refresh_at: this.refreshDue(session),
    };
  }

  private async refreshRoute(request: Request): Promise<Response> {
    const token = bearerToken(request);
    const session = token?.startsWith(SEALED_PREFIX)
      ? this.validSession(await this.sealer.open<SessionPayload>("session", token, nowSec()))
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
    // Bouncer checks the organization before it spends the refresh token, so a refusal leaves
    // the session as it was; a session that really ended shows at its next refresh.
    if (outcome.status === "ended") return json({ error: outcome.error }, 403);
    if (source.mode === "token") return json(await this.tokenSessionBody(outcome.session));
    const setCookie = [await this.sessionCookie(outcome.session)];
    if (fields.return_to !== undefined) return redirect(this.returnTo(fields.return_to), 303, setCookie);
    return withCookies(json({ user: outcome.session.user }), setCookie);
  }

  private async logout(request: Request): Promise<Response> {
    const { source } = await this.readSession(request, {});
    // A browser sign-out clears the cookie and Bouncer's session, so it must come from the
    // origin's own pages even when no cookie came along (a cross-site POST leaves it out).
    if (source?.mode !== "token" && !this.cookieSessions) return json({ error: "session_ended" }, 401);
    if (source?.mode !== "token" && !this.fromOwnPage(request, request.method === "GET")) {
      return json({ error: "forbidden" }, 403);
    }
    if (source?.session.refreshToken) {
      // Sign-out completes locally even when the revocation call fails: the cookie is cleared
      // and Bouncer's /oauth/logout below ends the Bouncer session either way.
      await this.client.revokeToken(source.session.refreshToken).catch(() => undefined);
    }
    const logoutUrl = await this.client.createLogoutUrl({
      postLogoutRedirectUri: new URL(this.afterLogoutPath, this.client.origin).toString(),
    });
    if (source?.mode === "token") {
      const body: TokenLogoutResponse = { logged_out: true, logout_url: logoutUrl };
      return json(body);
    }
    return redirect(logoutUrl, 303, [this.clearSessionCookie()]);
  }

  // -------------------------------------------------------------------------
  // Device login (proxied for a browser or extension)
  // -------------------------------------------------------------------------

  private async deviceStart(): Promise<Response> {
    const device = await this.client.startDeviceLogin({ offlineAccess: this.offlineAccess });
    const body: DeviceStartResponse = {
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
    };
    return json(body);
  }

  private async devicePoll(request: Request): Promise<Response> {
    const fields = await readFields(request);
    const respond = (body: DevicePollResponse, status = 200, setCookie: string[] = []) =>
      withCookies(json(body, status), setCookie);
    if (fields.mode !== "token") {
      if (!this.cookieSessions) {
        return respond({ status: "error", error: "invalid_request", error_description: 'Poll with mode: "token"' }, 400);
      }
      // Setting a session cookie from another site's form would sign this browser in as whoever
      // approved that device code; only token mode (no cookie) may be polled from elsewhere.
      if (!this.fromOwnPage(request, false)) return json({ error: "forbidden" }, 403);
    }
    const device = fields.device_token
      ? await this.sealer.open<DevicePayload>("device", fields.device_token, nowSec())
      : null;
    if (!device) return respond({ status: "error", error: "expired_token" }, 400);
    const interval = Number(fields.interval);
    let poll;
    try {
      poll = await this.client.pollDeviceLoginOnce({
        deviceCode: device.deviceCode,
        ...(Number.isFinite(interval) && interval > 0 ? { intervalSec: interval } : {}),
      });
    } catch (err) {
      // Bouncer refusing (4xx: denied, expired) is the client's answer; anything else (Bouncer
      // failing or unreachable, or a token that does not verify) is a bad gateway.
      if (err instanceof TypeError) {
        return respond({ status: "error", error: "temporarily_unavailable", error_description: err.message }, 502);
      }
      if (!(err instanceof BouncerError)) throw err;
      const refused = err.status !== undefined && err.status < 500;
      return respond({ status: "error", error: err.code, error_description: err.message }, refused ? 400 : 502);
    }
    if (poll.status === "pending") {
      return respond({ status: "pending", interval: poll.intervalSec, slow_down: poll.slowDown });
    }
    const session = this.sessionFromAuth(poll.result);
    if (fields.mode === "token") return respond({ status: "approved", ...(await this.tokenSessionBody(session)) });
    return respond({ status: "approved", user: session.user }, 200, [await this.sessionCookie(session)]);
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
    if (this.client.privateApp) {
      throw new BouncerError(
        "invalid_config",
        "web.protectedResource is not available to a private app: Bouncer cannot tell which app a private URL belongs to",
      );
    }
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

  /** The audience bearer tokens must carry: the configured resource, or a private app's client_id. */
  private async bearerResource(configured: string | undefined): Promise<string> {
    if (this.client.privateApp) {
      const clientId = await this.client.getClientId();
      if (configured !== undefined && configured !== clientId) {
        throw new BouncerError(
          "invalid_config",
          `A private app accepts tokens only for its client_id (${clientId}): leave verifyBearerRequest's resource out`,
        );
      }
      return clientId;
    }
    if (!configured) {
      throw new BouncerError("invalid_config", "verifyBearerRequest needs the resource its tokens are for");
    }
    return configured;
  }

  async verifyBearerRequest(request: Request, options: VerifyBearerRequestOptions): Promise<BearerRequestResult> {
    // A private app's only audience is its client_id, and it has no RFC 9728 metadata.
    const resource = await this.bearerResource(options.resource);
    const metadata = this.client.privateApp ? null : this.metadataUrl(resource);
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
        ...(metadata ? [`resource_metadata=${quote(metadata)}`] : []),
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
        resource,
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
