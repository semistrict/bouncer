import { type AvatarSpec, avatarColor, avatarUrl, parseAvatarSpec } from "./avatar.js";
import { generateRandomString } from "./pkce.js";
import { isLoopbackHost } from "./private-app.js";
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
  type CreateHandoffCodeResult,
  type CreateSessionHandoffCodeParams,
  type DevicePollResponse,
  type DeviceStartResponse,
  type ExchangeForAppResult,
  type ExchangeSessionForAppParams,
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
/** The longest an impersonation lasts (docs/app-protocol.md); Bouncer refuses it after that anyway. */
const IMPERSONATION_MAX_SEC = 60 * 60;
/** How often a live impersonation is re-checked with Bouncer while requests come in. */
const IMPERSONATION_REFRESH_AFTER_SEC = 60;
/**
 * How long the impersonation cookie outlives the impersonation itself: a request that arrives after
 * it ended still says it came from a page rendered for the impersonated user.
 */
const IMPERSONATION_COOKIE_GRACE_SEC = 60 * 60;
/** Methods that change nothing: an ended impersonation hands them the admin's own session. */
const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);
/** Bouncer's limits on a sign-in's `additional_resources` (docs/app-protocol.md, Cross-app delegation). */
const MAX_ADDITIONAL_RESOURCES = 10;
const MAX_DELEGATED_APPS = 5;
/** The longest resource URI Bouncer accepts (RFC 8707 `resource`). */
const MAX_RESOURCE_URL_LENGTH = 2048;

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
  /** An impersonation's start: the admin's own session it is for, and the `nonce` sent. */
  impersonate?: { actorSessionId: string; nonce: string };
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

/**
 * A session as sealed: the user's avatar as its spec alone, since `url` and `color` follow from it
 * and a session cookie has 4096 bytes in all (`validSession` rebuilds them).
 */
type SealedSession = Omit<SessionPayload, "user"> & {
  user: Omit<BouncerUser, "avatar"> & { avatar?: AvatarSpec };
};

/** `session` to seal: with its avatar as a spec, or (`keepAvatar: false`) without one. */
function sealedSession(session: SessionPayload, keepAvatar = true): SealedSession {
  const { avatar, ...user } = session.user;
  if (!avatar || !keepAvatar) return { ...session, user };
  const { style, shape, palette, seed } = avatar;
  return { ...session, user: { ...user, avatar: { style, shape, palette, seed } } };
}

/**
 * What the impersonation cookie holds: the impersonated session, bound to the admin's own session
 * (its `sessionId` and `sub`), which stays in the session cookie untouched.
 */
interface ImpersonationPayload {
  actorSessionId: string;
  actorSub: string;
  /** When the impersonation ends at the latest (Unix seconds). */
  deadline: number;
  /** The impersonated session, with its own `sessionId`. */
  session: SessionPayload;
}

/** An impersonation as sealed: until its cookie expires (`deadline` plus a grace period). */
type SealedImpersonation = Omit<ImpersonationPayload, "session"> & { session: SealedSession; exp: number };

/** The request's own session, resolved (and refreshed when due) before any impersonation is applied. */
interface ResolvedSession {
  source: SessionSource | null;
  setCookie: string[];
  /** The session the request carried has just ended. */
  ended: boolean;
  /**
   * The request carries a session whose claims expired, read with `refresh: false`: it is not
   * signed in for this read, but nothing ended (a normal read would refresh it).
   */
  unverified?: boolean;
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

/**
 * A device-login call to Bouncer that failed, as the route answers it. Bouncer refusing (4xx:
 * denied, expired, a `return_uri` the policy does not declare) is the client's answer, a 400;
 * anything else (Bouncer failing or unreachable, or a token that does not verify) is a bad gateway.
 */
function bouncerFailure(err: unknown): { error: string; description: string; status: 400 | 502 } {
  if (err instanceof TypeError) return { error: "temporarily_unavailable", description: err.message, status: 502 };
  if (!(err instanceof BouncerError)) throw err;
  const refused = err.status !== undefined && err.status < 500;
  return { error: err.code, description: err.message, status: refused ? 400 : 502 };
}

function quote(value: string): string {
  return `"${value.replace(/["\\]/g, "\\$&")}"`;
}

/**
 * A delegation target in the shape Bouncer accepts in `additional_resources`: a URL on a public
 * app's origin (`https://` on port 443, or a loopback `http://` origin with a port, which only a
 * Bouncer in development accepts), with no credentials or fragment, at most 2048 characters as
 * sent and once serialized, and no whitespace (the list is sent space-separated). Whether Bouncer
 * will fetch that origin's `bouncer.json`, and whether it trusts this app, is Bouncer's to say.
 */
function delegationTargetUrl(entry: unknown): URL | null {
  if (typeof entry !== "string" || entry.length > MAX_RESOURCE_URL_LENGTH || /\s/.test(entry) || entry.includes("#")) {
    return null;
  }
  let url: URL;
  try {
    url = new URL(entry);
  } catch {
    return null;
  }
  const publicOrigin =
    (url.protocol === "https:" && url.port === "") ||
    (url.protocol === "http:" && isLoopbackHost(url.hostname) && url.port !== "");
  const serialized = `${url.origin}${url.pathname}${url.search}`;
  return publicOrigin && !url.username && !url.password && serialized.length <= MAX_RESOURCE_URL_LENGTH ? url : null;
}

/**
 * `web.additionalResources`, checked as Bouncer checks a sign-in's `additional_resources`, so a bad
 * entry fails here rather than at every sign-in. Whether each target trusts this app is Bouncer's
 * to check (at sign-in, and again at every exchange).
 */
function delegationTargets(client: BouncerClient, options: BouncerWebOptions): string[] {
  const resources = options.additionalResources;
  if (resources === undefined) return [];
  const invalid = (why: string) => new BouncerError("invalid_config", `web.additionalResources ${why}`);
  if (!Array.isArray(resources)) throw invalid("must be an array of URLs");
  if (resources.length === 0) return [];
  if (client.privateApp) throw invalid("is only for public apps: Bouncer delegates only between them");
  if (options.offlineAccess === false) {
    throw invalid("needs offlineAccess: exchangeSessionForApp presents the session's refresh token");
  }
  if (resources.length > MAX_ADDITIONAL_RESOURCES) {
    throw invalid(`has ${resources.length} entries, over Bouncer's limit of ${MAX_ADDITIONAL_RESOURCES}`);
  }
  const apps = new Set<string>();
  for (const entry of resources) {
    const url = delegationTargetUrl(entry);
    if (!url) {
      throw invalid(
        `entry ${JSON.stringify(entry)} must be an https:// URL on port 443 (or a loopback http:// URL with a port), at most ${MAX_RESOURCE_URL_LENGTH} characters, without credentials or fragment`,
      );
    }
    if (url.origin === client.origin) throw invalid(`entry "${entry}" is this app's own origin: name another app`);
    apps.add(url.origin);
  }
  if (apps.size > MAX_DELEGATED_APPS) {
    throw invalid(`names ${apps.size} apps, over Bouncer's limit of ${MAX_DELEGATED_APPS}`);
  }
  return resources;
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
  private readonly impersonationCookieName: string;
  private readonly sessionMaxAgeSec: number;
  private readonly refreshAfterSec: number;
  private readonly afterLoginPath: string;
  private readonly afterLogoutPath: string;
  private readonly cookieSessions: boolean;
  private readonly offlineAccess: boolean;
  private readonly additionalResources: string[];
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
    this.impersonationCookieName = !this.secure
      ? "bouncer_impersonation"
      : this.cookieDomain
        ? "__Secure-bouncer_impersonation"
        : "__Host-bouncer_impersonation";
    this.sessionMaxAgeSec = options.sessionMaxAgeSec ?? DEFAULT_SESSION_MAX_AGE_SEC;
    this.refreshAfterSec = options.refreshAfterSec ?? DEFAULT_REFRESH_AFTER_SEC;
    this.afterLoginPath = options.afterLoginPath ?? "/";
    this.afterLogoutPath = options.afterLogoutPath ?? "/";
    this.cookieSessions = options.cookieSessions ?? true;
    this.offlineAccess = options.offlineAccess ?? true;
    this.additionalResources = delegationTargets(client, options);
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
      case "/handoff":
        return this.cookieSessions && !this.client.privateApp && this.options.handoff !== false
          ? { methods: ["GET"], run: (r) => this.handoff(r) }
          : null;
      case "/logout":
        return { methods: ["GET", "POST"], run: (r) => this.logout(r) };
      case "/session":
        return { methods: ["GET"], run: (r) => this.sessionRoute(r) };
      case "/refresh":
        return { methods: ["POST"], run: (r) => this.refreshRoute(r) };
      case "/switch-org":
        return { methods: ["POST"], run: (r) => this.switchOrg(r) };
      case "/impersonate":
        return this.cookieSessions ? { methods: ["GET"], run: (r) => this.impersonate(r) } : null;
      case "/impersonate/stop":
        return this.cookieSessions ? { methods: ["POST"], run: (r) => this.stopImpersonationRoute(r) } : null;
      case "/device/start":
        return this.options.deviceLogin ? { methods: ["POST"], run: (r) => this.deviceStart(r) } : null;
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
      additionalResources: this.additionalResources,
      ...(prompt === "login" || prompt === "select_account" ? { prompt } : {}),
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

  private async handoff(request: Request): Promise<Response> {
    // Reject non-document subresource fetches (e.g. <img>, <script>, fetch) so embedded elements
    // cannot silently switch or overwrite the browser's session.
    const dest = request.headers.get("Sec-Fetch-Dest");
    if (dest && dest !== "document") {
      return json({ error: "forbidden", error_description: "Handoff requires a top-level document navigation" }, 403);
    }
    const params = new URL(request.url).searchParams;
    const returnTo = this.returnTo(params.get("return_to"));
    const code = params.get("code")?.trim();
    const noRefRedirect = (location: string, cookies: string[] = []): Response => {
      const res = redirect(location, 302, cookies);
      res.headers.set("Referrer-Policy", "no-referrer");
      return res;
    };
    if (!code) {
      return noRefRedirect(this.withError(returnTo, "invalid_request"));
    }

    let auth: BouncerAuthResult;
    try {
      auth = await this.client.exchangeHandoffCode({
        code,
        additionalResources: this.additionalResources,
      });
    } catch (err) {
      if (!(err instanceof BouncerError) && !(err instanceof TypeError)) throw err;
      // If the browser already holds a live cookie session (e.g., user reloaded/revisited the
      // single-use handoff URL), land cleanly on `returnTo` instead of flashing an error.
      const existing = await this.readSession(request, {});
      if (existing.source?.mode === "cookie") {
        return noRefRedirect(returnTo);
      }
      return noRefRedirect(
        this.withError(returnTo, err instanceof BouncerError ? err.code : "temporarily_unavailable"),
      );
    }

    if (auth.user.act) {
      if (auth.refreshToken) await this.revokeQuietly(auth.refreshToken);
      return noRefRedirect(this.withError(returnTo, "unexpected_impersonation"));
    }
    const session = this.sessionFromAuth(auth);
    const cookies = [await this.sessionCookie(session)];
    if (this.carriesImpersonationCookie(request)) {
      cookies.push(this.clearImpersonationCookie());
    }
    return noRefRedirect(returnTo, cookies);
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
    const fail = async (reason: string, refreshToken?: string) => {
      if (refreshToken) await this.revokeQuietly(refreshToken);
      return redirect(this.withError(signIn.returnTo, reason), 302, [clearState]);
    };
    // An impersonation finishes only for the admin session that started it.
    const actor = signIn.impersonate ? await this.boundActorSession(request, signIn.impersonate.actorSessionId) : null;
    if (signIn.impersonate && !actor) return fail("impersonation_actor_mismatch");

    let auth: BouncerAuthResult;
    try {
      auth = await this.client.exchangeCode({
        code,
        codeVerifier: signIn.codeVerifier,
        redirectUri: this.redirectUri,
        ...(signIn.impersonate ? { nonce: signIn.impersonate.nonce } : {}),
      });
    } catch (err) {
      // A BouncerError is Bouncer's answer; a TypeError is fetch failing to reach it at all.
      if (!(err instanceof BouncerError) && !(err instanceof TypeError)) throw err;
      return fail(err instanceof BouncerError ? err.code : "temporarily_unavailable");
    }
    if (!actor) {
      // An ordinary sign-in never yields an impersonated identity.
      if (auth.user.act) return fail("unexpected_impersonation", auth.refreshToken);
      const session = this.sessionFromAuth(auth);
      return redirect(signIn.returnTo, 302, [clearState, await this.sessionCookie(session)]);
    }
    if (auth.user.act?.sub !== actor.user.sub || !auth.refreshToken) {
      return fail("impersonation_actor_mismatch", auth.refreshToken);
    }
    let cookie: string;
    try {
      cookie = await this.impersonationCookie({
        actorSessionId: actor.sessionId,
        actorSub: actor.user.sub,
        deadline: nowSec() + IMPERSONATION_MAX_SEC,
        session: this.sessionFromAuth(auth),
      });
    } catch (err) {
      if (err instanceof BouncerError && err.code === "session_too_large") return fail(err.code, auth.refreshToken);
      throw err;
    }
    // Bouncer ended the admin's previous impersonation in this app when it issued this one.
    const previous = await this.readImpersonation(request);
    if (previous?.session.refreshToken) await this.revokeQuietly(previous.session.refreshToken);
    return redirect(signIn.returnTo, 302, [clearState, cookie]);
  }

  /** The request's admin session (the cookie, as is) when it is still `sessionId`, else null. */
  private async boundActorSession(request: Request, sessionId: string): Promise<SessionPayload | null> {
    const { source } = await this.readSession(request, {});
    return source?.mode === "cookie" && source.session.sessionId === sessionId ? source.session : null;
  }

  /** Revokes a refresh token, ignoring failure: the cookie holding it goes either way. */
  private async revokeQuietly(refreshToken: string): Promise<void> {
    await this.client.revokeToken(refreshToken).catch(() => undefined);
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

  /**
   * A session as it opened: one sealed before it carried an id does not open, so no two users share
   * an undefined id. One sealed before users carried `act` gets `act: null`. The avatar's `url` and
   * `color` are rebuilt from its sealed spec.
   */
  private validSession(session: SealedSession | null): SessionPayload | null {
    if (!session || typeof session.sessionId !== "string" || !session.sessionId) return null;
    const { avatar: sealedAvatar, ...user } = session.user;
    const spec = sealedAvatar ? parseAvatarSpec(sealedAvatar) : null;
    return {
      ...session,
      user: {
        ...user,
        act: user.act === undefined ? null : user.act,
        ...(spec ? { avatar: { ...spec, url: avatarUrl(this.client.issuer, spec), color: avatarColor(spec) } } : {}),
      },
    };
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
      const session = this.validSession(await this.sealer.open<SealedSession>("session", token, nowSec()));
      return { source: session ? { mode: "token", session } : null, badCookie: false };
    }
    const cookie = this.cookieSessions ? readCookie(request, this.sessionCookieName) : null;
    if (!cookie) return { source: null, badCookie: false };
    const session = this.validSession(await this.sealer.open<SealedSession>("session", cookie, nowSec()));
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

  /** The request's own session, refreshed when due: a token-mode client refreshes its own. */
  private async resolveSession(request: Request, options: GetSessionOptions): Promise<ResolvedSession> {
    const { source, badCookie } = await this.readSession(request, options);
    if (!source) return { source: null, setCookie: badCookie ? [this.clearSessionCookie()] : [], ended: false };
    const { mode, session } = source;
    const now = nowSec();
    const none: ResolvedSession = { source: null, setCookie: [], ended: false };
    if (this.isFresh(session, now)) return { source, setCookie: [], ended: false };
    if (options.refresh === false) {
      return now < session.claimsExp ? { source, setCookie: [], ended: false } : { ...none, unverified: true };
    }
    if (mode === "token") return none;

    const outcome = await this.refreshSession(session);
    if (outcome.status === "ok") {
      return { source: { mode, session: outcome.session }, setCookie: [await this.sessionCookie(outcome.session)], ended: false };
    }
    if (outcome.status === "ended") return { source: null, setCookie: [this.clearSessionCookie()], ended: true };
    // The refresh may have taken long enough for the claims to expire meanwhile.
    if (nowSec() < session.claimsExp) return { source, setCookie: [], ended: false };
    throw outcome.error;
  }

  async getSession(request: Request, options: GetSessionOptions = {}): Promise<BouncerSessionResult> {
    this.sealerFor("getSession");
    const own = await this.resolveSession(request, options);
    const result = await this.applyImpersonation(request, own, options);
    if (options.expectSessionId !== undefined && result.sessionId !== options.expectSessionId) {
      // A form rendered for another session (another user, or the other side of an impersonation).
      return { ...result, user: null, actor: null, sessionMismatch: true };
    }
    return result;
  }

  /** Whether the request carries an impersonation cookie at all, opening or not. */
  private carriesImpersonationCookie(request: Request): boolean {
    return this.cookieSessions && readCookie(request, this.impersonationCookieName) !== null;
  }

  /** The impersonation cookie's contents (sealed, unexpired), whatever session it is bound to. */
  private async readImpersonation(request: Request): Promise<ImpersonationPayload | null> {
    const cookie = this.cookieSessions ? readCookie(request, this.impersonationCookieName) : null;
    if (!cookie) return null;
    const payload = await this.sealer.open<SealedImpersonation>("impersonation", cookie, nowSec());
    const session = payload && typeof payload.actorSessionId === "string" ? this.validSession(payload.session) : null;
    return payload && session
      ? { actorSessionId: payload.actorSessionId, actorSub: payload.actorSub, deadline: payload.deadline, session }
      : null;
  }

  /** Whether `impersonation` belongs to the admin session `own`. */
  private isBound(impersonation: ImpersonationPayload, own: SessionSource | null): boolean {
    return (
      own?.mode === "cookie" &&
      impersonation.actorSessionId === own.session.sessionId &&
      impersonation.actorSub === own.session.user.sub
    );
  }

  /**
   * The result for the request's own session, or, while an impersonation bound to it is live, for
   * the impersonated one (re-checked with Bouncer every minute). An impersonation that ended, or no
   * longer belongs to this session, is cleared and revoked.
   */
  private async applyImpersonation(
    request: Request,
    own: ResolvedSession,
    options: GetSessionOptions,
  ): Promise<BouncerSessionResult> {
    const plain = (setCookie: string[], extra: Partial<BouncerSessionResult> = {}): BouncerSessionResult => ({
      user: own.source?.session.user ?? null,
      sessionId: own.source?.session.sessionId ?? null,
      ended: own.ended,
      actor: null,
      impersonationEnded: false,
      sessionMismatch: false,
      setCookie,
      ...extra,
    });
    /** Signed out for this request only: nothing is cleared, revoked or ended. */
    const unverified = () => plain(own.setCookie, { user: null, sessionId: null });
    // Token-mode sessions never carry an impersonation; a read that cannot verify the admin's own
    // session (refresh: false, claims expired) leaves the impersonation as it is.
    if (own.source?.mode === "token") return plain(own.setCookie);
    if (own.unverified) return unverified();
    const impersonation = await this.readImpersonation(request);
    if (!impersonation && !this.carriesImpersonationCookie(request)) return plain(own.setCookie);

    /**
     * The impersonation is over for this browser: its cookie goes, and the request falls back to the
     * admin's own session on a safe method only. A write rendered for the impersonated user (or for
     * a session this browser no longer has) never runs as whoever the browser is now.
     */
    const over = (extra: Partial<BouncerSessionResult>): BouncerSessionResult => {
      const setCookie = [...own.setCookie, this.clearImpersonationCookie()];
      if (!SAFE_METHODS.has(request.method)) return plain(setCookie, { user: null, sessionId: null, ended: true, ...extra });
      return plain(setCookie, extra);
    };
    // A cookie that no longer opens (expired, or sealed under another key) still says the page that
    // sent this request was rendered for an impersonation.
    if (!impersonation) return over({});
    if (!this.isBound(impersonation, own.source)) {
      // Not this admin session's (signed in as someone else, or its own session ended). A read that
      // must not call Bouncer leaves it for a normal one to revoke.
      if (options.refresh === false) return unverified();
      if (impersonation.session.refreshToken) await this.revokeQuietly(impersonation.session.refreshToken);
      return over({});
    }
    const now = nowSec();
    // Past its deadline its family has expired at Bouncer too: nothing to revoke.
    if (now >= impersonation.deadline) return over({ impersonationEnded: true });

    let session = impersonation.session;
    const setCookie = [...own.setCookie];
    const due = Math.min(session.verifiedAt + IMPERSONATION_REFRESH_AFTER_SEC, session.claimsExp);
    if (now >= due) {
      if (options.refresh === false) {
        // Cannot verify it without Bouncer: signed out for this read, ended by nothing.
        if (now >= session.claimsExp) return unverified();
      } else {
        const outcome = await this.refreshSession(session);
        // Bouncer ended it (its family is revoked there already).
        if (outcome.status === "ended") return over({ impersonationEnded: true });
        if (outcome.status === "unavailable") {
          // Signed out for this request, the impersonation kept for a retry, and the admin's own
          // session (perhaps just rotated) still saved: losing its cookie would replay a spent token.
          if (nowSec() >= session.claimsExp) return unverified();
        } else {
          const refreshed = outcome.session;
          const discard = async () => {
            if (refreshed.refreshToken) await this.revokeQuietly(refreshed.refreshToken);
            return over({ impersonationEnded: true });
          };
          // Still the same admin acting, or nothing at all.
          if (refreshed.user.act?.sub !== impersonation.actorSub) return discard();
          try {
            setCookie.push(await this.impersonationCookie({ ...impersonation, session: refreshed }));
          } catch (err) {
            // Its claims grew past what a cookie holds: the rotated family cannot be kept.
            if (err instanceof BouncerError && err.code === "session_too_large") return discard();
            throw err;
          }
          session = refreshed;
        }
      }
    }
    return {
      user: session.user,
      sessionId: session.sessionId,
      ended: false,
      actor: own.source!.session.user,
      impersonationEnded: false,
      sessionMismatch: false,
      setCookie,
    };
  }

  /**
   * Re-scopes the request's cookie session to `organizationId` (one the user belongs to) from
   * server code. A refusal leaves the session as it was and throws a `BouncerError`: Bouncer
   * checks the organization before it spends the refresh token.
   */
  async switchOrganization(request: Request, organizationId: string): Promise<BouncerSessionResult> {
    this.sealerFor("switchOrganization");
    const { source } = await this.readSession(request, {});
    if (!source) return this.noSession();
    if (source.mode === "token") {
      throw new BouncerError(
        "invalid_request",
        `A token-mode session switches organization with POST ${this.basePath}/switch-org`,
      );
    }
    if (await this.isImpersonating(request, source)) {
      throw new BouncerError("impersonating", "An impersonation stays in its organization: stop it first", 409);
    }
    const outcome = await this.refreshSession(source.session, organizationId);
    if (outcome.status === "unavailable") throw outcome.error;
    if (outcome.status === "ended") throw new BouncerError(outcome.error, `Switching to organization ${organizationId} was refused`, 403);
    return {
      user: outcome.session.user,
      sessionId: outcome.session.sessionId,
      ended: false,
      actor: null,
      impersonationEnded: false,
      sessionMismatch: false,
      setCookie: [await this.sessionCookie(outcome.session)],
    };
  }

  /**
   * Gets an access token for another app (one of `web.additionalResources`, whose policy trusts this
   * app) from the request's own session, by RFC 8693 token exchange. It reads the session as
   * `getSession` does, but never refreshes it: Bouncer does not rotate the refresh token it is
   * exchanged for, so nothing changes and there is no cookie to send back. A request whose session
   * `getSession` just refreshed still carries the previous token, which Bouncer accepts for 30
   * seconds after a rotation. Past that, Bouncer takes a rotated token for a replay and revokes the
   * whole sign-in, as a refresh with it would: exchange only with the session a request carries now,
   * never one held from earlier (e.g. a long-lived WebSocket's upgrade request).
   *
   * Throws a `BouncerError`: `session_ended` (401) without a session `getSession` would accept,
   * `impersonating` (409) while the request carries an impersonation (Bouncer delegates nothing
   * then; one that ended counts until `getSession` clears its cookie), `invalid_grant` (400) for a
   * session with no refresh token, and Bouncer's own refusal otherwise (e.g. `invalid_target` for
   * an app this sign-in did not approve, or that no longer trusts this one).
   */
  private async readExchangeableRefreshToken(request: Request, operation: string): Promise<string> {
    this.sealerFor(operation);
    const { source } = await this.readSession(request, {});
    // A token-mode session past its refresh_at may already have been rotated: getSession refuses
    // it, and presenting a rotated token past Bouncer's overlap would revoke the user's sign-in.
    if (!source || (source.mode === "token" && !this.isFresh(source.session, nowSec()))) {
      throw new BouncerError("session_ended", "The request carries no signed-in session to exchange", 401);
    }
    if (source.mode === "cookie" && this.carriesImpersonationCookie(request)) {
      throw new BouncerError("impersonating", "Bouncer delegates nothing during an impersonation: stop it first", 409);
    }
    const { refreshToken } = source.session;
    if (!refreshToken) {
      throw new BouncerError("invalid_grant", "This session has no refresh token to exchange (signed in without offlineAccess)", 400);
    }
    return refreshToken;
  }

  async exchangeSessionForApp(request: Request, params: ExchangeSessionForAppParams): Promise<ExchangeForAppResult> {
    const refreshToken = await this.readExchangeableRefreshToken(request, "exchangeSessionForApp");
    return this.client.exchangeForApp({ ...params, refreshToken });
  }

  async createSessionHandoffCode(
    request: Request,
    params: CreateSessionHandoffCodeParams,
  ): Promise<CreateHandoffCodeResult> {
    const refreshToken = await this.readExchangeableRefreshToken(request, "createSessionHandoffCode");
    return this.client.createHandoffCode({ ...params, refreshToken });
  }

  private noSession(): BouncerSessionResult {
    return { user: null, sessionId: null, ended: false, actor: null, impersonationEnded: false, sessionMismatch: false, setCookie: [] };
  }

  /** Whether the request carries a live-looking impersonation of its own admin session. */
  private async isImpersonating(request: Request, own: SessionSource): Promise<boolean> {
    const impersonation = await this.readImpersonation(request);
    return impersonation !== null && this.isBound(impersonation, own) && nowSec() < impersonation.deadline;
  }

  private async sessionRoute(request: Request): Promise<Response> {
    let result: BouncerSessionResult;
    try {
      result = await this.getSession(request);
    } catch (err) {
      if (!(err instanceof BouncerError) && !(err instanceof TypeError)) throw err;
      return json({ error: "temporarily_unavailable" }, 503);
    }
    return withCookies(json({ user: result.user, actor: result.actor }, result.user ? 200 : 401), result.setCookie);
  }

  /** `{ user, session, refresh_at }` for a token-mode client. */
  private async tokenSessionBody(session: SessionPayload): Promise<TokenSessionResponse> {
    return {
      user: session.user,
      session: await this.sealer.seal("session", sealedSession(session), session.exp),
      refresh_at: this.refreshDue(session),
    };
  }

  private async refreshRoute(request: Request): Promise<Response> {
    const token = bearerToken(request);
    const session = token?.startsWith(SEALED_PREFIX)
      ? this.validSession(await this.sealer.open<SealedSession>("session", token, nowSec()))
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
    if (source.mode === "cookie" && (await this.isImpersonating(request, source))) {
      return json({ error: "impersonating", error_description: "An impersonation stays in its organization: stop it first" }, 409);
    }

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
    // A browser sign-out clears this app's cookie, so it must come from the
    // origin's own pages even when no cookie came along (a cross-site POST leaves it out).
    if (source?.mode !== "token" && !this.cookieSessions) return json({ error: "session_ended" }, 401);
    if (source?.mode !== "token" && !this.fromOwnPage(request, request.method === "GET")) {
      return json({ error: "forbidden" }, 403);
    }
    // Sign-out completes locally even when a revocation call fails: the app's cookies are cleared
    // and Bouncer's own browser session is left intact.
    const impersonation = source?.mode === "token" ? null : await this.readImpersonation(request);
    await Promise.all([
      source?.session.refreshToken ? this.revokeQuietly(source.session.refreshToken) : null,
      impersonation?.session.refreshToken ? this.revokeQuietly(impersonation.session.refreshToken) : null,
    ]);
    const afterLogoutUrl = new URL(this.afterLogoutPath, this.client.origin).toString();
    if (source?.mode === "token") {
      const logoutUrl = await this.client.createLogoutUrl({
        postLogoutRedirectUri: afterLogoutUrl,
      });
      const body: TokenLogoutResponse = { logged_out: true, logout_url: logoutUrl };
      return json(body);
    }
    return redirect(afterLogoutUrl, 303, [this.clearSessionCookie(), this.clearImpersonationCookie()]);
  }

  // -------------------------------------------------------------------------
  // Impersonation (docs/impersonation-design.md)
  // -------------------------------------------------------------------------

  /** `<basePath>/impersonate` with the given query: an admin's "Act as" link. */
  impersonationPath(options: { sub?: string; organizationId?: string; returnTo?: string } = {}): string {
    const params = new URLSearchParams();
    if (options.sub) params.set("sub", options.sub);
    if (options.organizationId) params.set("organization_id", options.organizationId);
    if (options.returnTo) params.set("return_to", options.returnTo);
    const query = params.toString();
    return `${this.basePath}/impersonate${query ? `?${query}` : ""}`;
  }

  /**
   * Sends an admin to Bouncer to start an impersonation. Changes nothing here besides the
   * sign-in's state cookie (a prefetch or a cancelled picker leaves any live one alone): the
   * callback replaces it only once the new one is issued.
   */
  private async impersonate(request: Request): Promise<Response> {
    // Bouncer's page and its confirmation are the consent; a cross-site link is refused anyway.
    if (request.headers.get("Sec-Fetch-Site") === "cross-site") return json({ error: "forbidden" }, 403);
    const url = new URL(request.url);
    const params = url.searchParams;
    const { source } = await this.readSession(request, {});
    if (source?.mode !== "cookie") {
      // Sign in first, then come back here.
      return redirect(`${this.basePath}/login?${new URLSearchParams({ return_to: `${url.pathname}${url.search}` })}`, 302);
    }
    const auth = await this.client.createImpersonationUrl({
      redirectUri: this.redirectUri,
      ...(params.get("sub") ? { targetSub: params.get("sub")! } : {}),
      ...(params.get("organization_id") ? { organizationId: params.get("organization_id")! } : {}),
    });
    const payload: Omit<StatePayload, "exp"> = {
      state: auth.state,
      codeVerifier: auth.codeVerifier,
      returnTo: this.returnTo(params.get("return_to")),
      impersonate: { actorSessionId: source.session.sessionId, nonce: auth.nonce },
    };
    const sealed = await this.sealer.seal("state", payload, nowSec() + STATE_TTL_SEC);
    return redirect(auth.url, 302, [this.cookie(this.stateCookieName(auth.state), sealed, STATE_TTL_SEC, false)]);
  }

  /**
   * Ends the request's impersonation (revoking it at Bouncer) and returns the admin's own session.
   * A failed revocation throws and keeps the cookie, so stopping can be retried: clearing it would
   * leave the impersonation live at Bouncer with no way to end it from here.
   */
  async stopImpersonation(request: Request): Promise<BouncerSessionResult> {
    this.sealerFor("stopImpersonation");
    const impersonation = await this.readImpersonation(request);
    if (impersonation?.session.refreshToken) await this.client.revokeToken(impersonation.session.refreshToken);
    const own = await this.resolveSession(request, {});
    return {
      user: own.source?.mode === "cookie" ? own.source.session.user : null,
      sessionId: own.source?.mode === "cookie" ? own.source.session.sessionId : null,
      ended: own.ended,
      actor: null,
      impersonationEnded: impersonation !== null,
      sessionMismatch: false,
      setCookie: [...own.setCookie, this.clearImpersonationCookie()],
    };
  }

  private async stopImpersonationRoute(request: Request): Promise<Response> {
    if (!this.fromOwnPage(request, false)) return json({ error: "forbidden" }, 403);
    const fields = await readFields(request);
    let result: BouncerSessionResult;
    try {
      result = await this.stopImpersonation(request);
    } catch (err) {
      if (!(err instanceof BouncerError) && !(err instanceof TypeError)) throw err;
      // Not stopped: the cookie stays, so the admin can try again.
      return json({ error: "temporarily_unavailable", error_description: "Could not stop the impersonation: try again" }, 503);
    }
    if (fields.return_to !== undefined) return redirect(this.returnTo(fields.return_to), 303, result.setCookie);
    return withCookies(json({ user: result.user }), result.setCookie);
  }

  private async impersonationCookie(payload: ImpersonationPayload): Promise<string> {
    const exp = payload.deadline + IMPERSONATION_COOKIE_GRACE_SEC;
    return this.sessionCookieWithin("impersonation", this.impersonationCookieName, exp, (keepAvatar) =>
      this.sealer.seal("impersonation", { ...payload, session: sealedSession(payload.session, keepAvatar) }, exp),
    );
  }

  private clearImpersonationCookie(): string {
    return this.clearCookie(this.impersonationCookieName, true);
  }

  // -------------------------------------------------------------------------
  // Device login (proxied for a browser or extension)
  // -------------------------------------------------------------------------

  /**
   * Starts a device login for the page or extension asking. Its body may name `return_uri` (one of
   * the app's `deviceReturnUris`, which Bouncer checks) and `device_name`, both shown on Bouncer's
   * approval page; neither is a secret, and nothing here signs anyone in.
   */
  private async deviceStart(request: Request): Promise<Response> {
    const fields = await readFields(request);
    let device;
    try {
      device = await this.client.startDeviceLogin({
        offlineAccess: this.offlineAccess,
        additionalResources: this.additionalResources,
        ...(fields.return_uri !== undefined ? { returnUri: fields.return_uri } : {}),
        ...(fields.device_name !== undefined ? { deviceName: fields.device_name } : {}),
      });
    } catch (err) {
      const failure = bouncerFailure(err);
      return json({ error: failure.error, ...(failure.description ? { error_description: failure.description } : {}) }, failure.status);
    }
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
      const failure = bouncerFailure(err);
      return respond({ status: "error", error: failure.error, error_description: failure.description }, failure.status);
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
    return this.sessionCookieWithin("session", this.sessionCookieName, session.exp, (keepAvatar) =>
      this.sealer.seal("session", sealedSession(session, keepAvatar), session.exp),
    );
  }

  /**
   * A session or impersonation cookie (`seal` builds its value), within the cookie limit: the
   * avatar is optional, so one that alone pushes the cookie over is left out of it (that session's
   * `user.avatar` is then unset). Too large even without it is `session_too_large`.
   */
  private async sessionCookieWithin(
    what: "session" | "impersonation",
    name: string,
    exp: number,
    seal: (keepAvatar: boolean) => Promise<string>,
  ): Promise<string> {
    const build = async (keepAvatar: boolean) => this.cookie(name, await seal(keepAvatar), exp - nowSec(), true);
    let cookie = await build(true);
    if (cookie.length > MAX_COOKIE_BYTES) cookie = await build(false);
    if (cookie.length > MAX_COOKIE_BYTES) {
      throw new BouncerError(
        "session_too_large",
        `The ${what} cookie is ${cookie.length} bytes, over the ${MAX_COOKIE_BYTES}-byte cookie limit (too many roles or permissions?)`,
      );
    }
    return cookie;
  }
}
