import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  type BouncerClientConfig,
  BouncerError,
  BouncerTokenClient,
  type BouncerUser,
  base64UrlEncode,
  createBouncerClientCache,
} from "../src/index.js";
import { type AvatarSpec, avatarColor, avatarUrl } from "../src/avatar.js";
import { WebSealer } from "../src/web-seal.js";
import {
  type FakeRoute,
  decodeVerifiedJws,
  fakeBouncer,
  fixtureKemJwk,
  formOf,
  generateTestKeyPair,
  isolatedClient,
  json,
  requestUrl,
  signJwt,
} from "./helpers.js";

const ISSUER = "https://bouncer.test";
const ORIGIN = "https://app.example.com";
const SEED = new Uint8Array(32).fill(7);
const NOW = Date.parse("2026-12-05T12:00:00Z");
const NOW_SEC = NOW / 1000;
const SESSION_MAX_AGE = 30 * 24 * 60 * 60;
const CLEAR_SESSION = "__Host-bouncer_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax; Secure";
const CLEAR_IMPERSONATION = "__Host-bouncer_impersonation=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax; Secure";

/** A session result's fields while no impersonation is involved. */
const NO_IMPERSONATION = { actor: null, impersonationEnded: false, sessionMismatch: false };
const MEMBER_CLAIMS = { app_role: "admin", role: "member", roles: ["member"], permissions: ["docs:read"] };
const MEMBER_USER: BouncerUser = {
  sub: "usr_1",
  role: "member",
  roles: ["member"],
  permissions: ["docs:read"],
  appRole: "admin",
  isAdmin: true,
  waitlisted: false,
  act: null,
};

let keys: Awaited<ReturnType<typeof generateTestKeyPair>>;

beforeEach(async () => {
  vi.useFakeTimers({ now: NOW, toFake: ["Date"] });
  keys ??= await generateTestKeyPair();
});

afterEach(() => {
  vi.useRealTimers();
});

/** An ID token for usr_1 issued now (by the faked clock), valid for an hour. */
function idToken(claims: Record<string, unknown> = MEMBER_CLAIMS): Promise<string> {
  const iat = Math.floor(Date.now() / 1000);
  return signJwt({ iss: ISSUER, sub: "usr_1", aud: ORIGIN, iat, exp: iat + 3600, ...claims }, keys.privateKey);
}

async function tokens(refreshToken: string | null, claims?: Record<string, unknown>) {
  return json({
    access_token: "at",
    token_type: "Bearer",
    expires_in: 3600,
    scope: refreshToken ? "openid offline_access" : "openid",
    id_token: await idToken(claims),
    ...(refreshToken ? { refresh_token: refreshToken } : {}),
  });
}

/** A web app wired to a fake Bouncer: JWKS plus the given routes. */
function webApp(routes: Record<string, FakeRoute> = {}, config: Partial<BouncerClientConfig> = {}) {
  const bouncer = fakeBouncer(ISSUER, {
    "GET /.well-known/jwks.json": () => json({ keys: [keys.publicJwk, fixtureKemJwk] }),
    ...routes,
  });
  const client = isolatedClient({
    issuer: ISSUER,
    origin: ORIGIN,
    originKey: { seed: SEED },
    name: "My App",
    fetch: bouncer.fetchImpl,
    ...config,
  });
  return { client, requests: bouncer.requests };
}

type WebClient = ReturnType<typeof webApp>["client"];

function setCookies(res: Response): string[] {
  return res.headers.getSetCookie();
}

/** The `name=value` part of a `Set-Cookie` value, as a browser sends it back. */
function cookiePair(setCookie: string): string {
  return setCookie.split(";")[0];
}

function get(path: string, headers: HeadersInit = {}): Request {
  return new Request(`${ORIGIN}${path}`, { headers });
}

function post(path: string, body: Record<string, string>, headers: HeadersInit = {}): Request {
  return new Request(`${ORIGIN}${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...headers },
    body: JSON.stringify(body),
  });
}

async function handle(client: WebClient, request: Request): Promise<Response> {
  const res = await client.handleRequest(request);
  if (!res) throw new Error(`no response for ${request.method} ${request.url}`);
  return res;
}

function stateOf(login: Response): string {
  return new URL(login.headers.get("Location")!).searchParams.get("state")!;
}

/** Signs in through /auth/login and /auth/callback; returns both responses and the session cookie pair. */
async function signIn(client: WebClient, returnTo = "/docs?x=1") {
  const login = await handle(client, get(`/auth/login?return_to=${encodeURIComponent(returnTo)}`));
  const callback = await handle(
    client,
    get(`/auth/callback?code=code_1&state=${stateOf(login)}`, { Cookie: cookiePair(setCookies(login)[0]) }),
  );
  return { login, callback, session: cookiePair(setCookies(callback)[1] ?? "") };
}

describe("sign-in routes", () => {
  it("redirects to Bouncer with PKCE and offline access, sealing the state in a per-sign-in cookie", async () => {
    const { client } = webApp();
    const res = await handle(
      client,
      get("/auth/login?return_to=%2Fdocs&prompt=login&login_hint=a%40b.com&organization_id=org_1"),
    );

    expect(res.status).toBe(302);
    expect(res.headers.get("Cache-Control")).toBe("no-store");
    const location = new URL(res.headers.get("Location")!);
    const state = stateOf(res);
    expect(`${location.origin}${location.pathname}`).toBe(`${ISSUER}/oauth/authorize`);
    expect(Object.fromEntries(location.searchParams)).toEqual({
      response_type: "code",
      client_id: ORIGIN,
      redirect_uri: `${ORIGIN}/auth/callback`,
      scope: "openid offline_access",
      state,
      code_challenge: expect.stringMatching(/^[A-Za-z0-9_-]{43}$/),
      code_challenge_method: "S256",
      prompt: "login",
      login_hint: "a@b.com",
      organization_id: "org_1",
    });
    expect(setCookies(res)).toEqual([
      expect.stringMatching(
        new RegExp(
          `^__Host-bouncer_state_${state.slice(0, 16)}=bws1\\.[A-Za-z0-9_-]+; Path=/; Max-Age=600; HttpOnly; SameSite=Lax; Secure$`,
        ),
      ),
    ]);
  });

  it("passes prompt=select_account through (a Switch account link), and no prompt Bouncer lacks", async () => {
    const { client } = webApp();
    const promptOf = (res: Response) => new URL(res.headers.get("Location")!).searchParams.get("prompt");
    expect(promptOf(await handle(client, get("/auth/login?prompt=select_account")))).toBe("select_account");
    expect(promptOf(await handle(client, get("/auth/login?prompt=none")))).toBeNull();
  });

  it("exchanges the code with the sealed verifier and a client assertion, then sets the session", async () => {
    const { client, requests } = webApp({ "POST /oauth/token": () => tokens("rt_1") });
    const { login, callback, session } = await signIn(client);

    const exchange = formOf(requests.find((r) => r.url === `${ISSUER}/oauth/token`)!);
    expect(exchange).toEqual({
      grant_type: "authorization_code",
      code: "code_1",
      redirect_uri: `${ORIGIN}/auth/callback`,
      code_verifier: expect.any(String),
      client_id: ORIGIN,
      client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
      client_assertion: expect.any(String),
    });
    const verifierHash = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(exchange.code_verifier));
    expect(base64UrlEncode(verifierHash)).toBe(new URL(login.headers.get("Location")!).searchParams.get("code_challenge"));
    const wellKnown = await client.getWellKnownBouncerJson();
    expect(decodeVerifiedJws(exchange.client_assertion, wellKnown.keys[0].public_key).signed).toBe(true);

    expect(callback.status).toBe(302);
    expect(callback.headers.get("Location")).toBe(`${ORIGIN}/docs?x=1`);
    const stateName = cookiePair(setCookies(login)[0]).split("=")[0];
    expect(setCookies(callback)).toEqual([
      `${stateName}=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax; Secure`,
      expect.stringMatching(
        new RegExp(
          `^__Host-bouncer_session=bws1\\.[A-Za-z0-9_-]+; Path=/; Max-Age=${SESSION_MAX_AGE}; HttpOnly; SameSite=Lax; Secure$`,
        ),
      ),
    ]);
    expect(await client.getSession(get("/", { Cookie: session }))).toEqual({ user: MEMBER_USER, sessionId: expect.any(String), ended: false, ...NO_IMPERSONATION, setCookie: [] });
  });

  it("refuses a callback whose state has no matching cookie", async () => {
    const { client, requests } = webApp();
    const res = await handle(client, get("/auth/callback?code=c&state=forged"));
    expect(res.status).toBe(302);
    expect(res.headers.get("Location")).toBe(`${ORIGIN}/?bouncer_error=invalid_state`);
    expect(requests).toEqual([]);
  });

  it("refuses a state cookie from a sign-in ten minutes old", async () => {
    const { client } = webApp();
    const login = await handle(client, get("/auth/login"));
    vi.setSystemTime(NOW + 600_000);
    const res = await handle(
      client,
      get(`/auth/callback?code=c&state=${stateOf(login)}`, { Cookie: cookiePair(setCookies(login)[0]) }),
    );
    expect(res.headers.get("Location")).toBe(`${ORIGIN}/?bouncer_error=invalid_state`);
  });

  it("sends Bouncer's error back to return_to as bouncer_error", async () => {
    const { client } = webApp({ "POST /oauth/token": () => json({ error: "invalid_grant" }, 400) });
    const login = await handle(client, get("/auth/login?return_to=%2Fdocs%3Fx%3D1"));
    const cookie = { Cookie: cookiePair(setCookies(login)[0]) };

    const denied = await handle(client, get(`/auth/callback?error=access_denied&state=${stateOf(login)}`, cookie));
    expect(denied.headers.get("Location")).toBe(`${ORIGIN}/docs?x=1&bouncer_error=access_denied`);

    const failed = await handle(client, get(`/auth/callback?code=c&state=${stateOf(login)}`, cookie));
    expect(failed.headers.get("Location")).toBe(`${ORIGIN}/docs?x=1&bouncer_error=invalid_grant`);
    expect(setCookies(failed)).toHaveLength(1);
  });

  it("lands a sign-in Bouncer could not complete on errorPath, naming the intended return_to", async () => {
    const { client } = webApp(
      {
        "POST /oauth/token": () => {
          throw new TypeError("fetch failed");
        },
      },
      { web: { errorPath: "/signin-error" } },
    );
    const login = await handle(client, get("/auth/login?return_to=%2Fdocs"));
    const failed = await handle(
      client,
      get(`/auth/callback?code=c&state=${stateOf(login)}`, { Cookie: cookiePair(setCookies(login)[0]) }),
    );
    expect(failed.headers.get("Location")).toBe(
      `${ORIGIN}/signin-error?bouncer_error=temporarily_unavailable&return_to=${encodeURIComponent(`${ORIGIN}/docs`)}`,
    );
  });

  it("lands only on its own origin, whatever return_to says", async () => {
    const { client } = webApp({ "POST /oauth/token": () => tokens("rt_1") });
    for (const evil of ["//evil.com/x", "https://evil.com/x", "/\\evil.com", "javascript:alert(1)", "https://sub.app.example.com/"]) {
      const { callback } = await signIn(client, evil);
      expect(callback.headers.get("Location")).toBe(`${ORIGIN}/`);
    }
    // A path that normalizes to "//evil.com" stays on the origin: landings are absolute URLs
    const { callback: dotted } = await signIn(client, "/a/..//evil.com/x");
    expect(dotted.headers.get("Location")).toBe(`${ORIGIN}//evil.com/x`);
    const { callback } = await signIn(client, `${ORIGIN}/a?b=c#d`);
    expect(callback.headers.get("Location")).toBe(`${ORIGIN}/a?b=c#d`);
  });

  it("drops a return_to too long for the state cookie rather than lose the sign-in", async () => {
    const { client } = webApp({ "POST /oauth/token": () => tokens("rt_1") });
    const { login, callback } = await signIn(client, `/${"x".repeat(5000)}`);
    expect(setCookies(login)[0].length).toBeLessThanOrEqual(4096);
    expect(callback.headers.get("Location")).toBe(`${ORIGIN}/`);
  });
});

describe("sessions", () => {
  it("trusts verified claims for refreshAfterSec, then rotates the refresh token with an assertion", async () => {
    const { client, requests } = webApp({
      "POST /oauth/token": (_req, call) =>
        call === 1 ? tokens("rt_1") : tokens("rt_2", { ...MEMBER_CLAIMS, app_role: "member" }),
    });
    const { session } = await signIn(client);
    const tokenCalls = () => requests.filter((r) => r.url === `${ISSUER}/oauth/token`);

    vi.setSystemTime(NOW + 299_000);
    expect(await client.getSession(get("/", { Cookie: session }))).toEqual({ user: MEMBER_USER, sessionId: expect.any(String), ended: false, ...NO_IMPERSONATION, setCookie: [] });
    expect(tokenCalls()).toHaveLength(1);

    vi.setSystemTime(NOW + 300_000);
    expect(await client.getSession(get("/", { Cookie: session }))).toEqual({
      user: { ...MEMBER_USER, appRole: "member", isAdmin: false },
      sessionId: expect.any(String), ended: false, ...NO_IMPERSONATION,
      setCookie: [expect.stringMatching(/^__Host-bouncer_session=bws1\./)],
    });
    expect(formOf(tokenCalls()[1])).toEqual({
      grant_type: "refresh_token",
      refresh_token: "rt_1",
      client_id: ORIGIN,
      client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
      client_assertion: expect.any(String),
    });
  });

  it("ends the session and clears the cookie when Bouncer refuses the refresh", async () => {
    const { client } = webApp({
      "POST /oauth/token": (_req, call) => (call === 1 ? tokens("rt_1") : json({ error: "invalid_grant" }, 400)),
    });
    const { session } = await signIn(client);
    vi.setSystemTime(NOW + 300_000);
    expect(await client.getSession(get("/", { Cookie: session }))).toEqual({ user: null, sessionId: null, ended: true, ...NO_IMPERSONATION, setCookie: [CLEAR_SESSION] });
  });

  it("keeps the session while Bouncer is unavailable and its claims are unexpired, then fails", async () => {
    const { client } = webApp({
      "POST /oauth/token": (_req, call) => (call === 1 ? tokens("rt_1") : json({ error: "server_error" }, 503)),
    });
    const { session } = await signIn(client);

    vi.setSystemTime(NOW + 3_599_000);
    expect(await client.getSession(get("/", { Cookie: session }))).toEqual({ user: MEMBER_USER, sessionId: expect.any(String), ended: false, ...NO_IMPERSONATION, setCookie: [] });

    vi.setSystemTime(NOW + 3_600_000);
    await expect(client.getSession(get("/", { Cookie: session }))).rejects.toMatchObject({
      code: "server_error",
      status: 503,
    });
  });

  it("does not return claims that expired while a failed refresh was in flight", async () => {
    const { client } = webApp({
      "POST /oauth/token": (_req, call) => {
        if (call === 1) return tokens("rt_1");
        vi.setSystemTime(NOW + 3_600_000);
        return json({ error: "server_error" }, 503);
      },
    });
    const { session } = await signIn(client);
    vi.setSystemTime(NOW + 3_599_000);
    await expect(client.getSession(get("/", { Cookie: session }))).rejects.toMatchObject({ code: "server_error" });
  });

  it("keeps the session when a refresh fails for a reason that is not a verdict on the user's grant", async () => {
    const { client } = webApp({
      "POST /oauth/token": (_req, call) =>
        call === 1 ? tokens("rt_1") : json({ error: "invalid_client", error_description: "Unknown key" }, 401),
    });
    const { session } = await signIn(client);
    vi.setSystemTime(NOW + 300_000);
    expect(await client.getSession(get("/", { Cookie: session }))).toEqual({ user: MEMBER_USER, sessionId: expect.any(String), ended: false, ...NO_IMPERSONATION, setCookie: [] });
    vi.setSystemTime(NOW + 3_600_000);
    const res = await handle(client, get("/auth/session", { Cookie: session }));
    expect(res.status).toBe(503);
    expect(await res.json()).toEqual({ error: "temporarily_unavailable" });
  });

  it("reads without calling Bouncer when refresh is false, until the claims expire", async () => {
    const { client, requests } = webApp({ "POST /oauth/token": () => tokens("rt_1") });
    const { session } = await signIn(client);
    vi.setSystemTime(NOW + 3_599_000);
    expect(await client.getSession(get("/", { Cookie: session }), { refresh: false })).toEqual({
      user: MEMBER_USER,
      sessionId: expect.any(String), ended: false, ...NO_IMPERSONATION,
      setCookie: [],
    });
    vi.setSystemTime(NOW + 3_600_000);
    expect(await client.getSession(get("/", { Cookie: session }), { refresh: false })).toEqual({
      user: null,
      sessionId: null, ended: false, ...NO_IMPERSONATION,
      setCookie: [],
    });
    expect(requests.filter((r) => r.url === `${ISSUER}/oauth/token`)).toHaveLength(1);
  });

  it("keeps a session without a refresh token until its ID token expires, without calling Bouncer", async () => {
    const { client, requests } = webApp({ "POST /oauth/token": () => tokens(null) });
    const { callback, session } = await signIn(client);
    expect(setCookies(callback)[1]).toMatch(/; Max-Age=3600; /);
    vi.setSystemTime(NOW + 3_599_000);
    expect(await client.getSession(get("/", { Cookie: session }))).toMatchObject({ user: MEMBER_USER, ended: false });
    vi.setSystemTime(NOW + 3_600_000);
    expect(await client.getSession(get("/", { Cookie: session }))).toEqual({
      user: null,
      sessionId: null,
      ended: false, ...NO_IMPERSONATION,
      setCookie: [CLEAR_SESSION],
    });
    expect(requests.filter((r) => r.url === `${ISSUER}/oauth/token`)).toHaveLength(1);
  });

  it("never opens a session sealed without a session id", async () => {
    const { client } = webApp();
    const legacy = await new WebSealer(SEED, Promise.resolve(ORIGIN)).seal(
      "session",
      { user: MEMBER_USER, verifiedAt: NOW_SEC, claimsExp: NOW_SEC + 3600 },
      NOW_SEC + 3600,
    );
    expect(await client.getSession(get("/", { Cookie: `__Host-bouncer_session=${legacy}` }))).toEqual({
      user: null,
      sessionId: null,
      ended: false, ...NO_IMPERSONATION,
      setCookie: [CLEAR_SESSION],
    });
  });

  it("clears a cookie that does not open, and never opens a value sealed for another purpose", async () => {
    const { client } = webApp({ "POST /oauth/token": () => tokens("rt_1") });
    const { login, session } = await signIn(client);

    const value = session.slice("__Host-bouncer_session=".length);
    const flipped = `${value.slice(0, 10)}${value[10] === "A" ? "B" : "A"}${value.slice(11)}`;
    expect(await client.getSession(get("/", { Cookie: `__Host-bouncer_session=${flipped}` }))).toEqual({
      user: null,
      sessionId: null, ended: false, ...NO_IMPERSONATION,
      setCookie: [CLEAR_SESSION],
    });

    const stateValue = cookiePair(setCookies(login)[0]).split("=")[1];
    expect(await client.getSession(get("/", { Cookie: `__Host-bouncer_session=${stateValue}` }))).toEqual({
      user: null,
      sessionId: null, ended: false, ...NO_IMPERSONATION,
      setCookie: [CLEAR_SESSION],
    });
    expect(await client.getSession(get("/"))).toEqual({ user: null, sessionId: null, ended: false, ...NO_IMPERSONATION, setCookie: [] });
  });

  it("serves the user at /auth/session, 401 when signed out", async () => {
    const { client } = webApp({ "POST /oauth/token": () => tokens("rt_1") });
    const { session } = await signIn(client);
    const signedIn = await handle(client, get("/auth/session", { Cookie: session }));
    expect(signedIn.status).toBe(200);
    expect(signedIn.headers.get("Cache-Control")).toBe("no-store");
    expect(await signedIn.json()).toEqual({ user: MEMBER_USER, actor: null });
    const signedOut = await handle(client, get("/auth/session"));
    expect(signedOut.status).toBe(401);
    expect(await signedOut.json()).toEqual({ user: null, actor: null });
  });

  describe("avatar", () => {
    const spec: AvatarSpec = {
      style: "critter",
      shape: "circle",
      palette: ["#ff8fab", "#ffb26b", "#ffd166", "#7fdc9b", "#5ccfe6", "#8fa8ff", "#c39bff", "#ff9ecf"],
      seed: "AAECAwQFBgcICQoLDA0ODw",
    };
    const avatarClaims = {
      avatar: { v: 1, ...spec, color: avatarColor(spec) },
      picture: avatarUrl(ISSUER, spec),
    };
    const avatar = { ...spec, url: avatarUrl(ISSUER, spec), color: avatarColor(spec) };

    /** The callback's session cookie for claims carrying `extra`, or the error it throws. */
    async function callbackCookie(extra: Record<string, unknown>): Promise<string | BouncerError> {
      const { client } = webApp({ "POST /oauth/token": () => tokens("rt_1", { ...MEMBER_CLAIMS, ...extra }) });
      const login = await handle(client, get("/auth/login"));
      try {
        const res = await handle(
          client,
          get(`/auth/callback?code=c&state=${stateOf(login)}`, { Cookie: cookiePair(setCookies(login)[0]) }),
        );
        return setCookies(res)[1];
      } catch (err) {
        if (err instanceof BouncerError) return err;
        throw err;
      }
    }

    it("seals the avatar's spec only, and rebuilds its url and color", async () => {
      const { client } = webApp({ "POST /oauth/token": () => tokens("rt_1", { ...MEMBER_CLAIMS, ...avatarClaims }) });
      const { session } = await signIn(client);
      expect((await client.getSession(get("/", { Cookie: session }))).user).toEqual({ ...MEMBER_USER, avatar });
      const opened = await new WebSealer(SEED, Promise.resolve(ORIGIN)).open<{ exp: number; user: Record<string, unknown> }>(
        "session",
        session.split("=")[1],
        NOW_SEC,
      );
      expect(opened?.user.avatar).toEqual(spec);
    });

    it("leaves out an avatar that alone would push the cookie over the limit", async () => {
      // The longest permission a session without an avatar still fits.
      let lo = 0;
      let hi = 4096;
      while (lo < hi) {
        const mid = Math.ceil((lo + hi) / 2);
        if (typeof (await callbackCookie({ permissions: ["p".repeat(mid)] })) === "string") lo = mid;
        else hi = mid - 1;
      }
      const permissions = ["p".repeat(lo)];
      const cookie = await callbackCookie({ permissions, ...avatarClaims });
      expect(typeof cookie).toBe("string");
      expect((cookie as string).length).toBeLessThanOrEqual(4096);

      const { client } = webApp({ "POST /oauth/token": () => tokens("rt_1", { ...MEMBER_CLAIMS, permissions, ...avatarClaims }) });
      const { session } = await signIn(client);
      const { user } = await client.getSession(get("/", { Cookie: session }));
      expect(user?.permissions).toEqual(permissions);
      expect(user?.avatar).toBeUndefined();
    });
  });

  it("refuses a session cookie over the 4096-byte limit", async () => {
    const permissions = Array.from({ length: 300 }, (_, i) => `permission:${i}`);
    const { client } = webApp({ "POST /oauth/token": () => tokens("rt_1", { ...MEMBER_CLAIMS, permissions }) });
    const login = await handle(client, get("/auth/login"));
    const err = await client
      .handleRequest(get(`/auth/callback?code=c&state=${stateOf(login)}`, { Cookie: cookiePair(setCookies(login)[0]) }))
      .catch((e: unknown) => e);
    expect(err).toBeInstanceOf(BouncerError);
    expect((err as BouncerError).code).toBe("session_too_large");
  });
});

describe("sign-out and org switching", () => {
  it("revokes the refresh token, clears cookies, and redirects to afterLogoutPath without Bouncer logout", async () => {
    const { client, requests } = webApp({
      "POST /oauth/token": () => tokens("rt_1"),
      "POST /oauth/revoke": () => json({ revoked: true }),
    });
    const { session } = await signIn(client);
    const res = await handle(
      client,
      new Request(`${ORIGIN}/auth/logout`, { method: "POST", headers: { Cookie: session, Origin: ORIGIN } }),
    );
    expect(res.status).toBe(303);
    expect(res.headers.get("Location")).toBe(`${ORIGIN}/`);
    // Sign-out clears everything: the session and any impersonation.
    expect(setCookies(res)).toEqual([CLEAR_SESSION, CLEAR_IMPERSONATION]);
    expect(formOf(requests.find((r) => r.url === `${ISSUER}/oauth/revoke`)!)).toEqual({ token: "rt_1" });
  });

  it("refuses a cookie sign-out from another page of the same site", async () => {
    const { client, requests } = webApp({ "POST /oauth/token": () => tokens("rt_1") });
    const { session } = await signIn(client);
    const fromSibling = await handle(
      client,
      new Request(`${ORIGIN}/auth/logout`, {
        method: "POST",
        headers: { Cookie: session, Origin: "https://evil.example.com" },
      }),
    );
    expect(fromSibling.status).toBe(403);
    const siblingNavigation = await handle(client, get("/auth/logout", { Cookie: session, "Sec-Fetch-Site": "same-site" }));
    expect(siblingNavigation.status).toBe(403);
    // A cross-site POST carries no Lax cookie, and is still refused (it would end Bouncer's session)
    const crossSiteNoCookie = await handle(
      client,
      new Request(`${ORIGIN}/auth/logout`, { method: "POST", headers: { Origin: "https://evil.com" } }),
    );
    expect(crossSiteNoCookie.status).toBe(403);
    expect(setCookies(crossSiteNoCookie)).toEqual([]);
    expect(requests.some((r) => r.url === `${ISSUER}/oauth/revoke`)).toBe(false);
  });

  it("accepts Origin: null from its own page by Sec-Fetch-Site, and refuses it without one", async () => {
    const { client } = webApp({ "POST /oauth/token": () => tokens("rt_1"), "POST /oauth/revoke": () => json({ revoked: true }) });
    const { session } = await signIn(client);
    const logout = (headers: Record<string, string>) =>
      handle(client, new Request(`${ORIGIN}/auth/logout`, { method: "POST", headers: { Cookie: session, ...headers } }));
    expect((await logout({ Origin: "null" })).status).toBe(403);
    expect((await logout({ Origin: "null", "Sec-Fetch-Site": "cross-site" })).status).toBe(403);
    expect((await logout({ Origin: "null", "Sec-Fetch-Site": "same-origin" })).status).toBe(303);
  });

  it("switches organization from server code, keeps the session id, and leaves the session alone on refusal", async () => {
    const { client, requests } = webApp({
      "POST /oauth/token": (_req, call) =>
        call === 1
          ? tokens("rt_1")
          : call === 2
            ? tokens("rt_2", { ...MEMBER_CLAIMS, org_id: "org_2" })
            : json({ error: "access_denied", error_description: "Not a member" }, 403),
    });
    const { session } = await signIn(client);
    const before = await client.getSession(get("/", { Cookie: session }));

    const switched = await client.switchOrganization(get("/", { Cookie: session }), "org_2");
    expect(switched).toEqual({
      user: { ...MEMBER_USER, orgId: "org_2" },
      sessionId: before.sessionId,
      ended: false, ...NO_IMPERSONATION,
      setCookie: [expect.stringMatching(/^__Host-bouncer_session=bws1\./)],
    });
    expect(formOf(requests.filter((r) => r.url === `${ISSUER}/oauth/token`)[1])).toMatchObject({ organization_id: "org_2" });

    const switchedCookie = cookiePair(switched.setCookie[0]);
    await expect(client.switchOrganization(get("/", { Cookie: switchedCookie }), "org_9")).rejects.toMatchObject({
      code: "access_denied",
      status: 403,
    });
    const refused = await handle(
      client,
      post("/auth/switch-org", { organization_id: "org_9" }, { Cookie: switchedCookie, Origin: ORIGIN }),
    );
    expect(refused.status).toBe(403);
    expect(await refused.json()).toEqual({ error: "access_denied" });
    expect(setCookies(refused)).toEqual([]);
    expect(await client.getSession(get("/", { Cookie: switchedCookie }))).toMatchObject({
      user: { orgId: "org_2" },
      sessionId: before.sessionId,
    });
  });

  it("re-scopes the session to an organization and lands on return_to", async () => {
    const { client, requests } = webApp({
      "POST /oauth/token": (_req, call) =>
        call === 1
          ? tokens("rt_1")
          : tokens("rt_2", { ...MEMBER_CLAIMS, org_id: "org_2", role: "admin", roles: ["admin"] }),
    });
    const { session } = await signIn(client);
    const res = await handle(
      client,
      new Request(`${ORIGIN}/auth/switch-org`, {
        method: "POST",
        headers: { Cookie: session, Origin: ORIGIN, "Content-Type": "application/x-www-form-urlencoded" },
        body: "organization_id=org_2&return_to=%2Forgs",
      }),
    );
    expect(res.status).toBe(303);
    expect(res.headers.get("Location")).toBe(`${ORIGIN}/orgs`);
    expect(formOf(requests.filter((r) => r.url === `${ISSUER}/oauth/token`)[1])).toMatchObject({
      grant_type: "refresh_token",
      refresh_token: "rt_1",
      organization_id: "org_2",
    });
    expect(await client.getSession(get("/", { Cookie: cookiePair(setCookies(res)[0]) }))).toEqual({
      user: { ...MEMBER_USER, orgId: "org_2", role: "admin", roles: ["admin"] },
      sessionId: expect.any(String), ended: false, ...NO_IMPERSONATION,
      setCookie: [],
    });
  });
});

describe("device login proxy", () => {
  function deviceApp(tokenRoute: FakeRoute) {
    return webApp(
      {
        "POST /oauth/device_authorization": () =>
          json({
            device_code: "dc_secret",
            user_code: "ABCD-EFGH",
            verification_uri: `${ISSUER}/device`,
            expires_in: 900,
            interval: 5,
          }),
        "POST /oauth/token": tokenRoute,
      },
      { nativeClients: true, web: { deviceLogin: true } },
    );
  }

  async function startDevice(client: WebClient): Promise<string> {
    const started = (await (await handle(client, post("/auth/device/start", {}))).json()) as { device_token: string };
    return started.device_token;
  }

  it("keeps the device code sealed, reports slow_down, and returns a token-mode session", async () => {
    const { client, requests } = deviceApp((_req, call) =>
      call === 1
        ? json({ error: "authorization_pending" }, 400)
        : call === 2
          ? json({ error: "slow_down" }, 400)
          : tokens("rt_1"),
    );
    const start = await handle(client, post("/auth/device/start", {}));
    const started = (await start.json()) as Record<string, unknown>;
    expect(started).toEqual({
      user_code: "ABCD-EFGH",
      verification_uri: `${ISSUER}/device`,
      verification_uri_complete: `${ISSUER}/device?user_code=ABCD-EFGH`,
      expires_in: 900,
      interval: 5,
      device_token: expect.stringMatching(/^bws1\./),
    });
    expect(JSON.stringify(started)).not.toContain("dc_secret");

    const poll = async (interval: number) =>
      (
        await handle(
          client,
          post("/auth/device/poll", { device_token: started.device_token as string, interval: String(interval), mode: "token" }),
        )
      ).json();
    expect(await poll(5)).toEqual({ status: "pending", interval: 5, slow_down: false });
    expect(await poll(5)).toEqual({ status: "pending", interval: 10, slow_down: true });
    const approved = (await poll(10)) as { session: string };
    expect(approved).toEqual({
      status: "approved",
      user: MEMBER_USER,
      session: expect.stringMatching(/^bws1\./),
      refresh_at: NOW_SEC + 300,
    });
    expect(formOf(requests.filter((r) => r.url === `${ISSUER}/oauth/token`)[0])).toEqual({
      grant_type: "urn:ietf:params:oauth:grant-type:device_code",
      device_code: "dc_secret",
      client_id: ORIGIN,
    });

    const bearer = { Authorization: `Bearer ${approved.session}` };
    expect(await client.getSession(get("/", bearer))).toEqual({ user: MEMBER_USER, sessionId: expect.any(String), ended: false, ...NO_IMPERSONATION, setCookie: [] });
    expect(
      await client.getSession(get(`/ws?session_token=${encodeURIComponent(approved.session)}`), { allowQueryToken: true }),
    ).toEqual({ user: MEMBER_USER, sessionId: expect.any(String), ended: false, ...NO_IMPERSONATION, setCookie: [] });
    expect(await client.getSession(get(`/ws?session_token=${encodeURIComponent(approved.session)}`))).toEqual({
      user: null,
      sessionId: null, ended: false, ...NO_IMPERSONATION,
      setCookie: [],
    });
    // A bad query token says nothing about the browser's cookie: it is not cleared
    expect(
      await client.getSession(get("/ws?session_token=bws1.forged", { Cookie: "__Host-bouncer_session=whatever" }), {
        allowQueryToken: true,
      }),
    ).toEqual({ user: null, sessionId: null, ended: false, ...NO_IMPERSONATION, setCookie: [] });
    vi.setSystemTime(NOW + 300_000);
    expect(await client.getSession(get("/", bearer))).toEqual({ user: null, sessionId: null, ended: false, ...NO_IMPERSONATION, setCookie: [] });
  });

  it("rotates a token-mode session at /auth/refresh, and reports a refused refresh as session_ended", async () => {
    const { client } = deviceApp((_req, call) =>
      call === 1 ? tokens("rt_1") : call === 2 ? tokens("rt_2") : json({ error: "invalid_grant" }, 400),
    );
    const deviceToken = await startDevice(client);
    const { session } = (await (
      await handle(client, post("/auth/device/poll", { device_token: deviceToken, mode: "token" }))
    ).json()) as { session: string };

    vi.setSystemTime(NOW + 300_000);
    const refresh = (token: string) =>
      handle(client, new Request(`${ORIGIN}/auth/refresh`, { method: "POST", headers: { Authorization: `Bearer ${token}` } }));
    const rotated = await refresh(session);
    expect(rotated.status).toBe(200);
    const body = (await rotated.json()) as { session: string };
    expect(body).toEqual({ user: MEMBER_USER, session: expect.stringMatching(/^bws1\./), refresh_at: NOW_SEC + 600 });

    const ended = await refresh(body.session);
    expect(ended.status).toBe(401);
    expect(await ended.json()).toEqual({ error: "session_ended" });
  });

  it("signs a browser in with a cookie by default, and serves no device routes unless enabled", async () => {
    const { client } = deviceApp(() => tokens("rt_1"));
    const approved = await handle(client, post("/auth/device/poll", { device_token: await startDevice(client) }));
    expect(await approved.json()).toEqual({ status: "approved", user: MEMBER_USER });
    expect(setCookies(approved)).toEqual([expect.stringMatching(/^__Host-bouncer_session=bws1\./)]);

    expect(await webApp().client.handleRequest(post("/auth/device/start", {}))).toBeNull();
  });

  it("refuses a cookie-mode poll from another site's page, which would sign this browser in", async () => {
    const { client, requests } = deviceApp(() => tokens("rt_1"));
    const deviceToken = await startDevice(client);
    const res = await handle(client, post("/auth/device/poll", { device_token: deviceToken }, { Origin: "https://evil.com" }));
    expect(res.status).toBe(403);
    expect(setCookies(res)).toEqual([]);
    expect(requests.filter((r) => r.url === `${ISSUER}/oauth/token`)).toEqual([]);
  });

  it("answers an unknown or expired device token without calling Bouncer", async () => {
    const { client, requests } = deviceApp(() => tokens("rt_1"));
    const deviceToken = await startDevice(client);
    vi.setSystemTime(NOW + 900_000);
    for (const token of [deviceToken, "bws1.forged"]) {
      const res = await handle(client, post("/auth/device/poll", { device_token: token }));
      expect(res.status).toBe(400);
      expect(await res.json()).toEqual({ status: "error", error: "expired_token" });
    }
    expect(requests.filter((r) => r.url === `${ISSUER}/oauth/token`)).toEqual([]);
  });
});

describe("token-mode client", () => {
  /** A fetch that hands every request to the app's handleRequest, as the app's server would. */
  function viaApp(client: WebClient, headers: HeadersInit = {}): typeof fetch {
    return async (input, init) => {
      const request = new Request(requestUrl(input), init);
      for (const [name, value] of new Headers(headers)) request.headers.set(name, value);
      return (await client.handleRequest(request)) ?? new Response("not found", { status: 404 });
    };
  }

  function tokenApp(tokenRoute: FakeRoute, web: BouncerClientConfig["web"] = {}) {
    return webApp(
      {
        "POST /oauth/device_authorization": () =>
          json({ device_code: "dc", user_code: "ABCD-EFGH", verification_uri: `${ISSUER}/device`, expires_in: 900, interval: 5 }),
        "POST /oauth/token": tokenRoute,
        "POST /oauth/revoke": () => json({ revoked: true }),
      },
      { nativeClients: true, web: { deviceLogin: true, ...web } },
    );
  }

  it("signs in with device login, refreshes, switches org, looks up the user, and signs out", async () => {
    const { client, requests } = tokenApp((_req, call) =>
      call === 1
        ? json({ error: "authorization_pending" }, 400)
        : call === 2
          ? tokens("rt_1")
          : call === 3
            ? tokens("rt_2")
            : call === 4
              ? tokens("rt_3", { ...MEMBER_CLAIMS, org_id: "org_2" })
              : json({ error: "invalid_grant" }, 400),
    );
    const tokenClient = new BouncerTokenClient({ appOrigin: ORIGIN, fetch: viaApp(client) });

    const device = await tokenClient.startDeviceLogin();
    expect(device).toEqual({
      userCode: "ABCD-EFGH",
      verificationUri: `${ISSUER}/device`,
      verificationUriComplete: `${ISSUER}/device?user_code=ABCD-EFGH`,
      expiresIn: 900,
      interval: 5,
      deviceToken: expect.stringMatching(/^bws1\./),
    });
    expect(await tokenClient.pollDeviceLoginOnce({ deviceToken: device.deviceToken, interval: 5 })).toEqual({
      status: "pending",
      interval: 5,
      slowDown: false,
    });
    const approved = await tokenClient.pollDeviceLoginOnce({ deviceToken: device.deviceToken });
    expect(approved).toEqual({
      status: "approved",
      session: { user: MEMBER_USER, token: expect.stringMatching(/^bws1\./), refreshAt: NOW_SEC + 300 },
    });
    const session = (approved as { session: { token: string } }).session;

    expect(await tokenClient.getUser(session.token)).toEqual(MEMBER_USER);
    const refreshed = await tokenClient.refresh(session.token);
    expect(refreshed.user).toEqual(MEMBER_USER);
    const switched = await tokenClient.switchOrganization(refreshed.token, "org_2");
    expect(switched.user).toEqual({ ...MEMBER_USER, orgId: "org_2" });
    expect(await tokenClient.logout(switched.token)).toEqual({
      logoutUrl: `${ISSUER}/oauth/logout?client_id=${encodeURIComponent(ORIGIN)}&post_logout_redirect_uri=${encodeURIComponent(`${ORIGIN}/`)}`,
    });
    expect(formOf(requests.find((r) => r.url === `${ISSUER}/oauth/revoke`)!)).toEqual({ token: "rt_3" });

    const err = await tokenClient.refresh(switched.token).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(BouncerError);
    expect({ code: (err as BouncerError).code, status: (err as BouncerError).status }).toEqual({
      code: "session_ended",
      status: 401,
    });
  });

  it("passes a device login's return_uri and device_name to Bouncer, and answers its refusal as a 400", async () => {
    const { client, requests } = tokenApp(() => tokens("rt_1"));
    const tokenClient = new BouncerTokenClient({ appOrigin: ORIGIN, fetch: viaApp(client) });
    await tokenClient.startDeviceLogin({ returnUri: "myapp://signed-in", deviceName: "My App for macOS" });
    expect(formOf(requests.find((r) => r.url === `${ISSUER}/oauth/device_authorization`)!)).toEqual({
      client_id: ORIGIN,
      scope: "openid offline_access",
      device_name: "My App for macOS",
      return_uri: "myapp://signed-in",
    });

    // A page's own form post carries them too.
    const form = new Request(`${ORIGIN}/auth/device/start`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ return_uri: "myapp://signed-in" }),
    });
    expect((await handle(client, form)).status).toBe(200);
    expect(formOf(requests.filter((r) => r.url === `${ISSUER}/oauth/device_authorization`)[1]!).return_uri).toBe(
      "myapp://signed-in",
    );

    const refusing = webApp(
      {
        "POST /oauth/device_authorization": () =>
          json(
            { error: "invalid_request", error_description: "return_uri must be one of the device_return_uris in the app's policy" },
            400,
          ),
      },
      { nativeClients: true, web: { deviceLogin: true } },
    );
    const refused = await handle(refusing.client, post("/auth/device/start", { return_uri: "evil://x" }));
    expect(refused.status).toBe(400);
    expect(await refused.json()).toEqual({
      error: "invalid_request",
      error_description: "return_uri must be one of the device_return_uris in the app's policy",
    });
  });

  it("waits the interval before each poll and backs off on slow_down", async () => {
    const delays: number[] = [];
    const timer = vi.spyOn(globalThis, "setTimeout").mockImplementation(((fn: () => void, ms?: number) => {
      delays.push(ms ?? 0);
      queueMicrotask(fn);
      return 0;
    }) as unknown as typeof setTimeout);
    try {
      const { client, requests } = tokenApp((_req, call) =>
        call === 1 ? json({ error: "slow_down" }, 400) : tokens("rt_1"),
      );
      const tokenClient = new BouncerTokenClient({ appOrigin: ORIGIN, fetch: viaApp(client) });
      const device = await tokenClient.startDeviceLogin();
      const session = await tokenClient.pollDeviceLogin({ deviceToken: device.deviceToken, interval: device.interval });
      expect(session.user).toEqual(MEMBER_USER);
      expect(delays).toEqual([5_000, 10_000]);
      expect(requests.filter((r) => r.url === `${ISSUER}/oauth/token`)).toHaveLength(2);
    } finally {
      timer.mockRestore();
    }
  });

  it("answers preflights and adds CORS headers only for configured origins, never credentialed", async () => {
    const extension = "chrome-extension://abcdefghijklmnop";
    const { client } = tokenApp(() => tokens("rt_1"), { corsOrigins: [extension] });

    const preflight = await handle(
      client,
      new Request(`${ORIGIN}/auth/refresh`, { method: "OPTIONS", headers: { Origin: extension } }),
    );
    expect(preflight.status).toBe(204);
    expect(Object.fromEntries(preflight.headers)).toEqual({
      "access-control-allow-origin": extension,
      "access-control-allow-methods": "POST",
      "access-control-allow-headers": "Authorization, Content-Type",
      "access-control-max-age": "600",
      vary: "Origin",
    });

    const start = await handle(client, post("/auth/device/start", {}, { Origin: extension }));
    expect(start.headers.get("Access-Control-Allow-Origin")).toBe(extension);
    expect(start.headers.get("Access-Control-Allow-Credentials")).toBeNull();

    const stranger = await handle(client, post("/auth/device/start", {}, { Origin: "chrome-extension://other" }));
    expect(stranger.headers.get("Access-Control-Allow-Origin")).toBeNull();

    // The app's own paths under basePath, and routes it turned off, are left to the app
    const preflightOf = (path: string, c: WebClient) =>
      c.handleRequest(new Request(`${ORIGIN}${path}`, { method: "OPTIONS", headers: { Origin: extension } }));
    expect(await preflightOf("/auth/profile", client)).toBeNull();
    const noDevice = webApp({}, { web: { corsOrigins: [extension] } });
    expect(await preflightOf("/auth/device/start", noDevice.client)).toBeNull();
  });

  it("asks for no refresh token with offlineAccess: false, and reports an unverifiable token as a bad gateway", async () => {
    const { client, requests } = tokenApp(() => json({ access_token: "at", token_type: "Bearer", expires_in: 600, scope: "openid", id_token: "bad.id.token" }), {
      offlineAccess: false,
    });
    const tokenClient = new BouncerTokenClient({ appOrigin: ORIGIN, fetch: viaApp(client) });
    const { deviceToken } = await tokenClient.startDeviceLogin();
    expect(formOf(requests.find((r) => r.url === `${ISSUER}/oauth/device_authorization`)!).scope).toBe("openid");
    const login = await handle(client, get("/auth/login"));
    expect(new URL(login.headers.get("Location")!).searchParams.get("scope")).toBe("openid");

    const poll = await handle(client, post("/auth/device/poll", { device_token: deviceToken, mode: "token" }));
    expect(poll.status).toBe(502);
    expect(await poll.json()).toMatchObject({ status: "error", error: "invalid_token" });
  });

  it("exports BouncerError from the token entry point, the same class the client throws", async () => {
    const token = await import("../src/token-client.js");
    expect(token.BouncerError).toBe(BouncerError);
  });

  it("refuses a basePath without a leading slash, an empty token, and never sends cookies", async () => {
    expect(() => new BouncerTokenClient({ appOrigin: ORIGIN, basePath: "auth" })).toThrow(
      'basePath must start with "/", got "auth"',
    );
    const seen: RequestInit[] = [];
    const recording = new BouncerTokenClient({
      appOrigin: ORIGIN,
      fetch: async (_input, init) => {
        seen.push(init ?? {});
        return json({ user: MEMBER_USER, session: "bws1.x", refresh_at: NOW_SEC + 300 });
      },
    });
    await expect(recording.refresh("")).rejects.toMatchObject({ code: "invalid_request" });
    await expect(recording.logout("")).rejects.toMatchObject({ code: "invalid_request" });
    expect(seen).toEqual([]);
    await recording.refresh("bws1.token");
    expect(seen.map((i) => i.credentials)).toEqual(["omit"]);
  });

  it("answers a device poll that cannot reach Bouncer with a 502", async () => {
    const { client } = tokenApp(() => {
      throw new TypeError("fetch failed");
    });
    const { deviceToken } = await new BouncerTokenClient({ appOrigin: ORIGIN, fetch: viaApp(client) }).startDeviceLogin();
    const res = await handle(client, post("/auth/device/poll", { device_token: deviceToken, mode: "token" }));
    expect(res.status).toBe(502);
    expect(await res.json()).toEqual({ status: "error", error: "temporarily_unavailable", error_description: "fetch failed" });
  });

  it("serves only token mode with cookieSessions: false", async () => {
    const cookieApp = webApp({ "POST /oauth/token": () => tokens("rt_1") });
    const { session: cookie } = await signIn(cookieApp.client);
    const { client } = tokenApp(() => tokens("rt_1"), { cookieSessions: false });

    expect(await client.handleRequest(get("/auth/login"))).toBeNull();
    expect(await client.handleRequest(get("/auth/callback?code=c&state=s"))).toBeNull();
    // Same origin key, so the cookie would open: it is simply not read
    expect(await client.getSession(get("/", { Cookie: cookie }))).toEqual({ user: null, sessionId: null, ended: false, ...NO_IMPERSONATION, setCookie: [] });

    const deviceToken = (await new BouncerTokenClient({ appOrigin: ORIGIN, fetch: viaApp(client) }).startDeviceLogin())
      .deviceToken;
    const cookiePoll = await handle(client, post("/auth/device/poll", { device_token: deviceToken }));
    expect(cookiePoll.status).toBe(400);
    expect(await cookiePoll.json()).toEqual({
      status: "error",
      error: "invalid_request",
      error_description: 'Poll with mode: "token"',
    });
    const logout = await handle(client, new Request(`${ORIGIN}/auth/logout`, { method: "POST", headers: { Cookie: cookie } }));
    expect(logout.status).toBe(401);
    expect(setCookies(logout)).toEqual([]);
  });
});

describe("cross-app delegation", () => {
  const LOOPIN = "https://loopin.example.com";
  const TOKEN_EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange";
  const exchanged = () =>
    json({
      access_token: "bat_loopin",
      issued_token_type: "urn:ietf:params:oauth:token-type:access_token",
      token_type: "Bearer",
      expires_in: 3600,
      scope: "openid",
    });
  /** Bouncer's token endpoint: sign-ins issue `refreshToken`, exchanges answer `exchange`. */
  function delegatingApp(
    options: { refreshToken?: string | null; exchange?: () => Response; web?: BouncerClientConfig["web"] } = {},
  ) {
    const app = webApp(
      {
        "POST /oauth/token": (req) =>
          formOf(req).grant_type === TOKEN_EXCHANGE
            ? (options.exchange ?? exchanged)()
            : tokens(options.refreshToken === undefined ? "rt_1" : options.refreshToken),
        "POST /oauth/device_authorization": () =>
          json({ device_code: "dc", user_code: "ABCD-EFGH", verification_uri: `${ISSUER}/device`, expires_in: 900, interval: 5 }),
      },
      { nativeClients: true, web: { additionalResources: [LOOPIN], deviceLogin: true, ...options.web } },
    );
    const tokenForms = () => app.requests.filter((r) => r.url === `${ISSUER}/oauth/token`).map(formOf);
    return { ...app, tokenForms, exchanges: () => tokenForms().filter((f) => f.grant_type === TOKEN_EXCHANGE) };
  }

  it("asks every sign-in and device login to approve web.additionalResources", async () => {
    const { client, requests } = delegatingApp({ web: { additionalResources: [LOOPIN, `${LOOPIN}/api`] } });
    const login = await handle(client, get("/auth/login"));
    expect(new URL(login.headers.get("Location")!).searchParams.get("additional_resources")).toBe(`${LOOPIN} ${LOOPIN}/api`);
    expect(new URL(login.headers.get("Location")!).searchParams.get("scope")).toBe("openid offline_access");

    expect((await handle(client, post("/auth/device/start", {}))).status).toBe(200);
    expect(formOf(requests.find((r) => r.url === `${ISSUER}/oauth/device_authorization`)!)).toMatchObject({
      scope: "openid offline_access",
      additional_resources: `${LOOPIN} ${LOOPIN}/api`,
    });
  });

  it("exchanges the cookie session's refresh token with a client assertion, never refreshing or rewriting it", async () => {
    const { client, tokenForms, exchanges } = delegatingApp();
    const { session } = await signIn(client);
    const signal = new AbortController().signal;
    const exchange = () =>
      client.exchangeSessionForApp(get("/api/loopin-token", { Cookie: session }), {
        resource: LOOPIN,
        organizationId: "org_9",
        scope: ["openid", "sessions:read"],
        signal,
      });

    expect(await exchange()).toEqual({
      accessToken: "bat_loopin",
      tokenType: "Bearer",
      issuedTokenType: "urn:ietf:params:oauth:token-type:access_token",
      expiresIn: 3600,
      scope: "openid",
    });
    expect(exchanges()).toEqual([
      {
        grant_type: TOKEN_EXCHANGE,
        subject_token: "rt_1",
        subject_token_type: "urn:ietf:params:oauth:token-type:refresh_token",
        resource: LOOPIN,
        organization_id: "org_9",
        scope: "openid sessions:read",
        client_id: ORIGIN,
        client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        client_assertion: expect.any(String),
      },
    ]);

    // Past refreshAfterSec, and even past its claims, getSession would refresh: the exchange still
    // presents the same token and never rotates it (Bouncer judges the grant itself).
    vi.setSystemTime(NOW + 2 * 3600_000);
    await exchange();
    expect(tokenForms().map((f) => f.grant_type)).toEqual(["authorization_code", TOKEN_EXCHANGE, TOKEN_EXCHANGE]);
    expect(exchanges()[1].subject_token).toBe("rt_1");
  });

  it("exchanges a token-mode session until its refresh_at, never one that may have been rotated", async () => {
    const { client, exchanges } = delegatingApp();
    const { device_token } = (await (await handle(client, post("/auth/device/start", {}))).json()) as { device_token: string };
    const { session } = (await (
      await handle(client, post("/auth/device/poll", { device_token, mode: "token" }))
    ).json()) as { session: string };
    const bearer = { Authorization: `Bearer ${session}` };

    expect((await client.exchangeSessionForApp(get("/", bearer), { resource: LOOPIN })).accessToken).toBe("bat_loopin");
    expect(exchanges()[0]).toMatchObject({ subject_token: "rt_1", resource: LOOPIN });

    vi.setSystemTime(NOW + 300_000);
    await expect(client.exchangeSessionForApp(get("/", bearer), { resource: LOOPIN })).rejects.toMatchObject({
      code: "session_ended",
      status: 401,
    });
    expect(exchanges()).toHaveLength(1);
  });

  it("refuses a request with no session, or a session with no refresh token, without calling Bouncer", async () => {
    const signedOut = delegatingApp();
    await expect(signedOut.client.exchangeSessionForApp(get("/"), { resource: LOOPIN })).rejects.toMatchObject({
      code: "session_ended",
      status: 401,
    });
    await expect(
      signedOut.client.exchangeSessionForApp(get("/", { Cookie: "__Host-bouncer_session=bws1.forged" }), { resource: LOOPIN }),
    ).rejects.toMatchObject({ code: "session_ended" });
    expect(signedOut.exchanges()).toEqual([]);

    const identityOnly = delegatingApp({ refreshToken: null, web: { additionalResources: [] } });
    const { session } = await signIn(identityOnly.client);
    await expect(
      identityOnly.client.exchangeSessionForApp(get("/", { Cookie: session }), { resource: LOOPIN }),
    ).rejects.toMatchObject({ code: "invalid_grant", status: 400 });
    expect(identityOnly.exchanges()).toEqual([]);
  });

  it("passes Bouncer's refusal through as a BouncerError, leaving the session alone", async () => {
    const { client } = delegatingApp({
      exchange: () => json({ error: "invalid_target", error_description: "Resource was not authorized during sign-in" }, 400),
    });
    const { session } = await signIn(client);
    const refused = client.exchangeSessionForApp(get("/", { Cookie: session }), { resource: LOOPIN });
    await expect(refused).rejects.toBeInstanceOf(BouncerError);
    await expect(refused).rejects.toMatchObject({ code: "invalid_target", status: 400 });
    expect((await client.getSession(get("/", { Cookie: session }))).user).toEqual(MEMBER_USER);
  });

  it("rejects web.additionalResources Bouncer would refuse, when the web layer is first used", async () => {
    const refused = async (web: BouncerClientConfig["web"], message: string, config: Partial<BouncerClientConfig> = {}) => {
      const { client } = webApp({}, { ...config, web });
      await expect(client.handleRequest(get("/auth/login"))).rejects.toMatchObject({
        code: "invalid_config",
        message: expect.stringContaining(message),
      });
    };
    await refused({ additionalResources: [LOOPIN], offlineAccess: false }, "needs offlineAccess");
    await refused({ additionalResources: [LOOPIN] }, "only for public apps", {
      origin: "http://127.0.0.1:8787",
    });
    for (const entry of [
      "http://loopin.example.com",
      "http://localhost/api",
      "https://loopin.example.com:8443",
      `${LOOPIN}/${"x".repeat(2048)}`,
      // Under 2048 characters as written, over it once its path is percent-encoded
      `${LOOPIN}/${"é".repeat(700)}`,
      "https://loopin.example.com/#x",
      "https://user:pass@loopin.example.com",
      " https://loopin.example.com",
      "https://loopin.example.com https://other.example.com",
      "loopin.example.com",
      "ftp://loopin.example.com",
    ]) {
      await refused({ additionalResources: [entry] }, `entry ${JSON.stringify(entry)} must be an https:// URL on port 443`);
    }
    await refused({ additionalResources: [`${ORIGIN}/api`] }, "is this app's own origin");
    await refused(
      { additionalResources: Array.from({ length: 11 }, (_, i) => `${LOOPIN}/r${i}`) },
      "has 11 entries, over Bouncer's limit of 10",
    );
    await refused(
      { additionalResources: Array.from({ length: 6 }, (_, i) => `https://app${i}.example.com`) },
      "names 6 apps, over Bouncer's limit of 5",
    );

    // A loopback target (a Bouncer in development), and an empty list, are fine.
    for (const additionalResources of [["http://localhost:5173/api"], []]) {
      const { client } = webApp({}, { web: { additionalResources } });
      const login = await handle(client, get("/auth/login"));
      expect(new URL(login.headers.get("Location")!).searchParams.get("additional_resources")).toBe(additionalResources[0] ?? null);
    }
  });
});

describe("resource servers", () => {
  const resource = `${ORIGIN}/mcp`;
  const metadataUrl = `${ORIGIN}/.well-known/oauth-protected-resource/mcp`;

  async function accessToken(claims: Record<string, unknown>) {
    const iat = Math.floor(Date.now() / 1000);
    return signJwt(
      { iss: ISSUER, sub: "usr_1", aud: resource, client_id: "https://mcp-client.example", iat, exp: iat + 600, scope: "mcp:read", ...MEMBER_CLAIMS, ...claims },
      keys.privateKey,
      "test-key-1",
      "at+jwt",
    );
  }

  it("serves protected resource metadata at both well-known paths, with CORS", async () => {
    const { client } = webApp(
      {},
      { web: { protectedResource: { resource, scopesSupported: ["mcp:read"], resourceName: "My App" } } },
    );
    for (const path of ["/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp"]) {
      const res = await handle(client, get(path));
      expect(res.status).toBe(200);
      expect(res.headers.get("Access-Control-Allow-Origin")).toBe("*");
      expect(res.headers.get("Cache-Control")).toBe("public, max-age=300");
      expect(await res.json()).toEqual({
        resource,
        resource_name: "My App",
        authorization_servers: [ISSUER],
        scopes_supported: ["mcp:read"],
        bearer_methods_supported: ["header"],
      });
    }
    const preflight = await handle(client, new Request(metadataUrl, { method: "OPTIONS" }));
    expect(preflight.status).toBe(204);
    expect(await webApp().client.handleRequest(get("/.well-known/oauth-protected-resource"))).toBeNull();
  });

  it("answers a missing, invalid, under-scoped, or waitlisted bearer with RFC 9728 challenges", async () => {
    const { client } = webApp();
    const verify = (token?: string, requiredScopes?: string[]) =>
      client.verifyBearerRequest(get("/mcp", token ? { Authorization: `Bearer ${token}` } : {}), {
        resource,
        ...(requiredScopes ? { requiredScopes } : {}),
      });
    const challenge = async (pending: ReturnType<typeof verify>) => {
      const result = await pending;
      if (result.ok) throw new Error("expected a challenge");
      return {
        status: result.response.status,
        header: result.response.headers.get("WWW-Authenticate"),
        cors: result.response.headers.get("Access-Control-Expose-Headers"),
      };
    };

    expect(await challenge(verify())).toEqual({
      status: 401,
      header: `Bearer resource_metadata="${metadataUrl}"`,
      cors: "WWW-Authenticate",
    });
    expect(await challenge(verify("not.a.jwt"))).toEqual({
      status: 401,
      header: `Bearer error="invalid_token", error_description="The access token is invalid or expired", resource_metadata="${metadataUrl}"`,
      cors: "WWW-Authenticate",
    });
    // A token whose header quotes characters no HTTP header may carry still gets a clean 401
    const hostileHeader = base64UrlEncode(new TextEncoder().encode(JSON.stringify({ alg: "x\n\u20ac", typ: "at+jwt" })));
    expect(await challenge(verify(`${hostileHeader}.e30.c2ln`))).toEqual({
      status: 401,
      header: `Bearer error="invalid_token", error_description="The access token is invalid or expired", resource_metadata="${metadataUrl}"`,
      cors: "WWW-Authenticate",
    });
    expect(await challenge(verify(await accessToken({}), ["mcp:write"]))).toEqual({
      status: 403,
      header: `Bearer error="insufficient_scope", error_description="The access token lacks a required scope", scope="mcp:write", resource_metadata="${metadataUrl}"`,
      cors: "WWW-Authenticate",
    });
    expect(await challenge(verify(await accessToken({ waitlisted: true })))).toEqual({
      status: 403,
      header: `Bearer error="insufficient_scope", error_description="The user is on the waitlist", resource_metadata="${metadataUrl}"`,
      cors: "WWW-Authenticate",
    });

    expect(await verify(await accessToken({}), ["mcp:read"])).toMatchObject({
      ok: true,
      user: MEMBER_USER,
      claims: { sub: "usr_1", scope: "mcp:read" },
    });
  });

  it("verifies opaque bearer tokens by introspection with the app token, giving the same user", async () => {
    const opaque = "bat_q2VQ8vY0m6dJrFj3s9zN1xKpLwT4uHcB7eGiOaRyS5k";
    const iat = Math.floor(Date.now() / 1000);
    const claims = { iss: ISSUER, sub: "usr_1", aud: resource, client_id: "https://mcp-client.example", iat, exp: iat + 600, scope: "mcp:read", ...MEMBER_CLAIMS };
    const { client, requests } = webApp({
      "POST /oauth/token": () => json({ access_token: "bapp_1", token_type: "Bearer", expires_in: 600 }),
      "POST /oauth/introspect": (req) =>
        json(
          req.headers.get("Authorization") === "Bearer bapp_1" && formOf(req).token === opaque && formOf(req).resource === resource
            ? { active: true, token_type: "Bearer", ...claims }
            : { active: false },
        ),
    });
    const verify = (token: string) =>
      client.verifyBearerRequest(get("/mcp", { Authorization: `Bearer ${token}` }), { resource, requiredScopes: ["mcp:read"] });

    expect(await verify(opaque)).toEqual({ ok: true, user: MEMBER_USER, claims });
    const revoked = await verify(`bat_${"B".repeat(43)}`);
    expect(revoked.ok).toBe(false);
    if (!revoked.ok) expect(revoked.response.status).toBe(401);
    expect(requests.filter((r) => r.url === `${ISSUER}/oauth/token`)).toHaveLength(1);
  });
});

describe("configuration", () => {
  it("names cookies without prefixes and drops Secure on a loopback http origin", async () => {
    const loopback = "http://127.0.0.1:8787";
    // A loopback app is a private app: it registers with Bouncer before its first sign-in.
    const { client } = webApp(
      { "POST /oauth/private-app": (req) => json({ client_id: formOf(req).client_id, origin: loopback }) },
      { origin: loopback },
    );
    const res = await handle(client, new Request(`${loopback}/auth/login`));
    expect(setCookies(res)).toEqual([
      expect.stringMatching(/^bouncer_state_[A-Za-z0-9_-]{16}=bws1\.[^;]+; Path=\/; Max-Age=600; HttpOnly; SameSite=Lax$/),
    ]);
    expect(new URL(res.headers.get("Location")!).searchParams.get("redirect_uri")).toBe(`${loopback}/auth/callback`);
  });

  it("shares the session with cookieDomain subdomains and lets them return_to and sign out", async () => {
    const { client } = webApp(
      { "POST /oauth/token": () => tokens("rt_1"), "POST /oauth/revoke": () => json({ revoked: true }) },
      { web: { cookieDomain: "app.example.com", basePath: "/api/auth" } },
    );
    const login = await handle(client, get("/api/auth/login?return_to=https%3A%2F%2Facme.app.example.com%2Fx"));
    expect(new URL(login.headers.get("Location")!).searchParams.get("redirect_uri")).toBe(`${ORIGIN}/api/auth/callback`);
    const callback = await handle(
      client,
      get(`/api/auth/callback?code=c&state=${stateOf(login)}`, { Cookie: cookiePair(setCookies(login)[0]) }),
    );
    expect(callback.headers.get("Location")).toBe("https://acme.app.example.com/x");
    expect(setCookies(callback)[1]).toMatch(
      new RegExp(
        `^__Secure-bouncer_session=bws1\\.[^;]+; Path=/; Max-Age=${SESSION_MAX_AGE}; HttpOnly; SameSite=Lax; Secure; Domain=app\\.example\\.com$`,
      ),
    );
    const logout = await handle(
      client,
      new Request(`${ORIGIN}/api/auth/logout`, {
        method: "POST",
        headers: { Cookie: cookiePair(setCookies(callback)[1]), Origin: "https://acme.app.example.com" },
      }),
    );
    expect(logout.status).toBe(303);
    expect(setCookies(logout)).toEqual([
      "__Secure-bouncer_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax; Secure; Domain=app.example.com",
      "__Secure-bouncer_impersonation=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax; Secure; Domain=app.example.com",
    ]);
  });

  it("rejects a cookieDomain that is not the origin's host or a parent of it", async () => {
    const { client } = webApp({}, { web: { cookieDomain: "other.com" } });
    await expect(client.handleRequest(get("/auth/login"))).rejects.toThrow(
      'web.cookieDomain must be the https origin\'s host or a parent of it, got "other.com"',
    );
  });

  it("needs the origin key for the routes and sessions it serves, and only for those", async () => {
    const client = isolatedClient({ issuer: ISSUER, origin: ORIGIN });
    expect(await client.handleRequest(get("/other"))).toBeNull();
    const bearer = await client.verifyBearerRequest(get("/mcp"), { resource: `${ORIGIN}/mcp` });
    expect(bearer.ok).toBe(false);
    await expect(client.handleRequest(get("/auth/login"))).rejects.toThrow(
      "handleRequest needs originKey (the origin's ML-DSA-65 seed), which only the web app holds",
    );
    await expect(client.getSession(get("/"))).rejects.toThrow(
      "getSession needs originKey (the origin's ML-DSA-65 seed), which only the web app holds",
    );
  });

  it("derives the origin key and seals bouncer.json once for clients sharing a cache", async () => {
    const cache = createBouncerClientCache();
    const { fetchImpl } = fakeBouncer(ISSUER, { "GET /.well-known/jwks.json": () => json({ keys: [fixtureKemJwk] }) });
    const make = () =>
      isolatedClient({ issuer: ISSUER, origin: ORIGIN, originKey: { seed: SEED }, fetch: fetchImpl, cache });
    const first = await make().getWellKnownBouncerJson();
    expect(await make().getWellKnownBouncerJson()).toBe(first);
    expect(cache.originKeys.size).toBe(1);
    expect(cache.wellKnown.size).toBe(1);
  });
});

describe("WebSealer", () => {
  it("opens only for its own purpose and origin, before expiry", async () => {
    const sealer = new WebSealer(SEED, Promise.resolve(ORIGIN));
    const sealed = await sealer.seal("session", { a: 1 }, NOW_SEC + 10);
    expect(await sealer.open("session", sealed, NOW_SEC)).toEqual({ a: 1, exp: NOW_SEC + 10 });
    expect(await sealer.open("session", sealed, NOW_SEC + 10)).toBeNull();
    expect(await sealer.open("state", sealed, NOW_SEC)).toBeNull();
    expect(await new WebSealer(SEED, Promise.resolve("https://other.example.com")).open("session", sealed, NOW_SEC)).toBeNull();
    expect(await new WebSealer(new Uint8Array(32).fill(8), Promise.resolve(ORIGIN)).open("session", sealed, NOW_SEC)).toBeNull();
    expect(await sealer.open("session", "bws1.!!!", NOW_SEC)).toBeNull();
    expect(await sealer.open("session", `bws2.${sealed.slice(5)}`, NOW_SEC)).toBeNull();
  });
});

describe("impersonation", () => {
  it("seals impersonationSupported into the policy only when it is on", () => {
    expect(isolatedClient({ issuer: ISSUER, origin: ORIGIN, impersonationSupported: true }).policy).toMatchObject({
      impersonation_supported: true,
    });
    expect(isolatedClient({ issuer: ISSUER, origin: ORIGIN }).policy).not.toHaveProperty("impersonation_supported");
  });

  const TARGET_CLAIMS = {
    sub: "usr_target",
    app_role: "member",
    role: "editor",
    roles: ["editor"],
    permissions: ["docs:write"],
    org_id: "org_1",
    org_name: "Acme",
    act: { sub: "usr_1", app_role: "admin" },
  };
  const CLEAR_IMPERSONATION_COOKIE =
    "__Host-bouncer_impersonation=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax; Secure";

  /**
   * An app whose admin (usr_1) signs in with code_1, and whose impersonation codes yield
   * `impersonated` claims (the nonce sent is echoed unless `wrongNonce`). Refreshing the
   * impersonation answers `impersonationRefresh`.
   */
  function impersonationApp(
    options: {
      impersonated?: Record<string, unknown>;
      wrongNonce?: boolean;
      /** The impersonation's ID token does not verify (signed by a key Bouncer does not publish). */
      badIdToken?: boolean;
      impersonationRefresh?: () => Response | Promise<Response>;
      revoke?: () => Response | Promise<Response>;
    } = {},
  ) {
    let nonce = "";
    const app = webApp({
      "POST /oauth/token": async (request) => {
        const form = formOf(request);
        if (form.grant_type === "authorization_code" && form.code === "code_imp") {
          if (options.badIdToken) {
            const forged = await idToken({ ...TARGET_CLAIMS, nonce });
            return json({ access_token: "at", token_type: "Bearer", expires_in: 600, scope: "openid offline_access", id_token: `${forged.slice(0, -4)}AAAA`, refresh_token: "rt_imp" });
          }
          return tokens("rt_imp", { ...(options.impersonated ?? TARGET_CLAIMS), nonce: options.wrongNonce ? "other" : nonce });
        }
        if (form.grant_type === "refresh_token" && form.refresh_token.startsWith("rt_imp")) {
          return options.impersonationRefresh ? options.impersonationRefresh() : tokens("rt_imp_next", TARGET_CLAIMS);
        }
        if (form.grant_type === "refresh_token") return tokens("rt_admin_next");
        return tokens("rt_admin");
      },
      "POST /oauth/revoke": () => (options.revoke ? options.revoke() : new Response(null, { status: 200 })),
      "GET /.well-known/openid-configuration": () => json({}),
    });
    return {
      ...app,
      /** Signs the admin in, then starts and finishes an impersonation; returns both cookies. */
      async impersonate(query = "?sub=usr_target&organization_id=org_1&return_to=%2Fadmin") {
        const { session } = await signIn(app.client);
        const start = await handle(app.client, get(`/auth/impersonate${query}`, { Cookie: session, "Sec-Fetch-Site": "same-origin" }));
        const location = new URL(start.headers.get("Location")!);
        nonce = location.searchParams.get("nonce") ?? "";
        const callback = await handle(
          app.client,
          get(`/auth/callback?code=code_imp&state=${location.searchParams.get("state")}`, {
            Cookie: `${session}; ${cookiePair(setCookies(start)[0])}`,
          }),
        );
        const impersonation = setCookies(callback).find((c) => c.startsWith("__Host-bouncer_impersonation="));
        return {
          session,
          start,
          callback,
          impersonation: impersonation ? cookiePair(impersonation) : null,
          both: impersonation ? `${session}; ${cookiePair(impersonation)}` : session,
        };
      },
      revoked: () =>
        app.requests.filter((r) => r.url === `${ISSUER}/oauth/revoke`).map((r) => formOf(r).token),
    };
  }

  it("sends a signed-in admin to Bouncer's page with PKCE, a nonce and the chosen user, changing nothing else", async () => {
    const app = impersonationApp();
    const { session } = await signIn(app.client);
    const res = await handle(
      app.client,
      get("/auth/impersonate?sub=usr_target&organization_id=org_1", { Cookie: session, "Sec-Fetch-Site": "same-origin" }),
    );
    expect(res.status).toBe(302);
    const location = new URL(res.headers.get("Location")!);
    expect(`${location.origin}${location.pathname}`).toBe(`${ISSUER}/impersonate`);
    expect(Object.fromEntries(location.searchParams)).toEqual({
      response_type: "code",
      client_id: ORIGIN,
      redirect_uri: `${ORIGIN}/auth/callback`,
      scope: "openid offline_access",
      state: expect.any(String),
      nonce: expect.stringMatching(/^[A-Za-z0-9_-]{20,}$/),
      code_challenge: expect.stringMatching(/^[A-Za-z0-9_-]{43}$/),
      code_challenge_method: "S256",
      target_sub: "usr_target",
      organization_id: "org_1",
    });
    // Only the flow's state cookie: no live impersonation is touched before Bouncer issues a new one.
    expect(setCookies(res)).toEqual([expect.stringMatching(/^__Host-bouncer_state_/)]);
    expect(app.revoked()).toEqual([]);

    expect((await handle(app.client, get("/auth/impersonate", { Cookie: session, "Sec-Fetch-Site": "cross-site" }))).status).toBe(403);
    const signedOut = await handle(app.client, get("/auth/impersonate?sub=usr_target"));
    expect(signedOut.headers.get("Location")).toBe(`/auth/login?return_to=${encodeURIComponent("/auth/impersonate?sub=usr_target")}`);
  });

  it("acts as the user while the admin's own session stays, with its own session id", async () => {
    const app = impersonationApp();
    const { session, both, callback } = await app.impersonate();
    expect(callback.headers.get("Location")).toBe(`${ORIGIN}/admin`);
    const admin = await app.client.getSession(get("/", { Cookie: session }));

    const result = await app.client.getSession(get("/", { Cookie: both }));
    expect(result.user).toMatchObject({
      sub: "usr_target",
      orgId: "org_1",
      role: "editor",
      appRole: "member",
      isAdmin: false,
      act: { sub: "usr_1", appRole: "admin" },
    });
    expect(result.actor).toEqual(MEMBER_USER);
    expect(result.sessionId).not.toBe(admin.sessionId);
    expect(result.impersonationEnded).toBe(false);

    const route = await handle(app.client, get("/auth/session", { Cookie: both }));
    expect(await route.json()).toMatchObject({ user: { sub: "usr_target" }, actor: { sub: "usr_1" } });
  });

  it("re-checks the impersonation with Bouncer every minute", async () => {
    const app = impersonationApp();
    const { both } = await app.impersonate();
    vi.setSystemTime(NOW + 59_000);
    await app.client.getSession(get("/", { Cookie: both }));
    const refreshes = () =>
      app.requests.filter((r) => r.url === `${ISSUER}/oauth/token` && formOf(r).refresh_token?.startsWith("rt_imp"));
    expect(refreshes()).toHaveLength(0);
    vi.setSystemTime(NOW + 60_000);
    const result = await app.client.getSession(get("/", { Cookie: both }));
    expect(refreshes()).toHaveLength(1);
    expect(result.setCookie).toEqual([expect.stringMatching(/^__Host-bouncer_impersonation=bws1\./)]);
  });

  it("finishes only for the admin session that started it, with the nonce it sent, and revokes anything else", async () => {
    const otherAdmin = impersonationApp({ impersonated: { ...TARGET_CLAIMS, act: { sub: "usr_other", app_role: "admin" } } });
    const mismatch = await otherAdmin.impersonate();
    expect(mismatch.impersonation).toBeNull();
    expect(mismatch.callback.headers.get("Location")).toContain("bouncer_error=impersonation_actor_mismatch");
    expect(otherAdmin.revoked()).toEqual(["rt_imp"]);

    const wrongNonce = impersonationApp({ wrongNonce: true });
    const result = await wrongNonce.impersonate();
    expect(result.impersonation).toBeNull();
    expect(result.callback.headers.get("Location")).toContain("bouncer_error=invalid_nonce");
    // Bouncer had issued (and activated) it: it is revoked, not left live.
    expect(wrongNonce.revoked()).toEqual(["rt_imp"]);

    const forged = impersonationApp({ badIdToken: true });
    expect((await forged.impersonate()).impersonation).toBeNull();
    expect(forged.revoked()).toEqual(["rt_imp"]);

    const noAct = impersonationApp({ impersonated: { ...TARGET_CLAIMS, act: undefined } });
    expect((await noAct.impersonate()).impersonation).toBeNull();
    expect(noAct.revoked()).toEqual(["rt_imp"]);
  });

  it("refuses an ordinary sign-in that yields an impersonated identity", async () => {
    const { client, requests } = webApp({
      "POST /oauth/token": () => tokens("rt_x", TARGET_CLAIMS),
      "POST /oauth/revoke": () => new Response(null, { status: 200 }),
    });
    const { callback, session } = await signIn(client);
    expect(session).toBe("");
    expect(callback.headers.get("Location")).toContain("bouncer_error=unexpected_impersonation");
    expect(requests.some((r) => r.url === `${ISSUER}/oauth/revoke` && formOf(r).token === "rt_x")).toBe(true);
  });

  it("falls back to the admin on a safe request when Bouncer ends it, and runs no write as the admin", async () => {
    const app = impersonationApp({
      impersonationRefresh: () => json({ error: "invalid_grant", error_description: "ended" }, 400),
    });
    const { both } = await app.impersonate();
    vi.setSystemTime(NOW + 61_000);

    const read = await app.client.getSession(get("/", { Cookie: both }));
    expect(read).toMatchObject({ user: { sub: "usr_1" }, actor: null, impersonationEnded: true });
    expect(read.setCookie).toContain(CLEAR_IMPERSONATION_COOKIE);

    const write = await app.client.getSession(post("/docs", {}, { Cookie: both }));
    expect(write).toMatchObject({ user: null, sessionId: null, ended: true, impersonationEnded: true });
  });

  it("ends at its deadline, without asking Bouncer (its family expires there too)", async () => {
    const app = impersonationApp();
    const { both } = await app.impersonate();
    vi.setSystemTime(NOW + 3_600_000);
    const result = await app.client.getSession(get("/", { Cookie: both }));
    expect(
      app.requests.filter((r) => r.url === `${ISSUER}/oauth/token` && formOf(r).refresh_token?.startsWith("rt_imp")),
    ).toHaveLength(0);
    expect(result).toMatchObject({ user: { sub: "usr_1" }, impersonationEnded: true });
    expect(result.setCookie).toContain(CLEAR_IMPERSONATION_COOKIE);
    expect(app.revoked()).toEqual([]);
  });

  it("never ends or revokes anything on a refresh: false read it cannot verify", async () => {
    const app = impersonationApp();
    const { both } = await app.impersonate();
    // Idle past the impersonated ID token (10 minutes in production, an hour here).
    vi.setSystemTime(NOW + 3_599_000);
    const quiet = await app.client.getSession(get("/", { Cookie: both }), { refresh: false });
    expect(quiet).toMatchObject({ user: { sub: "usr_target" } });
    vi.setSystemTime(NOW + 3_600_500);
    const stale = await app.client.getSession(post("/docs", {}, { Cookie: both }), { refresh: false });
    expect(stale).toMatchObject({ user: null, impersonationEnded: false, setCookie: [] });
    expect(app.revoked()).toEqual([]);
  });

  it("drops an impersonation that is not this admin session's", async () => {
    const app = impersonationApp();
    const { impersonation } = await app.impersonate();
    const another = await signIn(app.client);
    const result = await app.client.getSession(get("/", { Cookie: `${another.session}; ${impersonation}` }));
    expect(result).toMatchObject({ user: { sub: "usr_1" }, actor: null, impersonationEnded: false });
    expect(result.setCookie).toEqual([CLEAR_IMPERSONATION_COOKIE]);
    expect(app.revoked()).toEqual(["rt_imp"]);
    // A write that arrives with it (a form rendered for the impersonated user) runs as nobody.
    const write = await app.client.getSession(post("/docs", {}, { Cookie: `${another.session}; ${impersonation}` }));
    expect(write).toMatchObject({ user: null, sessionId: null });
  });

  it("never calls Bouncer for a refresh: false read of an impersonation bound elsewhere", async () => {
    const app = impersonationApp();
    const { impersonation } = await app.impersonate();
    const another = await signIn(app.client);
    const before = app.requests.length;
    const read = await app.client.getSession(get("/", { Cookie: `${another.session}; ${impersonation}` }), { refresh: false });
    expect(read).toMatchObject({ user: null, setCookie: [] });
    expect(app.requests.length).toBe(before);
  });

  it("refuses a write carrying an impersonation cookie that no longer opens", async () => {
    const app = impersonationApp();
    const { session } = await app.impersonate();
    const stale = `${session}; __Host-bouncer_impersonation=bws1.unreadable`;
    expect(await app.client.getSession(post("/docs", {}, { Cookie: stale }))).toMatchObject({ user: null });
    const read = await app.client.getSession(get("/", { Cookie: stale }));
    expect(read).toMatchObject({ user: { sub: "usr_1" } });
    expect(read.setCookie).toContain(CLEAR_IMPERSONATION_COOKIE);
  });

  it("keeps the admin's rotated cookie when the impersonation cannot be re-checked", async () => {
    const app = impersonationApp({
      // Impersonated ID tokens live 10 minutes.
      impersonated: { ...TARGET_CLAIMS, exp: NOW_SEC + 600 },
      impersonationRefresh: () => json({ error: "temporarily_unavailable" }, 503),
    });
    const { both } = await app.impersonate();
    // Both sessions are due, and the impersonated claims have expired (long before the deadline).
    vi.setSystemTime(NOW + 601_000);
    const result = await app.client.getSession(get("/", { Cookie: both }));
    expect(result).toMatchObject({ user: null, impersonationEnded: false });
    expect(result.setCookie).toEqual([expect.stringMatching(/^__Host-bouncer_session=bws1\./)]);
    expect(app.revoked()).toEqual([]);
  });

  it("stops from the app's own pages only, back to the admin's own session", async () => {
    const app = impersonationApp();
    const { both } = await app.impersonate();
    const forged = await handle(
      app.client,
      new Request(`${ORIGIN}/auth/impersonate/stop`, { method: "POST", headers: { Cookie: both, Origin: "https://evil.example.com" } }),
    );
    expect(forged.status).toBe(403);
    expect(app.revoked()).toEqual([]);

    const stop = await handle(app.client, post("/auth/impersonate/stop", {}, { Cookie: both, Origin: ORIGIN }));
    expect(await stop.json()).toEqual({ user: MEMBER_USER });
    expect(setCookies(stop)).toContain(CLEAR_IMPERSONATION_COOKIE);
    expect(app.revoked()).toEqual(["rt_imp"]);

    const server = await app.impersonate();
    const stopped = await app.client.stopImpersonation(get("/", { Cookie: server.both }));
    expect(stopped).toMatchObject({ user: { sub: "usr_1" }, impersonationEnded: true });
  });

  it("keeps the impersonation, so stopping can be retried, when Bouncer cannot revoke it", async () => {
    const app = impersonationApp({ revoke: () => json({ error: "temporarily_unavailable" }, 503) });
    const { both } = await app.impersonate();
    const stop = await handle(app.client, post("/auth/impersonate/stop", {}, { Cookie: both, Origin: ORIGIN }));
    expect(stop.status).toBe(503);
    expect(setCookies(stop)).toEqual([]);
    expect((await app.client.getSession(get("/", { Cookie: both }))).user?.sub).toBe("usr_target");
  });

  it("revokes a refreshed impersonation whose claims no longer fit a cookie", async () => {
    const many = Array.from({ length: 400 }, (_, i) => `perm:${i}:${"x".repeat(12)}`);
    const app = impersonationApp({ impersonationRefresh: () => tokens("rt_imp_big", { ...TARGET_CLAIMS, permissions: many }) });
    const { both } = await app.impersonate();
    vi.setSystemTime(NOW + 61_000);
    const write = await app.client.getSession(post("/docs", {}, { Cookie: both }));
    expect(write).toMatchObject({ user: null, impersonationEnded: true });
    expect(app.revoked()).toEqual(["rt_imp_big"]);
  });

  it("never exchanges a session for another app while it carries an impersonation, even one that ended", async () => {
    const app = impersonationApp();
    const { session, both } = await app.impersonate();
    const exchanges = () =>
      app.requests.filter((r) => r.url === `${ISSUER}/oauth/token` && formOf(r).grant_type.endsWith("token-exchange"));
    const resource = "https://loopin.example.com";
    await expect(app.client.exchangeSessionForApp(get("/", { Cookie: both }), { resource })).rejects.toMatchObject({
      code: "impersonating",
      status: 409,
    });
    await expect(
      app.client.exchangeSessionForApp(get("/", { Cookie: `${session}; __Host-bouncer_impersonation=bws1.ended` }), { resource }),
    ).rejects.toMatchObject({ code: "impersonating" });
    expect(exchanges()).toEqual([]);

    // The admin's own session, with no impersonation, exchanges its own refresh token.
    await app.client.exchangeSessionForApp(get("/", { Cookie: session }), { resource });
    expect(exchanges().map((r) => formOf(r).subject_token)).toEqual(["rt_admin"]);
  });

  it("signs out of both, and never switches organization while impersonating", async () => {
    const app = impersonationApp();
    const { both } = await app.impersonate();
    const switched = await handle(app.client, post("/auth/switch-org", { organization_id: "org_2" }, { Cookie: both, Origin: ORIGIN }));
    expect(switched.status).toBe(409);
    await expect(app.client.switchOrganization(get("/", { Cookie: both }), "org_2")).rejects.toMatchObject({ code: "impersonating" });

    const logout = await handle(app.client, new Request(`${ORIGIN}/auth/logout`, { method: "POST", headers: { Cookie: both, Origin: ORIGIN } }));
    expect(setCookies(logout)).toEqual([CLEAR_SESSION, CLEAR_IMPERSONATION_COOKIE]);
    expect(app.revoked().sort()).toEqual(["rt_admin", "rt_imp"]);
  });

  it("refuses a write from a page rendered for another session", async () => {
    const app = impersonationApp();
    const { session, both } = await app.impersonate();
    const admin = await app.client.getSession(get("/", { Cookie: session }));
    const asTarget = await app.client.getSession(get("/", { Cookie: both }));
    expect(
      await app.client.getSession(post("/docs", {}, { Cookie: both }), { expectSessionId: admin.sessionId! }),
    ).toMatchObject({ user: null, sessionMismatch: true });
    expect(
      (await app.client.getSession(post("/docs", {}, { Cookie: both }), { expectSessionId: asTarget.sessionId! })).user,
    ).toMatchObject({ sub: "usr_target" });
  });

  it("reads act as null on sessions sealed before it existed", async () => {
    const { client } = webApp();
    const { act: _act, ...olderUser } = MEMBER_USER;
    const older = await new WebSealer(SEED, Promise.resolve(ORIGIN)).seal(
      "session",
      { sessionId: "s_1", user: olderUser, verifiedAt: NOW_SEC, claimsExp: NOW_SEC + 3600 },
      NOW_SEC + 3600,
    );
    expect((await client.getSession(get("/", { Cookie: `__Host-bouncer_session=${older}` }))).user).toEqual(MEMBER_USER);
  });

  it("redeems GET /auth/handoff?code=bhc_..., sets the session cookie, and redirects with no-referrer", async () => {
    let tokenBody: Record<string, string> | null = null;
    const { client } = webApp(
      {
        "POST /oauth/token": (req) => {
          tokenBody = formOf(req);
          return tokens("rt_handoff");
        },
      },
      {
        web: { additionalResources: ["https://loopin.example.com"], errorPath: "/login" },
      },
    );

    const res = await handle(
      client,
      get("/auth/handoff?code=bhc_test_code&return_to=%2Fb%2F", { "Sec-Fetch-Dest": "document" }),
    );
    expect(res.status).toBe(302);
    expect(res.headers.get("Location")).toBe(`${ORIGIN}/b/`);
    expect(res.headers.get("Referrer-Policy")).toBe("no-referrer");
    expect(res.headers.get("Cache-Control")).toBe("no-store");
    expect(tokenBody).toMatchObject({
      grant_type: "urn:bouncer:grant-type:handoff_code",
      code: "bhc_test_code",
      client_id: ORIGIN,
      additional_resources: "https://loopin.example.com",
    });
    expect(tokenBody!.client_assertion).toBeTruthy();

    const sessionCookie = setCookies(res).find((c) => c.startsWith("__Host-bouncer_session="));
    expect(sessionCookie).toBeTruthy();
    const session = await client.getSession(get("/b/", { Cookie: cookiePair(sessionCookie!) }));
    expect(session.user).toEqual(MEMBER_USER);

    // Rejects non-document subresource requests (e.g. <img>)
    const imgReq = await handle(
      client,
      get("/auth/handoff?code=bhc_test_code&return_to=%2Fb%2F", { "Sec-Fetch-Dest": "image" }),
    );
    expect(imgReq.status).toBe(403);

    // A replayed/expired code lands cleanly on return_to if the browser already holds a session cookie
    const replayApp = webApp(
      {
        "POST /oauth/token": () => json({ error: "invalid_grant", error_description: "used" }, 400),
      },
      { web: { errorPath: "/login" } },
    );
    const replayWithCookie = await handle(
      replayApp.client,
      get("/auth/handoff?code=bhc_used&return_to=%2Fb%2F", { Cookie: cookiePair(sessionCookie!) }),
    );
    expect(replayWithCookie.status).toBe(302);
    expect(replayWithCookie.headers.get("Location")).toBe(`${ORIGIN}/b/`);

    const replaySignedOut = await handle(
      replayApp.client,
      get("/auth/handoff?code=bhc_used&return_to=%2Fb%2F"),
    );
    expect(replaySignedOut.status).toBe(302);
    expect(replaySignedOut.headers.get("Location")).toContain("/login?bouncer_error=invalid_grant");
  });

  it("mints a single-use handoff code from a session via createSessionHandoffCode", async () => {
    let exchangeForm: Record<string, string> | null = null;
    const { client } = webApp(
      {
        "POST /oauth/token": (req) => {
          const form = formOf(req);
          if (form.grant_type === "urn:ietf:params:oauth:grant-type:token-exchange") {
            exchangeForm = form;
            return json({
              access_token: "bhc_minted",
              issued_token_type: "urn:bouncer:token-type:handoff_code",
              token_type: "N_A",
              expires_in: 60,
              scope: "openid offline_access",
            });
          }
          return tokens("rt_1");
        },
      },
      { web: { additionalResources: ["https://browsish.example.com"] } },
    );
    const { session } = await signIn(client);
    const result = await client.createSessionHandoffCode(get("/", { Cookie: session }), {
      resource: "https://browsish.example.com",
    });
    expect(result).toEqual({ code: "bhc_minted", expiresIn: 60, scope: "openid offline_access" });
    expect(exchangeForm).toMatchObject({
      grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
      subject_token: "rt_1",
      subject_token_type: "urn:ietf:params:oauth:token-type:refresh_token",
      requested_token_type: "urn:bouncer:token-type:handoff_code",
      resource: "https://browsish.example.com",
    });
  });
});
