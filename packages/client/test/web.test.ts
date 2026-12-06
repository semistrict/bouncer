import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  type BouncerClientConfig,
  BouncerError,
  BouncerTokenClient,
  type BouncerUser,
  base64UrlEncode,
  createBouncerClientCache,
} from "../src/index.js";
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

const MEMBER_CLAIMS = { app_role: "admin", role: "member", roles: ["member"], permissions: ["docs:read"] };
const MEMBER_USER: BouncerUser = {
  sub: "usr_1",
  role: "member",
  roles: ["member"],
  permissions: ["docs:read"],
  appRole: "admin",
  isAdmin: true,
  waitlisted: false,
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
    expect(await client.getSession(get("/", { Cookie: session }))).toEqual({ user: MEMBER_USER, sessionId: expect.any(String), ended: false, setCookie: [] });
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
    expect(await client.getSession(get("/", { Cookie: session }))).toEqual({ user: MEMBER_USER, sessionId: expect.any(String), ended: false, setCookie: [] });
    expect(tokenCalls()).toHaveLength(1);

    vi.setSystemTime(NOW + 300_000);
    expect(await client.getSession(get("/", { Cookie: session }))).toEqual({
      user: { ...MEMBER_USER, appRole: "member", isAdmin: false },
      sessionId: expect.any(String), ended: false,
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
    expect(await client.getSession(get("/", { Cookie: session }))).toEqual({ user: null, sessionId: null, ended: true, setCookie: [CLEAR_SESSION] });
  });

  it("keeps the session while Bouncer is unavailable and its claims are unexpired, then fails", async () => {
    const { client } = webApp({
      "POST /oauth/token": (_req, call) => (call === 1 ? tokens("rt_1") : json({ error: "server_error" }, 503)),
    });
    const { session } = await signIn(client);

    vi.setSystemTime(NOW + 3_599_000);
    expect(await client.getSession(get("/", { Cookie: session }))).toEqual({ user: MEMBER_USER, sessionId: expect.any(String), ended: false, setCookie: [] });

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
    expect(await client.getSession(get("/", { Cookie: session }))).toEqual({ user: MEMBER_USER, sessionId: expect.any(String), ended: false, setCookie: [] });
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
      sessionId: expect.any(String), ended: false,
      setCookie: [],
    });
    vi.setSystemTime(NOW + 3_600_000);
    expect(await client.getSession(get("/", { Cookie: session }), { refresh: false })).toEqual({
      user: null,
      sessionId: null, ended: false,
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
      ended: false,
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
      ended: false,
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
      sessionId: null, ended: false,
      setCookie: [CLEAR_SESSION],
    });

    const stateValue = cookiePair(setCookies(login)[0]).split("=")[1];
    expect(await client.getSession(get("/", { Cookie: `__Host-bouncer_session=${stateValue}` }))).toEqual({
      user: null,
      sessionId: null, ended: false,
      setCookie: [CLEAR_SESSION],
    });
    expect(await client.getSession(get("/"))).toEqual({ user: null, sessionId: null, ended: false, setCookie: [] });
  });

  it("serves the user at /auth/session, 401 when signed out", async () => {
    const { client } = webApp({ "POST /oauth/token": () => tokens("rt_1") });
    const { session } = await signIn(client);
    const signedIn = await handle(client, get("/auth/session", { Cookie: session }));
    expect(signedIn.status).toBe(200);
    expect(signedIn.headers.get("Cache-Control")).toBe("no-store");
    expect(await signedIn.json()).toEqual({ user: MEMBER_USER });
    const signedOut = await handle(client, get("/auth/session"));
    expect(signedOut.status).toBe(401);
    expect(await signedOut.json()).toEqual({ user: null });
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
  it("revokes the refresh token and redirects once through Bouncer's /oauth/logout", async () => {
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
    expect(res.headers.get("Location")).toBe(
      `${ISSUER}/oauth/logout?client_id=${encodeURIComponent(ORIGIN)}&post_logout_redirect_uri=${encodeURIComponent(`${ORIGIN}/`)}`,
    );
    expect(setCookies(res)).toEqual([CLEAR_SESSION]);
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
      ended: false,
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
      sessionId: expect.any(String), ended: false,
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
    expect(await client.getSession(get("/", bearer))).toEqual({ user: MEMBER_USER, sessionId: expect.any(String), ended: false, setCookie: [] });
    expect(
      await client.getSession(get(`/ws?session_token=${encodeURIComponent(approved.session)}`), { allowQueryToken: true }),
    ).toEqual({ user: MEMBER_USER, sessionId: expect.any(String), ended: false, setCookie: [] });
    expect(await client.getSession(get(`/ws?session_token=${encodeURIComponent(approved.session)}`))).toEqual({
      user: null,
      sessionId: null, ended: false,
      setCookie: [],
    });
    // A bad query token says nothing about the browser's cookie: it is not cleared
    expect(
      await client.getSession(get("/ws?session_token=bws1.forged", { Cookie: "__Host-bouncer_session=whatever" }), {
        allowQueryToken: true,
      }),
    ).toEqual({ user: null, sessionId: null, ended: false, setCookie: [] });
    vi.setSystemTime(NOW + 300_000);
    expect(await client.getSession(get("/", bearer))).toEqual({ user: null, sessionId: null, ended: false, setCookie: [] });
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
    expect(await client.getSession(get("/", { Cookie: cookie }))).toEqual({ user: null, sessionId: null, ended: false, setCookie: [] });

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
