import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  type BouncerClientConfig,
  BouncerError,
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
    expect(await client.getSession(get("/", { Cookie: session }))).toEqual({ user: MEMBER_USER, setCookie: [] });
  });

  it("refuses a callback whose state has no matching cookie", async () => {
    const { client, requests } = webApp();
    const res = await handle(client, get("/auth/callback?code=c&state=forged"));
    expect(res.status).toBe(400);
    expect(await res.text()).toBe("This sign-in expired or was started in another browser. Please sign in again.");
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
    expect(res.status).toBe(400);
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
    expect(await client.getSession(get("/", { Cookie: session }))).toEqual({ user: MEMBER_USER, setCookie: [] });
    expect(tokenCalls()).toHaveLength(1);

    vi.setSystemTime(NOW + 300_000);
    expect(await client.getSession(get("/", { Cookie: session }))).toEqual({
      user: { ...MEMBER_USER, appRole: "member", isAdmin: false },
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
    expect(await client.getSession(get("/", { Cookie: session }))).toEqual({ user: null, setCookie: [CLEAR_SESSION] });
  });

  it("keeps the session while Bouncer is unavailable and its claims are unexpired, then fails", async () => {
    const { client } = webApp({
      "POST /oauth/token": (_req, call) => (call === 1 ? tokens("rt_1") : json({ error: "server_error" }, 503)),
    });
    const { session } = await signIn(client);

    vi.setSystemTime(NOW + 3_599_000);
    expect(await client.getSession(get("/", { Cookie: session }))).toEqual({ user: MEMBER_USER, setCookie: [] });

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

  it("reads without calling Bouncer when refresh is false, until the claims expire", async () => {
    const { client, requests } = webApp({ "POST /oauth/token": () => tokens("rt_1") });
    const { session } = await signIn(client);
    vi.setSystemTime(NOW + 3_599_000);
    expect(await client.getSession(get("/", { Cookie: session }), { refresh: false })).toEqual({
      user: MEMBER_USER,
      setCookie: [],
    });
    vi.setSystemTime(NOW + 3_600_000);
    expect(await client.getSession(get("/", { Cookie: session }), { refresh: false })).toEqual({
      user: null,
      setCookie: [],
    });
    expect(requests.filter((r) => r.url === `${ISSUER}/oauth/token`)).toHaveLength(1);
  });

  it("ends a session without a refresh token when its claims are due for a refresh", async () => {
    const { client } = webApp({ "POST /oauth/token": () => tokens(null) });
    const { callback, session } = await signIn(client);
    expect(setCookies(callback)[1]).toMatch(/; Max-Age=3600; /);
    vi.setSystemTime(NOW + 300_000);
    expect(await client.getSession(get("/", { Cookie: session }))).toEqual({ user: null, setCookie: [CLEAR_SESSION] });
  });

  it("clears a cookie that does not open, and never opens a value sealed for another purpose", async () => {
    const { client } = webApp({ "POST /oauth/token": () => tokens("rt_1") });
    const { login, session } = await signIn(client);

    const value = session.slice("__Host-bouncer_session=".length);
    const flipped = `${value.slice(0, 10)}${value[10] === "A" ? "B" : "A"}${value.slice(11)}`;
    expect(await client.getSession(get("/", { Cookie: `__Host-bouncer_session=${flipped}` }))).toEqual({
      user: null,
      setCookie: [CLEAR_SESSION],
    });

    const stateValue = cookiePair(setCookies(login)[0]).split("=")[1];
    expect(await client.getSession(get("/", { Cookie: `__Host-bouncer_session=${stateValue}` }))).toEqual({
      user: null,
      setCookie: [CLEAR_SESSION],
    });
    expect(await client.getSession(get("/"))).toEqual({ user: null, setCookie: [] });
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
    expect(await client.getSession(get("/", bearer))).toEqual({ user: MEMBER_USER, setCookie: [] });
    expect(
      await client.getSession(get(`/ws?session_token=${encodeURIComponent(approved.session)}`), { allowQueryToken: true }),
    ).toEqual({ user: MEMBER_USER, setCookie: [] });
    expect(await client.getSession(get(`/ws?session_token=${encodeURIComponent(approved.session)}`))).toEqual({
      user: null,
      setCookie: [],
    });
    // A bad query token says nothing about the browser's cookie: it is not cleared
    expect(
      await client.getSession(get("/ws?session_token=bws1.forged", { Cookie: "__Host-bouncer_session=whatever" }), {
        allowQueryToken: true,
      }),
    ).toEqual({ user: null, setCookie: [] });
    vi.setSystemTime(NOW + 300_000);
    expect(await client.getSession(get("/", bearer))).toEqual({ user: null, setCookie: [] });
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
});

describe("configuration", () => {
  it("names cookies without prefixes and drops Secure on a loopback http origin", async () => {
    const loopback = "http://127.0.0.1:8787";
    const { client } = webApp({}, { origin: loopback });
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

  it("needs the origin key for every web-layer call", async () => {
    const client = isolatedClient({ issuer: ISSUER, origin: ORIGIN });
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
    const sealer = new WebSealer(SEED, ORIGIN);
    const sealed = await sealer.seal("session", { a: 1 }, NOW_SEC + 10);
    expect(await sealer.open("session", sealed, NOW_SEC)).toEqual({ a: 1, exp: NOW_SEC + 10 });
    expect(await sealer.open("session", sealed, NOW_SEC + 10)).toBeNull();
    expect(await sealer.open("state", sealed, NOW_SEC)).toBeNull();
    expect(await new WebSealer(SEED, "https://other.example.com").open("session", sealed, NOW_SEC)).toBeNull();
    expect(await new WebSealer(new Uint8Array(32).fill(8), ORIGIN).open("session", sealed, NOW_SEC)).toBeNull();
    expect(await sealer.open("session", "bws1.!!!", NOW_SEC)).toBeNull();
    expect(await sealer.open("session", `bws2.${sealed.slice(5)}`, NOW_SEC)).toBeNull();
  });
});
