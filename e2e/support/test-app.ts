import { type IncomingMessage, type Server, type ServerResponse, createServer } from "node:http";
import { type Page, expect } from "@playwright/test";
import {
  BouncerClient,
  BouncerError,
  type BouncerAuthResult,
  type BouncerClientConfig,
  type BouncerWellKnownDocument,
  type CreateAuthorizationUrlOptions,
  generateOriginKeyPair,
} from "../../packages/client/src";
import { BASE } from "./bouncer";
import { listenOnUnusedLoopbackPort } from "./ports";

/**
 * Everything an app configures except its identity: the policy plus client options. An app is a
 * public app on its loopback origin (Bouncer in DEV_MODE fetches its bouncer.json) unless it sets
 * `privateApp: true`; `host` puts a private app on a name other than 127.0.0.1 (see
 * `PRIVATE_TEST_HOST`).
 */
export type AppPolicyConfig = Omit<
  BouncerClientConfig,
  "origin" | "issuer" | "originKey" | "redirectUri" | "fetch" | "cache"
> & { host?: string };

/**
 * A host name the e2e browser resolves to 127.0.0.1 (playwright.config.ts host-resolver rules) but
 * nothing else does: an app there is on a non-loopback origin Bouncer could never reach.
 */
export const PRIVATE_TEST_HOST = "flamingo.private.test";

export interface RouteResponse {
  status?: number;
  headers?: Record<string, string>;
  body: string;
}

/** Answers a request the server does not handle itself; `null` falls through to `200 ok`. */
export type RouteHandler = (url: URL, method: string) => RouteResponse | null;

/**
 * A local HTTP server on a 127.0.0.1 port no earlier test app used (support/ports.ts): a loopback
 * origin that Bouncer in DEV_MODE treats like an https origin, and that the browser really
 * navigates to (so redirects, Referrer-Policy and Origin headers behave as on a real site).
 * Every request's path and query is recorded in `requests`.
 */
export class LocalServer {
  readonly requests: string[] = [];

  private constructor(
    private readonly server: Server,
    readonly origin: string,
  ) {}

  /** Listens on 127.0.0.1; `host` names its origin (a name the browser maps to 127.0.0.1). */
  static async start(
    handle: (req: IncomingMessage, res: ServerResponse, url: URL) => Promise<void>,
    host = "127.0.0.1",
  ): Promise<LocalServer> {
    let self: LocalServer | null = null;
    const server = createServer((req, res) => {
      const url = new URL(req.url ?? "/", self!.origin);
      self!.requests.push(`${url.pathname}${url.search}`);
      // No keep-alive: Node drops idle sockets after 5 s while the dev server's fetch pool may
      // reuse them, which fails a later bouncer.json fetch with "Network connection lost" (seen
      // on an origin no earlier test app used, so it is not the port reuse ports.ts prevents).
      res.setHeader("Connection", "close");
      handle(req, res, url).catch((err: unknown) => {
        res.writeHead(500, { "Content-Type": "text/plain" });
        res.end(err instanceof Error ? (err.stack ?? err.message) : String(err));
      });
    });
    const port = await listenOnUnusedLoopbackPort(server);
    self = new LocalServer(server, `http://${host}:${port}`);
    return self;
  }

  /** The callback URLs (`/callback?...`) the browser has landed on, oldest first. */
  callbacks(path = "/callback"): URL[] {
    return this.requests
      .map((r) => new URL(r, this.origin))
      .filter((u) => u.pathname === path);
  }

  async close(): Promise<void> {
    this.server.closeAllConnections();
    await new Promise<void>((resolve, reject) =>
      this.server.close((err) => (err ? reject(err) : resolve())),
    );
  }
}

function send(res: ServerResponse, response: RouteResponse): void {
  res.writeHead(response.status ?? 200, response.headers ?? { "Content-Type": "text/plain" });
  res.end(response.body);
}

/** The Fetch API `Request` for a Node request (headers and body included). */
async function toFetchRequest(req: IncomingMessage, url: URL): Promise<Request> {
  const method = req.method ?? "GET";
  const headers = new Headers();
  for (const [name, value] of Object.entries(req.headers)) {
    if (typeof value === "string") headers.set(name, value);
    else if (Array.isArray(value)) for (const v of value) headers.append(name, v);
  }
  const chunks: Buffer[] = [];
  for await (const chunk of req) chunks.push(chunk as Buffer);
  const body = chunks.length > 0 ? Buffer.concat(chunks) : undefined;
  return new Request(url, { method, headers, ...(body && method !== "GET" && method !== "HEAD" ? { body } : {}) });
}

/** Writes a Fetch API `Response` to a Node response, keeping every `Set-Cookie`. */
async function sendFetchResponse(res: ServerResponse, response: Response): Promise<void> {
  const headers: Record<string, string | string[]> = {};
  response.headers.forEach((value, name) => {
    if (name !== "set-cookie") headers[name] = value;
  });
  const cookies = response.headers.getSetCookie();
  if (cookies.length > 0) headers["set-cookie"] = cookies;
  res.writeHead(response.status, headers);
  res.end(Buffer.from(await response.arrayBuffer()));
}

/** Starts a server that answers every request with `200 ok` (a native client's loopback listener). */
export function startLoopbackListener(): Promise<LocalServer> {
  return LocalServer.start(async (_req, res) => send(res, { body: "ok" }));
}

/**
 * A web app with its own origin key, serving `/.well-known/bouncer.json` through the SDK
 * (`BouncerClient.handleWellKnownRequest`) and a `/callback` route the browser lands on after
 * `/oauth/authorize`.
 *
 * Bouncer caches `bouncer.json` for at least 60 seconds, so a policy cannot simply be edited in
 * place. `rotate()` changes the policy the way a real app would roll out new settings with a new
 * key: Bouncer re-fetches the document live the first time it sees an assertion signed with an
 * unknown `kid`, at most once per origin per minute. Each test therefore uses fresh apps (fresh
 * ports) and rotates each app at most once.
 */
export class TestApp {
  /** The web app's client (holds the origin key); replaced by `rotate()`. */
  client: BouncerClient;
  /** Serve this instead of the SDK's document (e.g. a policy sealed for another origin). */
  private documentOverride: unknown = null;

  private constructor(
    private readonly server: LocalServer,
    client: BouncerClient,
  ) {
    this.client = client;
  }

  static async start(policy: AppPolicyConfig = {}, routes?: RouteHandler): Promise<TestApp> {
    let app: TestApp | null = null;
    const server = await LocalServer.start(async (req, res, url) => {
      const method = req.method ?? "GET";
      if (policy.web) return app!.serveWeb(req, res, url);
      if (url.pathname === "/.well-known/bouncer.json" && app!.documentOverride !== null) {
        return send(res, {
          headers: { "Content-Type": "application/json", "Cache-Control": "public, max-age=300" },
          body: JSON.stringify(app!.documentOverride),
        });
      }
      const wellKnown = await app!.client.handleWellKnownRequest(new Request(url, { method }));
      if (wellKnown) {
        res.writeHead(wellKnown.status, Object.fromEntries(wellKnown.headers));
        res.end(await wellKnown.text());
        return;
      }
      send(res, routes?.(url, method) ?? { body: url.pathname === "/callback" ? "signed in" : "ok" });
    }, policy.host);
    app = new TestApp(server, await TestApp.newClient(server.origin, policy));
    return app;
  }

  /**
   * An app built only on the SDK's web layer (when its policy has `web` options): everything
   * Bouncer needs goes through `handleRequest`; `/me` answers `getSession`'s user (and, while an
   * admin impersonates, `actor`) as JSON,
   * `/mcp` checks the bearer token with `verifyBearerRequest` for `<origin>/mcp`, and
   * `/delegate?resource=<url>` answers `exchangeSessionForApp`'s access token for another app as
   * `{ accessToken }` (or its `BouncerError` as `{ error }`).
   */
  private async serveWeb(req: IncomingMessage, res: ServerResponse, url: URL): Promise<void> {
    const request = await toFetchRequest(req, url);
    const handled = await this.client.handleRequest(request);
    if (handled) return sendFetchResponse(res, handled);
    if (url.pathname === "/me") {
      const { user, actor, setCookie } = await this.client.getSession(request);
      const response = Response.json({ user, actor }, { status: user ? 200 : 401 });
      for (const cookie of setCookie) response.headers.append("Set-Cookie", cookie);
      return sendFetchResponse(res, response);
    }
    if (url.pathname === "/mcp") {
      // A private app's tokens are for its client_id; a public app's for its /mcp resource.
      const auth = await this.client.verifyBearerRequest(
        request,
        this.client.privateApp ? {} : { resource: `${this.origin}/mcp` },
      );
      return sendFetchResponse(res, auth.ok ? Response.json({ sub: auth.user.sub }) : auth.response);
    }
    if (url.pathname === "/delegate") {
      const resource = url.searchParams.get("resource") ?? "";
      let response: Response;
      try {
        const { accessToken } = await this.client.exchangeSessionForApp(request, { resource });
        response = Response.json({ accessToken });
      } catch (err) {
        if (!(err instanceof BouncerError)) throw err;
        response = Response.json({ error: err.code }, { status: err.status ?? 500 });
      }
      return sendFetchResponse(res, response);
    }
    send(res, { body: "ok" });
  }

  /** A web client for `origin` with a fresh origin key and its document sealed ahead of time. */
  private static async newClient(
    origin: string,
    { host: _host, ...policy }: AppPolicyConfig,
  ): Promise<BouncerClient> {
    const { seed } = await generateOriginKeyPair();
    // A protected resource given as a path ("/mcp") is on the app's origin, unknown until it listens.
    const resource = policy.web?.protectedResource;
    const web = resource ? { ...policy.web, protectedResource: { ...resource, resource: new URL(resource.resource, origin).toString() } } : policy.web;
    const client = new BouncerClient({
      privateApp: false,
      ...policy,
      ...(web ? { web } : {}),
      issuer: BASE,
      origin,
      redirectUri: `${origin}/callback`,
      originKey: { seed },
    });
    // Seal now, so serving bouncer.json never waits on Bouncer's JWKS while Bouncer waits on it.
    await client.getWellKnownBouncerJson();
    return client;
  }

  get origin(): string {
    return this.server.origin;
  }

  get redirectUri(): string {
    return `${this.origin}/callback`;
  }

  get requests(): string[] {
    return this.server.requests;
  }

  /** The `kid` of the key currently published in bouncer.json. */
  async kid(): Promise<string> {
    return (await this.client.getWellKnownBouncerJson()).keys[0].kid;
  }

  /** The document the SDK publishes for this app. */
  wellKnownDocument(): Promise<BouncerWellKnownDocument> {
    return this.client.getWellKnownBouncerJson();
  }

  /** Serves `doc` as bouncer.json from now on (call before Bouncer first fetches it). */
  serveDocument(doc: unknown): void {
    this.documentOverride = doc;
  }

  /**
   * Publishes `policy` under a new origin key (the old key is unpublished) and makes Bouncer
   * pick it up now by requesting an app token signed with the new key. For a private app a new
   * key is a new app on the same origin (another `client_id`).
   */
  async rotate(policy: AppPolicyConfig): Promise<void> {
    this.client = await TestApp.newClient(this.origin, policy);
    await this.client.getAppToken();
  }

  /** The callback URLs the browser has landed on, oldest first. */
  callbacks(): URL[] {
    return this.server.callbacks();
  }

  close(): Promise<void> {
    return this.server.close();
  }
}

export interface AuthorizeOptions extends CreateAuthorizationUrlOptions {
  /** Picks this org in the org picker before continuing. */
  pickOrgId?: string;
  /** Fills consent fields (name, username, date of birth) before continuing. */
  beforeContinue?: (page: Page) => Promise<void>;
}

/**
 * Runs `/oauth/authorize` for `client` in `page` (already signed into Bouncer) and returns the
 * code and state that `callbackServer` received on its `/callback`.
 */
export async function authorizeInBrowser(
  page: Page,
  client: BouncerClient,
  callbackServer: { origin: string; callbacks(): URL[] },
  options: AuthorizeOptions = {},
): Promise<{ code: string; codeVerifier: string; redirectUri: string }> {
  const { pickOrgId, beforeContinue, ...urlOptions } = options;
  const authReq = await client.createAuthorizationUrl(urlOptions);
  const before = callbackServer.callbacks().length;
  await page.goto(authReq.url);
  await expect(page.getByTestId("authorize-card")).toBeVisible();
  if (pickOrgId) {
    await expect(page.getByTestId("org-picker")).toBeVisible();
    await page.getByTestId(`org-option-${pickOrgId}`).click();
  }
  if (beforeContinue) await beforeContinue(page);
  await page.getByTestId("authorize-continue-button").click();
  await page.waitForURL((u) => u.origin === callbackServer.origin && u.pathname === "/callback");

  const received = callbackServer.callbacks();
  expect(received).toHaveLength(before + 1);
  const callback = received[before];
  expect(callback.searchParams.get("state")).toBe(authReq.state);
  const code = callback.searchParams.get("code");
  expect(code).toMatch(/^bac_[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{43}$/);
  return {
    code: code!,
    codeVerifier: authReq.codeVerifier,
    redirectUri: new URL(authReq.url).searchParams.get("redirect_uri")!,
  };
}

/** Signs the page's Bouncer user into `app` (authorize in the browser, then exchange the code). */
export async function signInToApp(
  page: Page,
  app: TestApp,
  options: AuthorizeOptions = {},
): Promise<BouncerAuthResult> {
  const { code, codeVerifier } = await authorizeInBrowser(page, app.client, app, options);
  return app.client.exchangeCode({ code, codeVerifier });
}
