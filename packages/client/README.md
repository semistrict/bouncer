# `@bouncer/client`

Post-Quantum (`ML-DSA-65` / NIST FIPS 204) TypeScript client for **`https://bouncer.semistrict.com`** using standard `fetch`, Web Crypto, and `@noble/post-quantum`.

## Install

Published to Bouncer's own npm registry. Commit this `.npmrc` line, then add the package:

```sh
# commit .npmrc so every checkout and CI resolves @bouncer/* here
printf '\n@bouncer:registry=https://bouncer.semistrict.com/npm/\n' >> .npmrc &&
  pnpm add @bouncer/client
```

## How an app identifies itself

An app is its origin (`https://myapp.com`), which is also its OAuth `client_id`. There is no
registration and no client secret: the app publishes `/.well-known/bouncer.json` with its
ML-DSA-65 public key and its policy (waitlist, admins, roles, ...) sealed so only Bouncer can read
it, and signs a short-lived client assertion on every token request. The full contract is
[`docs/app-protocol.md`](../../docs/app-protocol.md).

An app on an origin Bouncer cannot reach (`http://localhost:8787`, a LAN or VPC address, a tailnet
name) is a **private app**: see [Private apps](#private-apps-localhost-lan-vpc-tailnet). It works
with the same config.

Generate the origin key once and keep the seed as a secret:

```ts
import { generateOriginKeyPair } from "@bouncer/client";

const { seed, kid } = await generateOriginKeyPair();
// seed = "bqs_..." -> store as BOUNCER_ORIGIN_SEED
```

## Quickstart (web app)

`handleRequest` serves every route Bouncer needs and `getSession` reads the signed-in user, so
the app hand-rolls no sign-in plumbing:

```ts
import { BouncerClient } from "@bouncer/client";

const bouncer = new BouncerClient({
  origin: "https://myapp.com",
  originKey: { seed: env.BOUNCER_ORIGIN_SEED },
  name: "My App",
  privacyPolicyUri: "https://myapp.com/privacy",
  waitlist: true,
  admins: ["alice@example.com"],
});

export default {
  async fetch(request: Request): Promise<Response> {
    // /.well-known/bouncer.json, /auth/login, /auth/callback, /auth/logout, /auth/session, ...
    const handled = await bouncer.handleRequest(request);
    if (handled) return handled;

    const { user, setCookie } = await bouncer.getSession(request);
    if (!user) return Response.redirect(new URL("/auth/login?return_to=/", request.url), 302);
    // user => { sub: "usr_...", appRole: "admin" | "member", isAdmin: boolean, role, orgId?, ... }
    // isAdmin = appRole === "admin" (an admin of the app); role is the org role whenever orgId is set.

    const response = new Response(`Hello ${user.sub}`);
    for (const cookie of setCookie) response.headers.append("Set-Cookie", cookie);
    return response;
  },
};
```

### Privacy policy

Publish a privacy policy and set `privacyPolicyUri` (sealed as `privacy_policy_uri`). Bouncer
links it as **Privacy Policy** on its sign-in and device approval screens, before the user
approves, in a new tab (`rel="noopener noreferrer"`). It may be any absolute `https://` URL (your
site, a docs site, a legal vendor; Bouncer names the host when it is not yours), or a URL on your
own origin when that is plain `http` (a private or loopback app). Credentials, other schemes and
URLs over 2048 characters throw `invalid_config` when the client is built. A private app's link is
marked as linked by an unverified app.

### Routes

All under `web.basePath` (default `/auth`):

| Route | What it does |
|---|---|
| `GET /login` | Redirects to Bouncer (PKCE, `offline_access`, and `web.additionalResources` when set: see [Cross-app delegation](#cross-app-delegation-one-sign-in-several-apps)). Query: `return_to` (a path on the origin, or an https URL on `web.cookieDomain`), `organization_id`, `login_hint`, `prompt` (`login`, or `select_account` for a "Switch account" link). |
| `GET /callback` | Exchanges the code with a client assertion, sets the session cookie, lands on `return_to`. A failure lands there with `?bouncer_error=<code>` (or on `web.errorPath` with `?bouncer_error=<code>&return_to=<url>`); an expired sign-in with `bouncer_error=invalid_state`. |
| `GET\|POST /logout` | Revokes the refresh token, clears the app's cookies, and redirects to `afterLogoutPath` without signing out of Bouncer itself (`{ logged_out, logout_url }` for a token-mode session). |
| `GET /session` | `{ user, actor }` (`actor`: the admin, while one impersonates `user`), or `401 { user: null, actor: null }`. |
| `POST /refresh` | Token mode: rotates `Authorization: Bearer <session>` into `{ user, session, refresh_at }` (`401 { error: "session_ended" }` once Bouncer refuses). |
| `POST /switch-org` | `organization_id` (+ optional `return_to`): re-scopes the session to that organization. |
| `POST /device/start`, `/device/poll` | With `web.deviceLogin: true`: device login through your backend (see below). |
| `GET /impersonate` | With `impersonationSupported`: sends a signed-in admin to Bouncer to act as a user. Query: `sub`, `organization_id`, `return_to`. Changes nothing until Bouncer returns (see below). |
| `POST /impersonate/stop` | Ends the impersonation (from your own pages only), back to the admin's own session. `return_to` → `303`, else `{ user }`. |

It also serves `/.well-known/bouncer.json`, and with `web.protectedResource` the RFC 9728
metadata at `/.well-known/oauth-protected-resource` and `/.well-known/oauth-protected-resource<path>`.

### Sessions

- A session is sealed with AES-256-GCM under keys derived (HKDF-SHA256) from the origin seed, one
  per purpose, with the origin as AAD and an expiry inside: no extra secret. Rotating the seed
  signs everyone out.
- It holds the refresh token and the verified user, never raw JWTs (one ML-DSA-65 JWT is ~4.5 KB,
  over a cookie's limit).
- `getSession` trusts the claims for `web.refreshAfterSec` (default 300), then refreshes with
  Bouncer and returns the new cookie in `setCookie`. Bouncer refusing (revoked, waitlisted,
  consent needed) ends the session; Bouncer being unreachable keeps it until its ID token would
  have expired. `getSession(request, { refresh: false })` never calls Bouncer. `ended: true`
  in the result means the request carried a session that has just ended (show "your session
  ended"), as opposed to never having been signed in.
- `sessionId` in the result is stable for the life of the session (sign-in to sign-out, across
  refreshes and org switches): key per-browser state on it instead of keeping a cookie of your own.
- `switchOrganization(request, organizationId)` re-scopes the cookie session from server code
  (`POST /auth/switch-org` is the HTTP form). A refusal throws and leaves the session as it was.
- Only Bouncer's verdicts on the grant end a session (`invalid_grant`, `access_denied`,
  `waitlist_pending`, consent or login required). Other refresh failures, such as `invalid_client`
  while a new origin key propagates, keep it like an outage does.
- Sign-out revokes the refresh token, so a copy of the cookie stops working at its next refresh
  (within `refreshAfterSec`), not at once.
- `web.offlineAccess: false` asks Bouncer for no refresh token: the session then ends with its
  ID token (an hour at most). For apps that only read the identity once to start their own session.
- The cookie is `__Host-bouncer_session` (`HttpOnly; SameSite=Lax; Secure; Path=/`), or
  `__Secure-bouncer_session` with `Domain=` when `web.cookieDomain` shares it with subdomains.
  Cookie-authenticated POSTs and sign-out must come from the origin's own pages.

### Extensions and native apps (token mode)

Clients without cookies get the same sealed session as a bearer token:

```ts
const bouncer = new BouncerClient({ origin, originKey, nativeClients: true, web: { deviceLogin: true } });
```

- `POST /auth/device/start` returns `{ user_code, verification_uri, verification_uri_complete, expires_in, interval, device_token }`; the device code itself stays sealed in `device_token`. Its body may carry `return_uri` (one of your `deviceReturnUris`) and `device_name`, both shown on Bouncer's approval page.
- `POST /auth/device/poll` with `{ device_token, mode: "token" }` returns `{ status: "pending", interval, slow_down }` or `{ status: "approved", user, session, refresh_at }`. Without `mode: "token"` it sets the session cookie instead (a browser).
- Send `Authorization: Bearer <session>`; `getSession` accepts it (and `?session_token=` with `{ allowQueryToken: true }`, for WebSockets) until `refresh_at`. Before then, `POST /auth/refresh` with it.
- `web.corsOrigins: ["chrome-extension://<id>"]` lets those origins call the routes cross-origin (never with credentials). `web.cookieSessions: false` turns the cookie routes off for apps with no browser sign-in.

The client side is `BouncerTokenClient`, fetch-only and safe in a browser or extension (import it
alone from `@bouncer/client/token`):

```ts
import { BouncerTokenClient } from "@bouncer/client/token";

const auth = new BouncerTokenClient({ appOrigin: "https://myapp.com" });
const device = await auth.startDeviceLogin();          // show device.userCode, open verificationUriComplete
let session = await auth.pollDeviceLogin({ deviceToken: device.deviceToken, interval: device.interval });
fetch("https://myapp.com/api", { headers: { Authorization: `Bearer ${session.token}` } });
session = await auth.refresh(session.token);           // before session.refreshAt; BouncerError "session_ended" -> sign in again
await auth.logout(session.token);
```

### Lower-level calls

`handleRequest` is built from these; use them only for a flow it does not cover:

```ts
const { url, state, codeVerifier } = await bouncer.createAuthorizationUrl({ redirectUri });
const auth = await bouncer.exchangeCode({ code, codeVerifier, redirectUri }); // PKCE + client assertion
const next = await bouncer.refresh({ refreshToken: auth.refreshToken! });     // single use: keep next
const { url: logoutUrl } = await bouncer.logout({ refreshToken: next.refreshToken });
```

`getWellKnownBouncerJson()` returns the `bouncer.json` document if you serve it yourself. The
policy is sealed to the ML-KEM-768 key in Bouncer's JWKS and re-sealed when that key changes.

### Admin impersonation

With `impersonationSupported: true`, your `admins` (and Bouncer's administrator) can use the app as
one of its users, to see what they see, or enter one of its organizations without being a member.

```ts
// An admin's "Act as" link (by the user's sub, optionally in one of their orgs); without `sub`
// the admin picks the user on Bouncer's page.
const href = bouncer.impersonationPath({ sub: member.user_sub, organizationId: org.id, returnTo: "/" });

const { user, actor, sessionId, setCookie } = await bouncer.getSession(request);
if (user?.act) {
  // `actor` (the admin) is acting as `user`: show an unmistakable banner with a Stop button
  // (<form method="post" action="/auth/impersonate/stop">). Enforce permissions as user.sub;
  // attribute audit entries to user.act.sub. user.isAdmin is false while impersonating.
}
```

- Bouncer asks the admin for a sign-in by emailed link or code from the last 10 minutes, shows who
  and where, and needs an explicit confirm. Your app's key alone can never start one.
- Tokens carry the user's exact claims plus `act: { sub: <admin's sub>, app_role: "admin" }` and
  `app_role: "member"`. An impersonation lasts at most 60 minutes and is re-checked with Bouncer
  every minute: the admin losing admin, your policy turning it off, or the user leaving the org
  ends it. `user.act.sub === user.sub` means the admin entered an organization as themselves.
- The admin's own session stays in its cookie; the impersonation is a second cookie bound to it.
  Stop or sign-out revokes it at Bouncer. Org switching is refused while impersonating (`409
  impersonating`).
- **Bind writes to the session that rendered them.** Starting or stopping in another tab changes the
  session for the whole browser. Put `sessionId` in your forms and check it:
  `getSession(request, { expectSessionId })` returns `user: null` (`sessionMismatch: true`) for a
  form rendered for the other side. A write that arrives just as an impersonation ends gets
  `user: null` too (`impersonationEnded: true`); a read gets the admin back.
- Users are told on Bouncer's sign-in pages that the app's admins can sign in as them, and see each
  impersonation on their Bouncer home page. Every start and end is in the audit log.
- `Bouncer-Act-Sub` on the management API acts as the user with all their rights: scope forwarded
  calls to `user.orgId` yourself. Token mode (extensions) does not support impersonation.

## Private apps (localhost, LAN, VPC, tailnet)

Nothing changes in the code: point `origin` at where the app runs.

```ts
const bouncer = new BouncerClient({
  origin: "http://localhost:8787", // or "https://box.tail1234.ts.net" with privateApp: true
  originKey: { seed: env.BOUNCER_ORIGIN_SEED },
  name: "Flamingo",
});
```

- Any origin other than `https` on port 443 is private by default (`privateApp`). Set
  `privateApp: true` for an internal `https` name on 443 that Bouncer cannot reach (tailnet,
  split DNS, `.internal`).
- Its `client_id` is `urn:bouncer:private:…`, derived from the origin and the key
  (`await bouncer.getClientId()`). The same seed on another origin is another app; another seed on
  the same origin is another app too. The key is the identity: it cannot rotate.
- The SDK registers the app's document with Bouncer (`POST /oauth/private-app`) before the first
  sign-in, token request, device login or `/.well-known/bouncer.json` it serves, once per isolate.
  Nothing is exposed publicly and nothing is tunnelled.
- Users see it as an **unverified app** at its origin.
- Plain `http` off loopback (`http://10.0.0.5:8080`) needs `insecureHttp: true`: sessions would
  cross the network unencrypted. Prefer `https` (a tailnet certificate works).
- Its tokens' only audience is its `client_id`: `verifyAccessToken`, `introspectToken` and
  `verifyBearerRequest` take no resource URL, and it cannot serve RFC 9728 metadata (third-party
  MCP clients cannot target a private app).
- A native client (CLI) uses the same `origin` without `originKey`; it learns the `client_id` from
  the app's own `/.well-known/bouncer.json`, or from `clientId` if you set it.

## Management API

The web app manages organizations, members, roles, invitations, and static clients with an app
token (`client_credentials` + client assertion), which `BouncerClient` fetches, caches until a
minute before it expires, and replaces once if Bouncer answers 401. Pass `actSub` to act for a
signed-in user (their org roles and permissions apply); without it the call runs as the app.

```ts
const org = await bouncer.createOrg({ name: "Acme", domains: ["acme.com"] });
const members = await bouncer.listOrgMembers(org.id, { actSub: auth.user.sub });
// Each member: user_sub, plus username / name exactly as their ID tokens carry them (else null)
const token = await bouncer.getAppToken(); // bapp_..., if you need it directly
```

### An organization per work email domain

With `orgs: true`, `autoDomainOrgs` is on by default: the first user from a work email domain
(`alice@acme.com`) gets a new organization and is its admin, and everyone else from `acme.com`
joins it with `defaultRole`. Consumer mail (gmail.com, outlook.com, icloud.com, …) never gets one.
Bouncer never tells your app the domain: the org is named `"Team"` with `auto_domain_org: true`
and `domains: []`, so prompt its admin to rename it (`updateOrg(orgId, { name }, { actSub })`). Its
admin has `role: "admin"` in that org only; `appRole` stays `"member"`. Opt out with
`autoDomainOrgs: false`. Device logins (CLIs, MCP) land in the same org as browser sign-ins:
the user's only org, the one they pick on Bouncer's `/device` page, or
`startDeviceLogin({ organizationId })`.

Only Bouncer's superadmin and the emails in `admins` get `appRole: "admin"`; `admins: []` is fine.

## Native clients (CLIs, desktop apps, device login)

A binary cannot hold the app's key, so it is a public client of its parent app: same `origin`, no
`originKey` (for a private app it reads the `client_id` from the app). The web app must allow it
with `nativeClients: true`. Native clients use a loopback
redirect (`http://127.0.0.1:<port>/...`) or the device flow, with PKCE and no client assertion.

```ts
const cli = new BouncerClient({ origin: "https://myapp.com", offlineAccess: true });

const device = await cli.startDeviceLogin();
console.log(`Visit ${device.verification_uri} and enter ${device.user_code}`);
const auth = await cli.pollDeviceLogin({ deviceCode: device.device_code, intervalSec: device.interval });
```

See [`examples/cli-ts`](../../examples/cli-ts) for loopback and device login.

### Back to the app (desktop apps)

After the user approves a device login in their browser, Bouncer's card says to return to the
terminal. A desktop app instead declares where to send them back, and names it when it starts the
login. The card then shows a **Return to <name>** button, a link the user clicks (never a redirect):

```ts
// Web app: declare the targets (a custom scheme your app registers, or a URL on your origin).
const bouncer = new BouncerClient({
  origin, originKey, nativeClients: true,
  deviceReturnUris: ["myapp://signed-in"],
  web: { deviceLogin: true },
});

// Desktop app, through the web layer (e.g. its web view):
//   POST /auth/device/start { "return_uri": "myapp://signed-in", "device_name": "My App for macOS" }
// or directly, as a native client:
await cli.startDeviceLogin({ returnUri: "myapp://signed-in", deviceName: "My App for macOS" });
```

Bouncer refuses a `returnUri` your policy does not declare (`invalid_request`). Entries are a custom
scheme (prefer reverse-DNS, `com.example.myapp:/signed-in`) or a URL on your own origin, never a
scheme the browser handles itself (`javascript:`, `data:`, `mailto:`, ...); at most 10.

### Temporary ("burner") accounts for AI agents

With `nativeClients: true` and `temporaryAccounts: true`, an AI agent or CLI can provision a
short-lived temporary account via Proof-of-Work without opening a browser, obtain OAuth 2.1 tokens
immediately, and print a single-use `claimUrl` (`https://bouncer.semistrict.com/claim?token=...`)
for a human to claim later:

```ts
// Web app policy:
const bouncer = new BouncerClient({
  origin: "https://myapp.com",
  originKey: { seed: env.BOUNCER_ORIGIN_SEED },
  orgs: true,
  nativeClients: true,
  temporaryAccounts: true,
  temporaryAccountTtlSec: 3600, // 300..86400 (default 3600)
  temporaryTokenFormat: "short", // optional: 12-char Crockford Base32 opaque tokens
  temporaryAccountPow: "optional", // optional: single-call curl creation without PoW
});

// Optional, app-proxied: a route you write yourself (handleRequest serves none) creates accounts for
// agents with your app token; needs temporaryAccountPow: "optional"
const provisioned = await bouncer.provisionTemporaryAccount({
  clientIp: request.headers.get("cf-connecting-ip") ?? undefined,
  scope: "api",
  tokenFormat: "short",
});

// Agent / CLI (also available from "@bouncer/client/device"):
import { createTemporaryAccount } from "@bouncer/client";

const temp = await createTemporaryAccount({
  clientId: "https://myapp.com",
  workspaceName: "Agent Preview",
  agentName: "My CLI",
});
// temp = { accessToken, refreshToken?, idToken?, claims?, user?, temporary: true,
//          temporaryExpiresAt, claimUrl, orgId? }
console.log("Claim this workspace:", temp.claimUrl);

// Refresh tokens (handles grants without id_token, e.g. unclaimed personal mode):
const next = await cli.refreshAccessToken({ refreshToken: temp.refreshToken! });
```

- **`orgs: true`**: Bouncer creates a temporary organization (`temp.orgId`) with the agent as org
  `admin` (`appRole: "member"`). When any human claims it at `temp.claimUrl`, Bouncer promotes the
  exact same `org_id` to permanent (zero data migration) and adds the human as active org `admin`.
  If the human leaves agent tokens active, the agent remains scoped strictly to that `org_id` and
  `user.temporary` is omitted (`undefined`) immediately on introspection and refresh.
- **`orgs: false`**: Bouncer issues opaque-only access tokens (`bat_...`, or 12-character tokens
  with `temporaryTokenFormat: "short"`) and omits `id_token` while unclaimed. Claiming transfers the pairwise `sub` to a human who has no prior account on the
  app and immediately revokes the agent's tokens.
- Server-side `verifyBearerRequest` / `verifyAccessToken` / `verifyIdToken` work unchanged and
  populate `user.temporary` and `user.temporaryExpiresAt`.

## Device certificates (end-to-end keys between a user's devices)

At device login, Bouncer can certify a device's public keys. The user's other devices then check
those keys offline, with only Bouncer's JWKS as the trust root, so an app whose backend relays
end-to-end encrypted messages never has to be trusted with keys. Devices talk to Bouncer directly
(never through the backend). `@bouncer/client/device` is a slim entry with no web-app, server or
policy code: it runs in Node, browsers and MV3 service workers.

```ts
import { BouncerDeviceClient, type DeviceKeys, mlDsaDeviceProofSigner } from "@bouncer/client/device";

const bouncer = new BouncerDeviceClient({ clientId: "https://myapp.com" });
const deviceKeys: DeviceKeys = {
  suite: "myapp-v1",
  key_id: "k_2026-12",
  sig: { alg: "ML-DSA-87", pub: sigPublicKeyB64 },          // the device proves it holds this key
  kem: { alg: "ML-KEM-1024+P-384", pub: kemPublicKeyB64 },  // yours, certified verbatim
};

const start = await bouncer.startDeviceLogin({
  deviceName: "Ada's laptop",
  deviceKeys,
  signDeviceProof: mlDsaDeviceProofSigner("ML-DSA-87", sigSecretKey), // or any (data) => signature
});
// Show start.user_code and start.device_fingerprint: the approval page shows the same fingerprint.

// Pass deviceKeys on every poll and refresh: the certificate must certify exactly these keys.
const auth = await bouncer.pollDeviceLogin({ deviceCode: start.device_code, intervalSec: start.interval, deviceKeys });
auth.deviceCert; // give it to your other devices; it renews on every refresh and lives 24 hours
auth.device;     // { sub, clientId, deviceId, deviceName, deviceKeys, fingerprint, privateApp, iat, exp }

const next = await bouncer.refresh({ refreshToken: auth.refreshToken!, deviceKeys });

// Another device of the same user checks a peer's certificate before every use:
const peer = await bouncer.verifyDeviceCert(peerCert, { expectedSub: auth.user.sub });
```

- `verifyDeviceCert(cert, { clientId, expectedSub, issuer?, jwks?, maxAgeSec? })` is also standalone,
  and `BouncerClient` has `verifyDeviceCert(cert, { expectedSub })` and the same `deviceName` /
  `deviceKeys` / `signDeviceProof` options on `startDeviceLogin`, `pollDeviceLogin*` and `refresh`.
- `expectedSub` is required: it is your own `sub`, from your own verified sign-in. Checking only the
  app would accept another user's device.
- A certificate is public: authenticate handshakes and messages with the certified `sig` key, with a
  nonce or sequence number so replays are refused. Re-check a peer's certificate before you encrypt
  to it again, and announce new devices to the user's other devices.
- `canonicalizeDeviceKeys`, `deviceKeysFingerprint` and `signDeviceProof` implement the wire format
  (docs/app-protocol.md, "Device certificates").
- Users see and remove their certified devices on Bouncer's home page. Removal and `/oauth/revoke`
  stop new certificates; peers stop trusting a removed device when its last certificate expires.

## Avatars

Every user gets a cute avatar, generated for your app alone: nothing is uploaded, no third party
sees it, and two apps can't link a user through it. It arrives as `user.avatar`, built from the
`picture` and `avatar` claims.

```ts
const { user } = await bouncer.getSession(request);
user?.avatar?.url;   // an immutable, cookie-free SVG on Bouncer: <img src={user.avatar.url}>
user?.avatar?.color; // its main color, for cursors, pins and name tags

// Or draw it locally: the same SVG, byte for byte, with no request.
import { renderAvatarSvg } from "@bouncer/client"; // or "@bouncer/client/avatar" in a browser bundle
const svg = renderAvatarSvg(user.avatar, { size: 32, title: user.username });
```

- `user.avatar` (`{ url, color, style, shape, palette, seed }`) is plain JSON. Send it with
  presence or chat messages so other users see it.
- It is unset for agents, and for an avatar of a newer renderer version than your SDK knows.
- The web layer seals only its spec in the session cookie, and leaves it out of a cookie it
  alone would push over 4 KB.
- Tune the generator with the policy option `avatar`:
  - `style`: `"critter"`, `"pixel"` or `"bubbles"`.
  - `styles`: the styles users may pick from.
  - `palette`: 2–8 distinct `#rrggbb` colors.
  - `shape`: `"circle"`, `"squircle"`, `"square"` or `"none"` (transparent).
- Users pick another avatar on Bouncer's consent screen. To offer "Change avatar", send them
  through sign-in again; the new tokens carry it.

## Workers and Durable Objects

Build a client per request if that is simplest: every `BouncerClient` in the isolate shares one cache of the discovery document, JWKS, app token, derived origin key, and sealed `bouncer.json`, so later ones skip that work. Entries are keyed by issuer URL. `client.toConfig()` is a structured-cloneable config to rebuild it from. Pass `cache: createBouncerClientCache()` to give a client its own cache, e.g. one whose `fetch` reaches a different server under the same issuer URL.

## Cross-app delegation (one sign-in, several apps)

Each app normally has its own sign-in and its own pairwise `sub`. When two public apps work
together, one sign-in to the **primary** app can also approve a **target** app, and the primary then
gets access tokens for the target without a second sign-in. It takes three parties: the target
trusts the primary, the primary names the target when the user signs in, and the user approves
both on one Bouncer card.

```ts
// Target app (https://loopin.example.com): trust the primary in the policy.
const loopin = new BouncerClient({ origin: "https://loopin.example.com", originKey, trustedClients: ["https://browsish.example.com"] });

// Primary web app: every sign-in (and web device login) also asks to approve Loopin.
const bouncer = new BouncerClient({
  origin: "https://browsish.example.com",
  originKey,
  web: { additionalResources: ["https://loopin.example.com"] },
});

// Then, on any request of the signed-in browser (cookie) or token-mode client (bearer session):
const { accessToken, expiresIn } = await bouncer.exchangeSessionForApp(request, {
  resource: "https://loopin.example.com", // or a URI on that origin, e.g. ".../mcp"
});
// Loopin verifies it like any of its own: verifyBearerRequest / verifyAccessToken, for the
// user's pairwise sub on Loopin. client_id in its claims is the primary app's.
```

- `exchangeSessionForApp` is RFC 8693 token exchange of the refresh token the session holds.
  Bouncer does **not** rotate it, so the session is left exactly as it was and there is no
  `setCookie` to send. Call it as often as needed (each call is one request to Bouncer, and its
  token lasts `expiresIn` seconds, so cache it). If `getSession` refreshed the session earlier in
  the same request, the request still carries the previous refresh token, which Bouncer accepts for
  30 seconds after a rotation.
- **Exchange only with the session a request carries now.** A session whose refresh token was
  rotated more than 30 seconds ago (by a refresh, an org switch, or `POST /auth/refresh` elsewhere)
  is a replay to Bouncer, which then revokes the whole sign-in, as a refresh with it would. Don't
  hold a request and exchange later (e.g. a long-lived WebSocket's upgrade request): cache the
  access token instead. A token-mode client sends its newest session.
- It accepts the sessions `getSession` would: a cookie session (whatever its claims' age, since
  Bouncer judges the grant itself), or a token-mode session before its `refresh_at`.
- It throws a `BouncerError`: `session_ended` (401) with no session, `impersonating` (409) while
  the request carries an impersonation (Bouncer delegates nothing then), `invalid_grant` for a
  session without a refresh token, and Bouncer's refusals as they come: `invalid_target` for a
  resource this sign-in did not approve or a target that no longer trusts the primary,
  `access_denied` / `interaction_required` from the target's own waitlist, age or profile rules.
  The SDK clears no cookie on a refusal: a sign-in Bouncer has ended shows at the next `getSession`.
- `web.additionalResources` needs `offlineAccess` (the default) and a public app, takes at most 10
  URLs on at most 5 other public apps (`https://` on port 443, or loopback `http://` with a port
  for a Bouncer in development), and its shape is checked when the web layer is first used
  (`invalid_config`). Bouncer checks the rest at sign-in (`invalid_target`): that it can fetch each
  target's `bouncer.json` and that the target trusts this app. Sessions signed in before it was set did not approve the
  targets: they get `invalid_target` until the user signs in again.
- Native clients do the same with `createAuthorizationUrl({ offlineAccess: true, additionalResources })`
  or `startDeviceLogin({ additionalResources })` and then `exchangeForApp({ refreshToken, resource })`
  (also on `BouncerDeviceClient`, alongside `deviceKeys`).

See [Cross-app delegation](../../docs/app-protocol.md#cross-app-delegation) in the protocol.

## Workload identity (0.23.0)

A public app with an issuer-approved resource can authenticate background calls without a
user session. Use the calling app's existing `originKey`. Take the permanent organization ID
from the job's trusted server-side owner and check that the event belongs to that organization.

```ts
// Calling Worker
const resource = "https://target.example/api/v1";
const { accessToken, expiresIn } = await bouncer.getWorkloadToken({ resource, organizationId });
// Send Authorization: Bearer <accessToken> to this API only. Never persist it in a queue.

// Receiving Worker
import { verifyWorkloadToken } from "@bouncer/client";
const { org_id } = await verifyWorkloadToken(token, {
  issuer: "https://bouncer.semistrict.com",
  clientId: "https://worker.example",
  resource,
});
```

Configure all three expected values on the server. Verification checks the issuer signature,
token type, exact caller and audience, organization and lifetime. The result identifies the
source organization. Check its active link, destination and permissions separately on each call
and again before dispatching queued work. Store the verified identity and link ID with the job.
For retries, obtain a new proof and reuse the original operation's idempotency key.

Each call requests a fresh 120-second proof. Removing an app key or deleting an organization
stops new grants. Revoke the link at the receiving service to cut off access immediately.
For planned key rotation, publish the next key's `wellKnownKey` in `additionalOriginPublicKeys`,
switch `originKey` while keeping the previous public key listed, then remove it after old
signers and manifest caches drain. Each key needs its own `kid`.

## Resource servers (MCP) and agents

```ts
const bouncer = new BouncerClient({
  origin: "https://myapp.com",
  originKey: { seed: env.BOUNCER_ORIGIN_SEED },
  web: { protectedResource: { resource: "https://myapp.com/mcp", scopesSupported: ["mcp:read"] } },
});

// handleRequest serves the protected resource metadata; on /mcp (opaque tokens are introspected
// at Bouncer with this app's app token, JWTs verified offline):
const auth = await bouncer.verifyBearerRequest(request, {
  resource: "https://myapp.com/mcp",
  requiredScopes: ["mcp:read"],
});
if (!auth.ok) return auth.response; // 401/403 with WWW-Authenticate: Bearer resource_metadata="..."
// auth.user, auth.claims (an agent has actor_type: "agent")

// An agent (static confidential client) getting its own token
const { accessToken } = await bouncer.getClientCredentialsToken({
  clientId: "cli_...",
  clientSecret: process.env.BOUNCER_CLIENT_SECRET!,
  resource: "https://myapp.com/mcp",
});
```

Access tokens for your resources are opaque (`bat_...`, ~47 characters) unless your policy opts out with `accessTokenFormat: "jwt"` (sealed into `bouncer.json` as `access_token_format`). `verifyBearerRequest` and `verifyAccessToken(token, { resource })` introspect opaque tokens with `POST /oauth/introspect`, authenticated with your app token (so they need `originKey`), which Bouncer answers from a KV cache: a revoked token stops being active within about a minute. `introspectToken(token, { resource })` returns the raw RFC 7662 response. ID tokens are always ML-DSA-65 JWTs (~4.6KB); verify them once at sign-in and don't store them in cookies.

A resource server without the origin key needs `accessTokenFormat: "jwt"` and verifies tokens offline with `verifyAccessToken(token, { resource })` and `claimsToUser(claims)`; the standalone `verifyAccessToken` also takes `appToken` to introspect opaque ones.

## Lower-level helpers

- `sealPolicy({ clientId, policy, key })` seals a policy plaintext for an app (its origin, or a private app's `urn:bouncer:private:…`) to a Bouncer JWKS encryption key (`findPolicyEncryptionKey(jwks)`).
- `signClientAssertion({ clientId, issuer, originKey })` signs one RFC 7523 client assertion (send it with `client_assertion_type = CLIENT_ASSERTION_TYPE`).
- `derivePrivateClientId(origin, publicKey)` and `isPrivateClientId(id)` compute and recognize a private app's `client_id`.

## Changes in 0.21.0

- Cross-app delegation from the web layer (see
  [Cross-app delegation](#cross-app-delegation-one-sign-in-several-apps)):
  - `web.additionalResources`: `<basePath>/login` and `<basePath>/device/start` ask every sign-in
    to also approve these apps. Checked up front: it needs `offlineAccess` and a public app.
  - `exchangeSessionForApp(request, { resource, organizationId?, scope?, signal? })` on
    `BouncerClient`: an access token for an approved app from the request's own session, never
    rotating or rewriting it. Refuses impersonated sessions (`impersonating`).
  - The `ExchangeSessionForAppParams` type.

## Changes in 0.20.0

- Cross-app delegation for native clients: the policy option `trustedClients` (sealed as
  `trusted_clients`), `additionalResources` on `createAuthorizationUrl` and `startDeviceLogin`, and
  `exchangeForApp({ refreshToken, resource, organizationId?, scope?, signal? })` on `BouncerClient`
  and `BouncerDeviceClient` (RFC 8693 token exchange, no rotation). `normalizeTrustedClientOrigin`
  helper.

## Changes in 0.19.0

- Procedural avatars (see [Avatars](#avatars)):
  - `BouncerUser.avatar`, plus the `picture` and `avatar` claims on the ID token, access token
    and userinfo types.
  - The policy option `avatar` (sealed as `avatar`).
  - `renderAvatarSvg`, `avatarColor`, `avatarUrl`, `parseAvatarSpec` and the avatar types, from
    `@bouncer/client` and the new subpath `@bouncer/client/avatar`.

## Changes in 0.18.0

- Short 12-character Crockford Base32 temporary access & claim tokens and pure-`curl` temporary sign-in:
  - Policy options `temporaryTokenFormat` (`"default" | "short"`, sealed as `temporary_token_format`) and `temporaryAccountPow` (`"required" | "optional"`, sealed as `temporary_account_pow`), both requiring `temporaryAccounts: true`.
  - Exported helpers `isShortAccessToken`, `normalizeShortAccessToken`, and `isOpaqueAccessToken` (matching `bat_...` and 12-char Crockford Base32), with transparent canonicalization and introspection in `verifyAccessToken`, `introspectToken`, `getUserInfo`, and `revokeToken`.
  - Server-side `BouncerClient.provisionTemporaryAccount(options)` authenticating with the app's ML-DSA-65 app token (`bapp_...`) and forwarding `Bouncer-Client-IP`, for a temporary-account route the app writes itself (`handleRequest` serves none); it needs `temporaryAccountPow: "optional"`.
  - Optional `tokenFormat?: "default" | "short"` on `CreateTemporaryAccountOptions`.

## Changes in 0.17.1

- App logout keeps the user signed in to Bouncer: `logout()` / `createLogoutUrl()` and the
  `<basePath>/logout` route now send the browser to `/oauth/logout` only to forget this app's
  remembered account choice. Signing out of Bouncer itself happens on Bouncer.

## Changes in 0.17.0

- Policy option `appearance` (sealed as `appearance`): style, corner radius, color scheme,
  background style, allowlisted Google Fonts, light and dark palettes, and a same-origin icon and
  background image for your sign-in and consent screens on Bouncer. Verified public apps only;
  Bouncer derives text contrast and never themes security notices.

## Changes in 0.16.0

- Temporary ("burner") accounts for AI agents: policy options `temporaryAccounts` (sealed as
  `temporary_accounts`, needs `nativeClients: true`) and `temporaryAccountTtlSec` (sealed as
  `temporary_account_ttl_seconds`, `300`–`86400`, default `3600`).
- Zero-dependency `solvePowChallenge(salt, difficulty, signal?)`, standalone
  `createTemporaryAccount(options)`, `BouncerClient.createTemporaryAccount` /
  `BouncerDeviceClient.createTemporaryAccount`, and the `refreshAccessToken(params)` method on
  both `BouncerClient` and `BouncerDeviceClient`. `RefreshTokenParams` also accepts optional `resource`.
- `BouncerUser` gains `temporary?: boolean` and `temporaryExpiresAt?: number`; token claim types,
  `UserInfoResponse`, `BouncerOrganization`, and `OidcDiscoveryDocument` gain the matching
  temporary-account fields. `verifyIdToken` and `verifyAccessToken` also enforce
  `temporary_expires_at` when `temporary === true`.

## Changes in 0.15.0

- `createAuthorizationUrl({ prompt: "select_account" })` and the web layer's
  `/auth/login?prompt=select_account`: a "Switch account" link. Users can be signed in to several
  Bouncer accounts in one browser; your app keeps the one chosen for it, and this lets the user
  pick another (or sign in to one more). `OidcDiscoveryDocument` gains `prompt_values_supported`.

## Changes in 0.14.0

- `deviceReturnUris` (sealed as `device_return_uris`, needs `nativeClients: true`) and
  `startDeviceLogin({ returnUri })`: Bouncer's approved device card links back to your app (see
  [Back to the app](#back-to-the-app-desktop-apps)).
- `POST /auth/device/start` passes `return_uri` and `device_name` from its body to Bouncer, and
  answers Bouncer's refusal as `400 { error, error_description }` (it used to throw).
  `BouncerTokenClient.startDeviceLogin({ returnUri, deviceName })` sends them.

## Changes in 0.13.0

- `impersonationSupported`: admin impersonation (above). `BouncerUser` gains `act` (`null` for the
  user themselves; sessions sealed by an older SDK read as `null`), `getSession`'s result gains
  `actor`, `impersonationEnded` and `sessionMismatch`, and it takes `expectSessionId`.
  `/auth/session` answers `{ user, actor }`; `/auth/logout` also clears the impersonation cookie.
- `createImpersonationUrl` and `exchangeCode({ nonce })` for apps that drive the flow themselves.

## Changes in 0.11.0

- `privacyPolicyUri`: your privacy policy, sealed as `privacy_policy_uri` and linked on Bouncer's
  consent screens (see [Privacy policy](#privacy-policy)).

## Changes in 0.9.0

- `autoDomainOrgs` (default `true` with `orgs: true`): an organization per work email domain. The
  policy now carries `auto_domain_orgs: true` whenever `orgs` is on, so republishing with 0.9.0
  turns it on; set `autoDomainOrgs: false` to keep the previous behaviour.
- `auto_domain_org` on organizations from the management API.
- `startDeviceLogin({ organizationId })` signs a device in to that organization.

## Changes in 0.8.0

- Device certificates (above): `startDeviceLogin({ deviceName, deviceKeys, signDeviceProof })`,
  `deviceCert` / `device` on auth results, `verifyDeviceCert`, and the slim `@bouncer/client/device`
  entry with `BouncerDeviceClient`.
- The ID-token verifier accepts only `typ` `JWT` (or none); it used to reject only `at+jwt`.
- Direct calls to Bouncer's form endpoints send `credentials: "omit"`.

## Changes in 0.7.0

- Private apps (above). An `http://localhost` / `http://127.0.0.1` origin is now a private app by
  default; set `privateApp: false` to keep using it as a public app against a Bouncer in
  development mode.
- `createLogoutUrl()` is async (a private app's `client_id` may need deriving).
- `sealPolicy` and `signClientAssertion` take `clientId` instead of `origin`.
- New: `getClientId()`, `ensureRegistered()`, config `privateApp`, `insecureHttp`, `clientId`.

## Other OIDC providers

`verifyIdToken(idToken, { issuer, audience, jwksUri? })` verifies ML-DSA-65 ID tokens from any issuer, with JWKS caching and a refetch when a key rotates; `fetchJwks(uri)` is exported on its own.
