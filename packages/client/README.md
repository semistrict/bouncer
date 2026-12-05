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

Generate the origin key once and keep the seed as a secret:

```ts
import { generateOriginKeyPair } from "@bouncer/client";

const { seed, kid } = await generateOriginKeyPair();
// seed = "bqs_..." -> store as BOUNCER_ORIGIN_SEED
```

## Quickstart (web app)

```ts
import { BouncerClient } from "@bouncer/client";

const bouncer = new BouncerClient({
  origin: "https://myapp.com",
  originKey: { seed: env.BOUNCER_ORIGIN_SEED },
  redirectUri: "https://myapp.com/auth/callback",
  name: "My App",
  waitlist: true,
  admins: ["alice@example.com"],
  offlineAccess: true,
});

// 0. Serve /.well-known/bouncer.json (Content-Type: application/json, Cache-Control: public, max-age=300)
const wellKnown = await bouncer.handleWellKnownRequest(request);
if (wellKnown) return wellKnown;

// 1. Redirect the user to Bouncer (no network call)
const { url, state, codeVerifier } = await bouncer.createAuthorizationUrl();

// 2. On callback: exchanges the code (PKCE + client assertion) AND verifies the ML-DSA-65 id_token
const auth = await bouncer.exchangeCode({ code, codeVerifier });
// auth.user => { sub: "usr_...", appRole: "admin" | "member", isAdmin: boolean, role, ... }
// isAdmin = appRole === "admin" (an admin of the app); role is the org role whenever orgId is set.

// 3. Rotate the refresh token (verifies the new id_token the same way)
const refreshed = await bouncer.refresh({ refreshToken: auth.refreshToken! });

// 4. Sign out (revokes tokens & returns Bouncer /oauth/logout URL to clear Bouncer's browser session)
const { url: logoutUrl } = await bouncer.logout({
  refreshToken: refreshed.refreshToken,
  idTokenHint: refreshed.idToken,
  postLogoutRedirectUri: "https://myapp.com/",
});
```

`getWellKnownBouncerJson()` returns the same document if you serve it yourself. The policy is
sealed to the ML-KEM-768 key in Bouncer's JWKS and re-sealed when that key changes.

## Management API

The web app manages organizations, members, roles, invitations, and static clients with an app
token (`client_credentials` + client assertion), which `BouncerClient` fetches, caches until a
minute before it expires, and replaces once if Bouncer answers 401. Pass `actSub` to act for a
signed-in user (their org roles and permissions apply); without it the call runs as the app.

```ts
const org = await bouncer.createOrg({ name: "Acme", domains: ["acme.com"] });
const members = await bouncer.listOrgMembers(org.id, { actSub: auth.user.sub });
const token = await bouncer.getAppToken(); // bat_..., if you need it directly
```

## Native clients (CLIs, desktop apps, device login)

A binary cannot hold the app's key, so it is a public client of its parent app: same `origin`, no
`originKey`. The web app must allow it with `nativeClients: true`. Native clients use a loopback
redirect (`http://127.0.0.1:<port>/...`) or the device flow, with PKCE and no client assertion.

```ts
const cli = new BouncerClient({ origin: "https://myapp.com", offlineAccess: true });

const device = await cli.startDeviceLogin();
console.log(`Visit ${device.verification_uri} and enter ${device.user_code}`);
const auth = await cli.pollDeviceLogin({ deviceCode: device.device_code, intervalSec: device.interval });
```

See [`examples/cli-ts`](../../examples/cli-ts) for loopback and device login.

## Workers and Durable Objects

Build a client per request if that is simplest: every `BouncerClient` in the isolate shares one cache of the discovery document, JWKS, and app token, so later ones skip those fetches. Entries are keyed by issuer URL. `client.toConfig()` is a structured-cloneable config to rebuild it from. Pass `cache: createBouncerClientCache()` to give a client its own cache, e.g. one whose `fetch` reaches a different server under the same issuer URL.

## Resource servers (MCP) and agents

```ts
import { BouncerClient, claimsToUser } from "@bouncer/client";

const bouncer = new BouncerClient({ origin: "https://myapp.com" });

// Serve at /.well-known/oauth-protected-resource
const metadata = bouncer.getProtectedResourceMetadata({
  resource: "https://myapp.com/mcp",
  scopesSupported: ["mcp:read"],
});

// Verify an incoming at+jwt and map it to a user (or agent)
const claims = await bouncer.verifyAccessToken(token, {
  resource: "https://myapp.com/mcp",
  requiredScopes: ["mcp:read"],
});
const user = claimsToUser(claims);

// An agent (static confidential client) getting its own token
const { accessToken } = await bouncer.getClientCredentialsToken({
  clientId: "cli_...",
  clientSecret: process.env.BOUNCER_CLIENT_SECRET!,
  resource: "https://myapp.com/mcp",
});
```

## Lower-level helpers

- `sealPolicy({ origin, policy, key })` seals a policy plaintext to a Bouncer JWKS encryption key (`findPolicyEncryptionKey(jwks)`).
- `signClientAssertion({ origin, issuer, originKey })` signs one RFC 7523 client assertion (send it with `client_assertion_type = CLIENT_ASSERTION_TYPE`).

## Other OIDC providers

`verifyIdToken(idToken, { issuer, audience, jwksUri? })` verifies ML-DSA-65 ID tokens from any issuer, with JWKS caching and a refetch when a key rotates; `fetchJwks(uri)` is exported on its own.
