# `@bouncer/client`

Post-Quantum (`ML-DSA-65` / NIST FIPS 204) TypeScript client for **`https://bouncer.semistrict.com`** using standard `fetch`, Web Crypto, and `@noble/post-quantum`.

## Install

Published to Bouncer's own npm registry. Commit this `.npmrc` line, then add the package:

```sh
# commit .npmrc so every checkout and CI resolves @bouncer/* here
printf '\n@bouncer:registry=https://bouncer.semistrict.com/npm/\n' >> .npmrc &&
  pnpm add @bouncer/client
```

## Quickstart

```ts
import { BouncerClient } from "@bouncer/client";

const bouncer = new BouncerClient({
  origin: "https://myapp.com",
  redirectUri: "https://myapp.com/auth/callback",
  waitlist: true,
  admins: ["alice@example.com"],
  offlineAccess: true,
});

// 1. Redirect user to Bouncer
const { url, state, codeVerifier } = await bouncer.createAuthorizationUrl();

// 2. On callback — exchanges code AND verifies the ML-DSA-65 id_token (signature, typ, iss, aud, sub, exp, config_id)
const auth = await bouncer.exchangeCode({ code, codeVerifier });
// auth.user => { sub: "usr_...", role: "admin" | "member", isAdmin: boolean }

// 3. Rotate refresh token (verifies the new id_token the same way)
const refreshed = await bouncer.refresh({ refreshToken: auth.refreshToken! });

// 4. Sign out (revokes tokens & returns Bouncer /oauth/logout URL to clear Bouncer's browser session)
const { url: logoutUrl } = await bouncer.logout({
  refreshToken: refreshed.refreshToken,
  idTokenHint: refreshed.idToken,
  postLogoutRedirectUri: "https://myapp.com/",
});
```

## Workers and Durable Objects

Build a client per request if that is simplest: every `BouncerClient` in the isolate shares one cache of `config_id` (per issuer and config), the discovery document, and JWKS, so later ones skip `POST /oauth/config` and the JWKS fetch (a `config_id` is reused for an hour; JWKS for `jwksCacheTtlMs`). Entries are keyed by issuer URL. `client.toConfig()` is a structured-cloneable config to rebuild it from. Pass `cache: createBouncerClientCache()` to give a client its own cache, e.g. one whose `fetch` reaches a different server under the same issuer URL.

## Headless / CLI Device Login (RFC 8628)

```ts
const device = await bouncer.startDeviceLogin();
console.log(`Visit ${device.verification_uri} and enter ${device.user_code}`);
const auth = await bouncer.pollDeviceLogin({ deviceCode: device.device_code });
```

## Resource servers (MCP) and agents

```ts
import { BouncerClient, claimsToUser } from "@bouncer/client";

const bouncer = new BouncerClient({ origin: "https://myapp.com" });

// Serve at /.well-known/oauth-protected-resource
const metadata = await bouncer.getProtectedResourceMetadata({
  resource: "https://myapp.com/mcp",
  scopesSupported: ["mcp:read"],
});

// Verify an incoming access token and map it to a user (or agent). Tokens are opaque
// (`bat_...`, ~47 chars) by default and are introspected at Bouncer; JWTs are verified offline.
// Anyone can start a login for your client_id with a config of their own, so tokens issued to
// your own origin are accepted only under your config_id (checked automatically here); for
// tokens issued to other clients pass expectedConfigId before trusting role or permissions.
// To treat a user as one of your listed admins, require claims.admin_hash to be one of
// hashAdminEmail(origin, email) for your admins (expectedAdminHashes alone allows no hash).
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

Access tokens for your resource are opaque unless you opt out with `new BouncerClient({ ..., accessTokenFormat: "jwt" })`, which publishes `bouncer.access_token_format: "jwt"` in the metadata above. Opaque tokens are checked with `POST /oauth/introspect` (`introspectToken`), which Bouncer answers from a KV cache: a revoked token stops being active within about a minute. ID tokens are always ML-DSA-65 JWTs (~4.6KB); verify them once at sign-in and don't store them in cookies.

## Other OIDC providers

`verifyIdToken(idToken, { issuer, audience, jwksUri? })` verifies ML-DSA-65 ID tokens from any issuer, with JWKS caching and a refetch when a key rotates; `fetchJwks(uri)` is exported on its own.

