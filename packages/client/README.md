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

// 2. On callback — exchanges code AND verifies ML-DSA-65 JWKS signature + policy_hash automatically
const auth = await bouncer.exchangeCode({ code, codeVerifier });
// auth.user => { sub: "usr_...", role: "admin" | "member", isAdmin: boolean }

// 3. Rotate refresh token (also auto-verifies ML-DSA-65 + policy_hash)
const refreshed = await bouncer.refresh({ refreshToken: auth.refreshToken! });

// 4. Sign out (revokes tokens & returns Bouncer /oauth/logout URL to clear Bouncer's browser session)
const { url: logoutUrl } = await bouncer.logout({
  refreshToken: refreshed.refreshToken,
  idTokenHint: refreshed.idToken,
  postLogoutRedirectUri: "https://myapp.com/",
});
```

## Headless / CLI Device Login (RFC 8628)

```ts
const device = await bouncer.startDeviceLogin();
console.log(`Visit ${device.verification_uri} and enter ${device.user_code}`);
const auth = await bouncer.pollDeviceLogin({ deviceCode: device.device_code });
```
