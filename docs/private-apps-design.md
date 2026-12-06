# Design: private apps (origins Bouncer cannot reach)

Status: implemented. The protocol itself is specified in `docs/app-protocol.md` ("Private
apps"); this file keeps the reasoning and the alternatives that were weighed. Reviewed in hotbed
review #761.

## Problem

An app is its origin today. Bouncer pulls `<origin>/.well-known/bouncer.json` to learn the app's
ML-DSA-65 key and its sealed policy, and only for `https://<public host>` on port 443 (loopback
`http` only in `DEV_MODE`). An app on `http://localhost:8787`, a LAN address, a VPC hostname or a
tailnet name (`https://box.tailnet.ts.net`, which public DNS does not resolve) cannot be fetched,
so it cannot use the hosted `https://bouncer.semistrict.com` at all.

Constraints: no public exposure of the app, no tunnel, no self-hosted or local Bouncer, and the app
only sets config (the feature lives in Bouncer first, then `@bouncer/client`).

## The identity question

Nobody can prove control of `http://localhost:8787` or `http://10.0.0.5:8787`: thousands of
machines have one. So for these origins the origin cannot be the identity.

**Decision: a private app's identity is the pair (origin, public key).** Its `client_id` is
derived from both:

```
client_id = "urn:bouncer:private:" || base64url(SHA-256(
              "bouncer-private-app-v1" || 0x00 || UTF-8(origin) || 0x00 || public_key))
```

(`public_key` is the raw 1952-byte ML-DSA-65 key; base64url unpadded, so 43 characters.)

- Self-certifying: given the origin and the key, anyone recomputes the `client_id`; Bouncer never
  assigns one, and the app needs no state beyond its seed.
- Two strangers both running `http://localhost:8787` hold different keys, so they are different
  apps with separate users, orgs, pairwise subs and tokens. A team sharing one dev seed on the
  same origin shares one app, which is what they want.
- The same seed on two origins is two apps. Moving a private app to another origin is a new app,
  exactly as moving a public app to another domain is today.
- No key rotation: the key is the identity. A leaked seed means a new app (new key). Documented.

The origin stays the app's *location*: redirect URIs must be on it, the SDK's cookies and web
routes live on it, and it is shown to users. It is never trusted as proof of anything.

### Public vs private, and what can be private

- **Public app** (unchanged): `client_id` is the origin, Bouncer fetches its `bouncer.json`, the
  origin is verified. Only `https://` on port 443 with a host the SSRF rules allow (plus loopback
  `http` in `DEV_MODE`).
- **Private app**: `client_id` is the URN above. Any exact `http://` or `https://` origin
  (no path, userinfo or fragment) may be private, including public-looking hostnames, because
  split-horizon DNS and tailnet names (`*.ts.net`) look public but are not reachable. The one
  excluded origin is Bouncer's own issuer origin.

A private app on a public-looking origin cannot impersonate the public app there: its `client_id`
differs, so it is a different tenant with different subs, its tokens never carry the public
app's audiences (see Resources), and every screen marks it unverified. Bouncer never fetches
anything for a private app, so private origins add no SSRF surface.

## Delivering the document: push, not pull

Bouncer cannot pull, so the app pushes the same document it would have published, signed:

```
POST <issuer>/oauth/private-app
Content-Type: application/x-www-form-urlencoded

client_id=<urn>                                   (optional; must match)
client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer
client_assertion=<JWS>
```

The assertion is the usual RFC 7523 client assertion with two differences: `aud` is
`<issuer>/oauth/private-app` (so a token-endpoint assertion cannot be replayed here and vice
versa) and it carries the document as a claim:

```
header  = { "alg": "ML-DSA-65", "typ": "JWT", "kid": "<kid>" }
payload = { "iss": "<urn>", "sub": "<urn>", "aud": "<issuer>/oauth/private-app",
            "iat": now, "exp": now + 60, "jti": "<random>",
            "bouncer_json": { "origin": "http://localhost:8787",
                              "keys": [ { "kid", "alg": "ML-DSA-65", "public_key" } ],
                              "policy": { sealed policy } } }
```

One signature covers both the proof of possession and the document, so a document cannot be
swapped under someone else's assertion. Bouncer:

1. Rate limits per IP (new binding `RL_PRIVATE_APP_IP`, 30/min) before any cryptography.
2. Parses the assertion and `bouncer_json`: a valid private origin, exactly one ML-DSA-65 key,
   optional sealed policy (same 64 KiB / format rules as `bouncer.json`).
3. Recomputes the `client_id` from (origin, key) and requires `iss == sub == client_id`
   (and the form's `client_id` when sent), checks `aud`, lifetime and that the header `kid` is
   the document's key, then verifies the signature with that key.
4. Opens the policy (sealed to `client_id`, below); a policy that does not open or parse is
   rejected, never replaced by the default.
5. Creates the app on first registration (registry row keyed by `client_id`), consumes the `jti`
   in the app's Durable Object (single use, as at the token endpoint), stores the document in
   the AppDO when it changed, and writes it through to the manifest caches.
6. Answers `200 { "client_id", "origin" }`.

Re-registering is idempotent; it is how a private app changes its policy. The stored document
never expires (a native client must keep working while the web app is down); abandoned
registrations are a storage cost bounded by the per-IP limit (a sweeper and a paginated superadmin
app list are tracked separately, as for RFC 7591 dynamic clients today).

The registration body is read with a hard cap (192 KiB) before any form or JWS decoding.

**Ordering.** There is no periodic re-registration: each SDK process or isolate registers once,
on first use, and again only when Bouncer answers that the app is not registered. So the most
recently started instance's document is current; a rolling deploy converges once the old
instances are gone (documented).

**Retiring an identity.** A leaked seed cannot be rotated away (the key is the identity), so a
superadmin can *disable* a private app from the console: a tombstone on the registry row that
refuses registration, manifest resolution, token issuance and app tokens from then on, survives
re-registration, and clears the caches. The app's users move to a fresh key (a new app).

Why not PAR or "document inside every token request": the authorization request reaches Bouncer
through the browser before any back-channel call, and refresh, introspection, the management API,
userinfo, device login and native clients all need the policy without the app being involved, so
Bouncer must store the document anyway. With storage, a single registration call is enough and
every other flow (including the authorize redirect) stays exactly as it is.

### Policy sealing binds the `client_id`

The HKDF `info` and AES-GCM AAD bind the **`client_id`** instead of the origin. For public apps
the `client_id` is the origin, so their documents and the test vector are unchanged. A public
app's sealed policy therefore never opens inside a private registration and vice versa.

## How Bouncer resolves a `client_id`

`AppManifest` gains `clientId` and `kind: "public" | "private"`. The manifest store is keyed by
`client_id`: public ones are fetched as today; private ones are read from the AppDO (cached in
the isolate and KV like fetched ones, 60 s), with a failure ("not registered: start the app so
its SDK registers it") when absent. Registration writes the new outcome through to the isolate
and KV caches.

Apps are keyed by `client_id` (registry `apps_index.client_id`, unique; backfilled to `origin`
for existing canonical rows; legacy per-policy rows keep `NULL` and stay non-canonical).
`AppRecord` gains `clientId`; AppDO rows written before this read `clientId = origin`, which is
correct because every existing app is a public one. Private apps are created only by
registration, never on first sight.

Everything that treated `app.origin` as the app's *identity* switches to `app.clientId`; what
treats it as a *location* keeps `app.origin`:

| Use | Becomes |
|---|---|
| canonical-app lookup, isolate/KV app cache, `isCanonicalApp` | `clientId` |
| pairwise `sub` scope (`resourceOrigin ?? app.origin`, which always equals the target app's origin) | `app.clientId` |
| policy seal binding | `clientId` |
| app token claims | `client_id` (app token `v: 2`; v1 tokens are refused, the SDK refetches on 401) |
| management API "token is for this app" check | `clientId` |
| every other producer of pairwise subs (UserInfo, org-member serialization, the `Bouncer-Act-Sub` index and its backfill) | `app.clientId` |
| built-in policies (Bouncer's console, the dynamic-client placeholder) | `clientId` / app id, never the origin |
| redirect URIs, logout redirects, SDK cookies, display | `origin` |

## Flows, one by one

- **Authorize**: `client_id=<urn>` resolves to the stored document. `redirect_uri` must be on the
  registered origin (any scheme or port, since it is the registered one), or a loopback
  `http` URI on another origin when `native_clients` is on (RFC 8252), as for public apps.
- **Token** (`authorization_code`, `refresh_token`, `client_credentials`): unchanged, with the
  assertion verified against the stored key and `iss == sub == <urn>`. Refresh-token families,
  single-use codes, PKCE and jti replay protection are untouched.
- **Native clients / device login**: `client_id=<urn>`, gated by the private app's
  `native_clients`, as for public apps. Tokens carry `client_auth: "none"`.
- **Introspection**: the caller is identified by its app token's `client_id` and app id. A token
  is active only when, additionally to today's checks, **its grant's app is the caller's app**
  (equivalent to today's rule for public apps, where the audience's origin determines the app;
  essential for private apps sharing an origin). A private caller may only introspect for the
  audience `resource = <its client_id>`.
- **Management API**: app tokens for private apps work unchanged; `Bouncer-Act-Sub` resolves
  subs the app was issued.
- **UserInfo, revoke, logout**: userinfo/revoke need nothing new. Logout compares a private
  `client_id` with a verified `id_token_hint`'s raw `aud` exactly (never by parsed origin),
  then resolves it to its registered origin and accepts a `post_logout_redirect_uri` on exactly
  that origin (scheme, host and port; no portless-loopback wildcard for private apps).
- **SDK web sessions** (`handleRequest`): work on `http` origins (plain cookie names, no
  `Secure`). The seal context binds the `client_id` for private apps (public apps keep the
  origin, so existing sessions stay valid), and the SDK's shared caches (app tokens, the served
  document, registrations) are keyed by `client_id`: one seed used in public and private mode on
  one origin never mixes the two tenants.

### Transport

Bouncer accepts `http://` private origins: whether a LAN app uses TLS is the operator's call, and
Bouncer's side of the flow does not depend on it (the code is useless without the app's key and
PKCE verifier). But a plain-HTTP web session on a network is a replayable bearer credential
(RFC 9700 §2.6 keeps the HTTP redirect exception for native loopback only). So:

- the SDK refuses a non-loopback `http://` origin unless the app sets `insecureHttp: true`
  (documented with the risk; `https://` LAN names, e.g. tailnet certificates, need nothing);
- the consent screen marks a non-loopback `http://` origin "Not encrypted";
- a keyless native client derives the `client_id` from the app's `bouncer.json` only over
  `https://` or loopback, or with `insecureHttp: true`; otherwise it needs `clientId` configured.

### Resources (RFC 8707), MCP and agents

A private app owns no URL anybody can check, so **a private app's only audience is its own
`client_id`**. Otherwise a private app claiming `https://flamingo.semistrict.com` could mint
`at+jwt` tokens with `aud: https://flamingo.semistrict.com/mcp` for its own admin and present them
to the real Flamingo, whose offline JWT check would accept them.

- Mint-time invariant, on every path that mints (authorization, code exchange, refresh,
  `client_credentials` of static agents, device login): **a URL audience is only ever minted
  into a grant bound to the verified public app of that URL's origin.** A `resource` naming a URL
  is resolved as a *public* resource (its origin's fetched `bouncer.json`); a private app is never
  the target of a URL resource, even one on its own registered origin. The "add a resource on the
  app's own origin at exchange or refresh" shortcut applies only when the grant's app is public.
  A private app may still be a client of a public app's resource (like any third-party client; no
  ID token then), and such a grant keeps its URL on refresh.
- Static clients of a private app take no `allowed_resources` and no request-time resource; their
  agent tokens have `aud = <client_id>`.
- The SDK's inbound middleware (`verifyBearerRequest`, `verifyAccessToken`, `introspectToken`)
  in private mode accepts only the audience `<client_id>`: an explicit resource URL is a config
  error. Outbound use of a public resource stays possible.
- Consequently third-party MCP clients cannot target a private MCP server (Bouncer cannot map a
  private URL to a tenant). The SDK's RFC 9728 metadata route is off for private apps.
  Documented as a limitation.

## What users see

A private app is never shown as its claimed name alone:

- **Consent / authorize**: a warning badge "Unverified app"; the title is the origin's host and
  port (never the policy `name`); an alert says Bouncer cannot verify who runs it, that it says
  it runs at `<origin>` and calls itself "`<name>`", and to continue only if the user trusts it
  (wording for loopback: "on this device"; private IPs and internal suffixes: "on a private
  network").
- **Device page**: the *requesting client* (the device row's `client_id`, with its own origin and
  trust status; a static client shows its parent app) is shown separately from the *target app*
  (the row's app, e.g. a public resource), each with its badge. Private apps show a short
  fingerprint of their `client_id` so two registrations on one host with one name differ.
- **Waitlist page, console**: the same badge; the app list marks private apps.
- **Emails and QR sign-in** (magic link, login transfer, waitlist approval, org invitations) use
  `appDisplayName`, which for a private app is `<name or host> (unverified app at <origin>)`.
  The app name of magic-link and QR sign-in is derived **on the server** from the `returnTo`
  (the authorization or device request it continues), never taken from the browser; with none,
  it is plain "Bouncer".

## Abuse

Private apps can be minted at will, so:

- Registration is limited per IP (`RL_PRIVATE_APP_IP`, 30/min) and verified before any write.
- Existing per-IP limits on authorize/token/device/management still apply; the per-"origin"
  limits are keyed by `client_id` (for public apps the same value).
- Every email a private app makes Bouncer send (org invitations via the management API or the
  console, waitlist approvals) counts against one per-IP budget (`RL_PRIVATE_APP_EMAIL_IP`,
  10/min), checked before any side effect. Their text carries the unverified label.
- A private app gets no verified display, so minting many buys an attacker nothing a public
  domain would not.

## SDK (`@bouncer/client`)

Config stays `origin` + `originKey`:

- `origin` accepts any exact `http(s)` origin.
- `privateApp?: boolean`. Default: public for every `https` origin on port 443 (exactly the
  origins that worked before, so no existing app silently changes tenant), private for anything
  else (`http`, other ports). Set `true` for internal `https` names on 443 Bouncer cannot reach
  (tailnet, split DNS, `.internal`); `false` forces the public path (only useful against a
  `DEV_MODE` Bouncer on loopback, e.g. the e2e suite). No client-side hostname classifier.
- `await client.getClientId()`: the origin, or the derived URN. For a keyless native client of a
  private app it is derived from the app's own `GET <origin>/.well-known/bouncer.json` (the CLI
  can reach the app it signs in to), unless `clientId` is configured explicitly.
- A keyed private client registers its document (`POST /oauth/private-app`) before its first
  `createAuthorizationUrl`, assertion-authenticated token request, device login start (the web
  layer's device proxy included) and before serving `/.well-known/bouncer.json` (which is what a
  keyless CLI reads first, so a freshly started app is registered before its CLI's first device
  request). Cached per issuer, `client_id` and document for the life of the cache; concurrent
  callers share one request; a "not registered" answer from Bouncer drops the cached entry so the
  next call registers again.
- ID token `aud`, access-token audience/introspection defaults, `client_id` on every request,
  logout and device login all use the `client_id`; policy sealing binds the `client_id`.
- `handleWellKnownRequest` still serves the document (it is what native clients derive the
  `client_id` from).

## Alternatives considered

- **Delegation from a public parent** (`flamingo.semistrict.com` signs instance keys): self-hosters
  do not control the parent's `bouncer.json`, so it needs a certificate-issuing service per app
  (hand-rolled plumbing); and sharing the parent's tenant would give every instance operator the
  parent's management API. Could later be layered on top as "verified by <parent>".
- **Console registration by a superadmin or app admin**: a manual step per instance; contradicts
  "the app only sets config". Could later mark a private app as approved.
- **Identity = key only, origin mutable**: survives LAN address changes, but needs an update
  rule for the origin, races between instances pushing different origins, and makes the origin
  part of nothing; (origin, key) is simpler and mirrors "a new domain is a new app".
- **Origin as `client_id` plus a key fingerprint stored on the side**: ambiguous `aud`, `sub`
  and introspection results between two apps on `http://localhost:8787`.

## Tests

- Unit: `client_id` derivation (shared vector `docs/testdata/private-app-v1.json`, checked by
  both the server and the SDK), document parsing, registration validation (wrong `aud`, wrong
  `client_id`, kid mismatch, bad signature, replayed jti, issuer origin, two keys), seal binding,
  introspection app binding, resource refusal, SDK auto-detection.
- e2e: a private app on loopback (TestApp with `privateApp: true`) completing sign-in, refresh,
  app token + management API, introspection, device login of its keyless native client, and
  logout; a second private app on the **same origin** with another key getting a different
  tenant and `sub`, and its app token unable to introspect the first app's tokens; a private app
  on a **non-loopback** origin (`http://bouncer-private.test:<port>` resolved to 127.0.0.1 by the
  browser's host-resolver rules) signing in; the unverified consent UI.
