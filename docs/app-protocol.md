# App protocol

How an app (a "client") identifies itself to Bouncer, tells Bouncer its policy, and
authenticates. The SDK (`packages/client`) and the server (`apps/bouncer`) implement
exactly this document; it is also the reference for integrating from other languages.

## Identity

An app is identified by its `client_id`. There are two kinds of app:

- A **public app** is its **origin**: `https://<host>` (port 443 only), and its `client_id` is the
  origin. Bouncer verifies it by fetching the document below from that origin.
- A **private app** runs on an origin Bouncer cannot reach (loopback, a LAN or VPC address, a
  tailnet name). Nobody can prove they control `http://localhost:8787`, so its `client_id` is
  derived from its origin **and its key**, and it pushes its document to Bouncer instead of
  publishing it. See [Private apps](#private-apps).

There is no client secret. A public app publishes one document:

```
GET https://<origin>/.well-known/bouncer.json
```

Bouncer fetches it with `redirect: manual`, requires a 2xx JSON response of at most 64 KiB,
and caches it (in-isolate and in KV) for the response's `Cache-Control: max-age`, clamped to
60–3600 seconds (300 when absent). Failures are cached for 60 seconds. There is no other
location and no fallback (no DNS, no OAuth protected-resource metadata).

In development mode only (`DEV_MODE`), `http://localhost:<port>` and `http://127.0.0.1:<port>`
origins are also fetched.

## `/.well-known/bouncer.json`

```json
{
  "origin": "https://app.example.com",
  "keys": [
    { "kid": "pq_AbCdEf123456", "alg": "ML-DSA-65", "use": "sig", "public_key": "<base64url>" }
  ],
  "policy": {
    "alg": "ML-KEM-768+A256GCM",
    "kid": "<Bouncer encryption key kid>",
    "ek": "<base64url ML-KEM-768 ciphertext, 1088 bytes>",
    "iv": "<base64url, 12 bytes>",
    "ct": "<base64url AES-256-GCM ciphertext with 16-byte tag>"
  }
}
```

- `origin` (required) must equal the origin the document was fetched from.
- `keys` (required, 1–10 entries): the app's FIPS 204 ML-DSA-65 public keys (1952 bytes,
  base64url without padding). Only the app holds the private keys. Entries with another
  `alg` are ignored.
- `policy` (optional): the app's policy, encrypted to Bouncer. When absent the app gets the
  default policy (everything off, no admins).

Serve it as `Content-Type: application/json` with an explicit `Cache-Control` (for example
`public, max-age=300`) and no redirect. All base64url values are unpadded (RFC 4648 §5).

### Policy encryption

Bouncer publishes its FIPS 203 ML-KEM-768 encapsulation key in its JWKS
(`GET <issuer>/.well-known/jwks.json`):

```json
{ "kty": "AKP", "alg": "ML-KEM-768", "use": "enc", "kid": "kem_…", "pub": "<base64url, 1184 bytes>" }
```

To seal the policy JSON `P` for the app whose `client_id` is `C` (a public app's origin, or a
private app's `urn:bouncer:private:…`) to that key:

1. `(ek, ss) = ML-KEM-768.Encaps(pub)`.
2. `key = HKDF-SHA256(ikm = ss, salt = "" (empty), info = "bouncer-policy-v1:" || C, L = 32)`.
3. `iv` = 12 random bytes; `ct = AES-256-GCM.Seal(key, iv, plaintext = UTF-8(P), aad = UTF-8(C))`.
4. Publish `{ alg: "ML-KEM-768+A256GCM", kid, ek, iv, ct }`.

Binding `C` into both the key and the AAD means a sealed policy copied to another app (another
origin, or a private app on the same origin) does not decrypt. Bouncer keeps retired encryption keys so a published `kid` keeps working after
rotation; SDKs should re-seal when the JWKS `enc` key changes.

### Policy plaintext (version 1)

```json
{
  "v": 1,
  "name": "My App",
  "waitlist": false,
  "waitlist_mode": "bouncer",
  "admins": ["owner@example.com"],
  "allowed_domains": ["example.com"],
  "orgs": false,
  "default_role": "member",
  "multiple_roles": false,
  "roles": { "editor": ["docs:write"] },
  "request_name": false,
  "request_username": false,
  "min_age": 18,
  "native_clients": false,
  "access_token_format": "opaque"
}
```

Every field except `v` is optional and defaults to off / empty / `"member"` / `"bouncer"` /
`"opaque"`.

| Field | Meaning |
|---|---|
| `name` | Display name on Bouncer's sign-in screens (≤ 80 chars). Defaults to the hostname. |
| `waitlist`, `waitlist_mode` | Invite-only access. `"bouncer"` shows Bouncer's waitlist page; `"app"` returns the user to the app with `waitlisted: true`. |
| `admins` | Emails that get role `admin` and can manage the app's waitlist on Bouncer (≤ 50). |
| `allowed_domains` | Email domains that skip the waitlist (≤ 50). |
| `orgs`, `default_role`, `multiple_roles`, `roles` | Organizations and RBAC. |
| `request_name`, `request_username` | Ask the user to share a name / pick a username. |
| `min_age` | Minimum age (1–120); Bouncer asks for date of birth privately. |
| `native_clients` | Allow public native clients (see below) for this origin. |
| `access_token_format` | `"opaque"` (default) or `"jwt"`: the format of access tokens minted for this origin's RFC 8707 resources and its agents (see below). |

## Authenticating as the app

The app proves it is `C` (its `client_id`) with an RFC 7523 JWT client assertion signed by one
of its keys (published in `bouncer.json`, or registered by a private app):

```
header  = { "alg": "ML-DSA-65", "typ": "JWT", "kid": "<kid from bouncer.json>" }
payload = { "iss": C, "sub": C, "aud": "<issuer>/oauth/token",
            "iat": now, "exp": now + 60 (≤ 120 s after iat), "jti": "<random>" }
```

sent as the form parameters

```
client_id=C
client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer
client_assertion=<compact JWS>
```

on `POST <issuer>/oauth/token`. One signature per token request; never per API call.

| Grant | Origin app requirement |
|---|---|
| `authorization_code` | Client assertion required, plus PKCE. Exception: native clients (below). |
| `refresh_token` | Client assertion required if the original exchange used one. |
| `client_credentials` | Client assertion required. Returns an **app token** (below). |
| `urn:ietf:params:oauth:grant-type:device_code` | Native clients only; no assertion. |

## App token and the management API

`grant_type=client_credentials` with a valid client assertion returns

```json
{ "access_token": "bapp_…", "token_type": "Bearer", "expires_in": 600 }
```

Use it as `Authorization: Bearer bapp_…` on `/api/v1/*`. It is valid for 10 minutes and
only while the `kid` that signed the assertion is still the app's (published in `bouncer.json`,
or registered and not disabled for a private app).
Cache it and fetch a new one shortly before it expires. The management API accepts nothing
else: user access tokens are not accepted there.

A call runs as the app (full control of the app's tenant) unless it names the user it acts
for:

```
Bouncer-Act-Sub: <the user's pairwise sub for this app>
```

With that header the call runs with that user's permissions (their organizations, their org
roles and permissions, "my orgs", the creator of an org becoming its admin). A `sub` Bouncer
has never issued to this app is rejected with `403 invalid_act_sub`.

## Native clients (CLIs, desktop apps, device login)

A binary cannot hold the app's private key, so it is a public client of its parent app. When
the app's policy has `native_clients: true`:

- `client_id` is still the app's `client_id` (its https origin, or a private app's URN).
- `redirect_uri` may be `http://127.0.0.1:<any port>/…` or `http://localhost:<any port>/…`
  (RFC 8252); the code exchange then needs PKCE but no client assertion.
- The device flow (`/oauth/device_authorization`) is allowed.
- Tokens from these flows carry `"client_auth": "none"`.

There is no `http://127.0.0.1` *public* client identity; a private app on loopback has its own
`client_id` (below).

## Tokens the app receives

`id_token` (ML-DSA-65 JWT, verify with the JWKS `use: "sig"` keys) carries `sub` (pairwise per
app: per `client_id` of the app the grant signs in to, which is the RFC 8707 resource's app when
there is one), `app_role`, `role`, `roles`, `permissions`, optional `org_id`/`org_name`, `waitlisted`,
and the profile claims the policy asked for.

Access tokens are opaque (`bat_` + 43 base64url characters) unless the app that owns the token's
audience sets `access_token_format: "jwt"`, in which case RFC 8707 resource and agent
(`client_credentials` of a static client) tokens are ML-DSA-65 `at+jwt` JWTs. Tokens issued
without a resource are always opaque. Either kind carries the same claims, fixed at mint time:
`iss`, `sub`, `aud` (the resource; without one, the `client_id`, or for a static client of the
app the app's own `client_id`, so the app can introspect it), `client_id`,
`client_auth` (native clients), `scope`, `iat`, `exp`, `jti`, `actor_type` (`"user"` or
`"agent"`), `app_role`, `role`, `roles`, `permissions`, optional `org_id`/`org_name`,
`waitlisted`, the names only with the consent the grant carried, `preferred_username`, and
`agent_name`/`agent_kind` for agents.

`app_role` is the user's role in the app itself, `"admin"` (exactly the policy's `admins`, plus
Bouncer's superadmin) or `"member"`, and never depends on `org_id`. `role`/`roles`/`permissions` are the org
role whenever `org_id` is present, so anyone who creates an organization is `role: "admin"` in
it. Decide app-wide admin rights from `app_role` only; the SDKs' `isAdmin` does. `at+jwt` access
tokens and `/oauth/userinfo` carry `app_role` too.

Refresh tokens are `brt_` + a sealed segment + `.` + 43 base64url characters, and authorization
codes are `bac_` + a sealed segment + `.` + 43 characters. Treat both as opaque: their length and
inner format may change.

Rate limits are counted per 60-second window; a `429 rate_limit_exceeded` response carries
`Retry-After: 60`. There are no `config_id`, `policy_hash` or `admin_hash`
claims: the policy reaches Bouncer only from the app itself (its origin, or its own signed
registration), so there is nothing for the app to re-check.

## Introspection (resource servers)

A resource server checks an access token with RFC 7662 introspection, as its own origin app:

```
POST <issuer>/oauth/introspect
Authorization: Bearer <app token>
Content-Type: application/x-www-form-urlencoded

token=<access token>&resource=<audience>
```

- The app token (above) authenticates the caller as the app `C`, so one client assertion covers
  every introspection for 10 minutes. Missing or rejected: `401 invalid_client`.
- `resource` is the audience the caller accepts: one of its RFC 8707 resource URIs, or `C` for
  tokens issued to it without a resource. Both `token` and `resource` are required
  (`400 invalid_request`).
- The response is `{ "active": true, "token_type": "Bearer", ...claims }` only when the token is
  live (not expired or revoked), its `aud` equals `resource` exactly, `resource` is the caller's
  own (on its origin for a public app; exactly `C` for a private app, which owns no URL), the
  token's grant is bound to **the caller's own app**, and that app is still its `client_id`'s app
  with a document that still resolves. Anything else is `{ "active": false }` with nothing more.
- App tokens (`bapp_…`) and access tokens (`bat_…` or JWTs) never stand in for each other: an
  app token introspects as `{ "active": false }` and `/oauth/userinfo` refuses it, and the
  management API refuses access tokens (`401 unauthorized`).
- Answers come from an edge cache: a revoked token stops introspecting as active within about a
  minute. JWT access tokens introspect too; offline JWT verification cannot see revocation.

The SDKs' `verifyAccessToken` introspects opaque tokens this way (with the app's cached app
token) and verifies JWTs offline, then checks `iss`, `aud`, `sub`, `client_id`, `exp` and any
required scopes.

## Private apps

An app on an origin Bouncer cannot reach (`http://localhost:8787`, `http://10.0.0.5:8080`,
`https://box.tail1234.ts.net`, `https://app.internal`) uses the hosted Bouncer without exposing
anything: it pushes its document instead of publishing it. Everything else in this document
applies with `C` = its `client_id`.

### Identity

Its `client_id` is derived from its origin `O` and its ML-DSA-65 public key `pk` (1952 bytes):

```
client_id = "urn:bouncer:private:" || base64url(SHA-256(
              "bouncer-private-app-v1" || 0x00 || UTF-8(O) || 0x00 || pk))
```

(43 base64url characters; test vector: `docs/testdata/private-app-v1.json`.) So:

- Two strangers both running `http://localhost:8787` hold different keys, so they are different
  apps with separate users, organizations, pairwise subs and tokens.
- The same key on two origins is two apps; moving to another origin is a new app, as for a
  public app moving to another domain.
- The key is the identity: it cannot rotate. A leaked seed means a new key (a new app); Bouncer's
  superadmin can disable the old one (below).

`O` is any exact `http://` or `https://` origin (no path, userinfo or fragment) except Bouncer's
own. It may even look public: a private app on `https://flamingo.example.com` is still a different
app from the public one there (another `client_id`, tenant and audience), and it is shown as
unverified. Bouncer never fetches anything for a private app.

### Registration

```
POST <issuer>/oauth/private-app
Content-Type: application/x-www-form-urlencoded

client_id=<C>                       (optional; must match)
client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer
client_assertion=<JWS>
```

The assertion is the usual one with `aud = "<issuer>/oauth/private-app"`, signed by the app's
key, and carries the document as the `bouncer_json` claim:

```
payload = { "iss": C, "sub": C, "aud": "<issuer>/oauth/private-app",
            "iat": now, "exp": now + 60, "jti": "<random>",
            "bouncer_json": { "origin": O,
                              "keys": [ { "kid", "alg": "ML-DSA-65", "public_key" } ],
                              "policy": { sealed to C } } }
```

Bouncer reads at most 192 KiB, then checks that the document is valid with **exactly one** key,
that `C` is derived from its `origin` and that key, the assertion's claims (`iss`, `sub`, `aud`,
lifetime), that the header `kid` is the document's and the signature verifies, and that the
policy opens for `C`. It then creates the app on first registration, uses up the `jti`, stores the
document and answers `200 { "client_id": C, "origin": O }`. Errors: `401 invalid_client` (the
assertion), `400 invalid_request` (the document, at most 64 KiB), `429` (30 registrations per
minute per IP).

Whenever a request names a private app Bouncer has no document for (never registered, or its data
was reset), the `invalid_client` error carries `"error_reason": "private_app_not_registered"`: the
app registers again and retries. The SDK does this itself, and only on that signal.

Registering again replaces the document: it is how a private app changes its policy. The stored
document does not expire (native clients keep working while the web app is down). There is no
periodic re-registration: each running instance registers once, on first use, so the most
recently started instance's document is current.

### Flows

- **Authorize**: `client_id=C`. `redirect_uri` must be on exactly `O` (any scheme or port, since
  it is the registered origin), or a loopback `http` URI elsewhere when `native_clients` is on.
- **Token**, **app token**, **management API**, **native clients** and **device login**: as for
  a public app, with `C`.
- **Audiences**: a private app owns no URL. Its tokens' only audience is `C`; a `resource` naming
  a URL always means a *public* app's resource (fetched from its origin), even on `O`; a grant
  without one never gains a URL at refresh; its static clients take no `allowed_resources` and no
  `resource` (their user and agent tokens have `aud = C`), and stop working when it is disabled. Third-party MCP clients therefore cannot target a private
  MCP server (Bouncer cannot tell which app a private URL belongs to).
- **Introspection**: only with `resource = C`.
- **Logout**: `client_id` and an `id_token_hint` audience are compared exactly, and
  `post_logout_redirect_uri` must be on exactly `O`.

### What users see

A private app is always marked **Unverified app** with a short fingerprint of `C`; its title is
the host it claims, never its policy `name`, and a warning says Bouncer cannot verify who runs it,
what it calls itself and where it says it runs ("on this device" for loopback). A plain-`http`
origin off loopback is marked **not encrypted**. Device approval shows the requesting client and
the app signed in to separately. Emails (sign-in links, invitations, approvals) name it
`<name> (unverified app at <O>)`, derived on the server, and invitation or approval emails a
private app causes are limited to 10 per minute per IP.

### Disabling

Bouncer's superadmin can disable a private app in the console (Settings → Disable private app):
its document stops resolving, so sign-in, tokens, refresh, introspection and app tokens stop,
and no registration is taken again, whoever holds the key.
