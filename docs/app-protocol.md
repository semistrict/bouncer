# App protocol

How an app (a "client") identifies itself to Bouncer, tells Bouncer its policy, and
authenticates. The SDK (`packages/client`) and the server (`apps/bouncer`) implement
exactly this document; it is also the reference for integrating from other languages.

## Identity

An app is its **origin**: `https://<host>` (port 443 only). Its `client_id` is the origin.
There is no registration and no client secret. Instead the app publishes one document:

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

To seal the policy JSON `P` for origin `O` to that key:

1. `(ek, ss) = ML-KEM-768.Encaps(pub)`.
2. `key = HKDF-SHA256(ikm = ss, salt = "" (empty), info = "bouncer-policy-v1:" || O, L = 32)`.
3. `iv` = 12 random bytes; `ct = AES-256-GCM.Seal(key, iv, plaintext = UTF-8(P), aad = UTF-8(O))`.
4. Publish `{ alg: "ML-KEM-768+A256GCM", kid, ek, iv, ct }`.

Binding `O` into both the key and the AAD means a sealed policy copied to another origin does
not decrypt. Bouncer keeps retired encryption keys so a published `kid` keeps working after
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

The app proves it is the origin with an RFC 7523 JWT client assertion signed by one of its
published keys:

```
header  = { "alg": "ML-DSA-65", "typ": "JWT", "kid": "<kid from bouncer.json>" }
payload = { "iss": O, "sub": O, "aud": "<issuer>/oauth/token",
            "iat": now, "exp": now + 60 (≤ 120 s after iat), "jti": "<random>" }
```

sent as the form parameters

```
client_id=O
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
only while the `kid` that signed the assertion is still published in `bouncer.json`.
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

- `client_id` is still the app's https origin.
- `redirect_uri` may be `http://127.0.0.1:<any port>/…` or `http://localhost:<any port>/…`
  (RFC 8252); the code exchange then needs PKCE but no client assertion.
- The device flow (`/oauth/device_authorization`) is allowed.
- Tokens from these flows carry `"client_auth": "none"`.

There is no `http://127.0.0.1` client identity.

## Tokens the app receives

`id_token` (ML-DSA-65 JWT, verify with the JWKS `use: "sig"` keys) carries `sub` (pairwise per
origin), `app_role`, `role`, `roles`, `permissions`, optional `org_id`/`org_name`, `waitlisted`,
and the profile claims the policy asked for.

Access tokens are opaque (`bat_` + 43 base64url characters) unless the app that owns the token's
audience sets `access_token_format: "jwt"`, in which case RFC 8707 resource and agent
(`client_credentials` of a static client) tokens are ML-DSA-65 `at+jwt` JWTs. Tokens issued
without a resource are always opaque. Either kind carries the same claims, fixed at mint time:
`iss`, `sub`, `aud` (the resource, or the `client_id` when there is none), `client_id`,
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
claims: the policy now reaches Bouncer only from the app's own origin, so there is nothing for
the app to re-check.

## Introspection (resource servers)

A resource server checks an access token with RFC 7662 introspection, as its own origin app:

```
POST <issuer>/oauth/introspect
Authorization: Bearer <app token>
Content-Type: application/x-www-form-urlencoded

token=<access token>&resource=<audience>
```

- The app token (above) authenticates the caller as origin `O`, so one client assertion covers
  every introspection for 10 minutes. Missing or rejected: `401 invalid_client`.
- `resource` is the audience the caller accepts: one of its RFC 8707 resource URIs, or `O` for
  tokens issued to it without a resource. Both `token` and `resource` are required
  (`400 invalid_request`).
- The response is `{ "active": true, "token_type": "Bearer", ...claims }` only when the token is
  live (not expired or revoked), its `aud` equals `resource` exactly, `resource` is on `O`, and
  the app its grant is bound to is still its origin's app with a `bouncer.json` that still
  resolves. Anything else is `{ "active": false }` with nothing more.
- App tokens (`bapp_…`) and access tokens (`bat_…` or JWTs) never stand in for each other: an
  app token introspects as `{ "active": false }` and `/oauth/userinfo` refuses it, and the
  management API refuses access tokens (`401 unauthorized`).
- Answers come from an edge cache: a revoked token stops introspecting as active within about a
  minute. JWT access tokens introspect too; offline JWT verification cannot see revocation.

The SDKs' `verifyAccessToken` introspects opaque tokens this way (with the app's cached app
token) and verifies JWTs offline, then checks `iss`, `aud`, `sub`, `client_id`, `exp` and any
required scopes.
