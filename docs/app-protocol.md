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
  "privacy_policy_uri": "https://app.example.com/privacy",
  "waitlist": false,
  "waitlist_mode": "bouncer",
  "admins": ["owner@example.com"],
  "orgs": false,
  "auto_domain_orgs": false,
  "default_role": "member",
  "multiple_roles": false,
  "roles": { "editor": ["docs:write"] },
  "request_name": false,
  "request_username": false,
  "min_age": 18,
  "native_clients": true,
  "device_return_uris": ["com.example.app:/signed-in"],
  "access_token_format": "opaque",
  "trusted_clients": ["https://companion.example.com"],
  "impersonation_supported": false,
  "temporary_accounts": false,
  "temporary_account_ttl_seconds": 3600,
  "temporary_token_format": "default",
  "temporary_account_pow": "required"
}
```

Every field except `v` is optional and defaults to off / empty / `"member"` / `"bouncer"` /
`"opaque"`. A field Bouncer rejects makes the whole policy invalid (sign-in to the app fails with an
error naming the field and rule, never its value).

| Field | Meaning |
|---|---|
| `name` | Display name on Bouncer's sign-in screens (≤ 80 chars). Defaults to the hostname. |
| `privacy_policy_uri` | The app's privacy policy, linked on the consent screens (see [Privacy policy](#privacy-policy)). Recommended. |
| `waitlist`, `waitlist_mode` | Invite-only access. `"bouncer"` shows Bouncer's waitlist page; `"app"` returns the user to the app with `waitlisted: true`. |
| `admins` | Emails that get role `admin` and can manage the app's waitlist on Bouncer (≤ 50). |
| `orgs`, `default_role`, `multiple_roles`, `roles` | Organizations and RBAC. |
| `auto_domain_orgs` | With `orgs: true`: an organization per work email domain (see [Organizations per work email domain](#organizations-per-work-email-domain)). Off when absent; `@bouncer/client` ≥ 0.9.0 sends `true` whenever `orgs` is on unless the app sets `autoDomainOrgs: false`. `true` without `orgs: true` is a policy error. |
| `request_name`, `request_username` | Ask the user to share a name / pick a username. |
| `min_age` | Minimum age (1–120); Bouncer asks for date of birth privately. |
| `native_clients` | Allow public native clients (see below) for this origin. |
| `device_return_uris` | Where a device login may send the user back once they approve it (≤ 10; see [Back to the app](#back-to-the-app)). Needs `native_clients: true`, else a policy error. |
| `access_token_format` | `"opaque"` (default) or `"jwt"`: the format of access tokens minted for this origin's RFC 8707 resources and its agents (see below). |
| `trusted_clients` | Public app `client_id` origins (≤ 20, exact `https://` origins, no wildcards) allowed to obtain delegated access tokens for this app from their own single user login (see [Cross-app delegation](#cross-app-delegation)). |
| `impersonation_supported` | The app's `admins` and Bouncer's superadmin may act as its users, or enter its organizations (see [Admin impersonation](#admin-impersonation)). Off when absent: then impossible by every path. |
| `temporary_accounts` | Allow AI agents and CLIs to provision short-lived temporary ("burner") accounts without a browser login, and humans to claim them later at `/claim` (see [Temporary accounts](#temporary-accounts)). Needs `native_clients: true`, else a policy error. |
| `temporary_account_ttl_seconds` | Lifetime in seconds for unclaimed temporary accounts (integer `300`–`86400`, default `3600`). Needs `temporary_accounts: true`, else a policy error. |
| `temporary_token_format` | Default access token format for temporary accounts: `"default"` (policy/opaque `bat_...`) or `"short"` (12-character Crockford Base32 opaque tokens bounded to the temporary account TTL). Needs `temporary_accounts: true`, else a policy error. |
| `temporary_account_pow` | Proof-of-Work requirement for `POST /oauth/temporary`: `"required"` (default) or `"optional"` (permits single-call `curl` creation without PoW while still requiring PoW on Tor exits with an inline `pow_required` challenge). Needs `temporary_accounts: true`, else a policy error. |
| `avatar` | How users' generated avatars look in this app (see [Avatars](#avatars)): `style` (`"critter"`, `"pixel"` or `"bubbles"`; default the first of `styles`, else `"critter"`), `styles` (those users may pick from; must include `style`), `palette` (2–8 distinct `#rrggbb`), `shape` (`"circle"`, `"squircle"`, `"square"` or `"none"`). Every app may set it. |
| `appearance` | Optional safe visual customization for verified public apps on Bouncer's sign-in and consent screens (`style`, `radius`, `color_scheme`, `background_style`, allowlisted Google `fonts`, `#rrggbb` `light`/`dark` palettes with auto-derived WCAG AA text contrast, and same-origin proxied & blurred `icon_url` / `background_image_url`). Ignored for unverified/private apps. |

**Skipping the waitlist.** An app's admins always have access. Bouncer's superadmin can
let other users through with an organization signup rule for that app or the global waitlist
bypass for all apps (emails and exact email domains). Neither overrides an explicit denial.
The retired policy field `allowed_domains` is ignored.

### Organization signup rules

In **Superadmin → Rules**, choose an exact verified email domain, an app with `orgs` enabled,
an existing permanent organization and one of its roles. The role may come from the app policy
or the organization's custom roles. For example, if the app defines `viewer` with only
`threads:read`, an ordinary user gets `app_role: "member"`, the selected `org_id`,
`role: "viewer"`, `roles: ["viewer"]` and `permissions: ["threads:read"]`. The app enforces
those permissions. A rule never changes who administers the app.

- Sign-in previews the organization. Approval on `/authorize` or `/device` applies the rule
  after the usual age and access checks. Only an active membership in a valid target lets the
  rule admit a waitlisted user. Subdomains need separate rules.
- The rule takes precedence over ordinary auto-join for that target at sign-in. It prevents
  creation of a new work-domain organization. Existing organizations remain available in the picker.
- Rules leave existing roles, pending and inactive memberships intact. Removing a granted
  membership prevents the rule from granting it again. Editing or disabling a rule leaves
  prior approvals and memberships in place.
- Saving a rule never runs a backfill or publishes the domain to the app. It applies at the
  next eligible sign-in, including for previously queued users.

### Privacy policy

Every app should publish a privacy policy and set `privacy_policy_uri` (`privacyPolicyUri` in the
SDKs). Bouncer shows it as a **Privacy Policy** link on `/authorize` and `/device`, before the user
approves (and before they sign in to Bouncer), opening in a new tab with `rel="noopener noreferrer"`.

The value is valid when it is:

- an absolute `https://` URL on **any** host, or a URL on the app's **own** origin when that origin
  is plain `http://` (a private app, or a loopback app in development mode), written with its
  scheme and a non-empty authority (`https://host/…`: neither `https:/privacy` nor
  `https:///host/privacy` is read as a host);
- without credentials (`https://user@…`), whitespace, backslashes or control characters;
- at most 2048 characters, as written and once normalized.

Anything else (`http://` elsewhere, `javascript:`, `data:`, relative URLs, other schemes) is a policy
error. Bouncer stores the WHATWG URL serialization (lowercase scheme and host, punycode). Test
vector: `docs/testdata/privacy-policy-uri-v1.json`.

Why any `https` host, not only the app's origin: policies often live on a docs site or with a legal
vendor, and the link reaches Bouncer only from the app itself (its origin, or its own signed
registration), so it says no more than the app's own redirect, where the user lands anyway. To keep
it from passing for something else, Bouncer never fetches it, names its host whenever that is not
the app's, opens it without an opener (so it cannot navigate the consent tab) or a referrer (so it
never sees the authorization request), and shows hosts as ASCII so lookalike characters stand out. A
private app's link is shown with its host and marked as linked by an unverified app.

The name is RFC 7591's `policy_uri` spelled out: in this protocol "policy" already means the sealed
document, so `policy_uri` would read as its location.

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
| `urn:ietf:params:oauth:grant-type:token-exchange` | Client assertion required if the primary grant used one; no assertion for a native public grant. |

## Workload identities

`POST <issuer>/oauth/workload` accepts only the form fields `client_id`, `client_assertion_type`
and `client_assertion` above (16 KiB maximum). Sign a new assertion with a single string
`aud` equal to this endpoint, a lifetime of at most 60 seconds and two additional signed claims,
`organization_id` and `resource`. Bouncer checks an exact issuer, public client and resource
allowlist, reads the origin's manifest live, verifies the signature and consumes the assertion
`jti` once. The app must support organizations and own the specified live permanent organization.

The no-store response contains `access_token`, `token_type: "Bearer"` and `expires_in: 120`.
The ML-DSA-65 JWT uses `typ: "bouncer-workload+jwt"` and an issuer signing `kid`. Require
`iss` equal to the configured issuer, scalar `aud` equal to the exact API resource, both `sub`
and `client_id` equal to the expected app origin, `actor_type: "workload"`, nonempty `org_id`
and `jti`, and integer seconds with `iat <= now + 5`, `iat < exp <= iat + 120` and `now < exp`.
Verify against the issuer JWKS, refreshing once on an unknown key. No user or refresh token
is involved. The app can speak for each of its own organizations. It must enforce event ownership.
The target API checks a revocable link and permissions for the verified source on each call and
before deferred dispatch. Revoking the link cuts off access even with a live token.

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

Organization members (`GET /api/v1/orgs/:orgId/members`, and the member that adding or updating
one returns) are named by their pairwise `user_sub`, never by email. Each also carries what the
member's ID tokens carry, and nothing else:

- `username`: their `preferred_username`, while the policy has `request_username`.
- `name`: their `name` claim as the app's tokens last carried it, while the policy has
  `request_name` and the member has shared their name with this app.

Both are `null` otherwise, for an invited member who has not signed in yet, and for a member the
app is not issued tokens for (denied, or waiting on Bouncer's waitlist).

## Organizations per work email domain

With `orgs` and `auto_domain_orgs`, every work email domain that signs in gets its own
organization:

- The domain is the user's email domain exactly as verified (`eng.acme.com` and `acme.com` differ).
  It is **not eligible** when it is not a registrable domain (a bare public suffix such as `com` or
  `github.io`), or when it or a parent domain is a consumer or shared mailbox domain (gmail.com,
  outlook.com, icloud.com, proton.me, yahoo.*, address relays such as
  privaterelay.appleid.com, disposable inboxes, …). Those users get no organization unless invited
  or auto-joined.
- The **first** user of an eligible domain gets a new organization, with `roles: ["admin"]`.
  Concurrent first sign-ins create exactly one. Later users of the domain join it as active members
  with `default_role`. Nothing is created when an organization of the app already lists the domain
  in `domains` (whatever its `auto_join_domains`) or a signup rule routes it to an existing org.
- Organizations are joined and created when the user **approves** a sign-in (`/authorize` or
  `/device`) that the app's access rules (waitlist, `min_age`) let through, never when a page loads
  or for a waitlisted user. An existing membership, `inactive` included, is never changed.
- **Members who signed in before** join without signing in again. When an organization starts
  auto-joining a domain (created or updated with `domains` and `auto_join_domains: true`,
  auto-join turned on, a domain added, or a new domain organization once its first admin is set),
  Bouncer adds the domain's existing app members in the background: only members the app approved
  (never anyone waitlisted or denied), who still have that verified address, with `default_role`;
  existing memberships, `inactive` included, stay as they are. Bouncer never consults a date of
  birth for this (`min_age` is still required for every token).
- Eligibility is decided at every sign-in: turning `auto_domain_orgs` off stops new joins to
  existing domain organizations at once (memberships already granted stay until removed).
- The app never learns the domain. The organization is named `"Team"` (slug `"team"`), its
  `domains` are only those the app sets, and the management API marks it `"auto_domain_org": true`.
  Its admin renames it with `PATCH /api/v1/orgs/:orgId`. Deleting it lets the next user of the
  domain create a new one; to stop that, keep it with `auto_join_domains: false`.
- Its admin is admin of that organization only: `app_role` is unchanged, `domains` and
  `auto_join_domains` stay app-admin only, and accepting its invitations does not admit anyone
  past an invite-only app's waitlist (invitations to organizations the app created still do).

## Native clients (CLIs, desktop apps, device login)

A binary cannot hold the app's private key, so it is a public client of its parent app. When
the app's policy has `native_clients: true`:

- `client_id` is still the app's `client_id` (its https origin, or a private app's URN).
- `redirect_uri` may be `http://127.0.0.1:<any port>/…` or `http://localhost:<any port>/…`
  (RFC 8252); the code exchange then needs PKCE but no client assertion.
- The device flow (`/oauth/device_authorization`) is allowed. With `orgs`, approving a device login
  selects the organization exactly as `/authorize` does — an `organization_id` sent to
  `/oauth/device_authorization` (the user must be an active member), else the user's only active
  organization, else the one they pick on `/device` — and its tokens carry that `org_id`.
- Tokens from these flows carry `"client_auth": "none"`.

There is no `http://127.0.0.1` *public* client identity; a private app on loopback has its own
`client_id` (below).

### Back to the app

A desktop app that signs in with the device flow opens `verification_uri_complete` in the user's
browser, where they approve it. Afterwards the user wants to get back to the app, and the app often
cannot bring itself back to the front (on macOS, activation is cooperative). So the approved card on
`/device` can link back to it. By default it says to return to the terminal.

The app declares in its policy where a device login may send the user back:
`device_return_uris` (`deviceReturnUris` in the SDKs). A login names one of them:

```
POST <issuer>/oauth/device_authorization

client_id=<the app's client_id>
scope=openid offline_access
device_name=Example for macOS
return_uri=com.example.app:/signed-in
```

- `return_uri` is optional. It is allowed only for a **native client of an app**: registered
  clients are refused, since the targets are the app's own. Bouncer normalizes it as below and
  requires it to be **exactly** one of the policy's `device_return_uris`. Anything else is
  `invalid_request` ("return_uri must be one of the device_return_uris in the app's policy"), so a
  login can never point the card anywhere the app did not choose.
- Once the user approves, the card says "Example is now signed in" ("Example TV is now signed in
  to Example" when the client signed in to another app's resource) and shows a **Return to
  Example** button linking to the URI. Below the button it shows the URI itself, so a custom
  scheme reads as opening an app. The name is the requesting client's name, as on the approval
  card. The approval card labels such a login "App" instead of "CLI".
- It is a link the user follows, never a redirect. The approving page is often not one the app
  opened. Device codes can be phished, so a code may reach someone else's browser. Bouncer does not
  open an app on its own in that case. The link carries no secret (no code, no token) and is
  followed without a referrer.
- Nothing about the grant changes: the device still polls `/oauth/token` as usual.

Each entry (and the `return_uri` a login sends) is valid when it is:

- a URL on the app's **own** origin (scheme, host and port exactly; written with its scheme and a
  non-empty authority), e.g. a page the desktop app claims as a universal link; or
- a URL with a **custom scheme** (RFC 3986 scheme syntax) the app registers: `myapp://signed-in`,
  or preferably a reverse-DNS one like `com.example.app:/signed-in` (RFC 8252 §7.1). Never a scheme
  the browser handles itself: `about`, `blob`, `data`, `file`, `filesystem`, `ftp`, `intent`,
  `javascript`, `mailto`, `sms`, `tel`, `vbscript`, `view-source`, `ws`, `wss`, nor `http(s)` on
  another origin;
- without credentials, whitespace, backslashes or control characters, and at most 2048 characters
  as written and once normalized.

What Bouncer guarantees is **who chose the link**, not where it finally leads. Only the app's own
sealed policy can declare a target, as with a `redirect_uri`. A page on the app's origin can redirect
anywhere, and a custom scheme opens whatever handler the user's machine registered for it. That
includes system browser launchers such as `microsoft-edge:`, which no scheme list could rule out.
The rules above keep the link from being something other than a way back: script, an inline
document, a local file, mail, or another site's web address.

For a **private app** (and a client of one), nobody verified who runs the app whose policy chose
the link, so the card marks it, as it marks a private app's privacy policy link: the button names
the app as the claim it is (**Return to “Flamingo”**), takes a plain outline instead of the primary
style, and says "Linked by this unverified app".

Bouncer stores the WHATWG URL serialization: the scheme lowercased, and an `http(s)` host lowercased
without its default port. A custom scheme's remainder is kept as written. Duplicates collapse. Test
vector: `docs/testdata/device-return-uri-v1.json`.

## Device certificates

A native client can have Bouncer **certify its public keys** during device login. Two devices of
the same user on the same app then trust each other's keys offline, with Bouncer's JWKS as the only
trust root, so an app whose backend relays end-to-end encrypted messages never has to be trusted
with keys. The device talks to Bouncer directly (never through the app's backend, which could swap
the keys); every endpoint below answers CORS (`Access-Control-Allow-Origin: *`, no credentials).

### Device keys

`device_keys` is a JSON object. Bouncer reads three members; every other member is the app's,
certified verbatim (e.g. `kem` below):

```json
{ "suite": "lp2", "key_id": "k_9f2c",
  "sig": { "alg": "ML-DSA-87", "pub": "<base64url>" },
  "kem": { "alg": "ML-KEM-1024+P-384", "pub": "<base64url>" } }
```

| Member | Rule |
|---|---|
| `suite` | 1–64 printable ASCII characters (app-defined). |
| `key_id` | 1–128 printable ASCII characters (app-defined). |
| `sig` | `{ alg, pub }`: `"ML-DSA-65"` (1952-byte key) or `"ML-DSA-87"` (2592-byte key), unpadded base64url. The device proves it holds this key. |

It is sent as **JSON text** and parsed strictly: no duplicate member names, numbers only as plain
integers (`-?(0\|[1-9][0-9]*)`, no fraction or exponent) within ±(2^53−1), no lone surrogates,
nesting ≤ 8. Its **canonical form** is RFC 8785 (JCS): members sorted by UTF-16 code units at every
level, scalars as `JSON.stringify` writes them, no whitespace; at most 12 KiB. Hashes cover the
canonical form, so formatting and member order never matter. The **fingerprint** is the first 10
bytes of `SHA-256(canonical)` as lowercase hex in groups of four: `3f9a-1c07-b2e4-90dd-5a61`. Test
vector: `docs/testdata/device-keys-v1.json`.

### Device login with keys

```
POST <issuer>/oauth/device_authorization

client_id=<the app's client_id>
scope=openid offline_access
device_name=<optional, 1–128 characters>
device_keys=<JSON text>
device_proof=<JWS>
```

- `device_name` (optional, also without keys): trimmed, 1–128 code points, no control characters
  and no bidirectional formatting (U+061C, U+200E–U+200F, U+202A–U+202E, U+2066–U+2069). It is the
  device's own claim, labelled as such.
- `device_keys` only for a **native client of an app** (`client_id` an app with `native_clients`;
  registered clients are refused), **without `resource`** (it may still carry
  `additional_resources` for [Cross-app delegation](#cross-app-delegation)), and with the scope
  **`openid offline_access`** (every certificate comes with an ID token and a refresh family).
- `device_proof` (required with keys), signed with the private key of `device_keys.sig`:

  ```
  header  = { "alg": sig.alg, "typ": "bouncer-device-proof+jwt" }          (no "crit")
  payload = { "iss": <client_id>, "aud": "<issuer>/oauth/device_authorization",
              "iat": now, "exp": ≤ iat + 120, "jti": <16–128 printable ASCII, single use>,
              "device_keys_sha256": base64url(SHA-256(canonical device_keys)) }
  ```

  It shows the submitter holds the signing key, so nobody can get someone else's public keys
  certified as their device. It says nothing about the app's other members (KEM keys): the app
  validates those itself.

Errors are `400 invalid_request` (`invalid_scope` for the scope); bodies over 32 KiB are `413`. The
response adds `device_fingerprint`: show it on the device.

The approval page shows the device name and the fingerprint, says that approving lets the device
read and send end-to-end encrypted data in the app as the user, and enables **Approve** only once
the user confirms the device in front of them shows that fingerprint. A private app is marked
**Unverified app** as always.

### The certificate

`/oauth/token` returns `device_cert` on the `device_code` grant and on every refresh of that grant:

```
header = { "alg": "ML-DSA-65", "typ": "bouncer-device-cert+jwt", "kid": <Bouncer signing kid> }
claims = { "iss": <issuer>, "sub": <pairwise sub>, "client_id": <the app's client_id>,
           "device_id": "dev_<28 base64url>", "device_name": <if sent>,
           "device_keys": { ...as sent... }, "iat": now, "exp": now + 86400 }
```

- It has **no `aud`**: it is public and signed with the ID-token key, and every ID-token verifier
  requires an `aud`, so it can never pass as an ID token. `typ` is checked positively everywhere:
  ID tokens `JWT`, access tokens `at+jwt`, certificates `bouncer-device-cert+jwt`.
- `device_id` = `"dev_"` + the first 28 characters of base64url(HMAC-SHA256(Bouncer's pairwise
  secret, `"device:v1:" || client_id || ":" || user_id || ":" || base64url(SHA-256(canonical))`)):
  the same whenever the same user signs in to the same app with exactly the same keys, different per
  user and per app. The ID token and access token of a keyed grant carry it too, as **provenance**
  (which device the grant was issued to): bearer tokens prove nothing about who presents them.
- A private app's certificates have its `urn:bouncer:private:…` as `client_id`.
- 24 hours: offline verification cannot see revocation, so `exp` bounds how long peers keep
  trusting a removed device. Devices refresh at least hourly while active, renewing it.

### Removal and revocation

Revoking a keyed grant (`/oauth/revoke`, sign-out, refresh-token reuse) stops its certificates.
Every signed-in user sees their certified devices on Bouncer's home page (**Your devices**: app,
device name, fingerprint) and can **Remove** one, which revokes every sign-in of that device in that
app — including a sign-in approved before the removal but not yet redeemed. A relay can hide a new
device from a user's other devices, but not from this list.

### What apps must do

- **Verify every peer certificate** (`verifyDeviceCert`) with your `client_id` and **your own `sub`**
  from your own verified sign-in (`expectedSub`, required): an app-only check accepts other users'
  devices.
- **Re-check before use**: a cached peer certificate must be unexpired (±60 s) whenever you encrypt
  new data to it or accept a new authenticated message from it; ask the peer for a fresh one.
- **Authenticate with the certified key**: a certificate is public. Sign handshakes and messages with
  the certified `sig` key, including the peer's `device_id` and the session context in the signed
  data, and give every authenticated action a nonce or sequence number so a replay is refused.
- **Announce new devices** on existing devices (best effort), and tell users to compare fingerprints
  only against a device in front of them and to check **Your devices** on Bouncer.

## Several accounts in one browser

A user can be signed in to several Bouncer accounts in one browser, and each app uses its own: the
account chosen for that app's `client_id`, independently of every other app and of Bouncer's own
pages. Authorizing (or approving a device login) as an account chooses it for that app; a sign-in
started from the app's authorization chooses the new account for it.

- **Which account `/oauth/authorize` uses**: the one `login_hint` names, if it is signed in; else
  the app's chosen account; else, with no choice yet, a lone signed-in account. Otherwise (several
  accounts, or the app's account was signed out) the user picks from an account chooser, which
  also offers signing in to another account. The consent screen always names the account and lets
  the user switch.
- **Switching accounts**: send `prompt=select_account` (the SDKs' `prompt: "select_account"`, the
  web layer's `/auth/login?prompt=select_account`) to show the chooser whatever was chosen before.
  `prompt=login` still forces a fresh email sign-in.
- **Logout**: `/oauth/logout` naming an app (`client_id` or an `id_token_hint`) revokes any
  submitted tokens and forgets the account chosen for that app, leaving the user's Bouncer browser
  sessions signed in. A logout naming no app signs every account out of Bouncer.

The discovery document lists `prompt_values_supported: ["login", "select_account"]`.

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
`waitlisted`, the names only with the consent the grant carried, `preferred_username`, a user's
`picture` and `avatar` (see [Avatars](#avatars)), and `agent_name`/`agent_kind` for agents.

While an admin impersonates (below), every token also carries `act`, and `app_role` is always
`"member"`.

`app_role` is the user's role in the app itself, `"admin"` (exactly the policy's `admins`, plus
Bouncer's superadmin) or `"member"`, and never depends on `org_id`. `role`/`roles`/`permissions` are the org
role whenever `org_id` is present, so anyone who creates an organization is `role: "admin"` in
it. Decide app-wide admin rights from `app_role` only; the SDKs' `isAdmin` does. `at+jwt` access
tokens and `/oauth/userinfo` carry `app_role` too.

A refresh keeps the grant's organization (`organization_id` switches it). A grant with **no**
organization, in an app with `orgs`, moves into the user's only active organization of the app at a
refresh (an organization they joined after signing in), and later refreshes keep it; with none or
several it stays without one. So a session can gain `org_id` mid-life; refresh never adds anyone to
an organization.

Refresh tokens are `brt_` + a sealed segment + `.` + 43 base64url characters, and authorization
codes are `bac_` + a sealed segment + `.` + 43 characters. Treat both as opaque: their length and
inner format may change.

Rate limits are counted per 60-second window; a `429 rate_limit_exceeded` response carries
`Retry-After: 60`. There are no `config_id`, `policy_hash` or `admin_hash`
claims: the policy reaches Bouncer only from the app itself (its origin, or its own signed
registration), so there is nothing for the app to re-check.

## Admin impersonation

With `impersonation_supported: true`, an admin can use the app as one of its users (to see what they
see), or enter one of its organizations as themselves. Who may act: Bouncer's superadmin, and the
policy's `admins` (in this app only). Org admins, members, agents and app credentials never can.

### Starting one

Only at Bouncer, from the admin's browser. The app sends it to

```
GET <issuer>/impersonate?response_type=code&client_id=C&redirect_uri=<on the app's origin>
    &scope=openid offline_access&state=…&nonce=…&code_challenge=…&code_challenge_method=S256
    [&target_sub=<the user's sub>][&organization_id=<org id>]
```

(`impersonation_endpoint` in the discovery document). Bouncer:

- requires a sign-in **in that browser by an emailed link or code within the last 10 minutes**
  (scan-to-sign-in and a link opened elsewhere don't count), asking again otherwise;
- lets the admin pick the user (by email, among users who signed in to the app themselves and are
  not its admins) and where. The choices are one of that user's active organizations, or their
  personal workspace when they could use the app without one (no `orgs`, or no active org). Or the
  admin enters any organization as themselves. `target_sub` and `organization_id` preselect;
- issues a code only after the admin confirms. The app redeems it at `/oauth/token` as any code,
  with its **client assertion** and PKCE. No `resource`, no native client, no device flow.

It requires an `https` app (or loopback `http`). The admin must meet the app's `min_age`; the user
must be allowed in the app (approved, old enough).

### Its tokens

| Claim | Acting as a user | Entering an organization |
|---|---|---|
| `sub` | the user's | the admin's |
| `act` | `{ "sub": <the admin's sub>, "app_role": "admin" }` | same (`act.sub === sub`) |
| `app_role` | `"member"` | `"member"` |
| `org_id`, `org_name`, `role`, `roles`, `permissions` | exactly the user's in that org, or their personal ones | that org, `role: "admin"` |
| names, `preferred_username` | the user's: names only with the consent of their latest own sign-in | the admin's |

Enforce permissions as `sub`, show a banner while `act` is present, and attribute audit entries to
`act.sub`. ID and access tokens live 10 minutes. The impersonation lasts **at most 60 minutes** from
its start and never extends: its refresh tokens expire then, refresh refuses `organization_id` and
`resource`, and nothing turns it into a normal session. An admin has at most one live impersonation
per app: a new one ends the previous.

### Ending

Bouncer checks every impersonation whenever it answers for it (code exchange, refresh, userinfo,
introspection). It ends when:

- its refresh token is revoked (the SDK's stop and sign-out);
- the admin's Bouncer session ends;
- the admin is no longer an admin, or the app turns `impersonation_supported` off;
- the user is no longer allowed, leaves the organization, or becomes an admin;
- an admin ends it in Bouncer's console.

Its tokens then stop working: refresh is `invalid_grant`, userinfo `401`, introspection
`{ "active": false }`. A policy change reaches Bouncer within the manifest's cache lifetime.

### Audit and transparency

Every start and end is in the audit log (app admins see their app's). The user sees each one on
their Bouncer home page as "an administrator of <app>". `/authorize` and `/device` tell users of an
app with `impersonation_supported` that its admins can sign in as them.

The management API is unchanged: `Bouncer-Act-Sub: <user.sub>` acts as that user with all their
rights, so scope such calls to the session's `org_id` yourself.

## Temporary accounts

With `native_clients: true` and `temporary_accounts: true`, an AI agent or CLI can provision a
short-lived, zero-friction temporary ("burner") account without opening a browser, obtain OAuth 2.1
tokens immediately, and return a single-use `claim_url` for a human to claim and make permanent
later. Works for public apps, private apps (`urn:bouncer:private:…`), and `DEV_MODE` loopback apps.

Discovery (`/.well-known/openid-configuration`) advertises:

- `temporary_account_challenge_endpoint`: `<issuer>/oauth/temporary/challenge`
- `temporary_account_endpoint`: `<issuer>/oauth/temporary`
- `claims_supported` includes `"temporary"` and `"temporary_expires_at"`.

### Provisioning (Proof-of-Work challenge + redemption)

1. Request a short-lived, IP-bound and `client_id`-bound SHA-256 Proof-of-Work challenge:

```http
POST <issuer>/oauth/temporary/challenge
Content-Type: application/json

{ "client_id": "https://myapp.com" }

200 OK
{
  "challenge": "<signed challenge token>",
  "algorithm": "sha256",
  "salt": "<random salt>",
  "difficulty": 18,
  "expires_in": 300
}
```

2. Find a non-empty string `solution` (≤ 64 chars) such that `SHA-256("${salt}:${solution}")` has
   at least `difficulty` leading zero bits, then redeem it once:

```http
POST <issuer>/oauth/temporary
Content-Type: application/json

{
  "client_id": "https://myapp.com",
  "challenge": "<signed challenge token>",
  "solution": "<pow solution>",
  "scope": "openid offline_access",
  "resource": "https://myapp.com/api",
  "workspace_name": "Agent Preview",
  "agent_name": "Flamingo CLI",
  "return_uri": "https://myapp.com/dashboard"
}

200 OK
{
  "access_token": "bat_...",
  "token_type": "Bearer",
  "expires_in": 3600,
  "scope": "openid offline_access",
  "id_token": "<ML-DSA-65 JWT, omitted in unclaimed personal mode>",
  "refresh_token": "brt_...",
  "temporary": true,
  "temporary_expires_at": 1796654400,
  "claim_url": "https://bouncer.semistrict.com/claim?token=...",
  "org_id": "org_..."
}
```

- `resource` is optional and must be on the app's own origin (never another app; disallowed for
  private apps).
- `return_uri` is optional and must match one of the app's policy `device_return_uris`.
- Both endpoints enforce strict per-IP and per-origin Workers Rate Limiting (`429 rate_limit_exceeded`
  with `Retry-After: 60`) and single-use challenge nonce consumption.

### Tokens, claims, and modes

- While unclaimed, access tokens, ID tokens (when issued), `/oauth/userinfo`, and `/oauth/introspect`
  carry `"temporary": true`, `"temporary_expires_at": <unix seconds>`, `"client_auth": "none"`, and
  `"app_role": "member"` (never `"admin"`). Token `exp` is capped at `temporary_expires_at`.
- **`orgs: true` (organization mode):** Bouncer provisions a temporary organization (`org_id`) with
  the temporary principal (`tmp_…`) as its org `admin` (`role: "admin"`, `app_role: "member"`).
  Unclaimed temporary organizations carry `"temporary": true` and `"temporary_expires_at"` in the
  management API.
- **`orgs: false` (personal mode):** Bouncer issues **opaque-only** `bat_…` access tokens and omits
  `id_token` while unclaimed, so zero offline-verifiable credentials can outlive claim transfer.

### Claiming (`/claim?token=...`)

Opening `claim_url` in a browser renders a read-only claim page showing the app, privacy policy,
unverified-app notice (for private apps), remaining expiry, and security disclosure. The human signs
in through Bouncer's normal email verification (or picks/adds an account), and Bouncer enforces the
app's fresh policy including `min_age` and `waitlist` (requiring `access.allowed === true`; even
under `waitlist_mode: "app"`, waitlisted users cannot claim):

- **`orgs: true`:** Atomically promotes the **exact same `org_id`** from temporary to permanent
  (zero app-side data migration), optionally renames it, and adds the human (new or existing Bouncer
  user) as an active org `admin`. If the human checks **Revoke agent tokens**, the temporary
  principal's org membership and refresh family are revoked immediately; otherwise the agent's
  tokens remain scoped strictly to that single `org_id` and immediately transition to non-temporary
  on `/oauth/introspect`, `/oauth/userinfo`, and `grant_type=refresh_token` (`temporary` and
  `temporary_expires_at` are omitted).
- **`orgs: false`:** Atomically transfers the temporary pairwise `sub` to a human who has **no
  prior identity** on that app (refusing cleanly if they already have an account there) and always
  revokes the temporary agent's refresh family and access tokens.

### Security boundaries and expiry

- Temporary principals can never obtain `app_role: "admin"`, impersonate or be impersonated, enroll
  device certificates, switch organizations, or act via `Bouncer-Act-Sub` on `/api/v1/*`.
- Unclaimed temporary accounts expire automatically at `temporary_expires_at`: introspection returns
  `{ "active": false }`, refresh fails with `invalid_grant`, `/claim` rejects the link, and a
  Durable Object alarm destroys the temporary user and temporary organization.

## Cross-app delegation

Normally each Bouncer app has its own sign-in and pairwise `sub`. When two public apps work
together (for example, an extension signed in to `https://loopin.semistrict.com` that hands off
sessions to `https://browsish.semistrict.com`), the target app can opt in to letting the primary
app obtain delegated access tokens from a single user login — including a keyed device login with
`device_keys`.

Cross-app delegation requires **three-party agreement**:

1. **Target app opt-in (`trusted_clients`)**: the target app lists the requesting app's `client_id`
   origin in its sealed `/.well-known/bouncer.json` policy.
2. **Primary app declaration (`additional_resources`)**: the requesting app declares the target
   app's origin or resource URI(s) when starting `/oauth/device_authorization` or `/oauth/authorize`.
3. **Explicit single-login user consent**: Bouncer shows the verified target app(s) (name, origin,
   waitlist status, privacy policy link, and impersonation notice if any) on the single `/device`
   or `/authorize` approval card before the user approves.

Why declare targets at authorization time rather than allowing silent exchange at token time:
Bouncer guarantees pairwise isolation across apps, so a target app adding another app to
`trusted_clients` later must never retroactively let an existing sign-in mint tokens for a second
app the user never consented to. Declaring `additional_resources` up front preserves one-click
single-login UX while keeping consent explicit and letting users choose the right account when
several are signed in to their browser.

### Target app policy (`trusted_clients`)

```json
{
  "v": 1,
  "trusted_clients": ["https://loopin.semistrict.com"]
}
```

- At most 20 entries. Each must be an exact `https://` origin on default port 443 without a path,
  trailing slash, query, fragment, credentials, wildcards (`*`), whitespace, backslashes, or
  control characters. When the target app itself is a loopback `http://localhost:<port>` or
  `http://127.0.0.1:<port>` origin (development mode), loopback `http://` origins with a port are
  also accepted.
- Stored normalized via WHATWG URL `origin` (lowercased scheme and ASCII/punycode host, default
  port 443 dropped). Duplicates collapse and the app's own origin is harmlessly ignored. Test
  vector: `docs/testdata/trusted-client-origin-v1.json`.
- Only public apps can be targets of cross-app delegation (private apps own no URL resource).

### Requesting delegation (`additional_resources`)

A public app (confidential web backend or native client with `native_clients: true`) sends
`additional_resources` as a space-separated list of RFC 8707 resource URIs (or repeated form fields
/ JSON string array on `/oauth/device_authorization`):

```
POST <issuer>/oauth/device_authorization

client_id=https://loopin.semistrict.com
scope=openid offline_access
device_keys=<JSON text>
device_proof=<JWS>
additional_resources=https://browsish.semistrict.com
```

- Only public apps (`https://` origin, or loopback `http://` in development mode) may send
  `additional_resources`.
- Requires the `offline_access` scope (token exchange anchors to the live refresh family so
  revocation takes effect immediately).
- Cannot be combined with a cross-origin primary `resource` (or with impersonation or temporary
  accounts). **May** be combined with `device_keys`: the primary grant still certifies the device
  for the requesting app while carrying consented `additional_resources` across refresh rotations.
- At most 10 entries across at most 5 distinct target app origins; self-origin entries are refused.
- Bouncer fetches and verifies every target app's `/.well-known/bouncer.json` before returning a
  device code or rendering `/authorize`, and refuses with `400 invalid_target` if any target does
  not list `client_id` in `trusted_clients`.

### Exchanging for a target-app token (RFC 8693)

To obtain an access token for a consented target app, the requesting app presents its live primary
refresh token at `/oauth/token` with `grant_type=urn:ietf:params:oauth:grant-type:token-exchange`:

```
POST <issuer>/oauth/token

grant_type=urn:ietf:params:oauth:grant-type:token-exchange
client_id=https://loopin.semistrict.com
[client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer&client_assertion=<JWS>]
subject_token=<primary refresh_token>
subject_token_type=urn:ietf:params:oauth:token-type:refresh_token
resource=https://browsish.semistrict.com
[organization_id=<target org_id>]
[scope=<space-separated scopes>]
```

Response (`200 OK`):

```json
{
  "access_token": "<bat_... or at+jwt per target app's access_token_format>",
  "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
  "token_type": "Bearer",
  "expires_in": 3600,
  "scope": "openid"
}
```

- **Client authentication**: confidential web grants require a valid `private_key_jwt` client
  assertion; native public grants send `client_id` alone and require `native_clients: true` to
  still be enabled on the requesting app.
- **No refresh rotation, no new refresh token**: exchanging does not rotate `subject_token` (so
  on-demand calls never race primary refresh rotation), and returns no `refresh_token` or
  `id_token`. A token rotated past the 30-second overlap window is refused as replay and revokes
  the family.
- **Matching**: `resource` must match an approved entry in the grant's `additional_resources` (an
  origin entry such as `https://browsish.semistrict.com` matches both the origin and any sub-path
  URI on that origin; a path entry matches that exact URI).
- **Live target policy enforcement**: Bouncer re-fetches the target app's `/.well-known/bouncer.json`
  and confirms `client_id` is still in `trusted_clients`, then enforces the target app's own
  `waitlist`, `waitlist_mode`, `min_age`, `request_name`, `request_username`, and org membership
  rules. (Name claims are disclosed only when the primary grant carried name consent; if the target
  requires a name or per-app username the user has not provided, exchange returns
  `403 interaction_required`.)
- **Claims and verification**: the minted token respects the target app's `access_token_format`
  (`opaque` or `jwt`), carries `aud` = the normalized `resource`, `sub` = the user's **pairwise
  `sub` for the target app**, `client_id` = the requesting app (for provenance/audit), and
  `app_role`/`role`/`roles`/`permissions`/`waitlisted`/`picture`/`avatar` evaluated for the target
  app (never `device_id`, which stays scoped to the primary app). The target app verifies it with
  standard `verifyAccessToken` / `/oauth/introspect` with zero special-casing.
- **Revocation**: revoking the primary grant (`/oauth/revoke`, refresh reuse detection, or removing
  a certified device in **Your devices**) immediately blocks all further token exchanges. Removing
  `client_id` from the target app's `trusted_clients` blocks all further exchanges and also causes
  already-minted opaque delegated tokens to stop introspecting as active (and `/oauth/userinfo` to
  reject them) once the manifest cache expires.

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
what it calls itself and where it says it runs ("on this device" for loopback). Its privacy policy
link is shown with the host it leads to and marked as linked by an unverified app. A plain-`http`
origin off loopback is marked **not encrypted**. Device approval shows the requesting client and
the app signed in to separately. Emails (sign-in links, invitations, approvals) name it
`<name> (unverified app at <O>)`, derived on the server, and invitation or approval emails a
private app causes are limited to 10 per minute per IP.

### Disabling

Bouncer's superadmin can disable a private app in the console (Settings → Disable private app):
its document stops resolving, so sign-in, tokens, refresh, introspection and app tokens stop,
and no registration is taken again, whoever holds the key.

## Avatars

Every user has a cute, procedurally generated avatar in each app. Nothing is uploaded and no
third party is involved, and two apps cannot link a user through it. Every user token (ID
token, access token, introspection) and userinfo response carries it as two claims. Agents get
neither.

- `picture` (standard OIDC): `<issuer>/avatar/v1/<style>/<shape>/<palette>/<seed>.svg`, where
  `palette` is the hex colors without `#`, joined by `.`.
  - The SVG is immutable (`Cache-Control: public, max-age=31536000, immutable`), loadable from
    any origin, cookie-free and inert if opened directly.
  - Any other path under `/avatar/` is 404.
- `avatar`: `{ "v": 1, "style", "shape", "palette": ["#rrggbb", ...], "seed", "color" }`.
  - `color` is the avatar's main color.
  - `@bouncer/client`'s `renderAvatarSvg` draws `v: 1` locally, byte-identical to `picture`.

The seed is the canonical base64url encoding of the first 16 bytes of
`HMAC-SHA256(Bouncer's pairwise secret, "avatar:v1:" + sub + ":" + variant)`: 22 characters, the
last one of `A`, `Q`, `g` or `w`.
- `sub` is the user's pairwise subject in the app, so the seed differs in every app.
- Dynamic clients registered without a resource all sign in to one shared placeholder app, so
  they share its `sub`. For them the key is `sub + ":" + client_id`, because avatars are shown
  to other users and two unrelated clients must never show the same one. Users pick no avatar
  there.
- Neither the `sub` nor the user can be recovered from a seed or URL without Bouncer's secret.
- `variant` is the avatar the user picked in this app on Bouncer's consent screen (0 until they
  pick one). It is stored with their app membership and applies to the tokens of that sign-in
  onward. A pick in one app is never visible to another.

The app's policy `avatar` sets the style, the styles users may pick from, the palette and the
plate shape. If the app later drops a style a user picked, that user gets the app's default
style. Temporary accounts never consent, so they always have the default.

