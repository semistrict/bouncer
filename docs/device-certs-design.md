# Device certificates (design)

Status: implemented (`@bouncer/client` 0.8.0); revised after design reviews #778 and #780. The
normative spec is docs/app-protocol.md, "Device certificates"; this note keeps the reasoning. Requested by loopin (post-quantum end-to-end
encryption between its Chrome extension and its CLI; the loopin backend must stay a blind relay).

## Problem

Two devices of one user on one app want to encrypt to each other without trusting the app's
backend, which relays their messages. Today loopin pairs them by hand (`loopin pair lp2…`, a
token copied from the extension) on top of `loopin login` (the device flow): two approvals, and
the second is the only thing stopping the backend from swapping public keys.

Bouncer already authenticates each device to the user (the device flow). If it also **certifies
each device's public keys** during that flow, any device can check offline that another device's
keys belong to the same user on the same app, with only Bouncer's JWKS as the trust root. One
approval, no pairing token, and the backend cannot swap keys (it cannot forge Bouncer's signature).

## Overview

1. The device generates its keys and calls `POST /oauth/device_authorization` **directly** (never
   through the app's backend) with `device_name`, `device_keys` and `device_proof` (a signature by
   the device's own signing key).
2. The `/device` approval page shows the device name and a short fingerprint of `device_keys`,
   which the device also shows. The user confirms they match and approves.
3. `/oauth/token` (`device_code`, then every `refresh_token` of that grant) returns `device_cert`:
   a JWS signed with Bouncer's ML-DSA-65 key, binding `sub` (pairwise), `client_id` (the app),
   `device_id` and the keys.
4. Devices exchange certs through the relay and verify them offline against Bouncer's JWKS,
   requiring the cert's `sub` to be their own.
5. The user sees and removes their certified devices on Bouncer ("Your devices").

## Wire format

### `device_keys`

A JSON object, sent as **JSON text** (a string parameter in both form and JSON bodies; Bouncer
parses it itself, strictly). Bouncer pins only what it must read; everything else is the app's and
is certified verbatim:

```json
{
  "suite": "lp2",
  "key_id": "k_9f2c…",
  "sig": { "alg": "ML-DSA-87", "pub": "<base64url>" },
  "kem": { "alg": "ML-KEM-1024+P-384", "pub": "<base64url>" }
}
```

| Member | Rule |
|---|---|
| `suite` | Required. 1–64 printable ASCII characters. App-defined label. |
| `key_id` | Required. 1–128 printable ASCII characters. App-defined. |
| `sig` | Required. `{ alg, pub }`: `alg` is `"ML-DSA-65"` or `"ML-DSA-87"`, `pub` the unpadded canonical base64url public key of exactly that size (1952 / 2592 bytes). Bouncer verifies `device_proof` with it. |
| anything else | Opaque to Bouncer. |

**Strict parsing** (so every implementation accepts the same texts and hashes the same values):
the text is RFC 8259 JSON with no duplicate member names in any object, numbers only as plain
integer lexemes (`-?(0|[1-9][0-9]*)`, no fraction or exponent) within ±(2^53−1), strings without
lone surrogates (raw or escaped), nesting depth ≤ 8. Anything else is `400 invalid_request`.

**Canonical form**: RFC 8785 (JCS) serialization, UTF-8: members sorted by UTF-16 code units at
every level (numeric-looking names included: `"10"` sorts before `"9"`), scalars serialized as
`JSON.stringify` does, no whitespace. At most **12 KiB** (12288 bytes). Everything that hashes the
keys (proof, fingerprint, `device_id`) hashes the canonical form, so formatting and member order
never matter. The cert carries the parsed object; verifiers re-canonicalize it.

**Fingerprint**: the first 10 bytes (80 bits) of `SHA-256(canonical)`, lowercase hex in five groups
of four: `3f9a-1c07-b2e4-90dd-5a61`. Hex, so it never looks like a user code (`ABCD-EFGH`).
`docs/testdata/device-keys-v1.json` is the cross-implementation vector (submitted text with
unsorted, numeric-looking and non-ASCII members; canonical form; hash; fingerprint; a valid proof);
the server and the SDK both test against it.

### `device_name`

Optional, with or without keys. Trimmed, 1–128 Unicode code points, no control characters (Cc),
no lone surrogates, and no bidirectional marks, embeddings, overrides or isolates (U+061C,
U+200E–U+200F, U+202A–U+202E, U+2066–U+2069), so it cannot disguise the rest of the page. It is the
device's own claim and the page labels it that way.

### `device_proof` (proof of possession)

Required exactly when `device_keys` is sent. A compact JWS signed with the private key of
`device_keys.sig`:

```
header  = { "alg": sig.alg, "typ": "bouncer-device-proof+jwt" }      (no "crit")
payload = { "iss": "<client_id>",
            "aud": "<issuer>/oauth/device_authorization",
            "iat": now, "exp": ≤ iat + 120,
            "jti": "<16–128 printable ASCII>",
            "device_keys_sha256": "<base64url SHA-256 of the canonical device_keys>" }
```

Bouncer checks the signature, `typ`, `iss` = the request's `client_id`, `aud`, the lifetime (60 s
clock skew), the hash, and uses up the `jti` (unique column on the device-code row, which outlives
the proof). Errors are `400 invalid_request`.

**What it proves**: that whoever submitted the bundle holds the private signing key and endorses
the bundle (no unknown-key-share: nobody can get someone else's public keys certified as their
device). It proves nothing about the opaque members: Bouncer does not check that the KEM keys are
well-formed or held by the device. The proof is at authorization, not at redemption, so a bad
proof fails before any user approves anything.

### `POST /oauth/device_authorization`

New optional parameters (form or JSON body, all strings): `device_name`, `device_keys`,
`device_proof`. The body is read up to 32 KiB (`413` beyond).

`device_keys` is accepted only when:

- `client_id` is an app (`https://` origin or private URN) with `native_clients: true` (registered
  third-party device clients are refused: the cert binds a sub pairwise to the app to the app's
  `client_id`, and a third-party client is a different party), and
- the request names no `resource` (the grant signs in to the app itself), and
- the scope includes `openid offline_access`: every certified device then has an ID token (whose
  `sub` and `device_id` the SDK checks the cert against) and a refresh family (so it appears in
  "Your devices" and can be removed there). There are no one-shot certificates.

The response adds `device_fingerprint` when keys were sent, so the device can show the exact string
the approval page will show (the SDK checks it against its own computation).

### Approval (`/device`)

When the device code carries keys the page shows, besides what it shows today (requesting client,
target app, **Unverified app** badge and notice for private or unverified apps, the user code):

- a **Device keys** panel: the device name, labelled as set by the device, and the fingerprint in
  large monospace type;
- the consequence, in plain words: approving lets this device read and send end-to-end encrypted
  data in `<app>` as you;
- the instruction: approve only if you started this sign-in yourself, just now, on a device in
  front of you, and that device shows the same fingerprint — never a fingerprint someone sent you;
- a required checkbox "My device shows this fingerprint" that enables **Approve**.

The approval request carries the fingerprint the page showed; the server refuses approval unless it
equals the row's (the page cannot approve keys it did not display, mirroring `requested_name`).

A device name without keys is shown in the header, labelled as set by the device.

### `device_cert`

`/oauth/token` returns `device_cert` next to the other tokens on the `device_code` grant and on
every `refresh_token` grant of a keyed grant's family:

```
header = { "alg": "ML-DSA-65", "typ": "bouncer-device-cert+jwt", "kid": "<Bouncer signing kid>" }
claims = { "iss":         "<issuer>",
           "sub":         "<pairwise sub of the user for this app>",
           "client_id":   "<the app's client_id>",
           "device_id":   "dev_<28 base64url chars>",
           "device_name": "<as submitted>",          (only when submitted)
           "device_keys": { ...as submitted... },
           "iat": now, "exp": now + 86400 }
```

- **No `aud`.** A cert is public (devices hand it to the relay), and it is signed by the same key
  as ID tokens, with the same `iss` and `sub`. Every deployed ID-token verifier — `@bouncer/client`
  ≤ 0.7.0 checks only `typ != at+jwt`, then `iss`, `aud`, `sub`, `exp` — and generic JWT libraries
  configured with an audience reject a token without `aud`. So a cert can never pass as an ID
  token, even to verifiers that predate it (RFC 8725 §3.11–3.12: distinct `typ` and claims). The app
  is named by `client_id`. A private app's `client_id` is its `urn:bouncer:private:…`, which is the
  private/public distinction (no extra claim).
- The `typ` is distinct too. New verifiers check `typ` positively: ID tokens must be `JWT` (or have
  no `typ`, for other providers), access tokens `at+jwt`, certs `bouncer-device-cert+jwt`; the
  server's `id_token_hint` check (logout) requires `JWT` too (it accepted `at+jwt` before).
- **Lifetime: 24 hours.** Offline verification cannot see revocation, so `exp` bounds how long a
  removed device keeps being trusted by peers that follow the rules below. Active devices refresh
  hourly (access tokens live 1 hour) and each refresh mints a new cert. Verifiers may demand
  fresher certs (`maxAgeSec` against `iat`).
- **Immutable**: name and keys are fixed at authorization. New keys mean a new device login.

### `device_id`

```
device_id = "dev_" || base64url(HMAC-SHA256(pairwise_secret,
              "device:v1:" || app_client_id || ":" || user_id || ":" || base64url(SHA-256(canonical))))[0..28]
```

Stored with the grant (a secret rotation never changes it mid-family). It is the same when the same
user logs in to the same app again with exactly the same bundle (any change to the bundle, even a
label, is a new `device_id`), and different per user and per app. The *identifier* is not linkable
across apps; the bundle is certified verbatim, so a device that reuses keys, `key_id` or a name
across apps is linkable by those (apps that care generate per-app keys).

The access token and ID token of a keyed grant carry `device_id` too. It records **which device
the grant was issued to** (provenance), not who presents the token: access and refresh tokens stay
bearer credentials, so a copied token carries the same `device_id`. An API that must authenticate
the calling device verifies a request signed with the certified key.

### Binding, removal and revocation

- The device-code row (RegistryDO) stores `device_name`, the canonical `device_keys` and the
  proof's `jti`. Expired device-code rows are pruned when new ones are created (they never were;
  with keys they are up to 12 KiB each).
- On redemption the UserDO stores `{ device_id, client_id, app_id, device_name, device_keys }` with
  the new refresh family (table `refresh_devices`, keyed by family id), in the same call that stores
  the family's first refresh token. Every rotation finds it by family; nothing changes it.
- Revoking a family (`/oauth/revoke`, sign-out, refresh reuse detection) deletes its device row in
  the same transaction; refresh then fails and no cert is minted. A family whose refresh tokens have
  all expired loses its device row the next time the UserDO stores a refresh token (opportunistic
  pruning). The 30 s rotation overlap mints a second cert from the same family: same claims, new
  `iat`.
- **"Your devices"** (Bouncer home page, for every signed-in user): lists the user's keyed devices
  that still have a live family — app, device name, fingerprint, first certified, last refreshed —
  with **Remove**, which revokes every live family of that `device_id` in that app (a user who lost
  the device holds none of its tokens; the same keys may have logged in more than once). After
  removal no new cert is minted; peers stop trusting the device when its last cert expires (≤ 24 h).
  This list is also the issuer-controlled view of which devices exist: a hostile relay can hide a
  new device from the user's other devices, but not from Bouncer.
- **Removal also covers approvals not yet redeemed.** Removing a device records a removal marker
  `(app, device_id, removed_at)` in the UserDO (kept an hour, longer than any device code lives).
  Redeeming a keyed device code created before the marker is refused (`invalid_grant`), checked
  atomically with storing the family's first token, so a code the user approved just before removing
  the device cannot bring it back; keys that sign in again need a fresh approval.
- Everything else is unchanged: client assertions for confidential clients, single-use `jti`s,
  refresh-family revocation and overlap, introspection `aud` rules, private-app handling.

## What apps must do with certs (documented in app-protocol.md)

- **Verify every peer cert** with `verifyDeviceCert` and **`expectedSub` = your own `sub`** from your
  own verified sign-in (required by the SDK): an app-only check accepts another user's device.
- **Re-check before use**: a cached peer cert must be unexpired (±60 s) whenever you encrypt new data
  to it or accept a new authenticated message from it. Ask the peer for a fresh cert (a device
  refreshes on wake and at least hourly while active); an expired peer is unreachable until it
  returns, by design.
- **Authenticate with the certified key**: a cert is public, so holding one proves nothing. Bind
  handshakes and messages to the certified `sig` key (sign them, with the peer's `device_id` and
  the session context in the signed data), and validate your own suite and KEM members yourself.
- **Reject replays**: the relay can deliver a signed message twice. Give every authenticated action
  a fresh nonce or a per-session sequence number inside the signed data, and refuse repeats.
- **Announce new devices** on existing devices (best effort: the relay chooses what it forwards),
  and tell users to check "Your devices" on Bouncer and compare fingerprints only against a device
  in front of them.

## CORS

Already in place: `/oauth/device_authorization`, `/oauth/token`, `/oauth/revoke`,
`/.well-known/openid-configuration` and `/.well-known/jwks.json` answer `OPTIONS` with `204` and
send `Access-Control-Allow-Origin: *` on every response, including errors and `429`s.

- These endpoints **ignore ambient credentials**: they read no cookies and authenticate only by what
  the request carries (client assertion, Basic/post secret, PKCE verifier, device code, refresh
  token). A cross-site form POST can still arrive with cookies attached (a simple request), and
  `*` without `Access-Control-Allow-Credentials` only stops the page reading the response — so the
  guarantee is that the handlers never consult cookies, and the e2e tests pin both.
- The SDK's direct calls send `credentials: "omit"`.
- Confidential clients still need their client assertion or secret, on every grant that names
  them — including the device grant, whose redemption did not authenticate a confidential static
  client before (fixed here).
- Rate limits are per IP and per `client_id`, the same whether or not the caller is a browser.
  Preflights are not rate-limited (static `204`, no body, no storage).
- Added: `Access-Control-Expose-Headers: Retry-After, WWW-Authenticate` (the extension can honour
  `429`s) and `Access-Control-Max-Age: 7200` (fewer preflights).

## Device-code phishing

Device certs raise the stakes of device-code phishing (RFC 8628 §5.4): an attacker who gets a
victim to approve the attacker's code now gets end-to-end trust, not just a session. No UI fully
prevents a user from approving a code an attacker hands them; the design makes approval deliberate,
legible and reversible:

- the page states what approval means for end-to-end encryption, names the app with its
  verification status (private apps are always **Unverified app**, with the fingerprint of their
  `client_id`), and shows the device name as the device's own claim;
- the key fingerprint must be confirmed explicitly against a device in front of the user;
- user-code lookups and approvals are now rate-limited per IP (they were not), and conflicting
  decisions on one code are reported to the losing tab instead of both "succeeding";
- the user code stays 8 characters from a 32-letter alphabet (40 bits, 10-minute lifetime): its
  job is to pair one browser tab with one device, and a longer code would not stop phishing;
- every certified device is listed on Bouncer with Remove (above), and apps announce new devices.

## SDK (`@bouncer/client` 0.8.0)

A slim entry **`@bouncer/client/device`** holds everything a device needs to talk to Bouncer
directly — no server, web-layer or policy code; Node, browsers and MV3 service workers (`fetch`,
WebCrypto and `@noble/post-quantum` only). `BouncerClient` reuses its pieces.

```ts
type DeviceKeys = { suite: string; key_id: string;
                    sig: { alg: "ML-DSA-65" | "ML-DSA-87"; pub: string };
                    [member: string]: DeviceKeysValue };

canonicalizeDeviceKeys(keys): string;                 // JCS; validates like Bouncer
deviceKeysFingerprint(keys): Promise<string>;         // "3f9a-1c07-b2e4-90dd-5a61"
signDeviceProof({ issuer, clientId, deviceKeys, sign, nowSec? }): Promise<string>;
mlDsaDeviceProofSigner(alg, secretKey): DeviceProofSigner;
verifyDeviceCert(cert, { clientId, expectedSub,       // expectedSub is required
                         issuer?, jwks?, jwksUri?, fetch?, maxAgeSec?, clockSkewSec?, nowSec? })
  : Promise<VerifiedDeviceCert>;                      // { sub, clientId, deviceId, deviceName,
                                                      //   deviceKeys, fingerprint, privateApp, iat, exp }

class BouncerDeviceClient {                           // a native client talking to Bouncer itself
  constructor({ clientId, issuer?, fetch? });
  startDeviceLogin({ offlineAccess?, deviceName?, deviceKeys?, signDeviceProof? })
    : Promise<DeviceAuthorizationResponse & { device_fingerprint?: string }>;
  pollDeviceLoginOnce({ deviceCode, intervalSec?, deviceKeys? }): Promise<DeviceLoginPollResult>;
  pollDeviceLogin({ deviceCode, intervalSec?, deviceKeys?, signal? }): Promise<BouncerAuthResult>;
  refresh({ refreshToken, deviceKeys? }): Promise<BouncerAuthResult>;
  revoke(token): Promise<void>;
  verifyDeviceCert(cert, { expectedSub, maxAgeSec? }): Promise<VerifiedDeviceCert>;
}
```

- Every call is a plain request: the device keeps its own state (device code, refresh token), so
  an MV3 worker that is suspended mid-login resumes by calling `pollDeviceLoginOnce` again.
- `BouncerAuthResult` gains `deviceCert?: string` and `device?: VerifiedDeviceCert`. When a token
  response carries a cert, the SDK verifies it (signature, `iss`, `client_id`, `sub` = the ID
  token's `sub`, `device_id` = the ID token's `device_id`) and that it certifies exactly the
  caller's `deviceKeys` — which the caller must pass whenever it polls or refreshes a keyed grant
  (a device keeps its keys anyway: it needs them to decrypt). A response with a cert and no
  `deviceKeys` from the caller is an error, so a restarted worker cannot skip the check; a caller
  that passes `deviceKeys` and gets no cert is an error too.
- `BouncerClient.startDeviceLogin` / `pollDeviceLogin*` / `refresh` take the same options (it uses
  the same code), and `client.verifyDeviceCert` checks with its own issuer, `client_id` and JWKS
  cache.
- The ID-token verifier accepts only `typ` `JWT` (or none); the access-token verifier only `at+jwt`.

The Go and Rust SDKs were removed (e83cf08); there is nothing to keep at parity.

## Out of scope

- Certifying keys through the authorization-code flow (browser apps): loopin's devices use the
  device flow; the same claims can be added there later.
- Key rotation within a grant: a new key is a new device login.
- Bouncer-side "new device" emails: the "Your devices" list is the issuer-controlled view.
