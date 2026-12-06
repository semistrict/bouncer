# Device certificates (design)

Status: design, for review. Requested by loopin (post-quantum end-to-end encryption between its
Chrome extension and its CLI; the loopin backend must stay a blind relay).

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
   a JWS signed with Bouncer's ML-DSA-65 key, binding `sub` (pairwise), `aud` (the app's
   `client_id`), `device_id` and the keys.
4. Devices exchange certs through the relay and verify them offline against Bouncer's JWKS.

## Wire format

### `device_keys`

A JSON object. Bouncer pins only what it must read; everything else is the app's and is certified
verbatim:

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
| `sig` | Required. `{ alg, pub }`: `alg` is `"ML-DSA-65"` or `"ML-DSA-87"`, `pub` the unpadded base64url public key of exactly that size (1952 / 2592 bytes). Bouncer verifies `device_proof` with it. |
| anything else | Opaque to Bouncer. |

Values are JSON strings, booleans, `null`, arrays, objects and **safe integers only** (no
fractions or exponents: they canonicalize differently across languages). Nesting depth ≤ 8.

**Canonical form**: RFC 8785 (JCS) serialization, UTF-8. With strings, integers, booleans and
null only, JCS is "sort object members by UTF-16 code units, serialize with `JSON.stringify`
rules, no whitespace". The canonical form is at most **12 KiB** (12288 bytes). Bouncer stores and
certifies the parsed object; everything that hashes it (proof, fingerprint, `device_id`) hashes the
canonical form, so formatting and member order never matter.

**Fingerprint**: the first 10 bytes (80 bits) of `SHA-256(canonical)`, lowercase hex in five groups
of four: `3f9a-1c07-b2e4-90dd-5a61`. Hex, so it never looks like a user code (`ABCD-EFGH`). A test
vector lives in `docs/testdata/device-keys-v1.json`; the server and the SDK both test against it.

### `device_name`

Optional, with or without keys. Trimmed, 1–128 Unicode code points, no control characters (Cc) and
no bidirectional overrides or isolates (U+202A–U+202E, U+2066–U+2069), so it cannot disguise the
rest of the page. It is the device's own claim and the page labels it that way.

### `device_proof` (proof of possession)

Required exactly when `device_keys` is sent. A compact JWS signed with the private key of
`device_keys.sig`:

```
header  = { "alg": sig.alg, "typ": "bouncer-device-proof+jwt" }
payload = { "iss": "<client_id>",
            "aud": "<issuer>/oauth/device_authorization",
            "iat": now, "exp": ≤ iat + 120,
            "jti": "<16–128 random chars>",
            "device_keys_sha256": "<base64url SHA-256 of the canonical device_keys>" }
```

Bouncer checks the signature, `typ`, `iss` = the request's `client_id`, `aud`, the lifetime (60 s
clock skew), the hash, and uses up the `jti` (unique column on the device-code row, which outlives
the proof). Errors are `400 invalid_request` with a description; there is no way to certify keys
without the private signing key.

**Why**: without it, a client could get **someone else's** public keys certified under **its own**
account (an unknown-key-share): signatures that the victim's key makes would verify as the
attacker's device. Requiring a self-signature is what CSRs do. The proof is at authorization, not
at redemption, so a bad proof fails before any user approves anything.

### `POST /oauth/device_authorization`

New optional parameters (form or JSON body; in a JSON body `device_keys` may be an object or a
JSON string, in a form it is a JSON string): `device_name`, `device_keys`, `device_proof`. The body
is read up to 32 KiB (`413` beyond).

`device_keys` is accepted only when:

- `client_id` is an app (`https://` origin or private URN) with `native_clients: true` (registered
  third-party device clients are refused: their `aud` is not the app, so the cert would bind a sub
  of one party to an audience of another), and
- the grant signs in to that same app (no `resource` on another app).

The response adds `device_fingerprint` when keys were sent, so the device can show the exact string
the approval page will show (the SDK checks it against its own computation).

### Approval (`/device`)

When the device code carries keys the page shows, besides what it shows today (requesting client,
target app, **Unverified app** badge and notice for private or unverified apps, the user code):

- a **Device keys** panel: the device name, labelled as set by the device, and the fingerprint in
  large monospace type;
- the consequence, in plain words: approving lets this device read and send end-to-end encrypted
  data in `<app>` as you;
- the instruction: approve only if you started this sign-in yourself, just now, and the device
  shows the same fingerprint;
- a required checkbox "My device shows this fingerprint" that enables **Approve**.

The approval request carries the fingerprint the page showed; the server refuses approval unless it
equals the row's (the page cannot approve keys it did not display, mirroring `requested_name`).

A device name without keys is shown in the header ("Authorize `<name>`"), unlabelled as verified.

### `device_cert`

`/oauth/token` returns `device_cert` next to the other tokens on the `device_code` grant and on
every `refresh_token` grant of a keyed grant's family:

```
header = { "alg": "ML-DSA-65", "typ": "bouncer-device-cert+jwt", "kid": "<Bouncer signing kid>" }
claims = { "iss":        "<issuer>",
           "sub":        "<pairwise sub of the user for this app>",
           "aud":        "<the app's client_id>",
           "device_id":  "dev_<28 base64url chars>",
           "device_name": "<as submitted>",          (only when submitted)
           "device_keys": { ...as submitted... },
           "iat": now, "exp": now + 86400 }
```

- `aud` is the app's `client_id` and `sub` is pairwise to that same app, so a cert is meaningful
  only between devices of one user on one app. A private app's `aud` is its
  `urn:bouncer:private:…` (that is the private/public distinction; no extra claim).
- The `typ` is distinct from ID tokens (`JWT`) and access tokens (`at+jwt`): no Bouncer JWT is
  ever accepted as another kind. The SDK's ID-token and access-token verifiers already reject
  foreign `typ`s (`at+jwt` check) — they gain an explicit rejection of this one too.
- **Lifetime: 24 hours.** The cert is offline-verifiable, so its `exp` bounds how long a revoked
  device keeps being trusted. Active devices refresh hourly (access tokens live 1 hour), each
  refresh mints a new cert, so 24 h costs nothing while bounding revocation to a day. Verifiers
  may demand fresher certs (`maxAgeSec` against `iat`).
- **Immutable**: name and keys are fixed at authorization. New keys mean a new device login.

### `device_id`

```
device_id = "dev_" || base64url(HMAC-SHA256(pairwise_secret,
              "device:v1:" || app_client_id || ":" || user_id || ":" || base64url(SHA-256(canonical))))[0..28]
```

Stable for the grant (stored with it, so a secret rotation never changes it mid-family), the same
when the same device logs in again with the same keys (peers recognize it), different per user and
per app, and not linkable across apps (keyed by Bouncer's secret, `client_id` inside).

The access token and ID token of a keyed grant also carry `device_id`, so the app's backend knows
authoritatively which device is calling (the cert alone is public and proves nothing about the
caller). Introspection returns it like any other claim.

### Binding and revocation

- The device-code row (RegistryDO) stores `device_name`, the canonical `device_keys` and the
  proof's `jti`. Expired device-code rows are now pruned when new ones are created (they never
  were; with keys they are up to 12 KiB each).
- On redemption, the UserDO stores `{ device_id, device_name, device_keys }` with the new refresh
  family (new table `refresh_devices`, keyed by family id), in the same call that stores the first
  refresh token. Every rotation finds it by family; nothing can change it.
- Revoking the grant (`/oauth/revoke`, sign-out, refresh reuse detection) revokes the family, so
  refresh fails and no new cert is minted. The 30 s rotation overlap mints a second cert from the
  same family, which is harmless (same claims, new `iat`).
- A `device_code` grant without `offline_access` gets one cert at redemption and no more.
- Everything else is unchanged: client assertions for confidential clients, single-use `jti`s,
  refresh-family revocation and overlap, introspection `aud` rules, private-app handling.

## CORS

Already in place: `/oauth/device_authorization`, `/oauth/token`, `/oauth/revoke`,
`/.well-known/openid-configuration` and `/.well-known/jwks.json` answer `OPTIONS` with `204` and
send `Access-Control-Allow-Origin: *` on every response, including errors and `429`s.

- **No credentials, ever**: no `Access-Control-Allow-Credentials`, so a browser never attaches
  cookies to these cross-origin requests (and `*` forbids it anyway). The token endpoint reads no
  cookies: it authenticates only by what the request carries (client assertion, Basic/post
  secret, PKCE verifier, device code, refresh token), so a hostile page gains nothing it did not
  already hold.
- Confidential clients still need their client assertion or secret; CORS changes nothing about who
  can redeem what.
- Rate limits are per IP and per `client_id`, the same whether or not the caller is a browser.
  Preflights are not rate-limited (static `204`, no body, no storage).
- Added: `Access-Control-Expose-Headers: Retry-After, WWW-Authenticate` (the extension can honour
  `429`s) and `Access-Control-Max-Age: 7200` (fewer preflights).
- e2e tests pin this down, including the absence of `Access-Control-Allow-Credentials`.

## Device-code phishing

Device certs raise the stakes of device-code phishing (RFC 8628 §5.4): an attacker who gets a
victim to approve the attacker's code now gets end-to-end trust, not just a session. No UI fully
prevents a user from approving a code an attacker hands them; the design makes approval deliberate
and legible:

- the page states what approval means for end-to-end encryption, names the app with its
  verification status (private apps are always **Unverified app**, with the fingerprint of their
  `client_id`), and shows the device name as the device's own claim;
- the key fingerprint must be confirmed explicitly, and it is something the user's own device
  shows (a phisher has to talk the user into ignoring a mismatch, or into ticking a box for a
  device they do not have);
- the user code stays 8 characters from a 32-letter alphabet (40 bits, 10-minute lifetime,
  rate-limited start): its job is to pair one browser tab with one device, not to resist phishing,
  and a longer code would not change that;
- apps should announce a newly certified device on the user's existing devices (a peer sees a new
  `device_id` with a new cert) — the docs say so. This is the detection control that matters most,
  and it lives where the devices are.

## SDK (`@bouncer/client` 0.8.0)

New module `device.ts`, exported from the root and from a slim entry `@bouncer/client/device`
(no server, web-layer or policy code; works in Node, browsers and MV3 service workers: only
`fetch`, WebCrypto and `@noble/post-quantum`):

```ts
type DeviceKeys = { suite: string; key_id: string;
                    sig: { alg: "ML-DSA-65" | "ML-DSA-87"; pub: string };
                    [member: string]: DeviceKeysValue };

canonicalizeDeviceKeys(keys: DeviceKeys): string;               // JCS; validates
deviceKeysFingerprint(keys: DeviceKeys): Promise<string>;       // "3f9a-1c07-b2e4-90dd-5a61"
signDeviceProof(params: { issuer, clientId, deviceKeys,
                          sign: (data: Uint8Array) => Uint8Array | Promise<Uint8Array>,
                          nowSec?, jti? }): Promise<string>;
verifyDeviceCert(cert: string, options: {
  audience: string;                // your app's client_id
  issuer?: string;                 // default https://bouncer.semistrict.com
  jwks?: JwksDocument; jwksUri?: string; fetch?: typeof fetch;
  expectedSub?: string;            // the peer must be this user
  maxAgeSec?: number;              // reject certs older than this (by iat)
  clockSkewSec?: number; nowSec?: number;
}): Promise<VerifiedDeviceCert>;

interface VerifiedDeviceCert {
  sub: string; aud: string; deviceId: string; deviceName: string | null;
  deviceKeys: DeviceKeys; fingerprint: string; privateApp: boolean; iat: number; exp: number;
}
```

`verifyDeviceCert` checks `typ`, `alg`, the ML-DSA-65 signature against the JWKS (refetching once
on an unknown `kid`), `iss`, `aud`, `exp`/`iat`, optional `expectedSub` and `maxAgeSec`, and that
`device_keys` is well-formed.

`BouncerClient`:

- `startDeviceLogin({ offlineAccess?, deviceName?, deviceKeys?, signDeviceProof? })`: with
  `deviceKeys`, `signDeviceProof` is required; the SDK signs the proof, sends everything, checks
  Bouncer's `device_fingerprint` equals its own, and returns it as `device_fingerprint`.
- `BouncerAuthResult` gains `deviceCert?: string` and `device?: VerifiedDeviceCert`, from the
  device poll and from `refresh`. The SDK verifies the cert before returning (issuer, `aud` = its
  `client_id`, `sub` = the ID token's `sub`).
- `client.verifyDeviceCert(cert, { expectedSub?, maxAgeSec? })`: the standalone check with the
  client's issuer, `client_id` and JWKS cache.

The Go and Rust SDKs were removed (e83cf08); there is nothing to keep at parity.

## Out of scope

- Certifying keys through the authorization-code flow (browser apps): loopin's devices use the
  device flow; the same claims can be added there later.
- Key rotation within a grant: a new key is a new device login.
- Bouncer-side "new device" emails: apps announce new devices on existing devices.
