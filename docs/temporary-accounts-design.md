# Temporary ("Burner") Accounts for AI Agents (design)

Status: finalized (design reviews #937, #938, #939). Requested by Flamingo. The
normative spec will be added to `docs/app-protocol.md`; this note records the design, security
boundaries, and invariants.

A **temporary account** lets an unauthenticated CLI or AI coding agent obtain working OAuth 2.1
credentials for an opted-in Bouncer app without browser login, email verification, CAPTCHA, or
manual token setup — modeled on Cloudflare's `wrangler deploy --temporary` flow.

1. The CLI/agent requests a short-lived, IP-bound **Proof-of-Work (PoW)** challenge from Bouncer,
   solves it locally, and redeems it for temporary OAuth 2.1 tokens and a single-use **Claim URL**.
2. While unclaimed, the temporary account lives for a bounded TTL (default **60 minutes**). Tokens
   and introspection responses carry `temporary: true` and `temporary_expires_at: <unix_sec>` so
   the app can enforce tight sandbox quotas.
3. A human opens the Claim URL in a browser, signs in to Bouncer (using an existing account or
   creating a new one with Bouncer's normal Turnstile, bot checks, email verification, `waitlist`,
   and `min_age` enforcement), and claims the workspace into their permanent account with **zero
   data migration**.
4. Once claimed, refreshed tokens and opaque `bat_...` introspection immediately clear `temporary`
   and `temporary_expires_at`. If unclaimed when the TTL expires, all tokens stop working
   immediately and Bouncer's Durable Object alarm cleans up the temporary records.

## Policy (`/.well-known/bouncer.json`)

Flat, opt-in fields on version 1 of the sealed policy plaintext, consistent with `orgs` /
`auto_domain_orgs` and `native_clients` / `device_return_uris`:

```json
{
  "v": 1,
  "native_clients": true,
  "temporary_accounts": true,
  "temporary_account_ttl_seconds": 3600
}
```

| Field | Rule & default |
|---|---|
| `temporary_accounts` | Boolean, default `false`. Requires `native_clients: true` (else a policy error: temporary clients are public native clients that refresh without a client assertion). Off when absent: creation, unclaimed token refresh, unclaimed introspection, and claiming are all refused. |
| `temporary_account_ttl_seconds` | Optional integer seconds, default `3600` (60 min), bounded to `300..86400` (5 min – 24 h). Setting it without `temporary_accounts: true` is a policy error. |

SDK (`BouncerClientConfig`):
- `temporaryAccounts?: boolean` (default `false`; requires `nativeClients: true`)
- `temporaryAccountTtlSec?: number` (integer `300..86400`, default `3600`; requires `temporaryAccounts: true`)

Built-in policies (`SELF_APP_POLICY` for Bouncer Console, `DEFAULT_APP_POLICY` for unbound dynamic
MCP clients) never set `temporary_accounts`, so neither can ever accept temporary accounts.

**Public apps, private apps, and `DEV_MODE`:**
- **Public apps** (`https://<host>`, or `http://localhost:<port>` / `http://127.0.0.1:<port>` in
  `DEV_MODE`): `client_id` is the origin. Optional RFC 8707 `resource` MUST be on that exact same
  origin (a temporary account for app A can never mint a token for app B's resource).
- **Private apps** (`urn:bouncer:private:…`): supported when their registered policy sets
  `native_clients: true` and `temporary_accounts: true`. Consistent with `docs/app-protocol.md`, a
  private app owns no URL, so `resource` must be omitted (audience is always `client_id`). The
  `/claim` screen marks private apps as **Unverified app** with the same warning as `/authorize`
  and `/device`.

## Discovery Metadata

`/.well-known/openid-configuration` and `/.well-known/oauth-authorization-server` advertise:

- `temporary_account_challenge_endpoint`: `<issuer>/oauth/temporary/challenge`
- `temporary_account_endpoint`: `<issuer>/oauth/temporary`
- `claims_supported` adds `"temporary"` and `"temporary_expires_at"`.

## Proof-of-Work, Rate Limiting & Abuse Hardening

Temporary account creation is deliberately usable by headless CLIs and coding agents (so unlike
browser login, it does **not** reject automated User-Agents). Abuse is bounded by four layers:

### 1. Workers Rate Limiting bindings (`wrangler.jsonc`)

| Binding | Key | Budget | Purpose |
|---|---|---|---|
| `RL_TEMP_CHALLENGE_IP` | Client IP | 10 / 60s | Bounds PoW challenge harvesting per IP |
| `RL_TEMP_CHALLENGE_ORIGIN` | `client_id` | 60 / 60s | Bounds challenge load per app |
| `RL_TEMP_CREATE_IP` | Client IP | 3 / 60s | Strict cap on temporary account provisioning per IP |
| `RL_TEMP_CREATE_ORIGIN` | `client_id` | 30 / 60s | Caps temporary account creation bursts per app |
| `RL_TEMP_CLAIM_IP` | Client IP | 30 / 60s | Bounds `/claim` token lookups & submissions per IP |

### 2. Challenge endpoint (`POST /oauth/temporary/challenge`)

Accepts `application/json` or `application/x-www-form-urlencoded`:
- `client_id` (required): must be an app `client_id` (public origin or private URN) whose policy
  enables `temporary_accounts: true` and `native_clients: true`. Rejects non-opted-in apps before
  issuing a challenge (`403 unauthorized_client` or `400 invalid_client`).

Returns `200 application/json` (`Cache-Control: no-store`, CORS `*`):
```json
{
  "challenge": "<base64url(payload)>.<hmac_sig>",
  "algorithm": "sha256",
  "salt": "<24-char random nonce>",
  "difficulty": 18,
  "expires_in": 300
}
```

- **Signed challenge payload**: `{ v: 1, n: salt, iat: nowMs, exp: nowMs + 300_000, ip: ipHash, cid: clientId, bits: difficulty }`,
  signed with HMAC-SHA256 using Bouncer's server secret under a dedicated domain separator
  `"bouncer-temp-challenge:v1"` (disjoint from login challenges).
- **IP binding**: `ip` is `computeIpBindingHash(request)` (normalized IPv4 / IPv6 /64), preventing
  PoW-solving farms on one IP from handing solved challenges to another IP.
- **App binding**: `cid` binds the challenge to one `client_id`.
- **Adaptive difficulty**:
  - `DEV_MODE`: `12` bits (~4k hashes, <10 ms) unless `TEMP_ACCOUNT_POW_BITS` env var is set or
    `x-bouncer-enforce-bot-check: 1` is sent in security tests.
  - Production baseline: `18` bits (~262k hashes; ~150 ms in JS/Go/Rust, tunable via
    `TEMP_ACCOUNT_POW_BITS` env var, clamped to `12..22`).
  - Elevated risk (Tor exit `country === "T1"`, CF `botScore < 30`, CF `clientTrustScore < 30`, or
    `verifiedBot`): `min(MAX_POW_BITS, base + 2)` (default `20` bits, ~1M hashes).
- **PoW rule**: `solution` (non-empty string, `<= 64` printable ASCII chars) is valid iff
  `SHA-256("${salt}:${solution}")` has at least `difficulty` leading zero bits (reuses
  `verifyPowSolution` from `lib/bot-guard-core.ts`).

### 3. Single-use challenge consumption

At redemption (`POST /oauth/temporary`), **after** validating all request fields, policy, signature,
expiry, IP binding, `client_id` binding, and PoW solution (so invalid attempts cannot burn a
challenge or touch storage unnecessarily), Bouncer consumes the nonce atomically in
`RegistryDO.consumeBotNonce` under a domain-separated key `sha256("temp-nonce:v1:" + payload.n)`
with `expiresAt = payload.exp`.

**Clock-boundary invariant inside `RegistryDO.consumeBotNonce`:** synchronously inside the DO,
`consumeBotNonce` checks `if (expiresAt <= now) return false` **before** pruning expired rows
(and prunes only rows with `expiresAt <= now - 5_000`). That guarantees a request validated just
before expiry can never race past expiry, prune an already-spent row, and replay the challenge.
Replaying or expiring a solved challenge returns `400 invalid_grant`.

## Provisioning & Token Issuance (`POST /oauth/temporary`)

Accepts `application/json` or `application/x-www-form-urlencoded` (CORS `*`, body capped at 16 KiB):

| Field | Required | Rules |
|---|---|---|
| `client_id` | Yes | Public origin or private URN with `temporary_accounts: true` and `native_clients: true`. |
| `challenge` | Yes | Signed challenge from `POST /oauth/temporary/challenge`. |
| `solution` | Yes | Valid PoW nonce (`1..64` chars). |
| `scope` | No | Default `"openid offline_access"`. Normalized via `normalizeScopes({ preserveExact: Boolean(resource) })`. |
| `resource` | No | RFC 8707 URI. For public apps, must be on `app.origin` (`new URL(resource).origin === app.origin`). Refused for private apps (`invalid_target`). |
| `workspace_name` | No | Initial org name when `orgs: true`. Trimmed, `1..80` code points, no control or bidi chars. Default `"Temporary Workspace"`. |
| `agent_name` | No | Display label shown on `/claim` (e.g. `"Claude Code"`). Trimmed, `1..64` code points, no control or bidi chars. |
| `return_uri` | No | Optional link shown after claiming; must match one of the policy's `device_return_uris` (exact same rules as `/oauth/device_authorization`). |

### Data Model (Durable Objects)

1. **Temporary principal (`UserDO`)**:
   - Fresh `tempUserId = randomId("tmp_", 16)` (distinct `tmp_` prefix; real users are `u_...`;
     helper `isTemporaryUserId(id)` checks `id.startsWith("tmp_")`).
   - Synthetic non-routable identifier `tempEmail = "${tempUserId}@temporary.bouncer.invalid"` (RFC
     2606 `.invalid` TLD).
   - `UserDO(tempUserId).upsertProfile(...)` stores the profile so routed refresh tokens
     (`brt_<seal(tempUserId)>.<secret>`) work natively.
   - **Never** inserted into `RegistryDO.users_index`, so it cannot sign in via email, cannot be
     looked up by email, and never appears in global user lists.
   - **Never** inserted into `AppDO.member_refs`, so it never pollutes the app's console member or
     waitlist tables.
   - **Never** inserted into `AppDO.subjects`: enforced centrally inside `AppDO.recordSubjects()`
     (`if (isTemporaryUserId(entry.userId)) continue`) as well as in `serializeOrgMembers()`, so
     listing org members in the management API still returns the temporary member (allowing the
     claiming admin to see/remove it) without ever indexing a temporary principal into `subjects`.

2. **Authoritative live state (`AppDO.temporary_accounts`)**:
   New table in `AppDO` (keyed by `id = "ta_..."`):
   - `id`, `mode` (`"org" | "personal"`, **pinned immutably at creation** from `policy.orgs`),
     `temp_user_id` (unique), `temp_email`, `client_id`, `org_id` (non-null iff `mode === "org"`),
     `resource` (nullable), `scope`, `agent_name`, `workspace_name`, `claimed_workspace_name`
     (the human's chosen name on claim, persisted atomically so retries apply it), `return_uri`,
     `claim_token_hash` (unique), `state` (`"unclaimed" | "claimed" | "expired"`), `expires_at`,
     `created_at`, `claimed_at`, `claimed_by_user_id`, `claimed_by_email`, `agent_tokens_revoked`
     (0/1), `family_id`, `claim_finalized_at`, `cleaned_at`, `claim_index_pruned_at`.
   - **Write-ahead provisioning order (crash-safe GC):**
     1. Pre-generate all identifiers (`id`, `tempUserId`, `tempEmail`, `orgId` when `mode === "org"`,
        `rawClaimToken`, `claimTokenHash`).
     2. **First remote write**: insert the `temporary_accounts` row in `AppDO` and arm `AppDO`'s
        alarm for `expires_at`.
     3. Only after `AppDO` holds the record (with every cleanup identifier), initialize
        `UserDO(tempUserId)`, `OrgDO(orgId)` + `OrgMembershipDO` (when `mode === "org"`), and
        `RegistryDO.temporary_claims`.
     4. Mint tokens and record `family_id` on `AppDO.temporary_accounts` (checking the row is still
        live; if provisioning fails mid-way, mark the row `expired` immediately so the alarm cleans
        up any partial remote state without waiting for the full TTL).

3. **Claim lookup index (`RegistryDO.temporary_claims`)**:
   Maps `claim_token_hash` -> `{ temp_account_id, app_id, expires_at }` so `GET/POST /claim` routes
   directly to the owning `AppDO`. Kept for 24 hours past `cleaned_at` (for expired accounts) or
   `claimed_at` (for claimed accounts) so revisiting a link displays a clear "expired" or "already
   claimed" state, then deleted by `AppDO.alarm()` on its scheduled retention deadline.

4. **Temporary Organization (`mode === "org"` only)**:
   - `OrgDO.org_config` gains two nullable columns: `temporary_account_id` and
     `temporary_expires_at`.
   - Provisioning initializes `OrgDO(orgId)` with `temporaryAccountId = ta.id`,
     `temporaryExpiresAt = expiresAt`, `domains = []`, `autoJoinDomains = false`, and adds
     `tempUserId` (`tempEmail`) as an active `admin` member of `orgId`.
   - `OrgDO.promoteFromTemporary({ expectedTempAccountId, name?, slug? })` returns a discriminated
     status `"promoted" | "already_promoted" | "deleted"`:
     - If tombstoned / missing: returns `"deleted"`.
     - If `temporary_account_id === expectedTempAccountId`: clears `temporary_account_id` and
       `temporary_expires_at`, applies `name`/`slug` if provided, and runs `syncIndexes(updated)`
       (returning `"deleted"` if tombstoned concurrently, else `"promoted"`).
     - If already promoted (`temporary_account_id !== expectedTempAccountId`): leaves canonical
       `org_config` untouched (preserving any subsequent rename) AND still runs
       `syncIndexes(current)` so any interrupted index write converges cleanly before returning
       `"already_promoted"` (or `"deleted"` if tombstoned concurrently).
   - `serializeOrg` exposes `temporary: true` and `temporary_expires_at: <unix_sec>` while
     unclaimed, and omits them once promoted. Expired unclaimed temporary orgs are excluded from
     listings and refused by `resolveOrgClaimsForToken` / `requireOrgAccess`.

5. **Atomic per-app subject reservation (`AppDO.user_subjects`)**:
   - New table in `AppDO`: `user_subjects(user_id TEXT PRIMARY KEY, seed_user_id TEXT NOT NULL, created_at INTEGER NOT NULL)`.
   - Every path that computes a pairwise `sub` for a real user in an app calls
     `ensureAppPairwiseSub(app, userId, pairwiseSecret)` (or batch `ensureAppPairwiseSubs`):
     - `AppDO.ensureUserSubjectSeed(userId)` atomically runs:
       `INSERT INTO user_subjects (user_id, seed_user_id, created_at) VALUES (?, ?, ?) ON CONFLICT DO NOTHING`
       and returns the stored `seed_user_id`.
     - `computePairwiseSub(pairwiseSecret, app.clientId, seedUserId)` computes `sub`.
   - Read-only paths (e.g. audit log rendering) call `AppDO.getUserSubjectSeed(userId)` (falling
     back to `userId` if absent).
   - Historical apps whose members predated `AppDO.subjects` run `subjectBackfill` before a
     personal-mode claim checks eligibility. To avoid disqualifying a user who was only ever
     waitlisted under `waitlist_mode: "bouncer"` (and therefore never received a token or `sub`),
     `completeSubjectBackfill` populates `user_subjects(userId -> userId)` only for members whose
     mirrored `member_refs.status !== "waitlisted"` (or all members if `policy.waitlistMode ===
     "app"`), and existing `subjects` rows synthesized by backfill without `signed_in_at` do not
     disqualify a waitlisted-only user.
   - Eligibility for personal-mode claim is decided **exclusively** from durable subject reservation
     (`user_subjects` and `subjects` with `signed_in_at IS NOT NULL`, never `member_refs` written
     by `evaluateAccess`), so a waitlisted user who is later approved — or a first-time user who
     retries after a failed network response — is never falsely blocked by their own prior
     `evaluateAccess` row.
   - Because first sign-in (`ensureUserSubjectSeed`) and personal-mode claim adoption
     (`INSERT INTO user_subjects (userId, tempUserId)`) contend on the **same `user_id` PRIMARY KEY
     inside `AppDO`**, a simultaneous first login and personal-mode claim can never assign two
     subjects to the same user.
   - Existing `user_subjects` rows are always honored on every future sign-in, even if the app
     later toggles `temporary_accounts` or `orgs`.

6. **Token linkage**:
   - `RegistryDO.access_tokens` and KV `AccessTokenBinding` gain nullable `temporaryAccountId`.
   - `UserDO.refresh_tokens` gains nullable `temporaryAccountId`.
   - **Refresh token storage lifetime:** temporary refresh tokens are stored with the normal 30-day
     `REFRESH_TOKEN_TTL_MS` in `UserDO.refresh_tokens`, while unclaimed expiry (`ta.expiresAt`) is
     enforced authoritatively against `AppDO.getTemporaryAccount(id)` on every refresh. That way,
     if a human claims a workspace at minute 59 (choosing to keep CLI access) and the idle CLI
     refreshes at minute 75, `UserDO.getRefreshToken` still finds the row and `AppDO` confirms it
     was claimed and finalized — whereas an unclaimed expired token is immediately refused and its
     family revoked.

### Response from `POST /oauth/temporary`

```json
{
  "access_token": "bat_...",
  "token_type": "Bearer",
  "expires_in": 3600,
  "scope": "openid offline_access",
  "id_token": "<ML-DSA-65 JWT, when mode==='org' and openid in scope>",
  "refresh_token": "brt_...",
  "temporary": true,
  "temporary_expires_at": 1796668200,
  "claim_url": "https://bouncer.semistrict.com/claim?token=<43-char base64url>",
  "org_id": "org_..."
}
```

- `org_id` is included iff `ta.mode === "org"`.
- `refresh_token` is included iff `scope` contains `offline_access`.
- **Credential formats & zero-offline-survivor invariant for `mode === "personal"`:**
  - **`mode === "org"`**: `tempSub` and the claiming human's `sub` are **permanently disjoint**
    (they share `org_id`, never `sub`). Issues `id_token` (when `openid` in scope, with `exp =
    min(iat + ID_TOKEN_TTL_SEC, expiresAtSec)`) and `access_token` per
    `accessTokenFormatFor(policy, resource)` (`exp = min(iat + 3600, expiresAtSec)` for opaque or
    non-refresh grants; `exp = min(iat + 600, expiresAtSec)` for `at+jwt` with `offline_access`).
  - **`mode === "personal"`**: because claiming transfers `tempSub` to the human, **no offline
    verifiable credentials (`id_token` or `at+jwt`) are ever issued while unclaimed**:
    `access_token` is ALWAYS opaque `bat_...` (`exp = min(iat + 3600, expiresAtSec)`) and
    `id_token` is omitted. Every unclaimed personal-mode credential is therefore live-checked
    against Bouncer (`/oauth/introspect`, `/oauth/userinfo`, `/oauth/token`) and stops working
    **instantaneously** the moment the claim commits — guaranteeing zero pre-claim credentials can
    survive subject transfer to act under the claimant's `sub`!
  - Note on offline JWT clock skew (`mode === "org"`): SDK `verifyIdToken` / `verifyAccessToken`
    apply their configured `clockSkewSec` (default 60 s) to `exp` (and also verify
    `temporary_expires_at` when `temporary === true`). Apps requiring immediate zero-skew cutoff
    use Bouncer's default opaque `bat_...` tokens with introspection.

## Token Claims, Introspection & Refresh Lifecycle

### Claims while unclaimed

| Claim | `mode === "org"` | `mode === "personal"` |
|---|---|---|
| `sub` | Pairwise `usr_...` of `tempUserId` | Pairwise `usr_...` of `tempUserId` |
| `actor_type` | `"user"` | `"user"` |
| `app_role` | `"member"` (always) | `"member"` (always) |
| `org_id`, `org_name` | Live temporary org's ID & name | omitted |
| `role` / `roles` | Live org membership role(s) (initially `"admin"`) | `"member"` / `["member"]` |
| `permissions` | Resolved from live org membership role(s) | `resolvePermissionsForRoles(["member"], policy.roles)` |
| `client_auth` | `"none"` | `"none"` |
| `temporary` | `true` | `true` |
| `temporary_expires_at` | Unix timestamp (seconds) | Unix timestamp (seconds) |

No `name`, `given_name`, `family_name`, `preferred_username`, `age_verified`, `device_id`, or `act`
claims are ever included on temporary grants.

### Live checks on introspection (`/oauth/introspect`) and UserInfo (`/oauth/userinfo`)

Whenever a token's `binding.temporaryAccountId` (or `row.temporaryAccountId`) is set, Bouncer loads
the live record from `AppDO.getTemporaryAccount(id)` and branches on `ta.mode` (never mutable
`policy.orgs`):

- **Unclaimed & unexpired** (and `policy.temporaryAccounts === true` and `policy.nativeClients === true`):
  - For `ta.mode === "org"`: **always** resolves live org & membership via
    `resolveOrgClaimsForToken(app, policy, ta.tempEmail, ta.orgId)` — if the app deleted the org or
    removed/deactivated `ta.tempEmail`, immediately returns `{ active: false }` / `401`; if the
    app downgraded `ta.tempEmail`'s org role or renamed the org, returns the live role/permissions
    and `org_name`!
  - Response includes `temporary: true` and `temporary_expires_at: <unix_sec>`.
- **Unclaimed & expired** (or `state === "expired"`, or `policy.temporaryAccounts === false`, or
  `policy.nativeClients === false`):
  introspection returns `{ active: false }` and `/oauth/userinfo` returns `401 invalid_token`
  **immediately**, even before KV expires or the cleanup alarm runs.
- **Claimed & `agentTokensRevoked === true`** (always true for `mode === "personal"`, and true for
  `mode === "org"` when the human checked "Revoke CLI/agent access"):
  immediately returns `{ active: false }` / `401`, even before finalization completes.
- **Claimed & `agentTokensRevoked === false`** (only possible for `mode === "org"`):
  - Requires `policy.nativeClients === true`.
  - **Always** resolves live `resolveOrgClaimsForToken(app, policy, ta.tempEmail, ta.orgId)` first
    — whether `claimFinalizedAt` is set or still pending — so a deleted org or removed/downgraded
    member can never receive stale org-admin claims during a finalization outage. If the org was
    deleted or `ta.tempEmail` was removed/deactivated, returns `{ active: false }` / `401`.
  - If `ta.claimFinalizedAt === null`: attempts on-demand finalization; if still unfinalized, keeps
    `temporary: true` and `temporary_expires_at` alongside the live org claims (never lifts
    temporary restrictions before finalization succeeds).
  - Once `ta.claimFinalizedAt !== null`: returns `{ active: true, ... }` with **`temporary` and
    `temporary_expires_at` omitted** and the org's live `org_name`, `role`, `roles`, and
    `permissions`.

### Refresh (`POST /oauth/token`, `grant_type=refresh_token`)

When `record.temporaryAccountId` is set, the refresh runs through the **exact same**
`authenticateGrantClient`, `requireNativeClientsEnabled(record.clientId)` (for BOTH unclaimed and
claimed refreshes), and `resolveRequestedResource` (exact match when `record.resource` is set;
same-origin public app only when unset; never a URL resource for a private app) checks as normal
native grants:

- **Organization parameter check**:
  - For `ta.mode === "org"`: `organization_id` must be absent or equal to `ta.orgId`; any other org
    is refused with `400 invalid_request`.
  - For `ta.mode === "personal"`: any `organization_id` is refused with `400 invalid_request`.
- **Unclaimed & unexpired**: requires `policy.temporaryAccounts === true`.
  - For `ta.mode === "org"`: resolves live `resolveOrgClaimsForToken(app, policy, ta.tempEmail,
    ta.orgId)` — refuses with `403 access_denied` if the org was deleted or `ta.tempEmail` was
    removed/deactivated, and reflects any live role downgrade or org rename.
  - Rotates refresh token and mints fresh tokens with `temporary: true`, `temporary_expires_at`,
    `exp <= expiresAtSec` (opaque-only with no `id_token` for `mode === "personal"`).
- **Expired** or **`agentTokensRevoked === true`**: refuses with `400 invalid_grant` and revokes
  the refresh family.
- **Claimed & continuing (`ta.mode === "org"` and `agentTokensRevoked === false`)**:
  - If `ta.claimFinalizedAt === null`, finalizes on demand (failing without lifting temporary state
    if finalization does not complete).
  - Resolves live `resolveOrgClaimsForToken(app, policy, ta.tempEmail, ta.orgId)` — refuses if org
    was deleted or `ta.tempEmail` was removed/deactivated.
  - Mints permanent tokens (**`temporary` and `temporary_expires_at` omitted**), `app_role: "member"`,
    live org name/roles/permissions, and a rotated 30-day refresh token (still carrying
    `temporaryAccountId: ta.id` so it remains pinned to `ta.orgId` and `app_role: "member"`).

## Claiming Semantics: `mode === "org"` vs `mode === "personal"`

### When `mode === "org"` (app had `orgs: true` at creation — Flamingo's mode)

Works identically for **both brand-new Bouncer users AND existing Bouncer users** (even users who
already have multiple orgs on the app):

1. Human signs in to Bouncer (new signup or existing account — full Turnstile, email verification,
   and multi-account switching).
2. Bouncer binds the claim POST to the exact account ID shown on the form (`requireAppAccount`).
3. Bouncer verifies `OrgDO(ta.orgId).getConfig()` still exists (if the app deleted the temporary
   org beforehand, marks the account expired and refuses the claim cleanly without claiming a
   nonexistent org).
4. Bouncer enforces `policy.minAge` (collecting DOB if missing) and `policy.waitlist` (requiring
   `access.allowed === true`; waitlisted or denied users cannot claim, and the claim token is not
   consumed).
5. Inside a single synchronous SQLite transaction in `AppDO`, Bouncer commits:
   - `state = "claimed"`, `claimed_at = now`, `claimed_by_user_id = user.id`,
     `claimed_by_email = user.email`, `claimed_workspace_name = chosenName`,
     `agent_tokens_revoked = revokeAgentTokens ? 1 : 0`.
   - Rejects concurrent or expired claims atomically.
6. **Idempotent, crash-safe finalization** (executed immediately, and retried by `AppDO.alarm()` if
   interrupted until `claim_finalized_at` is set):
   - Call `promo = await OrgDO(ta.orgId).promoteFromTemporary({ expectedTempAccountId: ta.id, name:
     chosenName, slug })`.
   - If `promo === "deleted"`: skip the membership grant (never create an orphan membership for a
     tombstoned org!), revoke `ta.familyId`, mark `state = "expired"`, `agent_tokens_revoked = 1`,
     `claim_finalized_at = now`, and report the workspace as deleted/unavailable!
   - Otherwise (`"promoted"` or `"already_promoted"`):
     - Call `grant = await OrgMembershipDO(app.id, ta.orgId, user.email).grantOnceOrgMembership({
       appId: app.id, orgId: ta.orgId, email: user.email, userId: user.id, status: "active",
       roles: ["admin"], once: "temp_claim:" + ta.id })`.
       - Inside one synchronous SQLite transaction in `MembershipDO`: if `membership_grants` does
         not yet contain `once`, inserts `once` AND upserts `status = "active"`, `roles = ["admin"]`
         (upgrading any pre-existing `member`/`inactive` row). If `once` is already recorded, leaves
         the row untouched (preserving any subsequent demotion or removal).
       - Then, if a membership row currently survives (both initial call and retries!), reconciles
         its `OrgDO.registerMemberRef(...)` and `UserDO.registerOrgRef(...)` pointers.
         `OrgDO.registerMemberRef` returns `false` if the org was tombstoned meanwhile; if so,
         `grantOnceOrgMembership` deletes the local membership row & UserDO pointer and returns
         `"org_deleted"`.
     - If `grant === "org_deleted"`: treat identically to `promo === "deleted"` (revoke
       `ta.familyId`, mark deleted/expired, never report success for a deleted workspace).
     - If `agent_tokens_revoked === 1`: remove `ta.tempEmail` from `ta.orgId` and revoke
       `ta.familyId` in `UserDO(ta.tempUserId)`.
     - Set `claim_finalized_at = now` on `AppDO.temporary_accounts`.
7. Because `org_id` does not change, Flamingo needs **zero data migration**. The temporary
   principal stays in its own `UserDO(tempUserId)` with its own `sub` — strictly scoped to
   `ta.orgId`, never able to touch the human's other orgs, personal workspace, `app_role: "admin"`,
   or management API (`Bouncer-Act-Sub`).

### When `mode === "personal"` (app had `orgs: false` at creation)

1. **New Bouncer user OR existing Bouncer user who has never used this app**:
   - Before checking eligibility, if the app has never completed its legacy `subjectBackfill`,
     complete it so pre-index members are recorded in `subjects` and `user_subjects`.
   - Check prior identity exclusively via durable subject reservation (`user_subjects` / `subjects`,
     NOT `member_refs`), so a waitlisted user or retried claim is never blocked by its own
     `evaluateAccess` membership row.
   - Enforce `policy.minAge` and `policy.waitlist` (`access.allowed === true`).
   - Inside `AppDO`'s single atomic claim transaction:
     - Verify `state === "unclaimed" && expiresAt > now` AND no `user_subjects` or `subjects` row
       for `user.id` (serializing against any concurrent first browser login!).
     - Commit `state = "claimed"`, `claimed_at = now`, `claimed_by_user_id = user.id`,
       `claimed_by_email = user.email`, `agent_tokens_revoked = 1` (**always revoked on
       personal-mode transfer**).
     - Insert `user_subjects(user_id = user.id, seed_user_id = ta.tempUserId)` and upsert
       `subjects(sub = tempSub, user_id = user.id, signed_in_at = now)`.
   - Finalization revokes `ta.familyId` in `UserDO(ta.tempUserId)` and sets `claim_finalized_at`
     (retried by `AppDO.alarm()` if interrupted). Because no offline JWTs were ever issued while
     unclaimed in personal mode AND `agent_tokens_revoked = 1` is committed synchronously, every
     pre-claim credential stops working instantaneously.
   - From that point on, whenever the human signs in to this app, `ensureAppPairwiseSub` produces
     the **exact same pairwise `sub`** the temporary account used — zero data migration in the app,
     while the human's pairwise `sub` on every other Bouncer app is completely unaffected.
2. **Existing Bouncer user who already has an account on this app (`mode === "personal"`)**:
   - Bouncer detects the existing app identity and refuses the claim cleanly (without burning the
     claim link), explaining on `/claim` that this app does not use organizations and offering the
     user to switch to or sign in with another email address.

## Claim Ceremony UI (`/claim`)

Route: `GET /claim?token=<rawClaimToken>`.
- Added to `SENSITIVE_AUTH_PATH_PREFIXES` in `lib/security-headers.ts` (`Cache-Control: no-store`,
  `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`).
- Page load is strictly read-only (`getTemporaryClaimContextFn`).
- Before and after sign-in, displays:
  - App name, verified origin (or **Unverified app** notice for private apps), and `PrivacyPolicyLink`
  - Workspace name (`mode === "org"`), creating CLI/agent label (`agent_name` if supplied), remaining
    expiry countdown
  - Clear security disclosure explaining what access the CLI/agent holds
- Auth: reuses `MagicLoginCard` (`returnTo=/claim?token=...`) and `AccountChooser` so existing
  Bouncer users with multiple accounts can pick or add an account inline.
- Confirmation form:
  - Carries the displayed `account` ID in the POST payload and resolves it with `requireAppAccount`
    (preventing cross-tab account switch races for both claiming and DOB submission).
  - For `mode === "org"`: editable organization name input (prefilled with `workspace_name`) and
    checkbox (default unchecked): **"Revoke the CLI/agent's access after claiming"**.
  - For `mode === "personal"`: informs the user that claiming transfers ownership to their account
    and signs out the temporary CLI session.
  - If `policy.minAge` and user has no DOB saved: date-of-birth input (same as `/device`).
  - Primary button: **"Claim workspace as `<email>`"**.
- Completion state:
  - Shows success card with workspace name and account email.
  - Remembers the claiming account as the browser's chosen account for `app.clientId`.
  - Safe return link (user-clicked `<a>`, never an automatic redirect, `rel="noreferrer"`):
    - If `return_uri` was passed (validated against `policy.device_return_uris`), links to
      `return_uri` with the URI displayed below the button (same as `/device`).
    - Otherwise links to `app.origin` ("Open `<appName>`", same as `/invite`).
- Error states: invalid link, expired/deleted workspace, already claimed, waitlisted, denied,
  age-restricted, and existing-account conflict (for `mode === "personal"`).

## Security Boundaries & Audit

| Boundary | Enforcement |
|---|---|
| Never `app_role: "admin"` | Hardcoded `"member"` in temporary token minting, refresh, introspection, userinfo, and SDK `claimsToUser` (`!temporary`). Synthetic `.invalid` email can never match `policy.admins` or `SUPERADMIN_EMAIL`. |
| Never impersonate / be impersonated | Temp users have no browser sessions; `impersonation.ts` explicitly rejects `isTemporaryUserId(actor.id)` and `isTemporaryUserId(subject.id)`; `AppDO.recordSubjects()` centrally ignores temporary user IDs. |
| Never receive device certificates | Device flow requires a Bouncer browser session; temporary provisioning never accepts `device_keys`. |
| Never use Management API (`Bouncer-Act-Sub`) | `authenticateApiRequest` explicitly rejects `isTemporaryUserId(user.id)` with `403 forbidden`; personal-mode accounts never mint offline JWTs while unclaimed and always revoke agent tokens on claim. |
| Never bypass `waitlist` / `min_age` on claim | Claim handler evaluates fresh policy, checks `minAge` and `evaluateAccess`, and requires `access.allowed === true` (even under `waitlist_mode: "app"`). |
| Never cross-app tokens | `resource` must be on `app.origin` (public) or absent (private). |
| Audit logging (`AuditLogDO`, category `"oauth"`) | Records `temporary_account.created`, `temporary_account.claimed`, and idempotent `temporary_account.expired` (`aud_ta_exp_<id>`). Visible in both global and per-app audit logs. |

## Expiry & Garbage Collection

`AppDO.alarm()` is generalized from backfill-only to schedule the earliest due timestamp across:
1. `org_backfills.run_after`
2. Unclaimed `temporary_accounts.expires_at`
3. Uncleaned expired `temporary_accounts` (`state = 'expired' AND cleaned_at IS NULL`)
4. Unfinalized claimed `temporary_accounts` (`state = 'claimed' AND claim_finalized_at IS NULL`)
5. Expired retention pruning (`state = 'expired' AND cleaned_at IS NOT NULL`, due at
   `cleaned_at + 24h`)
6. Claimed lookup-index pruning (`state = 'claimed' AND claimed_at IS NOT NULL AND
   claim_index_pruned_at IS NULL`, due at `claimed_at + 24h` — independent of `claim_finalized_at`)

When an unclaimed temporary account passes `expires_at`:
1. Tokens already fail immediately on introspection, refresh, and userinfo.
2. `AppDO.alarm()` atomically transitions `state: "unclaimed" -> "expired"` (guarded by
   `state = 'unclaimed' AND expires_at <= now` so a racing claim always wins cleanly).
3. Cleans up directly from the write-ahead record identifiers:
   - If `orgId`: directly removes `MembershipDO(appId, orgId, tempEmail).removeOrgMembership()`
     (preventing stranded memberships after partial provisioning) AND calls `OrgDO(orgId).destroy()`.
   - Wipes `UserDO(tempUserId)` via `destroyTemporaryUser()`.
   - Records idempotent `temporary_account.expired` in `AuditLogDO`, and sets `cleaned_at = now`.
4. At `cleaned_at + 24h`, `AppDO.alarm()` deletes the `RegistryDO.temporary_claims` lookup row and
   deletes the expired `AppDO.temporary_accounts` row so no idle app retains expired records
   indefinitely.
5. For claimed accounts, at `claimed_at + 24h`, `AppDO.alarm()` deletes the
   `RegistryDO.temporary_claims` lookup row and sets `claim_index_pruned_at = now` (retaining the
   `AppDO.temporary_accounts` row needed by continuing `mode === "org"` grants).
6. `AppDO.destroy()` also cleans up all temporary accounts (removing their temporary memberships,
   destroying their temporary `UserDO`s, `OrgDO`s, and `RegistryDO.temporary_claims` rows) and
   clears `user_subjects`.

## `@bouncer/client` SDK Additions

- Policy config: `temporaryAccounts?: boolean`, `temporaryAccountTtlSec?: number` on
  `BouncerClientConfig`; `temporary_accounts`, `temporary_account_ttl_seconds` on `BouncerPolicy`.
- Token & user types (backwards-compatible):
  - `BouncerIdTokenClaims`, `BouncerAccessTokenClaims`, `UserInfoResponse`: `temporary?: boolean`,
    `temporary_expires_at?: number`.
  - `BouncerUser`: optional `temporary?: boolean` (always populated by `claimsToUser`, normalized
    on legacy session cookie reads without breaking existing TypeScript object literals),
    `temporaryExpiresAt?: number`.
  - `BouncerOrganization`: `temporary?: boolean`, `temporary_expires_at?: number`.
- Client helpers (exported from `@bouncer/client` and `@bouncer/client/device`, plus methods on
  `BouncerClient` and `BouncerDeviceClient`):
  - `solvePowChallenge(salt, difficulty, signal?)`: zero-dependency chunked SHA-256 PoW solver.
  - `createTemporaryAccount(options)`: discovers challenge & redemption endpoints from
    `/.well-known/openid-configuration`, solves the PoW challenge, redeems it, cryptographically
    verifies `id_token` when present (handles `mode === "personal"` and scopes without `openid`
    cleanly with `idToken`, `user`, `claims` undefined), and returns `{ accessToken, refreshToken,
    idToken, user, claims, expiresIn, scope, temporary: true, temporaryExpiresAt, claimUrl, orgId }`.
  - `refreshAccessToken(params)` on `BouncerClient` and `BouncerDeviceClient`: refreshes a token
    grant (including resource-only scopes and `mode === "personal"` grants that return no
    `id_token`) without throwing after rotation, returning `{ accessToken, refreshToken?,
    expiresIn, scope, idToken?, user?, claims?, deviceCert?, device? }`.
  - `RefreshTokenParams` also gains optional `resource?: string` so `BouncerClient.refresh` and
    `BouncerDeviceClient.refresh` can refresh resource-bound grants cleanly (when `openid` is in
    scope).
