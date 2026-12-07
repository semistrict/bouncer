# Admin impersonation (design)

Status: implemented; design reviews #813 and #816, implementation reviews #820 and #824. Requested by Flamingo (for Ramon). Flamingo hand-rolls this today with a
local `impersonation.ts` cookie; under bouncer-apps-never-handroll, Bouncer and `@bouncer/client` own
it. The normative spec will be docs/app-protocol.md; this note keeps the reasoning.

An **impersonation** lets an admin of an app use that app as one of its users, in one of that user's
organizations or in their personal workspace, to see what they see. A second, smaller form lets an
admin **enter an organization** of the app as themselves without being a member. Both are called an
*impersonation* below: they share one mechanism, one marker on tokens (`act`), one lifetime and one
audit trail.

## Today

- `isAppAdmin(policy, email)` (lib/apps.ts) is the superadmin or one of the policy's `admins`. It is
  the only source of `app_role: "admin"` on user grants. Org roles never make anyone an app admin.
- The management API runs as the app, or for a user named by `Bouncer-Act-Sub: <pairwise sub>`. An
  app token alone therefore already has full control of the app's tenant: it can read and change
  every org and membership and act as any user there. It cannot mint ID or access tokens for a user.
  **Impersonation must keep it that way**: no app credential, alone, may ever produce a token for a
  user.
- User tokens come from `mintTokens` (lib/oidc.ts) on three grants: `authorization_code`,
  `refresh_token` (families with a 30 s rotation overlap, reuse revokes the family) and
  `device_code`. ID tokens are always `JWT`. Access tokens are opaque `bat_` unless the grant has an
  RFC 8707 resource on a `jwt` app. Introspection serves claims fixed at mint, from a KV edge cache,
  and re-checks the app binding.
- The SDK's web layer seals sessions into one `HttpOnly` cookie (`__Host-bouncer_session`, ≤ 4096
  bytes). It refreshes every `refreshAfterSec` (300 s) through the refresh token, so Bouncer
  re-decides the claims at most 5 minutes apart.
- Bouncer's own sign-in session (`bouncer_session` cookie, UserDO `sessions`) records `createdAt`.
  `/authorize` treats `createdAt` as `auth_time` and forces sign-in again on `prompt=login` or
  `max_age`. Sessions come from an email proof (magic link or code) or from scan-to-sign-in (a phone
  that is already signed in approves a new browser).

## Policy

```json
{ "v": 1, "impersonation_supported": true }
```

| Field | Meaning |
|---|---|
| `impersonation_supported` | The app's admins (and Bouncer's superadmin) may impersonate its users and enter its organizations. Off when absent. |

- SDK: `impersonationSupported: true` (default false).
- **Off means impossible by every path.** Bouncer's start page refuses, and code exchange, refresh,
  userinfo and introspection all refuse grants and tokens of an impersonation. So turning it off ends
  live impersonations at the SDK's next refresh, and their access tokens stop introspecting at once.
- Bouncer's own console app and the placeholder app of unbound dynamic clients have built-in policies
  without it, so they can never be impersonated into.

## Who may impersonate

**Actor:** the user signed in to Bouncer who confirms on Bouncer's page. Allowed when
`impersonation_supported`, and `isAppAdmin(policy, actor.email)` holds:

- the superadmin, in any app that opted in;
- an email in the app's own policy `admins`, in that app only.

Org admins, org members, agents, static clients and the app itself (any app credential) never can.
Flamingo publishes `admins: []`, so only the superadmin can impersonate there.

**Target of a user impersonation:** a user who has **signed in to this app themselves**: Bouncer
minted them a user grant of their own (code, device or refresh) for this app, not an impersonated
one. Being in the app's subject index is not enough: the management API records org members there
(`serializeOrgMembers`) before they ever sign in, and acting for them with `Bouncer-Act-Sub` can
even create their app membership. So the AppDO's `subjects` row gains `signed_in_at`, set by
`mintTokens` on every non-impersonated user grant and never by the management API, and only rows
with it are targets: in the picker, and for a `target_sub`. Users active before this ships are
marked at their next refresh (SDK sessions refresh every 5 minutes). In addition:

- not the actor themselves (use *enter an organization* instead);
- **not an admin of the app**: never anyone `isAppAdmin` holds for, so never the superadmin and never
  another policy admin. Their tokens would carry `app_role: "member"` anyway (below), so nothing
  escalates. But an admin's account is where app-wide trust lives, and admins spying on each other is
  lateral movement nobody asked for. This is the simplest rule that also protects the superadmin.
- the target's access to the app is allowed: approved, not waitlisted or denied, meets `min_age`.

The actor must also meet the app's `min_age`: they are the person using the app.

**Org:** for a user impersonation, only what the target could select themselves:
- one of the target's **active** org memberships;
- or none (their personal workspace, `org_id` absent), but only while the target could sign in
  without one: the app has no `orgs`, or a sign-in now would land them in no org. That is the same
  read-only preview `/authorize` makes (`previewUserOrgs`), so orgs they would join or create
  (auto-join, auto domain orgs) count. Support never sees an org-less context the user cannot reach. This is checked live: the target joining an org ends a
  personal-workspace impersonation.

For *enter an organization*, any org of the app.

The checks live in one pure function (`lib/impersonation-core.ts`, unit-tested as a matrix) and run
at start, at code exchange, at every refresh, at userinfo and at introspection: everywhere Bouncer
answers for an impersonated grant or token (below).

**Encrypted origins only**: an impersonation needs an `https` app origin, or loopback `http` (local
development). A private app on plain `http` off loopback (`http://10.0.0.5:8080`) cannot opt in
usefully: the start page refuses it, because both session cookies would cross the network
unencrypted.

**Who appoints the admins.** The policy, sealed by whoever holds the app's key, lists the admins and
turns the feature on, exactly as it already decides `app_role: "admin"` today. So the key holder can
make themselves an admin and, after a fresh email proof of that address, impersonate the app's
users. That gives them nothing beyond what the key already controls: impersonated tokens are only
for this app (aud = its `client_id`), whose backend the key holder runs. Unlike that backend acting
silently, every impersonation is recorded and shown to the user. The guarantee is therefore "no
app credential *alone* mints a user token, and every impersonation is attributable and visible",
not "a compromised app key cannot appoint an admin".

## Proof of the actor

An impersonation **starts only at Bouncer**, from the actor's own browser:

1. The app sends the browser to `GET <issuer>/impersonate` with an authorization request:
   `client_id`, `redirect_uri`, `response_type=code`, `scope=openid offline_access`, `state`,
   `nonce`, PKCE `code_challenge` (S256), and optionally `target_sub` and `organization_id`.
2. Bouncer requires a **fresh, direct email proof**: the actor's Bouncer session must have been
   created **in this browser by presenting an email secret** (opening the magic link, or entering
   the emailed code) **within the last 10 minutes**. Otherwise the page asks them to sign in again
   (email only).
   - These don't count:
     - the polling handoff (`pollMagicChallengeStatus`), which gives a *second* browser a session
       from someone else's click;
     - scan-to-sign-in, where a phone that is already signed in approves, so a stolen long-lived
       phone session would be enough.
   - New column `sessions.auth_method`: `"email_link" | "email_code" | "email_poll" | "transfer"`.
     It is null on older sessions, which never count.
   - The check runs on the confirming POST itself, not only when the page renders.
3. Bouncer shows who and where (below) and an explicit **Impersonate** button. Nothing happens
   without that click, a same-origin server function on Bouncer.
4. Only then does Bouncer write the impersonation (AppDO, below), record the start in the audit log
   (and refuse if that write fails), issue an **authorization code** to the target, and redirect to
   `redirect_uri` with `code` and `state`.
   - The policy is read **fresh** at this step (`loadAppManifestFresh`): from the source (the
     origin, or the private app's AppDO), never from a cache or a load already in flight, so an
     opt-out or admin removal published before the click always wins.
   - The confirmation page is sent with `Content-Security-Policy: frame-ancestors 'none'` and
     `X-Frame-Options: DENY`, also after re-authentication, so a same-site page cannot frame it and
     trick a click.
5. The app redeems the code at `/oauth/token` with its **client assertion and the PKCE verifier**.

So an attacker needs the actor's email inbox *and* the app's key. A compromised app backend alone
gets nothing: an app token cannot start one, and neither can `Bouncer-Act-Sub`, a refresh token, a
device code or a native client.

Constraints on the request:

- `client_id` is **the app itself** (its origin, or a private app's URN): never a CIMD, dynamic or
  static client.
- `redirect_uri` must be on the app's own origin, never a loopback native redirect, and the exchange
  must carry a client assertion (no public client).
- No `resource`, at the start, at the code exchange (refused before the code is used up) and at
  refresh. Impersonated tokens' only audience is the app's `client_id`, so they are always opaque.
  An app's own bearer endpoint that accepts `aud = client_id` (a private app's default) does accept
  them, by design: they are the target's tokens for this app. `verifyBearerRequest` and
  `verifyAccessToken` surface `act` (`user.act`), as `getSession` does.
- No device flow, so impersonated grants never certify device keys (`device_cert`). The exchange
  refuses any device binding.

### Picking the target without the app knowing emails

Apps only see pairwise subs, never emails. Both ways work:

- **By sub**: the app already knows its users' subs (from its own data, or the management API's
  `user_sub`). It passes `target_sub` (and optionally `organization_id`).
- **Bouncer-side**: without `target_sub`, Bouncer's page shows a picker. It searches the app's
  members by email, the same list the console already shows its admins. Then it offers the chosen
  user's active orgs plus "personal workspace (no organization)". With `organization_id` and no
  `target_sub`, the page offers that org's members, or **Enter <org> as yourself**.

The page always shows the target's email and the org name to the actor (admins already see members'
emails in the console). The app learns only the outcome: the target's `sub` in the tokens.

## Tokens

An impersonated grant mints the target's claims plus `act`, with these differences:

| Claim | User impersonation | Enter an organization |
|---|---|---|
| `sub` | target's pairwise sub | actor's pairwise sub |
| `act` | `{ "sub": <actor's pairwise sub>, "app_role": "admin" }` | same |
| `app_role` | `"member"`, always | `"member"`, always |
| `org_id`, `org_name`, `role`, `roles`, `permissions` | the target's, exactly, in that org; or their personal ones | the org; `role: "admin"`, `roles: ["admin"]`, permissions of the `admin` role there |
| `name`, `given_name`, `family_name` | the target's, only with the target's own consent (below) | the actor's, likewise |
| `preferred_username` | the target's username in the app, if any | the actor's, if any |
| `auth_time` | the actor's fresh email sign-in | same |
| `exp` | `min(iat + 600, impersonation end)` | same |

- **`act`** is RFC 8693's actor claim. Its `sub` is the actor's pairwise sub *for this app*, so the
  app can attribute audit entries to its own record of the admin. `app_role: "admin"` says why they
  may do it. There is no nested `act`, because chaining is impossible (below).
- **Data-plane rights are the subject's, admin rights belong only to `act`.** Every impersonated
  token has `app_role: "member"`, so `isAdmin` is false for it everywhere. An app enforces
  permissions as `sub` and shows a banner whenever `act` is present. Admin functions stay
  unreachable while impersonating: the admin stops first.
- *Enter an organization* reuses `act` with `act.sub === sub`. A single rule, "`act` present means an
  admin is acting through Bouncer", drives the banner, and apps that care tell the two forms apart by
  `act.sub === sub`.
- **Names, with the subject's own consent only.** Impersonation has no consent screen for the
  subject.
  - The `subjects` row also records the subject's **latest approval** of this app, at the approval
    itself (`/authorize`, `/device`): whether they shared a name, and **the names as approved**
    (`shared_given_name`, `shared_family_name`). It is never their current profile, which another
    app's consent may have changed since, and never what a grant exchanged later reads.
  - A refresh never changes it: an older family refreshing with its original consent must not
    restore a superseded decision. Users who signed in before this ships therefore have no recorded
    consent until they next sign in, and their names are omitted until then.
  - An impersonated token carries the names only when the policy still requests them and that
    consent is recorded. A name the subject gave another app, or a grant from before `request_name`,
    never leaks.
  - Without consent or names it omits them rather than failing. `preferred_username` (the subject's
    username in this app, which they chose here) is included if set, never required.
- Access tokens carry the same claims (opaque `bat_`, aud = `client_id`). Userinfo builds them the
  same way, with `act`, from one shared claims builder (below).

### Lifetime

- An impersonation lasts **at most 60 minutes** from the start (`expires_at`, fixed), and never
  extends.
- ID and access tokens live 10 minutes, capped at `expires_at`.
- Its refresh family (`offline_access`) is **bounded by `expires_at`**: every refresh token of it
  expires then, so it can never outlive the impersonation. It rotates like any family (30 s overlap,
  reuse revokes it).
- A refresh of an impersonated family can only mint impersonated tokens for the same impersonation.
  It **refuses `organization_id`** (`invalid_request`: an impersonation stays in its org; stop and
  start another), and it refuses `resource`. There is no path from an impersonated grant to a
  normal one.

### No chaining

- The start page authenticates the actor by their **Bouncer session cookie** only, and Bouncer's own
  session is never impersonated (impersonation produces app tokens, not Bouncer sessions). So an
  impersonated identity can never start another impersonation, at Bouncer or anywhere.
- The SDK replaces, never stacks. A new impersonation replaces the live one only when its callback
  succeeds (the old family is then revoked), and it is again checked against the admin's real
  session (below).

## Live state and revocation

**AppDO `impersonations`** (the live state, not the log):
`id ("imp_…"), kind ("user" | "org"), actor_user_id, actor_session_id, subject_user_id, org_id,
started_at, expires_at, ended_at, end_reason, family_id`. `family_id` is set once, by the code
exchange that starts the refresh family.

**One live impersonation per actor and app.** A code exchange that starts one ends every other
live impersonation of the same actor in the same app (`end_reason: "replaced"`). Two racing
callbacks, or a callback that fails after its exchange, therefore leave at most one live family,
whichever cookie the browser keeps. A family whose cookie the SDK cannot set (binding mismatch,
cookie too large) is revoked by the SDK at once.

**Is it live?** One check (`requireLiveImpersonation`), run wherever Bouncer answers for an
impersonated grant or token: code exchange, refresh, userinfo and introspection.

1. The row exists and has not ended, and `now < expires_at`.
2. Its refresh family is still live in the subject's UserDO (once it has one). Any revocation of the
   family therefore ends the impersonation, whatever path revoked it: `/oauth/revoke`, sign-out,
   reuse detection inside `consumeRefreshToken`, or a removal.
3. The app still has `impersonation_supported`.
4. The actor is still `isAppAdmin`, and meets `min_age`.
5. The actor's **Bouncer session that started it** is still live, so signing out of Bouncer (or
   revoking that session) ends it.
6. For a user impersonation: the target is still a non-admin, still signed in to the app (above),
   still allowed in it, still meets `min_age`. With an org, they are still an active member of it.
   Without one, the personal workspace is still theirs to select (above).
7. For *enter an organization*: the org still exists in the app.

Any failure **ends** the impersonation:
- it sets `ended_at` and `end_reason`. This is idempotent: the first end wins, and it also marks
  the end event **pending** (`end_audited_at` null);
- it revokes the refresh family in the subject's UserDO;
- it records `impersonation.ended` (actor `system`);
- and it refuses: `invalid_grant` at the token endpoint, `401 invalid_token` at userinfo,
  `{ "active": false }` at introspection.

Paths that revoke a family also end the row eagerly:
- `revokeToken` gets the family's `impersonation_id` back from UserDO, even when the family was
  already revoked, so a retry closes it;
- `consumeRefreshToken` returns it with a reuse verdict.

Check 2 makes the eager end an optimisation, not a correctness requirement.

**The end event is recoverable.** The row's transition and the audit write live in different
objects. So an ended row whose event is still pending is retried on every later touch of it:
- any check of its grants or tokens;
- the console's list of the app's impersonations;
- the actor's next start in the app.

Each retry records the event under a deterministic audit id (`aud_imp_end_<id>`), inserted
idempotently by the audit log, then sets `end_audited_at`. A retry after a lost acknowledgement
therefore never writes a second event.

**Bounds, stated honestly.**
- At Bouncer every check above runs on every use, so a change Bouncer can see takes effect at the
  next exchange, refresh, userinfo call or introspection. Introspection is no longer served from
  the KV entry alone for these tokens.
- The policy comes from the app's manifest cache. An opt-out or admin removal therefore reaches
  refresh and introspection within the manifest's cache lifetime:
  - for a public app, its `Cache-Control` (60–3600 s);
  - for a private app, up to 60 s in isolates other than the one that took the re-registration.
  - The start re-reads the manifest fresh (above).
  - For an immediate stop, the console's **End** and **End all** buttons act on Bouncer's own
    state.
- An app that only holds an access token and never asks Bouncer again keeps it until its `exp`:
  at most 10 minutes.
- The SDK asks Bouncer at least every 60 s while a request comes in. `getSession({ refresh: false })`
  and an idle browser ask nothing; their tokens still die within 10 minutes.

**Explicit ends:**

- **Stop** (the SDK): revokes the impersonation's refresh token at `/oauth/revoke`, which ends the
  impersonation (`end_reason: "stopped"`). There is no new endpoint, so stop works in any language.
- **SDK sign-out**: revokes both refresh tokens (`stopped`), and Bouncer's `/oauth/logout` ends the
  actor's Bouncer session (check 5 then ends any other live impersonation they started).
- **Console**: the superadmin, or an admin of the app, sees the app's live impersonations on
  `/apps/:appId` and can **End** one, or **End all** (`ended_by_admin`).

Refresh-token storage: the family lives in the **subject's** UserDO (target for a user
impersonation, actor for an org entry), like every family, so `mintTokens`' "subject is the DO
owner" invariant holds. The code row and every refresh token carry `impersonation_id`. So does the
access-token record (RegistryDO) and its KV binding, never its claims.

## Audit and transparency

- Every start and every end goes to **the audit log** of thread "Global and Per-App Audit Logs"
  (`recordAuditLog`, category `impersonation`). This change builds no log of its own.
  - `impersonation.started`: actor (user, email); target `{ type: "user", id, label: email }` or
    `{ type: "org", id, label: name }`; `orgId`; metadata `impersonation_id`, `kind`, `actor_role`
    (`superadmin` | `app_admin`), `expires_at`.
  - `impersonation.ended`: the same target, metadata `impersonation_id` and `reason` (`stopped`,
    `ended_by_admin`, `actor_not_admin`, `actor_signed_out`, `impersonation_disabled`,
    `target_ineligible`, `revoked`). The actor is whoever ended it, or `system`.
  - Natural expiry is not an event: `expires_at` on the start says it.
- **Fail closed**: `recordAuditLog` returns null on a failed write, and then the start is refused
  (the row is ended, no code is issued).
- The superadmin sees the global log, and app admins see their app's (the audit thread's views).
- **The impersonated user sees it.** Their Bouncer home page gets an **Admin access to your account**
  card. It reads the registry's audit log by target (`listAuditLogs({ category: "impersonation",
  targetType: "user", targetId })`, an index the audit change adds) and lists, per app, when each
  impersonation started and ended and who did it. Who is "an administrator of <app>" or "Bouncer's
  administrator" (`actor_role`): the server function projects out `actorEmail`/`actorId`/
  `actorLabel`, because policy `admins` are not public and the app's own audit log has them.
- **Disclosure at sign-in**: when the policy has `impersonation_supported`, `/authorize` and
  `/device` say so under the app's name: "This app's administrators can sign in as you to help you.
  Bouncer shows you every time on your Bouncer home page."

## Management API while impersonating

Nothing changes, and nothing escalates. The app token is the authority there: it already has full
control of the tenant, and `Bouncer-Act-Sub` names a user without any org or session context.

- An app enforcing permissions as the target calls with `Bouncer-Act-Sub: <user.sub>`. That acts as
  the target with all their rights, in every org they belong to, which the actor could equally reach
  by impersonating them there.
- For an org entry (`sub` = the admin), it acts as the admin, with the app-wide rights they hold
  anyway outside the impersonation.
- An app that forwards user actions to the management API must scope them to the session's
  `user.orgId` and role itself, as it must for any session. Docs say so.

## SDK (`@bouncer/client`)

### Claims and user

- `BouncerIdTokenClaims.act?: { sub: string; app_role: "admin" }` (and on access-token claims).
- `BouncerUser.act: { sub: string; appRole: "admin" } | null`. `isAdmin` is false for an
  impersonated user (`app_role: "member"`, and `claimsToUser` forces it whenever `act` is set).
- Sessions sealed by an older SDK carry no `act`: reading one normalizes it to `null`, so the type
  holds from the first request after the upgrade.

### Web layer: two cookies

The real session stays exactly as it is, in its own cookie. The impersonation gets a **second**
sealed cookie, `__Host-bouncer_impersonation` (`__Secure-…` with `cookieDomain`, `bouncer_…` on
loopback http), sealing purpose `"impersonation"`:

```ts
{ actorSessionId, actorSub, deadline, session: SessionPayload /* the impersonated one, own sessionId */ }
```

- Two cookies, because the 4096-byte limit would not hold two sessions with real permission lists.
- **Bound to the real session**: it is used only while the real session cookie opens with the same
  `sessionId` and its `user.sub === actorSub`. Otherwise it is cleared, and its refresh token
  revoked. Signing in as someone else, or the real session ending, can never surface a stale
  impersonation.
- `deadline` is `started + 3600`. The 60-minute cap is part of the protocol (docs/app-protocol.md),
  so the SDK need not learn it from a token: the ID token's `exp` only says 10 minutes. Bouncer
  stays authoritative and refuses the refresh at the deadline anyway.
- The cookie outlives `deadline` (`Max-Age` = deadline + 1 hour, sealed to that), so a request that
  arrives after it ended still says it came from an impersonated page (below).
- The impersonated session has **its own `sessionId`**, so `result.sessionId` changes when an
  impersonation starts or ends.
- **Writes bind to the context that rendered them.** Cookies are browser-wide: one tab stopping or
  replacing an impersonation changes what a stale form in another tab submits as. The SDK cannot
  see the form, so:
  - `getSession(request, { expectSessionId })` returns `user: null` (and
    `sessionMismatch: true`) unless the request's effective `sessionId` is the one given;
  - apps put `sessionId` in their forms (or CSRF token), pass it back, and authorize writes only
    on a match;
  - docs require this for apps with `impersonationSupported`.

`getSession(request)`:

1. Resolve the real session exactly as today (refresh when due). If it ended, clear both cookies and
   revoke the impersonation.
2. If an impersonation cookie is bound to it and live (before `deadline`), return the impersonated
   user. Refresh it at least every **60 s** (not `refreshAfterSec`).
3. **When the impersonation has ended** (deadline passed, a grant verdict on its refresh, or a
   refresh whose claims no longer fit a cookie, which is revoked): clear its cookie and set
   `impersonationEnded: true`. Past its deadline nothing is revoked: its family has expired too.
   - On a safe method (`GET`, `HEAD`, `OPTIONS`) the result carries the real session's user, so the
     page renders as the admin again.
   - On any other method it carries `user: null` (and `ended: true`), so a pending write rendered
     for the target never runs as the admin. The admin's next request sees their real session.
     This covers the request that notices the end; `expectSessionId` covers the rest.
   - Bouncer being unavailable keeps the impersonation until its ID token expires.
   - A cookie bound to another session (signed in as someone else) is revoked and cleared, and that
     request too gets the safe-method rule.
   - `refresh: false` never ends or revokes anything: a read it cannot verify (the admin's own or
     the impersonated claims expired) is signed out for that read only.
4. `BouncerSessionResult` gains `actor: BouncerUser | null`: the real (admin) user while
   impersonating, for the banner ("You are signed in as X. Stop").

Routes under `basePath`, cookie mode only:

| Route | |
|---|---|
| `GET /impersonate?sub=&organization_id=&return_to=` | Requires a real session. **No side effects** besides a per-flow sealed state cookie (`purpose: "impersonate"`, the real `sessionId`, PKCE verifier, `nonce`): a prefetch or cancelled picker changes nothing. Redirects to `<issuer>/impersonate`. A cross-site navigation is harmless (Bouncer's page and click are the consent), but is refused anyway (`Sec-Fetch-Site: cross-site`). |
| callback (the usual path) | Checks the purpose **in both directions**: an ordinary sign-in state refuses an ID token with `act`, an impersonation state requires one. For an impersonation it verifies `nonce`, `act.sub === ` the real session's `user.sub` and the real `sessionId` unchanged. On any mismatch it sets nothing and revokes the new family (`impersonation_actor_mismatch`). On success it revokes the previous impersonation's family, if any, sets the impersonation cookie and lands on `return_to`. |
| `POST /impersonate/stop` | CSRF as `switch-org` (`fromOwnPage`: `Origin` of the app or `cookieDomain`, else `Sec-Fetch-Site: same-origin`). Revokes the impersonation's refresh token, clears its cookie, then `303` to `return_to` or JSON `{ user }` (the real one). If Bouncer cannot revoke it, `503` and the cookie stays, so stop can be retried. |
| `POST /logout` | Also revokes the impersonation's refresh token and clears its cookie. |
| `GET /session` | `{ user, actor }`. |
| `POST /switch-org` | `409 impersonating` while impersonating. |

Methods: `bouncer.impersonationPath({ sub?, organizationId?, returnTo? })` builds the start link, and
`bouncer.stopImpersonation(request)` returns `{ user, setCookie }` for server-side stop buttons.
`switchOrganization` throws `impersonating` while impersonating.

**Token mode**: not supported. A token-mode client (SPA, extension) has no callback in the browser
to finish the flow, and its sealed bearer token would have to carry both sessions. Its sessions
never carry an impersonation. Apps that need it can use a cookie-mode admin page. Can be added later
by nesting.

## Non-goals

- Starting from the Bouncer console. Bouncer does not know the app's SDK routes, and the code must
  reach the app's backend. The console lists and ends live impersonations.
- Impersonating in Bouncer's own console, or for native/CLI or MCP clients.
- Write restrictions while impersonating ("read-only mode"): the app's call, from `act`.

## Tests

- **Unit**: the authorization matrix (policy on/off × superadmin / policy admin / org admin / member
  / agent × target admin / self / waitlisted / denied / underage / non-member org); claim shapes
  (`act`, `app_role: "member"`, exact target org claims, org-entry admin role); TTL caps (token
  `exp`, refresh `expiresAt` = impersonation end); refresh refuses `organization_id`/`resource`;
  revocation (each liveness check ends it and revokes the family; revoking the family ends the row);
  introspection inactive after end (row ended, family revoked by reuse); public-client and
  CIMD/static exchange refused; `resource` refused at exchange; fresh direct email proof required
  (poll handoff, transfer and stale sessions refused, on the confirm itself); targets who never signed
  in themselves refused; names only with recorded consent; plain-http origin refused; audit failure
  refuses the start; actor under `min_age` refused; personal workspace refused for a member of orgs
  in an `orgs` app; a second exchange ends the actor's first impersonation; a pending end event is
  retried and written once.
- **SDK**: two-cookie binding (mismatched `sessionId`/`sub` cleared), callback purpose both ways,
  nonce and actor check (new family revoked on mismatch), start route side-effect free, stop, logout
  revokes both, an ended impersonation falls back on GET and yields `user: null` on POST, deadline,
  switch-org refused, CSRF on stop.
- **e2e**: browser start from a test app (Bouncer page, re-auth, picker, confirm), banner data
  (`act`), stop restores the admin, logout clears both, the opt-out refusing the page, exchange and
  refresh, and the target's home page showing the notice without the admin's email.

## Migrations

- UserDO: `sessions.auth_method`; `auth_codes.impersonation_id`; `refresh_tokens.impersonation_id`.
- AppDO: table `impersonations` (with `end_audited_at`); `subjects.signed_in_at`,
  `subjects.name_consent`, `subjects.name_consent_at`.
- RegistryDO: `access_tokens.impersonation_id`.

Numbered at rebase, after the audit-log change lands (Bouncer Fixer's landing order).
