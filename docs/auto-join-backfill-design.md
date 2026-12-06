# Auto-join for members who signed in before (design)

Status: proposed. Requested by Flamingo (for Ramon): everyone at a work domain, including users who
signed in **before** their org existed or before it listed the domain, should be in that org,
without signing in again. This builds on [auto domain orgs](auto-domain-orgs-design.md) (`AppDO`
`domain_orgs` and `ensureDomainOrg`, `findAutoJoinOrgs`, `MembershipDO.ensureOrgMembership`,
`OrgDO.auto_domain`, apps never see the domain) and changes none of it.

## The gaps

1. **No backfill.** Auto-join (`provisionUserOrgs`) runs only when a user approves a sign-in. An org
   created (`POST /api/v1/orgs`) or updated (`PATCH /api/v1/orgs/:orgId`) with
   `auto_join_domains: true` and `domains`, or an auto domain org created by the domain's first
   sign-in, does not include the domain's existing app members until each signs in again.
2. **Refresh keeps `org_id: null`.** A browser session or CLI login made before its user had an org
   holds a 30-day refresh family with `orgId: null`. A refresh keeps the stored org, so the session
   stays org-less for up to 30 days even after the user is in exactly one org.

## 1. Backfill

### Who is backfilled

For an org `O` of app `A`, a **candidate** is an app member of `A` (an `AppDO.member_refs` row)
whose email domain `O` takes in automatically. The rule is the sign-in rule
(`joinsAutomatically`, unchanged): `O.autoJoinDomains`, and the domain is in `O.domains`, or it is
`O.autoDomain` while that is eligible (`orgs` and `auto_domain_orgs` on, not a consumer domain).

A candidate gets an **active** membership with `policy.defaultRole` through
`ensureOrgMembership` (created only when absent) when, read at that moment:

- their app membership (`MembershipDO` `${appId}:${email}`) is `approved` and linked to a user
  (`userId`): never `waitlisted` (invite-only apps, `waitlist_mode: "app"` passthroughs included),
  `denied`, or an invitee who never signed up;
- that user still exists and their verified email is still the ref's email;
- they meet `policy.minAge` (as `mintTokens` requires on every issuance);
- the org, read from `OrgDO` itself (not the app's index), still joins that domain automatically.

Nothing else changes: an existing membership (`inactive`, `pending`, or one an admin edited) stays
exactly as it is. A member an admin **removed** has no membership, so the backfill adds them back,
exactly as their next sign-in already does today; that is auto-join's existing semantics (to keep
someone out for good, mark them `inactive` instead of removing them).

The backfill never grants app access: it only reads the app membership status, so nothing it does
admits anyone past an invite-only app's waitlist (the same rule as #796 for invitations).

### What triggers it

A backfill is requested for an org, never for a user, and always covers the org's current
auto-join domains (the runner reads them from `OrgDO` when it runs). It is requested:

- **When the app's index learns that an org newly auto-joins a domain.** `AppDO.registerOrgRef` is
  the one place every org config change reaches the app (`OrgDO.init` and `updateConfig` both call it
  through `syncIndexes`). It compares the incoming ref with the stored one and requests a backfill
  when the org has auto-join on and either the ref is new, auto-join was off, or a domain was added.
  That covers `POST` (create with domains), `PATCH` (adding domains or turning auto-join on) and an
  auto domain org's first registration, with no route-level code to forget.
- **When an auto domain org's claim completes** (`AppDO.ensureDomainOrg`, in the same synchronous
  step that sets `completed_at`). Until then the backfill of an auto domain org does not run (below).
- **Once for every existing org, at deploy.** The `AppDO` migration that adds the job table inserts a
  job for every `org_refs` row with `auto_join_domains = 1`. This is the backfill for orgs that
  exist today (Flamingo's included). No operator action is needed.
- **By an operator**: an "Add matching members now" action per org on the app's console page (app
  admins and the superadmin, see Console below). Requests the same job; it is a repair tool, never
  required.

### Finding candidates without scanning users

`AppDO.member_refs` already lists every app member by email (every sign-in records one through
`MembershipDO.evaluateAccess`). A migration adds `email_domain` (the part after `@`; valid emails
have exactly one) and an index on `(email_domain, email)`, filling existing rows in SQL;
`registerMemberRef` sets it from `emailDomain(email)`. A page of candidates is then one indexed
query inside the AppDO:

```sql
SELECT email, user_id FROM member_refs
WHERE email_domain IN (…) AND email > :after ORDER BY email LIMIT 50
```

Cost is proportional to the members at the org's domains, not to the app's or Bouncer's users, and
no UserDO is scanned: each candidate costs three reads (app membership, user profile, org config)
and one `ensureOrgMembership`.

### Running it: an `AppDO` alarm, resumable and idempotent

Jobs live in `AppDO` (new table `org_backfills`: `org_id` primary key, `generation`, `after_email`
cursor, `run_after`, `failures`). Requesting a job upserts its row with `generation + 1`, cursor
`null` and `run_after = now`, and arms the alarm (`setAlarm(now)` unless one is due sooner). The
request returns at once: `POST`/`PATCH` responses do not wait for the backfill.

`AppDO.alarm()` takes the due job with the earliest `run_after` and runs **one page**:

1. It skips (deletes) a job whose org has an **incomplete** `domain_orgs` claim: the founder grant
   must come first, or the backfill could give the founder a `defaultRole` membership that the
   one-time founder grant then meets and keeps. Completion requests the job again.
2. It calls `runOrgBackfillPage` (new `lib/org-backfill.ts`, loaded with a dynamic `import()` so
   the DO module does not import the request layer at load time), which loads the app policy
   (`getAppPolicy`), reads the org config, derives its auto-join domains (none: the job is done),
   asks the AppDO for the next page of candidates, and grants each as above (in parallel within
   the page).
3. It stores the outcome **only if the job's generation is unchanged** (a request that arrived
   meanwhile restarted the job, and wins): the next cursor, or deletes the job after the last page.
   A failure (the policy could not be fetched, an RPC failed) increments `failures` and sets
   `run_after` with backoff (30 s doubling, at most 1 h); after 24 consecutive failures the job is
   dropped (a later request starts it again).
4. It re-arms the alarm for the next due job, if any.

Every step is idempotent (`ensureOrgMembership`), so a page interrupted half way (eviction, deploy,
a thrown RPC) is simply run again from the stored cursor. Cloudflare also retries a failed alarm;
the stored `run_after` is the source of truth either way, and the AppDO constructor re-arms the
alarm when jobs exist and none is set, so no job is stranded by a lost alarm.

### Races

- **Concurrent sign-in of the same user**: both go through `ensureOrgMembership`, atomic in the
  user's org `MembershipDO`: one membership, never overwritten. Same for two overlapping backfills.
- **Admin edits during the backfill**: deactivating or changing roles edits an existing row, which
  the backfill never overwrites. Turning auto-join off or removing the domain: each grant re-reads
  `OrgDO`'s own config first, as sign-in does; the window between that read and the write is the
  same one sign-in has.
- **Org deletion** (#791/#794): `OrgDO.destroy` drops the config first, so the next grant sees no
  config and the job ends; `AppDO.removeOrgRef` deletes the job. A membership written in the window
  is inert, and `registerMemberRef` on the tombstoned org is a no-op, exactly as for a racing
  sign-in. A claim on a deleted org whose cleanup stopped is never backfilled (no config).
- **Interrupted claim** (#791): the job does not run until `completed_at` is set (step 1), and the
  completion itself requests it.
- **App deletion**: `AppDO.destroy` deletes `org_backfills` with everything else and clears the
  alarm; an alarm firing afterwards finds no app and no jobs.
- **Policy changes**: the policy is loaded for every page, so turning `auto_domain_orgs` off stops
  an auto domain org's backfill at its next page.

### Auto domain orgs

Creating an auto domain org (or completing its claim) backfills the domain's earlier members with
`defaultRole`, like any auto-join org. Reason: they are exactly the users the org would take in at
their next sign-in, and the founder (who just made the org) should see their coworkers at once.
The founder stays the only admin. The app learns nothing it would not learn at those users' next
sign-in (that they share an org, never the domain). Nothing creates an auto domain org for a domain
nobody has signed in with since `auto_domain_orgs` was turned on: an org's first admin is always
someone who approved a sign-in.

## 2. Refresh promotes an org-less session

In `exchangeRefreshToken`, when `policy.orgs`, the stored token has `orgId === null`, and the
request names no org (no `organization_id`, no pinned registered client):

1. Evaluate access as `mintTokens` does (once: `mintTokens` takes the result instead of evaluating
   again). Only if the user is allowed (not waitlisted, passthrough or not, not denied) and meets
   `minAge`:
2. provision **join only**: `provisionUserOrgs(…, { createDomainOrg: false })`. It completes an
   existing incomplete claim (repairing a first sign-in that was approved but interrupted; the
   founder is whoever approved it) but never claims a domain: creating an org and making someone
   its admin still needs an approved sign-in. Auto-join orgs are joined with `defaultRole`, as at
   sign-in.
3. If the user now has **exactly one** active org in the app, mint with it, so the rotated refresh
   token stores it (`createRefreshToken` takes the minted `orgId`) and later refreshes keep it.
   Zero or several: stay org-less (several needs a choice the user has not made; apps switch with
   `organization_id`).

This all runs **before** the token is consumed, like the existing org-switch check: a failure leaves
the token usable. A stolen, already-rotated token reaching step 2 is then refused as reuse at
consumption; what it caused (the user joining orgs they would join at any sign-in) is harmless.

### What changes for a live session

- The rotated family keeps its id; family revocation, reuse detection and device certificates are
  unchanged (the org was never part of them).
- Rotation overlap: two refreshes of the same org-less token within 30 s both promote, to the same
  org (the rule is deterministic), and both rotated tokens store it.
- ID token, opaque and `at+jwt` access tokens, introspection and `/oauth/userinfo` carry the new
  `org_id`, `org_name`, org `role`/`roles`/`permissions` from that refresh on. Access tokens minted
  earlier keep their claims until they expire (≤ 1 h), as for an org switch.
- `@bouncer/client`: `BouncerWeb` rebuilds the session's `user` from every refresh
  (`sessionFromAuth`, same session id), so `user.orgId` appears at the next refresh (`refreshDue`)
  with no SDK change, exactly as after `switchOrganization`. CLIs and token-mode clients store the
  refreshed tokens as usual. Apps must accept that a session gains an org mid-life; Flamingo already
  does for org switching. No SDK release is needed.

## Console

The app's console page (app admins and the superadmin) gets an **Organizations** card: per org its
name, id, whether it auto-joins, the domains the app configured (the app set them; apps see them
already), "auto domain org" for those (their domain shown to the superadmin only, keeping the rule
that Bouncer does not show apps the domain), member counts by status and role, whether a backfill is
pending, and the "Add matching members now" action for auto-join orgs. Member lists stay where they
are (the management API); the card shows counts only. This is also how the live state below is
checked without touching production objects directly.

## Flamingo, live

After deploy the seeded jobs backfill every existing auto-join org. Then, on the console:

- an auto domain org or an org listing `langchain.dev` with auto-join exists: wait for its backfill,
  check every `@langchain.dev` app member is an active member;
- an org lists it with auto-join off, or two orgs take it in: Flamingo decides (only the app may set
  `domains`/`auto_join_domains`); Bouncer creates no duplicate;
- none: Flamingo creates it with the management API
  (`POST /api/v1/orgs {"name": "langchain", "domains": ["langchain.dev"], "auto_join_domains": true}`,
  which then backfills), or the next `@langchain.dev` sign-in creates the auto domain org.

Naming: auto domain orgs stay "Team" (the domain is never revealed). Flamingo renames with
`PATCH /api/v1/orgs/:orgId {"name": "langchain"}` as the app (or an org admin acting with
`Bouncer-Act-Sub`); `@bouncer/client`: `updateOrg(orgId, { name: "langchain" })`.

## Storage and deploy

- `AppDO`: `member_refs.email_domain` + index (filled in SQL), `org_backfills` (seeded from
  `org_refs`), `alarm()`, `requestOrgBackfill`, `memberRefsAtDomains`; `registerOrgRef` and
  `ensureDomainOrg` request jobs; `removeOrgRef` and `destroy` drop them. One migration.
- `AppDO.ensureDomainOrg` takes `create: false` (complete an existing claim only).
- `provisionUserOrgs` takes `{ createDomainOrg }`; the per-org grant (`joinOrgAutomatically`) is
  shared with the backfill.
- `exchangeRefreshToken` promotes; `mintTokens` accepts an access decision already made.
- No `OrgDO`, `MembershipDO`, `UserDO` or `RegistryDO` schema change. Deploy with
  `--durable-objects-code-update-mode immediate` (new RPC methods and the alarm handler).

## Tests

- Unit: candidates by domain (exact domain, not subdomains or lookalikes), approved only (waitlisted,
  denied, never-signed-up invitee, deleted user, changed email, under `minAge` skipped), existing
  memberships untouched (`inactive` stays inactive, edited roles kept), idempotent re-runs, paging
  and resumption from the cursor (interrupted page), generation (a request during a page restarts
  it), failure backoff, triggers (create with domains, PATCH adding a domain or turning auto-join on,
  no trigger on rename, auto domain org completion, seeded jobs), deferred until a claim completes
  (founder stays admin), deletion mid-backfill (no membership referenced, job dropped), turning
  auto-join off mid-backfill, auto domain eligibility (policy off, consumer domain) checked per page;
  refresh promotion with zero, one and several orgs, waitlisted and denied users, no domain claimed
  at refresh, an incomplete claim completed at refresh, explicit `organization_id` and a stored org
  untouched, the rotated token storing the org, overlap.
- e2e: an org created through the management API with domains takes in a user who signed in before
  (without a new sign-in); a session signed in before its org existed gains `org_id` at refresh.
