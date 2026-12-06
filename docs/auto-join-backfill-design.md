# Auto-join for members who signed in before (design)

Status: implemented; revised after design reviews #802 and #804. Requested by Flamingo (for Ramon): everyone at
a work domain, including users who signed in **before** their org existed or before it listed the
domain, should be in that org, without signing in again. This builds on
[auto domain orgs](auto-domain-orgs-design.md) (`AppDO` `domain_orgs` and `ensureDomainOrg`,
`findAutoJoinOrgs`, `MembershipDO.ensureOrgMembership`, `OrgDO.auto_domain`, apps never see the
domain) and changes none of it.

## The gaps

1. **No backfill.** Auto-join (`provisionUserOrgs`) runs only when a user approves a sign-in. An org
   created (`POST /api/v1/orgs`) or updated (`PATCH /api/v1/orgs/:orgId`) with
   `auto_join_domains: true` and `domains`, or an auto domain org created by the domain's first
   sign-in, does not include the domain's existing app members until each signs in again.
2. **Refresh keeps `org_id: null`.** A browser session or CLI login made before its user had an org
   holds a 30-day refresh family with `orgId: null`. A refresh keeps the stored org, so the session
   stays org-less for up to 30 days even after the user is in exactly one org.

The backfill (1) makes the grants; a refresh (2) only selects among memberships that exist. Keeping
every grant out of the refresh path means a refresh never writes before reuse detection, never
races a founder grant, and needs no new mode of `ensureDomainOrg` (review #802).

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
  `denied`, or an invitee who has no Bouncer account;
- that user still exists and their verified email is still the ref's email;
- the org, read from `OrgDO` itself (not the app's index), still joins that domain automatically.

Nothing else changes: an existing membership (`inactive`, `pending`, or one an admin edited) stays
exactly as it is. A member an admin **removed** has no membership, so the backfill adds them back,
exactly as their next sign-in already does today; that is auto-join's existing semantics (to keep
someone out for good, mark them `inactive` instead of removing them). The grant is the sign-in
grant: `defaultRole`, which is whatever the app configured (an app with `default_role: "admin"`
makes every auto-joined member an org admin, at sign-in and in the backfill alike; the founder grant
is the only admin grant Bouncer adds on its own).

The backfill never grants app access: it only reads the app membership status, so nothing it does
admits anyone past an invite-only app's waitlist (the same rule as #796 for invitations).

**It never reads a date of birth.** In an age-gated app a membership made from the user's stored
birth date would tell the app the result of an age check for someone who may never have signed in to
it. The age needs no check here: approval at sign-in already required it (`approveAuthorizeFn` checks
`minAge` before access), and every token issuance requires it again (`mintTokens`), so a membership
of someone under age grants them nothing.

**Approved invitees who never signed in.** An app admin who pre-approved an address on the
console (`inviteMemberFn`, since removed: the global waitlist bypass is the only allowlist) linked it
to the person's Bouncer account if they had one, so an approved, linked app membership does not
prove the person has used this app. Such a person is backfilled like the
others: the app's own admin approved them by address, the org membership exposes only their pairwise
`sub` (no name, username or email: those need the consent of a sign-in), and their first sign-in
would make the same grant. Bouncer has no record that tells "signed in" from "approved by an admin"
for existing members, so excluding them would also exclude real earlier users.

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
- **Once for every existing org, at rollout.** The `AppDO` migration that adds the job table inserts
  a job for every `org_refs` row with `auto_join_domains = 1`, and the constructor arms the alarm.
  Durable Object migrations run when an object is next activated, not at deploy: an app's existing
  orgs are backfilled from its next activity (any sign-in, refresh, management API call, or a view of
  its console page). An app nobody uses has nobody waiting to be in an org; its console page
  activates it on demand.
- **By an operator**: "Add matching members now" per org on the app's console page (app admins and
  the superadmin, see Console). Requests the same job. It is the repair tool where nothing above
  fires: an app that turned `auto_domain_orgs` off and on again (the policy is not an org config
  change, so nothing requests a job; users still join at their next sign-in), or a job an operator
  wants re-run.

### Finding candidates without scanning users

`AppDO.member_refs` already lists every app member by email (every sign-in records one through
`MembershipDO.evaluateAccess`). A migration adds `email_domain` (the part after `@`; valid emails
have exactly one) and an index on `(email_domain, email)`, filling existing rows in SQL;
`registerMemberRef` sets it from `emailDomain(email)`. A page of candidates is then one indexed
query inside the AppDO (`email > :after` only after the first page, whose cursor is null):

```sql
SELECT email, user_id FROM member_refs
WHERE email_domain IN (…) [AND email > :after] ORDER BY email LIMIT 50
```

Cost is proportional to the members at the org's domains, not to the app's or Bouncer's users, and
no UserDO is scanned: each candidate costs three reads (app membership, user profile, org config)
and at most one `ensureOrgMembership`.

### Running it: an `AppDO` alarm, resumable and idempotent

Jobs live in `AppDO` (new table `org_backfills`: `org_id` primary key, `generation`, `after_email`
cursor, `run_after`, `failures`, `requested_at`). Requesting a job upserts its row with
`generation + 1`, cursor `null`, `failures = 0` and `run_after = now`, and arms the alarm
(`setAlarm` for the earliest `run_after` unless one is set sooner). The request returns at once:
`POST`/`PATCH` responses do not wait for the backfill.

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
   `run_after` with backoff (30 s doubling, at most 1 h). A failing job is **never dropped**: it
   keeps its cursor and retries hourly, and the console shows it as failing with its failure count,
   so an outage that outlasts any retry budget still finishes once it ends.
4. It re-arms the alarm for the next due job, if any (Bouncer schedules its own retries; it never
   relies on Cloudflare's limited retries of a thrown alarm, and the handler does not throw).

Every step is idempotent (`ensureOrgMembership`), so a page interrupted half way (eviction, deploy,
a thrown RPC) is simply run again from the stored cursor. The AppDO constructor re-arms the alarm
whenever jobs exist and none is set, so no job is stranded by a lost alarm.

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
  completion itself requests it. Claims only ever go from incomplete to complete (or are deleted).
- **App deletion**: `AppDO.destroy` deletes `org_backfills` with everything else and clears the
  alarm; an alarm firing afterwards finds no app and no jobs.
- **Disabled private app**: its document never resolves again, so its jobs could never load the
  policy. Disabling deletes its jobs and alarm, and a job found on a disabled app (seeded at
  rollout) is dropped instead of run.
- **Policy changes**: the policy is loaded for every page, so turning `auto_domain_orgs` off stops
  an auto domain org's backfill at its next page.

### Auto domain orgs

Creating an auto domain org (or completing its claim) backfills the domain's earlier members with
`defaultRole`, like any auto-join org. Reason: they are exactly the users the org would take in at
their next sign-in, and the founder (who just made the org) should see their coworkers at once.
Nothing creates an auto domain org for a domain nobody has signed in with since `auto_domain_orgs`
was turned on: an org's first admin is always someone who approved a sign-in.

What the app learns: which of its users share an org, now instead of at their next sign-in, never
the domain. If the app also runs an org that **it** configured with that domain (possible when the
auto domain org existed first), the two rosters match and the app can tell the auto domain org's
domain. That is a domain the app named itself and whose users it already sees joining its own org,
so nothing Bouncer kept private is disclosed; the backfill only makes the match visible sooner.
Such an app should have one org per domain anyway (Flamingo's below).

## 2. Refresh selects the sole org

`mintTokens` gains `selectSoleOrg`. `exchangeRefreshToken` sets it when `policy.orgs`, the stored
token has `orgId === null`, and the request names no org (no `organization_id`, no pinned
registered client). After the token is consumed (so reuse detection and family revocation run
first, exactly as today) and after `mintTokens`' own checks (age, consent, username, and its
issuance-time access check), for a user who is not waitlisted: if they have **exactly one** active
org in the app (`listUserOrgsInApp`, read only), the tokens carry it and the rotated refresh token
stores it, so later refreshes keep it. Zero or several: stay org-less (several needs a choice the user
has not made; apps switch with `organization_id`).

Nothing is written for the selection: memberships come from sign-ins and the backfill. A refresh
that fails after consumption behaves as any mint failure does today.

### What changes for a live session

- The rotated family keeps its id; family revocation, reuse detection and device certificates are
  unchanged (the org was never part of them).
- Rotation overlap: each refresh selects from the memberships it reads, and a selected org is then
  stored (sticky). Two refreshes of the same org-less token within 30 s normally select the same
  org. If memberships change between them, the siblings can differ: one that saw a single org stores
  it, one that saw none or two stays org-less (and a later refresh of it selects again). The client
  keeps one of them (the last response it stores), so its context depends on response order until an
  explicit switch or another membership change; both outcomes are ones the user could have had from
  a refresh at either moment.
- ID token, opaque and `at+jwt` access tokens, introspection and `/oauth/userinfo` carry the new
  `org_id`, `org_name`, org `role`/`roles`/`permissions` from that refresh on. Access tokens minted
  earlier keep their claims until they expire (≤ 1 h), as for an org switch.
- `@bouncer/client`: `BouncerWeb` rebuilds the session's `user` from every refresh
  (`sessionFromAuth`, same session id), so `user.orgId` appears at the next refresh (`refreshDue`)
  with no SDK change, exactly as after `switchOrganization`. CLIs and token-mode clients store the
  refreshed tokens as usual. Apps must accept that a session gains an org mid-life; Flamingo already
  does for org switching. No SDK release is needed.

## Console

The app's console page (app admins and the superadmin) gets an **Organizations** card. Per org: its
name, id, whether it auto-joins, the domains the app configured (apps see them already), "auto domain
org" for those (their domain shown to the superadmin only, keeping the rule that Bouncer does not
show apps the domain), its member count by status, and its backfill state (pending, failing with a
count). For auto-join orgs:

- **Add matching members now** (app admins and the superadmin): requests the job.
- **Check** (superadmin only, read only): runs the backfill's decision over every candidate and
  reports counts: candidates, active members, kept as they are (`inactive`/`pending`), not admitted
  (by reason: not approved, no account, email changed), and **missing** (admitted, with no
  membership). Missing must be 0 after a backfill; this is the rollout check, by the same code that
  grants, without listing anyone. Candidate counts follow the domain's app members (invitees
  included), so for an auto domain org they say something about a private domain: only the
  superadmin sees them. The check is paged like the backfill (one server call per 50 candidates,
  the page accumulating counts and passing the cursor), so a large org never exceeds a Worker
  invocation's subrequest budget, and a total is shown only after the last page.

## Flamingo, live

After deploy, opening Flamingo's console page activates its AppDO, which runs the seeded jobs. Then:

- an auto domain org or an org listing `langchain.dev` with auto-join exists: wait for its backfill,
  then **Check** shows 0 missing;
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
  `org_refs`), `alarm()`, `requestOrgBackfill`, `listOrgBackfills`, candidate paging;
  `registerOrgRef` and `ensureDomainOrg` request jobs; `removeOrgRef` and `destroy` drop them. One
  migration.
- `lib/org-backfill.ts`: the page runner and the read-only check, sharing one decision per
  candidate; `joinOrgAutomatically` (the per-org grant) is shared with `provisionUserOrgs`.
- `mintTokens` `selectSoleOrg`, set by `exchangeRefreshToken`.
- No `OrgDO`, `MembershipDO`, `UserDO` or `RegistryDO` schema change. Deploy with
  `--durable-objects-code-update-mode immediate` (new RPC methods and the alarm handler).

## Tests

- Unit: candidates by domain (exact domain, not subdomains or lookalikes), approved only (waitlisted,
  denied, never-signed-up invitee, deleted user, changed email skipped; age never read), existing
  memberships untouched (`inactive` stays inactive, edited roles kept), idempotent re-runs, paging
  and resumption from the cursor, generation (a request during a page restarts it), failure backoff
  without dropping, triggers (create with domains, PATCH adding a domain or turning auto-join on, no
  trigger on rename, auto domain org completion, seeded jobs re-armed by the constructor), deferred
  until a claim completes (founder stays admin), deletion mid-backfill, turning auto-join off
  mid-backfill, auto domain eligibility checked per page, disabled private apps, the check's counts
across pages; refresh selection with
  zero, one and several orgs, waitlisted users, an explicit `organization_id` and a stored org left
  alone, the rotated token storing the org, no writes before reuse detection.
- e2e: an org created through the management API with domains takes in a user who signed in before
  (without a new sign-in); that user's session gains `org_id` at its next refresh.
