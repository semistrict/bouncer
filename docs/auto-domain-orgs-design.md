# Organizations per work email domain (design)

Status: implemented (`@bouncer/client` 0.9.0); revised after design reviews #788 and #789 and implementation reviews #791 and #794. Requested by Flamingo (for Ramon): every
company that signs in to an app gets its own organization automatically, the first person from the
company is its admin, and CLI and MCP logins (device flow) land in that organization just as
browser sign-ins do. The normative spec will be docs/app-protocol.md; this note keeps the reasoning.

## Today

- `orgs: true` gives an app organizations (`OrgDO`), created through the management API
  (`POST /api/v1/orgs`): as the app, or acting for a user (`Bouncer-Act-Sub`), who becomes the
  org's admin.
- An org may list email `domains` with `auto_join_domains: true` (only the app or its app admins
  can set either). `provisionAutoJoinOrgs` gives a signing-in user an active membership with
  `policy.defaultRole` in every such org of the app matching their email domain, unless they
  already have a membership there (an `inactive` one is never reactivated).
- Provisioning runs on `/authorize` both when the consent page loads (`getAuthorizeContextFn`,
  gated by a *prediction* of access) and on approval, and on `/device` approval only when the
  device code is bound to an org (`row.orgId`: an `organization_id` the CLI sent, or the pinned org
  of an org-bound registered client, resolved at `/oauth/device_authorization`). An unbound device
  code carries no org, so CLI and MCP sign-ins of an app's native client get no `org_id`.
- `app_role` on user grants is `"admin"` exactly for `isAppAdmin` (the policy's `admins`, plus
  Bouncer's superadmin) and never depends on org roles.

## Policy

```json
{ "v": 1, "orgs": true, "auto_domain_orgs": true }
```

| Field | Meaning |
|---|---|
| `auto_domain_orgs` | With `orgs: true`: give each work email domain its own organization (below). |

- **Wire default: off when absent.** `@bouncer/client` ≥ 0.9.0 (`autoDomainOrgs`) sends
  `auto_domain_orgs: true` whenever `orgs` is on, unless the app sets `autoDomainOrgs: false`. So
  for SDK users the feature is on by default with `orgs: true`, while a policy sealed by an older
  SDK (or hand-written without the field) keeps today's behaviour. See "Rollout" for why.
- `auto_domain_orgs: true` without `orgs: true` is a policy error (`"auto_domain_orgs" needs
  "orgs": true`), and `autoDomainOrgs: true` without `orgs` is an SDK config error: it would
  silently do nothing.

## Behaviour

### Eligible domain

`d` = the user's email domain, exactly as verified (`eng.acme.com` and `acme.com` are different
domains, as for `auto_join_domains` today). `d` is **eligible** for the app when the policy has
`orgs` and `auto_domain_orgs`, `normalizeEmailDomain(d)` is not null (a registrable domain, never a
bare public suffix such as `com` or `github.io`), and neither `d` nor any parent domain of it is a
consumer or shared mailbox domain (`lib/consumer-email-domains.ts`, below). Eligibility is checked
**every time** it matters — at creation and at every auto-join — so turning the policy off, or
adding a domain to the list, stops new joins to existing auto orgs at once (memberships already
granted stay until an admin removes them).

Ineligible users keep today's behaviour: no org unless invited or auto-joined through an org's
`domains`; they sign in with no `org_id`.

### Provisioning happens on approval only

Creating an org, making someone its admin and auto-joining are lasting grants, so they happen only
in `approveAuthorizeFn` and `approveDeviceCodeFn`, **after** the same access decision and age check
that let the sign-in through (`evaluateAccess` allowed, not a `waitlist_mode: "app"` passthrough,
`minAge` met). Nothing is written when the consent page or `/device` page loads or when the user
denies. This changes today's `/authorize`, which auto-joins on page load under a predicted access
check that ignores an explicit denial and the age requirement.

The pages instead show a **preview** (`previewUserOrgs`, read only): the user's active orgs, plus
the orgs auto-join would add (`auto_join_domains` matches where they have no membership at all),
plus, when `d` is eligible and no org claims it yet, a pending entry for the org that would be
created (`{ choice: "auto_domain", name: "Team" }`, labelled "new organization for your langchain.dev
address"). The picker sends the user's choice as `org_choice` (an org id, or `"auto_domain"`); an
`organization_id` request parameter (or a pinned org) still wins and hides the picker, as today.

On approval, first check the request against a fresh preview, so a refused approval grants
nothing: a requested or pinned org, or an `org_choice`, must be in it (`"auto_domain"`: any entry
for the user's own domain), and several entries with no choice is refused. Then provision (below),
list the user's active orgs, and select:

- a requested or pinned org (`organization_id`, `row.orgId`): the user must be an active member;
- else `org_choice`: `"auto_domain"` means the org that now holds `d` (whoever created it, even if
  someone else did between preview and approval); an id must be one of their active orgs; a choice
  that no longer resolves is refused ("Choose an organization again");
- else exactly one active org: that one;
- else more than one: refused ("Choose an organization");
- else none: no org.

### One org per `(app, d)`, atomically

`AppDO.ensureDomainOrg(d, creator)`, with no `await` between its reads and its write, so concurrent
first sign-ins (and RPCs that interleave while an earlier call awaits) see each other:

- if the app has a **claim** for `d` (table `domain_orgs`: `domain`, `org_id`, `creator_user_id`,
  `creator_email`, `created_at`, `completed_at`), use it;
- else, if **any org of the app lists `d` in `domains`** (whatever its `auto_join_domains`), stop:
  an org the app configured already claims the domain, and nothing is created;
- else insert a claim with a fresh `org_…` id and this user as creator.

Then, while the claim's `completed_at` is null, **complete** it. Every step is idempotent and
repairs what an earlier, interrupted attempt left out, so whichever sign-in gets there first —
even a later user's — finishes it:

1. `OrgDO.init` (`name: "Team"`, `slug: "team"`, `domains: []`, `auto_join_domains: true`,
   `auto_domain: d`). On an org that already exists it re-registers its indexes (`AppDO` org ref,
   `RegistryDO` org index) from its current config before returning, instead of returning at once.
2. The creator's membership, **only if they have none** (`active`, `roles: ["admin"]`), with
   `MembershipDO.ensureOrgMembership({ once: "founder" })`. The founder grant is one-time: the
   MembershipDO records it (`membership_grants`) in the same synchronous step as the membership, and
   keeps the record when the membership is removed, so a retried completion never restores a
   founder an admin has removed since.
3. `completed_at`, set only on the row with this exact `domain` **and** `org_id`.

If step 1 finds the org deleted (below), completion stops and drops the claim (again by exact
`org_id`); the next sign-in claims anew.

Then **auto-join** runs, as today, matching every org of the app with `auto_join_domains` whose
`domains` contain `d`, plus — only while `d` is eligible — the org whose claim is for `d`. The
creator already has their membership; later users get `policy.defaultRole`. Memberships are
created only if absent, atomically (`ensureOrgMembership`): an existing one — `inactive` included,
or one an admin changed since — is never overwritten or reactivated, but its pointers (OrgDO
member ref, UserDO org ref) are registered again, repairing an earlier call interrupted after its
write. This also closes today's read-then-upsert window in `provisionAutoJoinOrgs`.

On `/device`, approval first moves the code from `pending` to `approving` (atomic, in RegistryDO),
then grants (username, orgs), then moves it to `approved` with the org; a failure moves it back to
`pending`. A denial in another tab therefore either wins before anything is granted or is refused
("already decided"); the CLI polling meanwhile sees `authorization_pending`. Only the request that
reserved a code decides it: a reservation whose request died is not resumed (that would let a
second tab decide while the first still grants); the code stays reserved until it expires (10
minutes) and the device starts its login again. (`/authorize` has no
shared decision to race: a denial there only redirects.)

### Deletion

`OrgDO.destroy` first, before any `await`, deletes the org's config (and invitations, custom roles)
and writes a **tombstone** (an `org_meta` row naming the org and its app), which it keeps. From that
instant nothing authorizes against the org (`resolveOrgClaimsForToken`, `requireOrgAccess`, the
picker and invitations all need the config), `init` of it returns null, and `registerMemberRef`
on it is a no-op, so a completion or auto-join racing a delete cannot resurrect it; a membership row
written in that window is inert. The cleanup that follows (memberships, the app's org ref, the
registry's org index) can run again from the tombstone. An index write that lands after the
tombstone is removed again (`syncIndexes` re-checks it).
`AppDO.removeOrgRef(orgId)` also deletes the claim with that `org_id`, releasing `d`: the next
eligible user creates a new org. To stop a domain getting an org for good, keep the org and turn
`auto_join_domains` off (it still claims the domain), or set `autoDomainOrgs: false`.
`AppDO.destroy` first marks the app as being destroyed (no `await` before its snapshot of orgs), so
`ensureDomainOrg` claims nothing after it; it destroys the orgs of its refs and of every claim
(complete or not) and deletes `domain_orgs`.

### Consumer and shared mailbox domains

One list, in `lib/consumer-email-domains.ts`, tested. A domain matches when it, or any parent of
it, is listed (so `mail.yahoo.com` and the Apple relay `privaterelay.appleid.com`, whose
registrable domain is `appleid.com`, match), or when its registrable domain's label is a listed
brand on any ICANN suffix (`yahoo` in `yahoo.co.uk`):

- listed domains: Google, Apple and Microsoft consumer mail (`gmail.com`, `googlemail.com`,
  `icloud.com`, `me.com`, `mac.com`, `msn.com`, …), privacy providers (`proton.me`,
  `protonmail.com`, `pm.me`, `fastmail.com`, `hey.com`, `zoho.com`, `tutanota.com`, `tuta.io`,
  `tuta.com`, …), portals and ISPs (`gmx.com`, `gmx.net`, `mail.com`, `web.de`, `orange.fr`,
  `comcast.net`, …), China/Korea/Japan (`qq.com`, `163.com`, `126.com`, `naver.com`, …), address
  relays (`privaterelay.appleid.com`, `mozmail.com`, `duck.com`, `simplelogin.com`, `addy.io`, …)
  and well-known disposable inboxes (`mailinator.com`, `yopmail.com`, …);
- brands: `gmail`, `googlemail`, `yahoo`, `hotmail`, `outlook`, `live`, `windowslive`, `aol`,
  `gmx`, `yandex`, `icloud`, `protonmail`.

**This is a tenant-isolation boundary, not a convenience.** Flamingo decides workspace access from
the selected org, so two strangers at a shared provider the list misses would land in one workspace
and see each other's data. The trust assumption is the one `auto_join_domains` already makes for
app-configured domains: everyone who can receive mail at `d` belongs to one organization. For
domains Bouncer picks itself, the list is what upholds it, and it cannot be complete (long tail of
ISPs, regional providers, self-hosted shared servers). The remedies, in order: adding the domain to
the list stops new joins at once (eligibility is checked at each join); the org's admin or the app
removes the strangers' memberships (`PATCH`/`DELETE /api/v1/orgs/:orgId/members/:memberId`), which
ends their org access at their next refresh (refresh re-checks active membership); an app that
cannot accept the residual risk sets `autoDomainOrgs: false` and creates orgs itself.

## What the app sees (privacy)

Bouncer's promise is that apps never learn users' email addresses; Flamingo asks that they not
learn email domains either. An org named or slugged after the domain, or listing it in `domains`,
tells the app every member's employer. So:

- **Name and slug are generic**: `name: "Team"`, `slug: "team"` (slugs are not unique in Bouncer,
  so there is nothing to collide). Admins rename with `PATCH /api/v1/orgs/:orgId` (the name is then
  theirs to disclose).
- **The domain is private**: stored as the org's `auto_domain` (OrgDO) and in the AppDO claim,
  never in `domains`. The management API serializes `domains` as the app set them (`[]` for a new
  auto org) and adds `"auto_domain_org": true`, so apps can prompt admins to rename. No claim
  (`org_name` is "Team") and no API field carries `auto_domain`.
- **Bouncer's own pages show it to the user only**: the picker labels the pending or existing org
  of the user's own domain ("your langchain.dev organization"). The user knows their domain; the app
  never sees the page.

What Bouncer still lets the app learn: which of its users share an org (and so, in practice, an
email domain, though invitations may add outsiders), not which domain. Bouncer cannot stop
**inference from what the app already knows**: invitations are created by the app with the
invitee's address (`invited_hint` keeps the domain, as the app sent it), and an app that knows any
one member's address (it invited them, or asked them) knows the org's likely domain. The guarantee
is that Bouncer never discloses the domain; it is not that the app cannot work it out from data it
collects itself.

The trade-off is UX: until renamed, every company org is called "Team" in the app. Naming it
`langchain` from `langchain.dev` is what the request first described, but it tells the app every
user's employer. Flipping to domain-derived names later is a one-line change; going the other way
cannot un-leak names already issued. (Recorded as hotbed question #700.)

## Trust model: the first user is the org's admin

Anyone with a verified address at an eligible `d` who signs in first (and is allowed in: access and
age are checked before provisioning) becomes the admin of the app's org for `d`. That is the trust
`auto_join_domains` (and WorkOS JIT) already place in a verified domain mailbox, plus admin powers
**inside that org only**:

- org roles never become `app_role` (unchanged), so an auto org admin cannot touch the app's other
  orgs, the app's waitlist or app-level API calls;
- in the org they can rename it, manage members and roles, and invite people (invitations may name
  outside addresses, as for any org admin). `domains` and `auto_join_domains` stay app-admin only;
- accepting an invitation to an org the app created also approves the invitee into an invite-only
  app (today's behaviour); for an auto domain org it does not: its admin is whoever signed in first
  from a domain, not someone the app trusts to admit people. The invitee joins the org and waits on
  the app's waitlist like anyone else.

A real company admin who arrives later (or a company whose first user was the wrong person) is
promoted by the current org admin, or by the app (as itself, or an app admin acting with
`Bouncer-Act-Sub`) with `PATCH /api/v1/orgs/:orgId/members/:memberId`, which can also demote or
deactivate the first user. Bouncer adds no domain-ownership proof (DNS TXT) now; an app that needs
one keeps `autoDomainOrgs: false` and creates orgs itself.

## Device flow parity

`approveDeviceCodeFn` provisions and selects exactly like `approveAuthorizeFn` (above), when the
code's sign-in is allowed and not a passthrough, and `policy.orgs`, the code has a `resource`, or
the code is bound to an org (the `/authorize` condition). The selected id is stored on the approved
code (`updateDeviceCodeStatus` sets `org_id`, already a column; a bound code keeps its org).
`getDeviceCodeContextFn` returns the same preview as the authorize context (`userOrgs`,
`pendingDomainOrg`, `requestedOrgId`), and `/device` shows the same picker and single-org banner
(one `OrgPicker` component, shared with `/authorize`).

Redemption is unchanged: `exchangeDeviceCode` mints with `row.orgId` (for a registered client, still
through `resolveRequestedOrg` against its current pinned org, so a conflicting pin is refused), and
`mintTokens` re-checks active membership, so a membership revoked between approval and redemption
fails the exchange (`access_denied`). A passthrough (waitlisted, `waitlist_mode: "app"`) sign-in is
unchanged too: no provisioning, no membership check at approval, and an org-less waitlisted token
even when the code is bound to an org.

Device certificates (73fbefe): unaffected. `device_id` derives from `client_id`, user and keys,
never the org, and certificates carry no org claim. Refreshing a keyed grant keeps its org (and may
switch it with `organization_id`, as today) and keeps certifying the device. Removing a device
revokes its families whatever their org.

## `app_role` with `admins: []`

Flamingo will publish `admins: []`. Nothing changes in Bouncer. For **user grants**, `app_role` is
`isAppAdmin`: the superadmin or a policy admin. Tests pin, with `admins: []`: the superadmin gets
`app_role: "admin"` in ID tokens, opaque `bat_` introspection, `at+jwt` access tokens, refreshed
tokens and `/oauth/userinfo`, and management API calls acting for them (`Bouncer-Act-Sub`) run
with `isAppAdmin: true`; every other user is `"member"`, including the admin of an auto domain org
(whose `role` is `"admin"` with `org_id`). Not user grants, and unchanged: an app-wide static agent
(`client_credentials`) configured with role `admin` gets `app_role: "admin"`, and a management API
call as the app itself (no `Bouncer-Act-Sub`) has full authority over the app.

## Rollout

Live apps with `orgs: true` today: **Flamingo** (`BOUNCER_ORGS` defaults on) and **Dockyard 7**
(d7, which maps Bouncer org slugs to subdomains). If an absent field meant "on", both would start
creating orgs at their next sign-in without a deploy: users would land in a new org (`org_id`
present, `role` now the org role), see a picker if they had orgs already, and d7 would mint `team`
subdomains. Hence wire default off and SDK default on: each app gets org creation when it upgrades
to `@bouncer/client` 0.9.0 and republishes, and can opt out in the same change. Flamingo upgrades
deliberately; d7 should decide (`autoDomainOrgs: false` or handle `auto_domain_org` orgs) when it
upgrades. Other `@bouncer/client` users (loopin, catchup, openspeak, browsish) do not enable orgs.
(Recorded as hotbed question #701.)

Two parts of this change reach existing apps **at deploy**, independent of the policy field:

- **Device parity**: a CLI or MCP device login of a user with exactly one active org now gets that
  org's `org_id` (and org `role`/`permissions`) instead of none, and a user with several must pick
  on `/device`. That is what their browser sign-ins already get; it is the requested fix. Affects
  Flamingo and d7 CLI users who belong to orgs.
- **Provisioning on approval only**: on `/authorize`, auto-join no longer happens when the page
  loads, only on approval. Users see the same orgs (the preview includes joinable ones).

## Storage and deploy

- `AppDO`: new table `domain_orgs` (migration); `ensureDomainOrg`; `findAutoJoinOrgsForEmail`
  takes whether `d` is eligible; `removeOrgRef` and `destroy` handle claims.
- `OrgDO`: `org_config.auto_domain` (nullable) and `org_meta` (the tombstone), one migration;
  `init` takes `autoDomain`, repairs indexes on an existing org and refuses a deleted one.
- `MembershipDO`: new RPC `ensureOrgMembership`; `membership_grants` (migration).
- `RegistryDO`: `updateDeviceCodeStatus` takes `orgId`; device code status `approving` (no schema
  change; `exchangeDeviceCode` treats it as pending).
- Deploy with `--durable-objects-code-update-mode immediate` (new RPC methods).

## Tests

- Unit (node:sqlite harness): eligibility and the consumer list (listed, parents, the Apple relay,
  brand labels, bare suffixes); `ensureDomainOrg` makes one org and one admin under concurrent calls
  (including a call arriving while the first awaits `OrgDO.init`), completes and repairs a half-done
  claim, stops for an app org listing `d` (auto-join off), releases on delete, does not resurrect a
  deleted org; later users join with `defaultRole`; `inactive` memberships stay inactive; opt-out
  and reclassification stop new joins; nothing is provisioned on preview, on denial, for a denied
  or underage user; the policy field (default, opt-out, error without `orgs`); serialization hides
  the domain; device approval selects and stores the org (auto-select, `org_choice` including
  `"auto_domain"`, refused without a pick, bound code kept, not a member); pinned registered client;
  membership revoked before exchange; the `app_role` matrix above.
- e2e: browser `/authorize` (first user admin of "Team", second user member) and the device flow
  (CLI tokens carry the work org's `org_id`; picker on `/device` with two orgs).
