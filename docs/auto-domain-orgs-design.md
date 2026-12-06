# Organizations per work email domain (design)

Status: proposed. Requested by Flamingo (for Ramon): every company that signs in to an app gets
its own organization automatically, the first person from the company is its admin, and CLI and
MCP logins (device flow) land in that organization just as browser sign-ins do. The normative spec
will be docs/app-protocol.md; this note keeps the reasoning.

## Today

- `orgs: true` gives an app organizations (`OrgDO`), created through the management API
  (`POST /api/v1/orgs`): as the app, or acting for a user (`Bouncer-Act-Sub`), who becomes the
  org's admin.
- An org may list email `domains` with `auto_join_domains: true` (only the app or its app admins
  can set either). `provisionAutoJoinOrgs` gives a signing-in user an active membership with
  `policy.defaultRole` in every such org of the app matching their email domain, unless they
  already have a membership there (an `inactive` one is never reactivated).
- Provisioning runs on `/authorize` (context and approval) and on `/device` approval, but on
  `/device` only when the device code is already bound to an org (`row.orgId`). An approved device
  code carries no org otherwise, so CLI and MCP sign-ins never get `org_id` unless the CLI asked
  for one by id.
- `app_role` is `"admin"` exactly for `isAppAdmin` (the policy's `admins`, plus Bouncer's
  superadmin) and never depends on org roles.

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

When a user may provision organizations in an app (exactly where `provisionAutoJoinOrgs` runs
today: not waitlisted, not a `waitlist_mode: "app"` passthrough) and the policy has
`orgs` and `auto_domain_orgs`:

1. **Eligible domain.** `d` = the user's email domain, exactly as verified (`eng.acme.com` and
   `acme.com` are different domains, as for `auto_join_domains` today). Not eligible when:
   - `normalizeEmailDomain(d)` is null (not a registrable domain; never a bare public suffix such
     as `com` or `github.io`), or
   - `d`'s registrable domain is a **consumer or shared mailbox domain** (`lib/consumer-email-domains.ts`,
     below).
   Ineligible users keep today's behaviour: no org unless invited or auto-joined; they sign in
   with no `org_id`.
2. **One org per `(app, d)`, atomically, in the app's `AppDO`** (`ensureDomainOrg`). With no
   `await` between the reads and the write, so concurrent first sign-ins (and interleaved RPCs
   while an earlier call awaits) see each other:
   - if the app already has a **domain org claim** for `d` (table `domain_orgs`: `domain`,
     `org_id`, `creator_user_id`, `creator_email`, `created_at`, `completed_at`), use it;
   - else, if **any org of the app lists `d` in `domains`** (whatever its `auto_join_domains`),
     stop: the domain is already claimed by an org the app configured, and nothing is created;
   - else insert the claim with a fresh `org_…` id and the user as creator.
   Then, if the claim is not completed, complete it (idempotent, so whichever call gets there
   first — even a later user's, if the creator's request died half-way — finishes it):
   `OrgDO.init` (returns the existing org on a second call), then the creator's membership
   **only if they have none** (`active`, `roles: ["admin"]`), then `completed_at`.
3. **Auto-join** runs next, as today, and now also matches each app org's private auto domain:
   every org with `auto_join_domains` whose `domains` contain `d` **or** whose auto domain is `d`.
   The creator already has their membership; later users of `d` get `policy.defaultRole`.
4. **Memberships are created only if absent, atomically** (`MembershipDO.ensureOrgMembership`):
   an existing membership — `inactive` included, or one an admin changed in the meantime — is never
   overwritten or reactivated. This also closes today's read-then-upsert window in
   `provisionAutoJoinOrgs`, where an admin's deactivation between the read and the write was
   overwritten.

A deleted domain org releases its claim (`OrgDO.destroy` → `AppDO.removeOrgRef` deletes the
`domain_orgs` row), so the next user of `d` creates a new one. To stop a domain getting an org
for good, keep the org and turn `auto_join_domains` off (it still claims the domain), or set
`autoDomainOrgs: false` for the whole app.

### Consumer and shared mailbox domains

One list, in `lib/consumer-email-domains.ts`, tested. Matched on the **registrable domain**
(tldts, ICANN + private suffixes), so `mail.yahoo.co.jp` and `us.yahoo.com` match too:

- exact registrable domains: `gmail.com`, `googlemail.com`, `icloud.com`, `me.com`, `mac.com`,
  `msn.com`, `ymail.com`, `rocketmail.com`, `proton.me`, `protonmail.com`, `protonmail.ch`,
  `pm.me`, `fastmail.com`, `fastmail.fm`, `hey.com`, `zoho.com`, `zohomail.com`, `gmx.com`,
  `gmx.net`, `gmx.de`, `web.de`, `mail.com`, `email.com`, `tutanota.com`, `tutanota.de`,
  `tuta.io`, `tuta.com`, `qq.com`, `foxmail.com`, `163.com`, `126.com`, `yeah.net`, `sina.com`,
  `aliyun.com`, `naver.com`, `daum.net`, `hanmail.net`, `mail.ru`, `inbox.ru`, `bk.ru`,
  `list.ru`, `rambler.ru`, `seznam.cz`, `wp.pl`, `o2.pl`, `interia.pl`, `libero.it`,
  `orange.fr`, `free.fr`, `laposte.net`, `t-online.de`, `comcast.net`, `verizon.net`, `att.net`,
  `sbcglobal.net`, `btinternet.com`, `rediffmail.com`, `posteo.de`, `mailbox.org`,
  `hushmail.com`, `duck.com`, `mozmail.com`, `privaterelay.appleid.com`, `simplelogin.com`,
  `addy.io`, `anonaddy.com`, and well-known disposable inboxes (`mailinator.com`,
  `guerrillamail.com`, `yopmail.com`, `10minutemail.com`, `temp-mail.org`, `sharklasers.com`,
  `maildrop.cc`, `trashmail.com`, `dispostable.com`, `getnada.com`);
- brand labels on any public suffix (the registrable domain's label, e.g. `yahoo` in
  `yahoo.co.uk`): `gmail`, `googlemail`, `yahoo`, `hotmail`, `outlook`, `live`, `aol`, `gmx`,
  `yandex`, `icloud`, `protonmail`.

The list cannot be complete. A missed shared domain gets one org that everyone at that domain
joins (as members; the first is its admin): annoying, not a leak of anything users did not already
share with each other by using that mail provider. Adding domains is a one-line change.

## What the app sees (privacy)

Bouncer's promise is that apps never learn users' email addresses; Flamingo asks that they not
learn email domains either. An org named or slugged after the domain, or listing it in `domains`,
tells the app every member's employer. So:

- **Name and slug are generic**: `name: "Team"`, `slug: "team"` (slugs are not unique in Bouncer,
  so there is nothing to collide). Admins rename with `PATCH /api/v1/orgs/:orgId` (the name is then
  theirs to disclose).
- **The domain is private**: it is stored as the org's `auto_domain` (OrgDO, and the AppDO claim),
  never in `domains`. The management API serializes `domains: []` for it (unless the app itself
  sets `domains`) and adds `"auto_domain_org": true`, so apps can prompt admins to rename. No
  claim (`org_name` is "Team") or API field ever carries `auto_domain`.
- **Bouncer's own pages show it to the user only**: the org picker labels an org whose auto
  domain is the signed-in user's own domain ("Team · your langchain.dev organization"). The user
  already knows their domain; the app never sees the page.

What the app does learn: which of its users share an employer (an equivalence class, from org
membership), and nothing about which employer. The trade-off is UX: until renamed, every company
org is called "Team" in the app. The alternative — name `langchain` from `langchain.dev` —
is more convenient and is what the request first described, but it tells the app the employer of
every user, which Bouncer exists to prevent. Flipping to domain-derived names later would be a
one-line change; going the other way cannot un-leak names already issued.

Pre-existing, unchanged: provisioning (auto-join, and now domain-org creation) runs when a signed-in
user opens `/authorize` (or `/device`) for the app, before they approve, so the org picker shows real
orgs. A user who then denies is a member of the app's org(s), so the app (listing org members as
itself) sees a pairwise `sub` for someone who never completed a sign-in. That sub is pairwise and
reveals nothing else; moving all provisioning to approval would need a picker with not-yet-created
orgs and is not worth it now.

## Trust model: the first user is the org's admin

Anyone with a verified address at `d` becomes admin of the app's org for `d` if they are first.
That is the same trust Bouncer's `auto_join_domains` (and WorkOS JIT) already place in a verified
domain mailbox, plus admin powers **inside that org only**:

- org roles never become `app_role` (unchanged: `app_role` is `isAppAdmin` only), so an auto org
  admin cannot touch the app's other orgs, the app's waitlist or app-level API calls;
- what they can do in the org: rename it, manage members and roles, invite people (invitations
  may name outside addresses, as for any org admin), and turn the org's `auto_join_domains` off
  and on again — newly allowed for org admins (`org:manage`) **on auto domain orgs only**, since
  the only domain it affects is their own; editing `domains` stays app-admin only, so an org admin
  cannot capture other companies' users.

A real company admin who arrives later (or a company whose first user was the wrong person) is
promoted by the current org admin, or by the app (as itself, or an app admin acting with
`Bouncer-Act-Sub`) with `PATCH /api/v1/orgs/:orgId/members/:memberId`, which can also demote the
first user. Bouncer adds no domain-ownership proof (DNS TXT) now; an app that needs that keeps
`autoDomainOrgs: false` and creates orgs itself.

## Device flow parity

`approveDeviceCodeFn` provisions and resolves an org exactly like `approveAuthorizeFn`, whenever
`policy.orgs`, the code has a `resource`, or the code is bound to an org (the same condition):

- the code is bound to an org (`row.orgId`, requested by the CLI or pinned by an org-bound client):
  the user must be an active member (unchanged);
- else one active org: selected automatically;
- else more than one: the user picks on `/device` (`organization_id` in the approval), which must
  be one of their active orgs; approving without a pick is refused ("Choose an organization");
- else none (freemail, opted out, waitlist passthrough): no org, as on `/authorize`.

The chosen id is stored on the approved device code (`updateDeviceCodeStatus` sets `org_id`,
already a column), and `exchangeDeviceCode` already mints with `row.orgId` (for a registered
client, still through `resolveRequestedOrg` against its pinned org), checking active membership
again. `getDeviceCodeContextFn` provisions and returns `userOrgs`, `requestedOrgId` and
`requestedOrgBlocked` like the authorize context, and `/device` shows the same org picker and
single-org banner as `/authorize` (one shared `OrgPicker` component).

Device certificates (73fbefe): unaffected. `device_id` derives from `client_id`, user and keys,
never the org, and certificates carry no org claim; the org only changes the ID and access tokens'
`org_id`/`org_name`/`role`/`roles`/`permissions`, as it does for every grant. Refreshing a keyed grant
keeps its org (and may switch it with `organization_id`, as today) and keeps certifying the device.
Removing a device revokes its families regardless of org.

## `app_role` with `admins: []`

Flamingo will publish `admins: []`. Nothing changes in Bouncer: `isAppAdmin` is the superadmin or
a policy admin. Tests pin the matrix with `admins: []`: the superadmin gets `app_role: "admin"` in
ID tokens, opaque `bat_` introspection, `at+jwt`, refreshed tokens, `/oauth/userinfo`, and
management API calls acting for them (`Bouncer-Act-Sub` → `isAppAdmin: true`); everyone else is
`"member"`, including the admin of an auto domain org (whose `role` is `"admin"` with `org_id`).

## Rollout

Live apps with `orgs: true` today: **Flamingo** (`BOUNCER_ORGS` defaults on) and **Dockyard 7**
(d7, which maps Bouncer org slugs to subdomains). If an absent field meant "on", both would change
at their next sign-in without a deploy: users would land in a new org (`org_id` present, `role`
now the org role), see a picker if they had orgs already, and d7 would mint `team` subdomains.
Hence wire default off and SDK default on: each app gets the feature when it upgrades to
`@bouncer/client` 0.9.0 and republishes, and can opt out in the same change. Flamingo upgrades
deliberately; d7 should decide (`autoDomainOrgs: false` or handle `auto_domain_org` orgs) when it
upgrades. Other `@bouncer/client` users (loopin, catchup, openspeak, browsish) do not enable orgs.

## Storage and deploy

- `AppDO`: new table `domain_orgs` (migration). `findAutoJoinOrgsForEmail` joins it.
  `removeOrgRef` deletes the claim. New RPC `ensureDomainOrg`.
- `OrgDO`: `org_config.auto_domain` (nullable, migration); `init` takes `autoDomain`.
- `MembershipDO`: new RPC `ensureOrgMembership` (no schema change).
- `RegistryDO`: `updateDeviceCodeStatus` takes `orgId` (no schema change).
- Deploy with `--durable-objects-code-update-mode immediate` (new RPC methods).

## Tests

- Unit (node:sqlite harness): eligibility and the consumer list (exact, brand labels, subdomains,
  bare suffixes); `ensureDomainOrg` creates one org and one admin under concurrent calls
  (including a second call arriving while the first awaits `OrgDO.init`), completes a half-done
  claim, respects an app org listing the domain (with auto-join off), releases on delete;
  later users join with `defaultRole`; `inactive` memberships stay inactive; the policy field
  (default, opt-out, error without `orgs`); serialization hides the domain; org-admin PATCH of
  `auto_join_domains` only on auto orgs; device approval stores the org (auto-select, explicit
  pick, refused without a pick, not a member); the `app_role` matrix above.
- e2e: browser `/authorize` (first user admin of "Team", second user member, picker hint) and the
  device flow (CLI tokens carry the work org's `org_id`; picker on `/device` with two orgs).
