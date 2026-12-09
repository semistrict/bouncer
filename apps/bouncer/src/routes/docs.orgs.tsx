import { useQuery } from "@tanstack/react-query";
import { createFileRoute } from "@tanstack/react-router";
import {
  C,
  CodeCard,
  DocsPageHeader,
  ManagementErrorList,
  OptionList,
  type OptionRow,
  ProseCard,
} from "@/components/DocsContent";
import {
  DEFAULT_DOCS_ISSUER,
  TS_MANAGEMENT,
  managementRequests,
} from "@/lib/docs-snippets";
import { getMeFn } from "@/lib/server-fns";

export const Route = createFileRoute("/docs/orgs")({
  component: DocsOrgsPage,
});

const ORG_CONFIG_SNIPPET = `import { BouncerClient } from "@bouncer/client";

const bouncer = new BouncerClient({
  origin: "https://saas.example.com",
  originKey: { seed: env.BOUNCER_ORIGIN_SEED },
  redirectUri: "https://saas.example.com/auth/callback",
  orgs: true,              // org picker on sign-in + org claims
  // autoDomainOrgs: false, // opt out of an org per work email domain (on by default with orgs)
  defaultRole: "member",   // on invitation, domain auto-join, or custom role deletion
  multipleRoles: true,     // several roles per membership (optional)
  offlineAccess: true,     // needed to switch orgs with a refresh token
  roles: {
    admin: ["org:manage", "org:members:manage", "org:roles:manage", "posts:write", "posts:read"],
    editor: ["posts:write", "posts:read"],
    member: ["posts:read"],
  },
});

// After exchangeCode() or refresh():
// auth.user => {
//   sub: "usr_...", orgId: "org_...", orgName: "Acme Corp",
//   role: "editor", roles: ["editor", "org-billing-auditor"],
//   permissions: ["billing:read", "posts:read", "posts:write"], appRole: "member", isAdmin: false,
// }`;

const ORG_WORKFLOW_SNIPPET = `const asUser = { actSub: auth.user.sub };

// 1. The signed-in user creates an organization and becomes its admin
const org = await bouncer.createOrg({ name: "Acme Corp" }, asUser);

// 2. An org-scoped custom role ("org-" is prefixed if missing)
await bouncer.upsertOrgRole(org.id, {
  slug: "org-billing-auditor",
  name: "Billing Auditor",
  permissions: ["billing:read"],
}, asUser);

// 3. Invite a teammate (emails a link to /invite?token=...)
const invitation = await bouncer.createOrgInvitation(org.id, {
  email: "bob@partner.com",
  role_slugs: ["editor", "org-billing-auditor"],
}, asUser);
if (!invitation.email_sent) {
  // Bouncer could not email it (the invitation stands): share the link yourself.
  console.log(invitation.accept_invitation_url);
}

// 4. Domains and auto-join need the app itself (or an app admin)
await bouncer.updateOrg(org.id, { domains: ["acme.com"], auto_join_domains: true });

// 5. Switch the active organization without signing in again
const switched = await bouncer.refresh({ refreshToken: saved.refreshToken, organizationId: org.id });`;

const REST_ENDPOINTS: OptionRow[] = [
  {
    name: "GET /api/v1/orgs",
    type: "any",
    description:
      "As the app: every organization of the app. Acting for a user: their organizations, with membership and resolved permissions.",
  },
  {
    name: "POST /api/v1/orgs",
    type: "any (domains: app or app admin)",
    description:
      "Create an organization ({ name, slug?, domains?, auto_join_domains?, metadata?, admin_email? }). An acting user becomes its admin; as the app, admin_email seeds the first admin.",
  },
  {
    name: "GET / PATCH / DELETE /api/v1/orgs/:orgId",
    type: "org:manage (PATCH, DELETE)",
    description:
      "Read, update (name, slug, metadata; domains and auto_join_domains need the app or an app admin), or delete an organization. auto_domain_org: true marks an organization Bouncer created for a work email domain (its domain is never shown; deleting it lets the next user of the domain create a new one).",
  },
  {
    name: "GET / POST /api/v1/orgs/:orgId/members",
    type: "org:members:manage (POST)",
    description:
      "List members (pairwise user_sub, never emails) or add/upsert one by email with role_slug / role_slugs / status / custom_attributes. Each member has username (with request_username) and name (with request_name, once they shared it with the app), exactly as their ID tokens carry them, or null.",
  },
  {
    name: "PATCH / DELETE /api/v1/orgs/:orgId/members/:memberId",
    type: "org:members:manage",
    description:
      'Update roles, custom_attributes or status ("active" | "inactive" | "pending"), or remove a member. "inactive" blocks refreshes at once.',
  },
  {
    name: "GET / POST /api/v1/orgs/:orgId/roles",
    type: "org:roles:manage (POST)",
    description: "List policy roles + org custom roles, or upsert an org custom role (org-*).",
  },
  {
    name: "DELETE /api/v1/orgs/:orgId/roles/:slug",
    type: "org:roles:manage",
    description: "Delete an org custom role; members left without a role fall back to the default role.",
  },
  {
    name: "GET / POST /api/v1/orgs/:orgId/invitations",
    type: "org:members:manage",
    description:
      "List invitations (masked invited_hint) or send one ({ email, role_slug? | role_slugs?, expires_in_days?, send_email? (default true) }). The 201 response carries accept_invitation_url and email_sent: false when Bouncer could not email it (the invitation stands; share the link yourself).",
  },
  {
    name: "DELETE /api/v1/orgs/:orgId/invitations/:invitationId",
    type: "org:members:manage",
    description: "Revoke a pending invitation.",
  },
  {
    name: "GET / POST /api/v1/clients, GET / PATCH / DELETE /api/v1/clients/:clientId",
    type: "app admin (org-scoped clients: org:manage)",
    description:
      "Static OAuth clients (public PKCE apps or confidential agents); GET /api/v1/orgs/:orgId/clients lists one org's. A client is held to its scopes (at authorization and device login) and its allowed_resources (at code exchange and refresh, else invalid_target).",
  },
];

const BUILTIN_PERMS: OptionRow[] = [
  {
    name: "org:manage",
    type: "built-in",
    description: "Update organization settings and metadata, or delete the organization.",
  },
  {
    name: "org:members:manage",
    type: "built-in",
    description: "Add, update, deactivate or remove members; create, list and revoke invitations.",
  },
  {
    name: "org:roles:manage",
    type: "built-in",
    description: "Create, update or delete org custom roles (org-*).",
  },
];

function DocsOrgsPage() {
  const meQuery = useQuery({
    queryKey: ["me"],
    queryFn: () => getMeFn(),
  });
  const base = meQuery.data?.issuer || DEFAULT_DOCS_ISSUER;

  return (
    <div className="space-y-6">
      <DocsPageHeader title="Management API & Organizations" badge="Multi-tenant · No API keys">
        <p>
          Your web app manages organizations, members, roles, invitations and static OAuth clients
          through <C>{`${base}/api/v1`}</C>. It authenticates with an app token obtained with its
          origin key, so there is no API key to store, and it can act for one of its users to apply
          that user&apos;s permissions.
        </p>
      </DocsPageHeader>

      <ProseCard title="App token">
        <p>
          <C>POST /oauth/token</C> with <C>grant_type=client_credentials</C> and your client
          assertion returns <C>{`{ "access_token": "bapp_...", "token_type": "Bearer", "expires_in": 600 }`}</C>.
          Send it as <C>Authorization: Bearer bapp_...</C>. It lasts 10 minutes and only while the
          key that signed the assertion is still in your <C>bouncer.json</C>.
        </p>
        <p>
          The TypeScript SDK does this for you (<C>getAppToken()</C>): it caches the token until a
          minute before it expires and retries once with a new one on 401. User access tokens are
          not accepted by the management API.
        </p>
      </ProseCard>

      <ProseCard title="Acting for a user">
        <p>
          Without extra headers a call runs as the app, with full control of the app&apos;s
          organizations. Add <C>Bouncer-Act-Sub: &lt;sub&gt;</C> (the user&apos;s <C>sub</C> from
          their ID token) to run it with that user&apos;s permissions: their organizations, their
          org roles, and an org they create makes them its admin. In the SDK, pass{" "}
          <C>{`{ actSub }`}</C>.
        </p>
        <p>
          Users listed in your policy&apos;s <C>admins</C> act with app-level rights. A{" "}
          <C>sub</C> Bouncer never issued to your app is rejected with{" "}
          <C>403 invalid_act_sub</C>; a waitlisted or denied user, an unclaimed temporary account,
          or a user under your policy&apos;s <C>min_age</C> with <C>403 forbidden</C>.
        </p>
        <p>
          Organizations an unclaimed temporary account created carry <C>temporary: true</C> and{" "}
          <C>temporary_expires_at</C> (Unix seconds); they become ordinary organizations when the
          account is claimed and are deleted with it otherwise.
        </p>
      </ProseCard>

      <CodeCard title="TypeScript" code={TS_MANAGEMENT} />
      <CodeCard title="HTTP" code={managementRequests(base)} />

      <CodeCard
        title="Enable organizations and roles"
        description="Policy options, sealed into bouncer.json with the rest of your policy."
        code={ORG_CONFIG_SNIPPET}
      />

      <ProseCard
        title="Sign-in and org selection"
        description={
          <>
            How Bouncer picks the active organization on <C>/oauth/authorize</C> when{" "}
            <C>orgs: true</C>.
          </>
        }
      >
        <p>
          <strong className="text-foreground">An organization per work domain</strong> (
          <C>autoDomainOrgs</C>, on by default with <C>orgs: true</C>): the first user from a work
          email domain (say <C>alice@acme.com</C>) gets a new organization and is its admin;
          everyone else from <C>acme.com</C> joins it with the default role. Consumer mail
          (gmail.com, outlook.com, icloud.com, …) never gets one, and nor does a domain one of
          your organizations already lists in <C>domains</C>. The organization is called{" "}
          <C>Team</C> and carries <C>auto_domain_org: true</C>; Bouncer never tells your app the
          domain, so prompt its admin to rename it (<C>PATCH /api/v1/orgs/:orgId</C>). Its admin
          is admin of that organization only, never of your app (<C>app_role</C>), and its
          invitations do not let people past your waitlist.
        </p>
        <p>
          <strong className="text-foreground">Domain auto-join:</strong> if an organization claims
          the user&apos;s verified email domain with <C>auto_join_domains: true</C>, Bouncer adds
          them as an active member with the default role. Like creating a domain organization,
          this happens when the user approves the sign-in, never before; existing memberships
          (inactive ones too) are left as they are.
        </p>
        <p>
          <strong className="text-foreground">Members who signed in before:</strong> when an
          organization starts auto-joining a domain (created or updated with <C>domains</C> and{" "}
          <C>auto_join_domains: true</C>, or a new domain organization), Bouncer adds the
          domain&apos;s existing app members in the background, without a new sign-in: approved
          members only (never anyone on your waitlist), with the default role, leaving existing
          memberships as they are. A session with no organization moves into the user&apos;s only
          organization at its next refresh (with several, it stays without one until they pick), so
          expect <C>orgId</C> to appear on a session mid-life.
        </p>
        <p>
          <strong className="text-foreground">No organization:</strong> the user signs in without{" "}
          <C>org_id</C>, so your app can show onboarding and create one acting for them.
        </p>
        <p>
          <strong className="text-foreground">One organization, or an organizationId hint:</strong>{" "}
          selected automatically. Pass <C>organizationId</C> to <C>createAuthorizationUrl()</C> to
          target one.
        </p>
        <p>
          <strong className="text-foreground">Several:</strong> Bouncer shows an organization
          picker.
        </p>
        <p>
          <strong className="text-foreground">CLIs and MCP clients (device login):</strong> the
          same rules on <C>/device</C>, and the approved login carries the chosen{" "}
          <C>org_id</C>. Pass <C>organizationId</C> to <C>startDeviceLogin()</C> to target one.
        </p>
        <p>
          <strong className="text-foreground">Switching:</strong>{" "}
          <C>{`bouncer.refresh({ refreshToken, organizationId })`}</C> issues tokens for another
          of the user&apos;s organizations; later refreshes keep it and re-check membership and
          permissions.
        </p>
      </ProseCard>

      <CodeCard title="Orgs, custom roles, invitations and switching" code={ORG_WORKFLOW_SNIPPET} />

      <OptionList
        title="REST API"
        description="The second column is what an acting user needs; the app itself (and app admins) may do everything."
        rows={REST_ENDPOINTS}
      />
      <OptionList
        title="Built-in permissions (granted to admin unless your roles override them)"
        rows={BUILTIN_PERMS}
      />
      <ManagementErrorList />
    </div>
  );
}
