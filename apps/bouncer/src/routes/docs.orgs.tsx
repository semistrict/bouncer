import { createFileRoute } from "@tanstack/react-router";
import { CodeCard, OptionList, type OptionRow } from "@/components/DocsContent";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";

export const Route = createFileRoute("/docs/orgs")({
  component: DocsOrgsPage,
});

const ORG_CONFIG_SNIPPET = `import { BouncerClient } from "@bouncer/client";

const bouncer = new BouncerClient({
  origin: "https://saas.example.com",
  redirectUri: "https://saas.example.com/auth/callback",
  orgs: true,                   // Enable org picker + org JWT claims
  defaultRole: "member",        // Fallback role on invite, auto-join, or custom role deletion
  multipleRoles: true,          // Allow multiple roles per org membership (optional)
  offlineAccess: true,          // Required for refresh-token org switching
  roles: {
    admin: ["org:manage", "org:members:manage", "org:roles:manage", "posts:write", "posts:read"],
    editor: ["posts:write", "posts:read"],
    member: ["posts:read"],
  },
});

// After exchangeCode() or refresh():
// auth.user => {
//   sub: "usr_...",
//   orgId: "org_...",
//   orgName: "Acme Corp",
//   role: "editor",
//   roles: ["editor", "org-billing-auditor"],
//   permissions: ["billing:read", "posts:read", "posts:write"],
//   isAdmin: false,
// }`;

const ORG_MANAGEMENT_SNIPPET = `// 1. Create an organization (caller becomes active admin)
const org = await bouncer.createOrg(accessToken, {
  name: "Acme Corp",
  domains: ["acme.com"],
  auto_join_domains: true, // JIT auto-join for verified @acme.com users
});

// 2. Create an organization-scoped custom role ("org-*" prefix enforced)
await bouncer.upsertOrgRole(accessToken, org.id, {
  slug: "org-billing-auditor",
  name: "Billing Auditor",
  permissions: ["billing:read"],
});

// 3. Invite a teammate (emails link to /invite?token=...; returns masked hint only)
const invite = await bouncer.createOrgInvitation(accessToken, org.id, {
  email: "bob@partner.com",
  role_slugs: ["editor", "org-billing-auditor"],
});

// 4. Switch active organization without re-authenticating
const switched = await bouncer.refresh({
  refreshToken: saved.refreshToken,
  organizationId: org.id,
});`;

const REST_ENDPOINTS: OptionRow[] = [
  {
    name: "GET /api/v1/orgs",
    type: "Bearer access_token",
    description: "List all organizations the caller belongs to in this app, with memberships and resolved permissions.",
  },
  {
    name: "POST /api/v1/orgs",
    type: "Bearer access_token",
    description:
      "Create an organization ({ name, slug?, domains?, auto_join_domains?, metadata? }). Caller becomes active admin.",
  },
  {
    name: "GET / PATCH / DELETE /api/v1/orgs/:orgId",
    type: "org:manage (for PATCH/DELETE)",
    description: "Inspect, update domains/auto-join/metadata, or permanently delete an organization.",
  },
  {
    name: "GET / POST /api/v1/orgs/:orgId/members",
    type: "org:members:manage (for POST)",
    description:
      "List members (returns pairwise user_sub, never emails) or add/upsert a member by email with role_slug / role_slugs / status / custom_attributes.",
  },
  {
    name: "PATCH / DELETE /api/v1/orgs/:orgId/members/:memberId",
    type: "org:members:manage",
    description:
      'Update roles, custom_attributes, or status ("active" | "inactive" | "pending"), or remove a member. Setting "inactive" immediately blocks token refreshes.',
  },
  {
    name: "GET / POST /api/v1/orgs/:orgId/roles",
    type: "org:roles:manage (for POST)",
    description:
      'List environment roles + org custom roles, or upsert an org-scoped custom role (prefixed with "org-").',
  },
  {
    name: "DELETE /api/v1/orgs/:orgId/roles/:slug",
    type: "org:roles:manage",
    description:
      "Delete an org-scoped custom role. Members holding it have it removed cleanly and fall back to defaultRole if none remain.",
  },
  {
    name: "GET / POST /api/v1/orgs/:orgId/invitations",
    type: "org:members:manage",
    description:
      "List invitations (returns masked invited_hint, never raw emails) or send an email invite linking to /invite?token=....",
  },
  {
    name: "DELETE /api/v1/orgs/:orgId/invitations/:id",
    type: "org:members:manage",
    description: "Revoke a pending organization invitation.",
  },
];

const BUILTIN_PERMS: OptionRow[] = [
  {
    name: "org:manage",
    type: "Built-in",
    description: "Update organization settings/domains/metadata or delete the organization.",
  },
  {
    name: "org:members:manage",
    type: "Built-in",
    description: "Add, update, deactivate, or remove members and create/list/revoke invitations.",
  },
  {
    name: "org:roles:manage",
    type: "Built-in",
    description: "Create, update, or delete organization-scoped custom roles (org-*).",
  },
];

function DocsOrgsPage() {
  return (
    <div className="space-y-6">
      <div className="space-y-2">
        <Badge variant="warning">Multi-tenant · Zero Secrets · Privacy-first</Badge>
        <h1 className="font-display text-3xl tracking-tight">Organizations, Roles &amp; Permissions</h1>
        <p className="text-sm text-muted-foreground leading-relaxed max-w-2xl">
          Build multi-tenant B2B apps without registering apps, storing API keys, or leaking user
          emails. Declare environment roles in your client config, manage organizations and custom
          roles via Bearer-authenticated REST APIs, and trust signed{" "}
          <code className="font-mono text-foreground">org_id</code>,{" "}
          <code className="font-mono text-foreground">roles</code>, and{" "}
          <code className="font-mono text-foreground">permissions</code> claims straight out of the
          ML-DSA-65 <code className="font-mono text-foreground">id_token</code>.
        </p>
      </div>

      <CodeCard
        title="1. Enable orgs and environment RBAC"
        description="Committed cryptographically inside bouncer_policy and verified automatically via policy_hash."
        code={ORG_CONFIG_SNIPPET}
      />

      <Card>
        <CardHeader>
          <CardTitle className="text-base">Sign-in &amp; Org Selection Lifecycle</CardTitle>
          <CardDescription>
            How Bouncer resolves the active organization on{" "}
            <code className="font-mono text-foreground">/oauth/authorize</code> when{" "}
            <code className="font-mono text-foreground">orgs: true</code>.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-2.5 text-sm text-muted-foreground leading-relaxed break-words">
          <p>
            <strong className="text-foreground">JIT Domain Auto-Join:</strong> If any organization
            in your app claims the user&apos;s verified email domain with{" "}
            <code className="font-mono text-foreground">auto_join_domains: true</code>, Bouncer
            automatically creates an active membership with{" "}
            <code className="font-mono text-foreground">defaultRole</code> before selection.
          </p>
          <p>
            <strong className="text-foreground">0 organizations:</strong> User signs in cleanly
            with no <code className="font-mono text-foreground">org_id</code> claim so your app can
            show an onboarding flow and call{" "}
            <code className="font-mono text-foreground">bouncer.createOrg(accessToken, ...)</code>.
          </p>
          <p>
            <strong className="text-foreground">1 organization (or organizationId hint):</strong>{" "}
            Selected automatically without extra friction. Pass{" "}
            <code className="font-mono text-foreground">organizationId</code> to{" "}
            <code className="font-mono text-foreground">createAuthorizationUrl()</code> to target a
            specific workspace directly.
          </p>
          <p>
            <strong className="text-foreground">2+ organizations:</strong> Bouncer presents a built-in
            Organization Picker on the consent screen so the user picks which workspace to enter.
          </p>
          <p>
            <strong className="text-foreground">Org Switching via Refresh Token:</strong> Call{" "}
            <code className="font-mono text-foreground">
              bouncer.refresh({`{ refreshToken, organizationId }`})
            </code>{" "}
            to mint a fresh ML-DSA-65 <code className="font-mono text-foreground">id_token</code> scoped
            to another organization the user belongs to. Subsequent refreshes without{" "}
            <code className="font-mono text-foreground">organizationId</code> remember the active
            org and re-evaluate live membership status and permissions.
          </p>
        </CardContent>
      </Card>

      <CodeCard
        title="2. Manage orgs, custom roles, invitations &amp; switching"
        description="Every API call authenticates with the user's Bearer access_token — no separate management API key."
        code={ORG_MANAGEMENT_SNIPPET}
      />

      <OptionList title="REST API Reference" rows={REST_ENDPOINTS} />
      <OptionList
        title="Built-in Admin Permissions (granted automatically to 'admin' unless overridden)"
        rows={BUILTIN_PERMS}
      />
    </div>
  );
}
