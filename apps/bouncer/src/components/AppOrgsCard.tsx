import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Copy, Mail, RefreshCw, SearchCheck, UserPlus, XCircle } from "lucide-react";
import { useRef, useState } from "react";
import { Alert } from "@/components/ui/alert";
import { QueryStatus, countOf, hasData } from "@/components/QueryStatus";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import type { OrgAutoJoinCheck } from "@/lib/org-backfill";
import {
  checkOrgAutoJoinFn,
  createAppOrgInvitationFn,
  getAppOrgsFn,
  requestOrgBackfillFn,
  revokeAppOrgInvitationFn,
} from "@/lib/server-fns";
import { formatRelativeTime } from "@/lib/utils";

type AppOrg = Awaited<ReturnType<typeof getAppOrgsFn>>["orgs"][number];

/**
 * App console: the app's organizations, invitations, member counts, and auto-join backfill
 * (docs/auto-join-backfill-design.md). Counts only for members; members are listed by the
 * management API. `viewerId` (the signed-in user) scopes the cached list: what the superadmin
 * sees (an auto domain org's domain) is never shown to the next account in the same tab.
 */
export function AppOrgsCard({ appId, viewerId }: { appId: string; viewerId: string }) {
  const queryClient = useQueryClient();
  const orgsQuery = useQuery({
    queryKey: ["app-orgs", viewerId, appId],
    queryFn: () => getAppOrgsFn({ data: { appId } }),
  });
  const orgs = orgsQuery.data?.orgs ?? [];
  const multipleRoles = orgsQuery.data?.multipleRoles ?? false;
  const policyDefaultRole = orgsQuery.data?.defaultRole ?? "member";

  const [selectedOrgId, setSelectedOrgId] = useState("");
  const [inviteEmail, setInviteEmail] = useState("");
  const [inviteRoleSlugs, setInviteRoleSlugs] = useState<string[] | null>(null);
  const [inviteExpiresInDays, setInviteExpiresInDays] = useState(7);
  const [inviteSendEmail, setInviteSendEmail] = useState(true);
  const [createdInvite, setCreatedInvite] = useState<{
    id: string;
    orgName: string;
    email: string;
    roleSlugs: string[];
    acceptInvitationUrl: string;
    emailRequested: boolean;
    emailSent: boolean;
  } | null>(null);
  const [copiedInviteUrl, setCopiedInviteUrl] = useState(false);
  const emailInputRef = useRef<HTMLInputElement>(null);

  const effectiveOrgId = orgs.some((o) => o.id === selectedOrgId)
    ? selectedOrgId
    : (orgs[0]?.id ?? "");
  const selectedOrg = orgs.find((o) => o.id === effectiveOrgId) ?? null;
  const availableRoleSlugs = new Set(selectedOrg?.availableRoles.map((r) => r.slug) ?? []);
  const defaultRoleSlug =
    selectedOrg?.availableRoles.find((r) => r.isDefault)?.slug ??
    policyDefaultRole ??
    selectedOrg?.availableRoles[0]?.slug ??
    "member";
  const filteredRoleSlugs =
    inviteRoleSlugs === null
      ? [defaultRoleSlug]
      : inviteRoleSlugs.filter((slug) => availableRoleSlugs.has(slug));
  const effectiveRoleSlugs =
    !multipleRoles && filteredRoleSlugs.length === 0 ? [defaultRoleSlug] : filteredRoleSlugs;

  const createInviteMutation = useMutation({
    mutationFn: (vars: {
      orgId: string;
      email: string;
      roleSlugs: string[];
      expiresInDays: number;
      sendEmail: boolean;
    }) =>
      createAppOrgInvitationFn({
        data: {
          appId,
          orgId: vars.orgId,
          email: vars.email,
          roleSlugs: vars.roleSlugs,
          expiresInDays: vars.expiresInDays,
          sendEmail: vars.sendEmail,
        },
      }),
    onSuccess: async (res) => {
      setInviteEmail("");
      setCopiedInviteUrl(false);
      setCreatedInvite({
        id: res.id,
        orgName: res.orgName,
        email: res.email,
        roleSlugs: res.roleSlugs,
        acceptInvitationUrl: res.acceptInvitationUrl,
        emailRequested: res.emailRequested,
        emailSent: res.emailSent,
      });
      await queryClient.invalidateQueries({ queryKey: ["app-orgs", viewerId, appId] });
    },
  });

  return (
    <div className="space-y-4">
      {createdInvite && (
        <Card className="brutal-card-accent" data-testid="org-invite-created-banner">
          <CardHeader className="pb-3">
            <CardTitle className="text-base flex items-center gap-2">
              <Mail className="size-4" />
              Invitation created for {createdInvite.email}
            </CardTitle>
            <CardDescription>
              Invited to <strong className="text-foreground">{createdInvite.orgName}</strong> as{" "}
              <code className="font-mono">{createdInvite.roleSlugs.join(", ")}</code>.{" "}
              {createdInvite.emailSent
                ? "An invitation email was sent, or you can copy the link below directly."
                : createdInvite.emailRequested
                  ? "The invitation email could not be sent — share the invite link below directly."
                  : "Email sending was skipped — share the invite link below directly."}
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-2.5">
            <div className="rounded-md border-2 border-border bg-muted px-3 py-2 text-xs font-mono break-all">
              <span className="text-muted-foreground">invite_url: </span>
              <span data-testid="org-invite-accept-url">{createdInvite.acceptInvitationUrl}</span>
            </div>
            <div className="flex items-center gap-2">
              <Button
                size="sm"
                variant="outline"
                data-testid="copy-org-invite-url"
                onClick={async () => {
                  await navigator.clipboard?.writeText(createdInvite.acceptInvitationUrl);
                  setCopiedInviteUrl(true);
                }}
              >
                <Copy className="size-3.5" />
                {copiedInviteUrl ? "Copied" : "Copy invite link"}
              </Button>
              <Button size="sm" variant="ghost" onClick={() => setCreatedInvite(null)}>
                Dismiss
              </Button>
            </div>
          </CardContent>
        </Card>
      )}

      {hasData(orgsQuery) && orgs.length > 0 && selectedOrg && (
        <Card data-testid="org-invite-form-card">
          <CardHeader className="pb-4">
            <CardTitle className="text-base">Invite someone to an organization</CardTitle>
            <CardDescription>
              Sends an invitation link to <code className="font-mono">/invite</code>. When
              accepted, the user joins the organization with the selected role
              {multipleRoles ? "s" : ""}. Joining also approves them for this app, unless an
              admin denied them or the organization is an auto domain organization (which never
              gets anyone past the app&apos;s waitlist).
            </CardDescription>
          </CardHeader>
          <CardContent>
            <form
              className="space-y-4"
              onSubmit={(e) => {
                e.preventDefault();
                if (!selectedOrg || effectiveRoleSlugs.length === 0) return;
                createInviteMutation.mutate({
                  orgId: selectedOrg.id,
                  email: inviteEmail,
                  roleSlugs: effectiveRoleSlugs,
                  expiresInDays: inviteExpiresInDays,
                  sendEmail: inviteSendEmail,
                });
              }}
            >
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div className="space-y-1.5">
                  <Label htmlFor="org-invite-org">Organization</Label>
                  <select
                    id="org-invite-org"
                    data-testid="org-invite-org-select"
                    value={effectiveOrgId}
                    onChange={(e) => {
                      setSelectedOrgId(e.target.value);
                      setInviteRoleSlugs(null);
                    }}
                    className="flex h-9 w-full rounded-md border-2 border-border bg-background px-3 py-1 text-sm"
                  >
                    {orgs.map((o) => (
                      <option key={o.id} value={o.id}>
                        {o.name} ({o.id})
                      </option>
                    ))}
                  </select>
                </div>

                <div className="space-y-1.5">
                  <Label htmlFor="org-invite-email">Email</Label>
                  <Input
                    ref={emailInputRef}
                    id="org-invite-email"
                    type="email"
                    placeholder="teammate@example.com"
                    value={inviteEmail}
                    onChange={(e) => setInviteEmail(e.target.value)}
                    data-testid="org-invite-email-input"
                    required
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div className="space-y-1.5">
                  <Label htmlFor="org-invite-role">{multipleRoles ? "Roles" : "Role"}</Label>
                  {multipleRoles ? (
                    <div className="flex flex-wrap gap-3 rounded-md border-2 border-border bg-background px-3 py-2">
                      {selectedOrg.availableRoles.map((role) => {
                        const checked = effectiveRoleSlugs.includes(role.slug);
                        return (
                          <div key={role.slug} className="flex items-center gap-2">
                            <Checkbox
                              id={`org-invite-role-${role.slug}`}
                              data-testid={`org-invite-role-checkbox-${role.slug}`}
                              checked={checked}
                              onCheckedChange={(v) => {
                                const next =
                                  v === true
                                    ? Array.from(new Set([...effectiveRoleSlugs, role.slug]))
                                    : effectiveRoleSlugs.filter((s) => s !== role.slug);
                                setInviteRoleSlugs(next);
                              }}
                            />
                            <Label
                              htmlFor={`org-invite-role-${role.slug}`}
                              className="text-xs font-mono cursor-pointer"
                            >
                              {role.slug}
                              {role.type === "organization" ? " (custom)" : ""}
                            </Label>
                          </div>
                        );
                      })}
                    </div>
                  ) : (
                    <select
                      id="org-invite-role"
                      data-testid="org-invite-role-select"
                      value={effectiveRoleSlugs[0] ?? defaultRoleSlug}
                      onChange={(e) => setInviteRoleSlugs([e.target.value])}
                      className="flex h-9 w-full rounded-md border-2 border-border bg-background px-3 py-1 text-sm font-mono"
                    >
                      {selectedOrg.availableRoles.map((role) => (
                        <option key={role.slug} value={role.slug}>
                          {role.slug}
                          {role.type === "organization"
                            ? " (custom)"
                            : role.isDefault
                              ? " (default)"
                              : ""}
                        </option>
                      ))}
                    </select>
                  )}
                  {multipleRoles && effectiveRoleSlugs.length === 0 && (
                    <p className="text-xs text-destructive">Select at least one role.</p>
                  )}
                </div>

                <div className="space-y-1.5">
                  <Label htmlFor="org-invite-expires">Expires in</Label>
                  <select
                    id="org-invite-expires"
                    data-testid="org-invite-expires-select"
                    value={String(inviteExpiresInDays)}
                    onChange={(e) => setInviteExpiresInDays(Number(e.target.value))}
                    className="flex h-9 w-full rounded-md border-2 border-border bg-background px-3 py-1 text-sm"
                  >
                    <option value="1">1 day</option>
                    <option value="3">3 days</option>
                    <option value="7">7 days</option>
                    <option value="14">14 days</option>
                    <option value="30">30 days</option>
                  </select>
                </div>
              </div>

              <div className="flex items-center gap-2">
                <Checkbox
                  id="org-invite-send-email"
                  data-testid="org-invite-send-email"
                  checked={inviteSendEmail}
                  onCheckedChange={(v) => setInviteSendEmail(v === true)}
                />
                <Label
                  htmlFor="org-invite-send-email"
                  className="text-xs text-muted-foreground cursor-pointer"
                >
                  Send invitation email
                </Label>
              </div>

              {createInviteMutation.error && (
                <Alert variant="destructive">
                  {createInviteMutation.error instanceof Error
                    ? createInviteMutation.error.message
                    : "Failed to create invitation"}
                </Alert>
              )}

              <Button
                type="submit"
                disabled={createInviteMutation.isPending || effectiveRoleSlugs.length === 0}
                data-testid="org-invite-submit"
              >
                <UserPlus className="size-4" />
                {createInviteMutation.isPending
                  ? "Sending…"
                  : inviteSendEmail
                    ? "Send Invitation"
                    : "Create Invitation"}
              </Button>
            </form>
          </CardContent>
        </Card>
      )}

      <Card data-testid="app-orgs-card">
        <CardHeader>
          <CardTitle className="text-base">
            Organizations ({countOf(orgsQuery, orgs.length)})
          </CardTitle>
          <CardDescription>
            An organization with auto-join takes in its email domains&apos; app members: at
            sign-in, and, for members who signed in before it did, by a backfill that runs in the
            background.
          </CardDescription>
        </CardHeader>
        <CardContent className="divide-y">
          <QueryStatus query={orgsQuery} what="organizations" testId="app-orgs" />
          {hasData(orgsQuery) && orgs.length === 0 && (
            <p className="text-sm text-muted-foreground">No organizations yet.</p>
          )}
          {orgs.map((org) => (
            <OrgRow
              key={org.id}
              appId={appId}
              viewerId={viewerId}
              org={org}
              canCheck={orgsQuery.data!.canCheck}
              showInviteShortcut={orgs.length > 1}
              onInvitationRevoked={(id) =>
                // A revoked link must not stay on offer in the banner.
                setCreatedInvite((created) => (created?.id === id ? null : created))
              }
              onSelectForInvite={() => {
                setSelectedOrgId(org.id);
                setInviteRoleSlugs(null);
                emailInputRef.current?.focus();
              }}
            />
          ))}
        </CardContent>
      </Card>
    </div>
  );
}

function OrgRow({
  appId,
  viewerId,
  org,
  canCheck,
  showInviteShortcut,
  onInvitationRevoked,
  onSelectForInvite,
}: {
  appId: string;
  viewerId: string;
  org: AppOrg;
  canCheck: boolean;
  showInviteShortcut: boolean;
  onInvitationRevoked: (invitationId: string) => void;
  onSelectForInvite: () => void;
}) {
  const queryClient = useQueryClient();
  const backfillMutation = useMutation({
    mutationFn: () => requestOrgBackfillFn({ data: { appId, orgId: org.id } }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["app-orgs", viewerId, appId] }),
  });
  const revokeInviteMutation = useMutation({
    mutationFn: (invitationId: string) =>
      revokeAppOrgInvitationFn({ data: { appId, orgId: org.id, invitationId } }),
    onSuccess: (_res, invitationId) => {
      onInvitationRevoked(invitationId);
      return queryClient.invalidateQueries({ queryKey: ["app-orgs", viewerId, appId] });
    },
  });
  // The superadmin's check, kept by this row only (never in a shared cache).
  const checkMutation = useMutation({ mutationFn: () => runCheck(appId, org.id) });
  const domains = [...org.domains, ...(org.autoDomain ? [org.autoDomain] : [])];
  const pendingInvitesCount = org.invitations.filter((inv) => inv.state === "pending").length;
  const error = backfillMutation.error ?? checkMutation.error ?? revokeInviteMutation.error;

  return (
    <div className="py-3 space-y-2.5 text-sm" data-testid={`app-org-${org.id}`}>
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
        <div className="min-w-0 space-y-0.5">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-medium">{org.name}</span>
            {org.autoDomainOrg && <Badge variant="secondary">auto domain org</Badge>}
            <Badge variant="outline">{org.autoJoinDomains ? "auto-join" : "no auto-join"}</Badge>
            {pendingInvitesCount > 0 && (
              <Badge variant="warning">
                {pendingInvitesCount} pending {pendingInvitesCount === 1 ? "invite" : "invites"}
              </Badge>
            )}
            {org.backfill && (
              <Badge
                variant={org.backfill.failures > 0 ? "destructive" : "warning"}
                data-testid={`app-org-backfill-${org.id}`}
              >
                {org.backfill.failures > 0
                  ? `backfill failing (${org.backfill.failures})`
                  : "backfill pending"}
              </Badge>
            )}
          </div>
          <div className="text-xs font-mono text-muted-foreground break-all">{org.id}</div>
          {domains.length > 0 && (
            <div className="text-xs text-muted-foreground break-all">{domains.join(", ")}</div>
          )}
          <div className="text-xs text-muted-foreground" data-testid={`app-org-members-${org.id}`}>
            {org.memberCount} {org.memberCount === 1 ? "member" : "members"}
            {org.backfill && ` · backfill requested ${formatRelativeTime(org.backfill.requestedAt)}`}
          </div>
        </div>
        <div className="flex flex-wrap gap-2 shrink-0">
          {showInviteShortcut && (
            <Button
              variant="outline"
              size="sm"
              onClick={onSelectForInvite}
              data-testid={`select-org-to-invite-${org.id}`}
            >
              <UserPlus className="size-3.5" />
              Invite
            </Button>
          )}
          {org.autoJoinDomains && (
            <>
              {canCheck && (
                <Button
                  variant="outline"
                  size="sm"
                  disabled={checkMutation.isPending}
                  onClick={() => checkMutation.mutate()}
                  data-testid={`app-org-check-button-${org.id}`}
                >
                  <SearchCheck className="size-3.5" />
                  {checkMutation.isPending ? "Checking…" : "Check"}
                </Button>
              )}
              <Button
                variant="outline"
                size="sm"
                onClick={() => backfillMutation.mutate()}
                disabled={backfillMutation.isPending}
                data-testid={`app-org-backfill-button-${org.id}`}
              >
                <RefreshCw className="size-3.5" />
                Add matching members now
              </Button>
            </>
          )}
        </div>
      </div>

      {error && (
        <Alert variant="destructive">{error instanceof Error ? error.message : "Failed"}</Alert>
      )}
      {canCheck && checkMutation.data && <CheckResult orgId={org.id} result={checkMutation.data} />}

      {org.invitations.length > 0 && (
        <div className="space-y-1.5 pt-1">
          <div className="text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">
            {org.moreInvitations
              ? `Invitations (open ones and the latest others)`
              : `Invitations (${org.invitations.length})`}
          </div>
          <div className="divide-y rounded-md border border-border px-3">
            {org.invitations.map((inv) => (
              <div
                key={inv.id}
                className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 py-2"
                data-testid={`org-invitation-row-${inv.id}`}
              >
                <div className="space-y-0.5 min-w-0">
                  <div className="flex items-center gap-1.5 flex-wrap">
                    <span className="font-mono text-xs truncate">{inv.email}</span>
                    <Badge
                      variant={
                        inv.state === "accepted"
                          ? "success"
                          : inv.state === "pending"
                            ? "warning"
                            : inv.state === "expired"
                              ? "destructive"
                              : "outline"
                      }
                      className="text-[10px]"
                      data-testid={`org-invitation-state-${inv.id}`}
                    >
                      {inv.state}
                    </Badge>
                    {inv.roleSlugs.map((slug) => (
                      <Badge
                        key={slug}
                        variant="secondary"
                        className="font-mono text-[10px]"
                      >
                        {slug}
                      </Badge>
                    ))}
                  </div>
                  <div className="text-[11px] text-muted-foreground">
                    Sent {formatRelativeTime(inv.createdAt)}
                    {inv.state === "accepted" && inv.acceptedAt
                      ? ` · Accepted ${formatRelativeTime(inv.acceptedAt)}`
                      : inv.state === "pending"
                        ? ` · Expires ${formatRelativeTime(inv.expiresAt)}`
                        : ""}
                  </div>
                </div>
                {inv.state === "pending" && (
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={() => revokeInviteMutation.mutate(inv.id)}
                    disabled={revokeInviteMutation.isPending}
                    data-testid={`revoke-org-invitation-${inv.id}`}
                  >
                    <XCircle className="size-3.5" />
                    Revoke
                  </Button>
                )}
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

/** Totals of a complete check, page by page (each page one server call). */
async function runCheck(appId: string, orgId: string): Promise<OrgAutoJoinCheck> {
  const total: OrgAutoJoinCheck = {
    candidates: 0,
    active: 0,
    kept: 0,
    missing: 0,
    excluded: { not_approved: 0, no_account: 0, email_changed: 0 },
  };
  let after: string | null = null;
  do {
    const page: Awaited<ReturnType<typeof checkOrgAutoJoinFn>> = await checkOrgAutoJoinFn({
      data: { appId, orgId, after },
    });
    total.candidates += page.counts.candidates;
    total.active += page.counts.active;
    total.kept += page.counts.kept;
    total.missing += page.counts.missing;
    for (const reason of Object.keys(total.excluded) as Array<keyof OrgAutoJoinCheck["excluded"]>) {
      total.excluded[reason] += page.counts.excluded[reason];
    }
    after = page.next;
  } while (after !== null);
  return total;
}

function CheckResult({ orgId, result }: { orgId: string; result: OrgAutoJoinCheck }) {
  const excluded = result.excluded;
  return (
    <div className="text-xs rounded border px-2.5 py-1.5" data-testid={`app-org-check-${orgId}`}>
      <span className={result.missing > 0 ? "font-semibold text-red-700 dark:text-red-400" : ""}>
        {result.missing} missing
      </span>
      {` · ${result.candidates} app members at its domains: ${result.active} active, ${result.kept} kept`}
      {` (inactive or pending) · not admitted: ${excluded.not_approved} not approved,`}
      {` ${excluded.no_account} without an account, ${excluded.email_changed} with a changed email`}
    </div>
  );
}
