import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, createFileRoute, useNavigate } from "@tanstack/react-router";
import {
  ArrowLeft,
  Bot,
  CheckCircle2,
  Clock,
  KeyRound,
  Plus,
  RefreshCw,
  ScrollText,
  Trash2,
  XCircle,
} from "lucide-react";
import { useEffect, useState } from "react";
import { AppHeader } from "@/components/AppHeader";
import { AppOrgsCard } from "@/components/AppOrgsCard";
import { AuditLogPanel } from "@/components/AuditLogPanel";
import { CopyButton } from "@/components/CopyButton";
import { QueryStatus } from "@/components/QueryStatus";
import { ImpersonationsCard } from "@/components/ImpersonationsCard";
import { Alert } from "@/components/ui/alert";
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
import { Separator } from "@/components/ui/separator";
import { Switch } from "@/components/ui/switch";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import {
  createAppOAuthClientFn,
  deleteAppFn,
  deleteAppOAuthClientFn,
  disablePrivateAppFn,
  getAppDetailFn,
  getMeFn,
  removeMemberFn,
  rotateAppOAuthClientSecretFn,
  setMemberStatusFn,
  updateAppFn,
} from "@/lib/server-fns";
import { formatRelativeTime } from "@/lib/utils";

export const Route = createFileRoute("/apps/$appId")({
  component: AppDetailPage,
});

function AppDetailPage() {
  const { appId } = Route.useParams();
  const navigate = useNavigate();
  const queryClient = useQueryClient();

  const meQuery = useQuery({
    queryKey: ["me"],
    queryFn: () => getMeFn(),
  });
  const viewerId = meQuery.data?.authenticated ? meQuery.data.user.id : null;

  const detailQuery = useQuery({
    queryKey: ["app-detail", appId, viewerId],
    queryFn: () => getAppDetailFn({ data: { appId } }),
  });

  const [statusFilter, setStatusFilter] = useState<"all" | "waitlisted" | "approved" | "denied">(
    "all",
  );

  const [allowRememberMe, setAllowRememberMe] = useState(true);

  // Static OAuth Client creation state
  const [newClientName, setNewClientName] = useState("");
  const [newClientId, setNewClientId] = useState("");
  const [newClientType, setNewClientType] = useState<"public" | "confidential">("confidential");
  const [grantAuthCode, setGrantAuthCode] = useState(false);
  const [grantRefreshToken, setGrantRefreshToken] = useState(false);
  const [grantClientCreds, setGrantClientCreds] = useState(true);
  const [newRedirectUris, setNewRedirectUris] = useState("");
  const [newScopes, setNewScopes] = useState("");
  const [newAllowedResources, setNewAllowedResources] = useState("");
  const [newClientOrgId, setNewClientOrgId] = useState("");
  const [newClientRole, setNewClientRole] = useState("member");
  const [newClientPermissions, setNewClientPermissions] = useState("");
  const [newAgentName, setNewAgentName] = useState("");
  const [newAgentKind, setNewAgentKind] = useState("");
  const [revealedSecret, setRevealedSecret] = useState<{
    clientId: string;
    clientSecret: string;
    label: string;
  } | null>(null);

  const app = detailQuery.data?.app;
  useEffect(() => {
    if (app) {
      setAllowRememberMe(app.allowRememberMe);
    }
  }, [app]);

  const statusMutation = useMutation({
    mutationFn: (vars: {
      memberId: string;
      status: "approved" | "waitlisted" | "denied";
    }) =>
      setMemberStatusFn({
        data: {
          appId,
          memberId: vars.memberId,
          status: vars.status,
          notifyEmail: true,
        },
      }),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: ["app-detail", appId] });
      await queryClient.invalidateQueries({ queryKey: ["app-audit-logs", appId] });
      await queryClient.invalidateQueries({ queryKey: ["apps"] });
    },
  });

  const removeMutation = useMutation({
    mutationFn: (memberId: string) => removeMemberFn({ data: { appId, memberId } }),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: ["app-detail", appId] });
      await queryClient.invalidateQueries({ queryKey: ["app-audit-logs", appId] });
      await queryClient.invalidateQueries({ queryKey: ["apps"] });
    },
  });

  const updateMutation = useMutation({
    mutationFn: () =>
      updateAppFn({
        data: {
          appId,
          allowRememberMe,
        },
      }),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: ["app-detail", appId] });
      await queryClient.invalidateQueries({ queryKey: ["app-audit-logs", appId] });
      await queryClient.invalidateQueries({ queryKey: ["apps"] });
    },
  });

  const deleteMutation = useMutation({
    mutationFn: () => deleteAppFn({ data: { appId } }),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: ["apps"] });
      await queryClient.invalidateQueries({ queryKey: ["global-audit-logs"] });
      await navigate({ to: "/" });
    },
  });

  const disableMutation = useMutation({
    mutationFn: () => disablePrivateAppFn({ data: { appId } }),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: ["app-detail", appId] });
    },
  });

  const createClientMutation = useMutation({
    mutationFn: () => {
      const grantTypes: string[] = [];
      if (grantAuthCode) grantTypes.push("authorization_code");
      if (grantRefreshToken) grantTypes.push("refresh_token");
      if (newClientType === "confidential" && grantClientCreds) {
        grantTypes.push("client_credentials");
      }
      return createAppOAuthClientFn({
        data: {
          appId,
          clientName: newClientName,
          clientId: newClientId.trim() || undefined,
          clientType: newClientType,
          orgId: newClientOrgId || null,
          grantTypes,
          redirectUris: newRedirectUris
            .split(/[\n,]+/)
            .map((s) => s.trim())
            .filter(Boolean),
          scopes: newScopes,
          allowedResources: newAllowedResources
            .split(/[\n,]+/)
            .map((s) => s.trim())
            .filter(Boolean),
          role: newClientRole.trim() || "member",
          permissions: newClientPermissions
            .split(/[\s,]+/)
            .map((s) => s.trim())
            .filter(Boolean),
          agentName: newAgentName.trim() || null,
          agentKind: newAgentKind.trim() || null,
        },
      });
    },
    onSuccess: async (res) => {
      setNewClientName("");
      setNewClientId("");
      setNewRedirectUris("");
      setNewScopes("");
      setNewAllowedResources("");
      setNewClientPermissions("");
      setNewAgentName("");
      setNewAgentKind("");
      if (res.clientSecret) {
        setRevealedSecret({
          clientId: res.clientId,
          clientSecret: res.clientSecret,
          label: `Created ${res.clientName}`,
        });
      }
      await queryClient.invalidateQueries({ queryKey: ["app-detail", appId] });
      await queryClient.invalidateQueries({ queryKey: ["app-audit-logs", appId] });
    },
  });

  const rotateClientSecretMutation = useMutation({
    mutationFn: (clientId: string) =>
      rotateAppOAuthClientSecretFn({ data: { appId, clientId } }),
    onSuccess: async (res) => {
      if (res.clientSecret) {
        setRevealedSecret({
          clientId: res.clientId,
          clientSecret: res.clientSecret,
          label: "Rotated client secret",
        });
      }
      await queryClient.invalidateQueries({ queryKey: ["app-detail", appId] });
      await queryClient.invalidateQueries({ queryKey: ["app-audit-logs", appId] });
    },
  });

  const deleteClientMutation = useMutation({
    mutationFn: (clientId: string) => deleteAppOAuthClientFn({ data: { appId, clientId } }),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: ["app-detail", appId] });
      await queryClient.invalidateQueries({ queryKey: ["app-audit-logs", appId] });
    },
  });

  if (detailQuery.isPending) {
    return (
      <div className="min-h-screen bg-background">
        <AppHeader me={meQuery.data} />
        <div className="mx-auto max-w-5xl px-4 py-12 text-sm text-muted-foreground">
          Loading…
        </div>
      </div>
    );
  }

  if (detailQuery.isError || !detailQuery.data) {
    return (
      <div className="min-h-screen bg-background">
        <AppHeader me={meQuery.data} />
        <div className="mx-auto max-w-2xl px-4 py-12 space-y-4">
          <Alert variant="destructive">
            {detailQuery.error instanceof Error
              ? detailQuery.error.message
              : "Could not load app"}
          </Alert>
          <Link to="/">
            <Button variant="outline">
              <ArrowLeft className="size-4" />
              Back to Console
            </Button>
          </Link>
        </div>
      </div>
    );
  }

  const { members, orgs, oauthClients } = detailQuery.data;
  const orgNameById = new Map(orgs.map((o) => [o.id, o.name]));
  const waitlistedCount = members.filter((m) => m.status === "waitlisted").length;
  const approvedCount = members.filter((m) => m.status === "approved").length;
  const deniedCount = members.filter((m) => m.status === "denied").length;
  const filteredMembers =
    statusFilter === "all" ? members : members.filter((m) => m.status === statusFilter);

  return (
    <div className="min-h-screen bg-background">
      <AppHeader me={meQuery.data} />

      <main className="mx-auto max-w-5xl px-4 sm:px-6 py-8 space-y-6">
        <div className="space-y-3">
          <Link
            to="/"
            className="inline-flex items-center gap-1.5 text-xs font-semibold text-muted-foreground hover:text-foreground"
          >
            <ArrowLeft className="size-3.5" />
            All apps
          </Link>

          <div className="space-y-1">
            <div className="flex items-center gap-2.5 flex-wrap">
              <h1 className="font-display text-2xl sm:text-3xl tracking-tight">{app!.name}</h1>
              {app!.isSystemApp && <Badge variant="outline">System</Badge>}
              {app!.isPrivate && (
                <Badge variant="warning" data-testid="app-private-badge">
                  Private · unverified
                </Badge>
              )}
              <Badge variant={app!.accessMode === "waitlist" ? "warning" : "success"}>
                {app!.accessMode === "waitlist" ? (
                  <>
                    <Clock className="size-3" />
                    Waitlist
                  </>
                ) : (
                  "Open"
                )}
              </Badge>
            </div>
            <p className="text-xs font-mono text-muted-foreground break-all">
              {app!.origin}
            </p>
            {app!.isPrivate && (
              <p
                className="text-xs font-mono text-muted-foreground break-all"
                data-testid="app-client-id"
              >
                {app!.clientId}
              </p>
            )}
          </div>
        </div>

        <Tabs defaultValue="members">
          <TabsList>
            <TabsTrigger value="members" data-testid="app-tab-members">
              Waitlist &amp; Members
              {waitlistedCount > 0 && (
                <Badge variant="warning" className="ml-2 px-1.5 py-0 text-[10px]">
                  {waitlistedCount}
                </Badge>
              )}
            </TabsTrigger>
            <TabsTrigger value="clients" data-testid="app-tab-clients">
              OAuth Clients
              {oauthClients.length > 0 && (
                <Badge variant="outline" className="ml-2 px-1.5 py-0 text-[10px]">
                  {oauthClients.length}
                </Badge>
              )}
            </TabsTrigger>
            <TabsTrigger value="orgs" data-testid="app-tab-orgs">
              Organizations
              {orgs.length > 0 && (
                <Badge variant="outline" className="ml-2 px-1.5 py-0 text-[10px]">
                  {orgs.length}
                </Badge>
              )}
            </TabsTrigger>
            <TabsTrigger value="audit" data-testid="app-tab-audit-logs">
              <ScrollText className="size-3.5 mr-1.5" />
              Audit Log
            </TabsTrigger>
            {(app!.impersonationSupported || app!.liveImpersonations > 0) && (
              <TabsTrigger value="impersonation" data-testid="app-tab-impersonation">
                Impersonation
              </TabsTrigger>
            )}
            <TabsTrigger value="settings" data-testid="app-tab-settings">
              Settings
            </TabsTrigger>
          </TabsList>

          {(app!.impersonationSupported || app!.liveImpersonations > 0) && (
            <TabsContent value="impersonation" className="space-y-4">
              <ImpersonationsCard appId={app!.id} />
            </TabsContent>
          )}

          <TabsContent value="members" className="space-y-4">
            <Card>
              <CardHeader className="pb-3 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 space-y-0">
                <div>
                  <CardTitle className="text-base">People ({members.length})</CardTitle>
                  <CardDescription>
                    Approve waitlisted users or revoke access anytime. To let people in without
                    waiting, Bouncer&apos;s superadmin can set a signup rule or use the global waitlist bypass.
                  </CardDescription>
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {(
                    [
                      ["all", `All (${members.length})`],
                      ["waitlisted", `Waitlist (${waitlistedCount})`],
                      ["approved", `Approved (${approvedCount})`],
                      ["denied", `Denied (${deniedCount})`],
                    ] as const
                  ).map(([key, label]) => (
                    <Button
                      key={key}
                      size="sm"
                      variant={statusFilter === key ? "default" : "outline"}
                      onClick={() => setStatusFilter(key)}
                    >
                      {label}
                    </Button>
                  ))}
                </div>
              </CardHeader>
              <CardContent className="divide-y">
                {filteredMembers.length === 0 ? (
                  <div className="py-8 text-center text-sm text-muted-foreground">
                    No users in this view yet.
                  </div>
                ) : (
                  filteredMembers.map((member) => (
                    <div
                      key={member.id}
                      className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 py-3 first:pt-0 last:pb-0"
                      data-testid={`member-row-${member.email}`}
                    >
                      <div className="space-y-0.5 min-w-0">
                        <div className="flex items-center gap-2 flex-wrap">
                          <span className="font-mono text-sm truncate">{member.email}</span>
                          <Badge
                            variant={
                              member.status === "approved"
                                ? "success"
                                : member.status === "waitlisted"
                                  ? "warning"
                                  : "destructive"
                            }
                            data-testid={`member-status-${member.email}`}
                          >
                            {member.status}
                          </Badge>
                          {member.isAdmin && <Badge variant="outline">admin</Badge>}
                        </div>
                        <div className="text-xs text-muted-foreground">
                          Updated {formatRelativeTime(member.updatedAt)}
                          {member.note ? ` · ${member.note}` : ""}
                        </div>
                      </div>

                      <div className="flex items-center gap-1.5 shrink-0">
                        {member.status !== "approved" && (
                          <Button
                            size="sm"
                            onClick={() =>
                              statusMutation.mutate({
                                memberId: member.id,
                                status: "approved",
                              })
                            }
                            disabled={statusMutation.isPending}
                            data-testid={`approve-member-${member.email}`}
                          >
                            <CheckCircle2 className="size-3.5" />
                            Approve
                          </Button>
                        )}
                        {member.status !== "denied" && (
                          <Button
                            size="sm"
                            variant="outline"
                            onClick={() =>
                              statusMutation.mutate({
                                memberId: member.id,
                                status: "denied",
                              })
                            }
                            disabled={statusMutation.isPending}
                            data-testid={`deny-member-${member.email}`}
                          >
                            <XCircle className="size-3.5" />
                            Deny
                          </Button>
                        )}
                        <Button
                          size="icon"
                          variant="ghost"
                          onClick={() => removeMutation.mutate(member.id)}
                          disabled={removeMutation.isPending}
                          title="Remove"
                        >
                          <Trash2 className="size-3.5 text-muted-foreground" />
                        </Button>
                      </div>
                    </div>
                  ))
                )}
              </CardContent>
            </Card>
          </TabsContent>

          <TabsContent value="orgs" className="space-y-4">
            {meQuery.data?.user ? (
              // Keyed by viewer and app: a late answer to the previous account's invite never
              // lands in this one's banner.
              <AppOrgsCard
                key={`${meQuery.data.user.id}:${appId}`}
                appId={appId}
                viewerId={meQuery.data.user.id}
              />
            ) : (
              <QueryStatus query={meQuery} what="your account" testId="app-orgs-viewer" />
            )}
          </TabsContent>

          <TabsContent value="clients" className="space-y-4">
            {revealedSecret && (
              <Card className="brutal-card-accent" data-testid="oauth-client-secret-banner">
                <CardHeader className="pb-3">
                  <CardTitle className="text-base flex items-center gap-2">
                    <KeyRound className="size-4" />
                    {revealedSecret.label} — copy secret now
                  </CardTitle>
                  <CardDescription>
                    This client secret is shown only once. Store it securely in your runtime or
                    agent configuration.
                  </CardDescription>
                </CardHeader>
                <CardContent className="space-y-2.5">
                  <div className="rounded-md border-2 border-border bg-muted px-3 py-2 text-xs font-mono space-y-1 break-all">
                    <div>
                      <span className="text-muted-foreground">client_id: </span>
                      <span data-testid="revealed-client-id">{revealedSecret.clientId}</span>
                    </div>
                    <div>
                      <span className="text-muted-foreground">client_secret: </span>
                      <span data-testid="revealed-client-secret">
                        {revealedSecret.clientSecret}
                      </span>
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    <CopyButton value={revealedSecret.clientSecret} label="Copy secret" />
                    <Button size="sm" variant="ghost" onClick={() => setRevealedSecret(null)}>
                      Dismiss
                    </Button>
                  </div>
                </CardContent>
              </Card>
            )}

            <Card>
              <CardHeader className="pb-4">
                <CardTitle className="text-base">Register static OAuth 2.1 / Agent client</CardTitle>
                <CardDescription>
                  Create a public PKCE client or a confidential client with{" "}
                  <code className="font-mono">client_credentials</code> for headless agents calling
                  MCP servers.
                </CardDescription>
              </CardHeader>
              <CardContent>
                <form
                  className="space-y-4"
                  onSubmit={(e) => {
                    e.preventDefault();
                    createClientMutation.mutate();
                  }}
                >
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <div className="space-y-1.5">
                      <Label htmlFor="oauth-client-name">Client name</Label>
                      <Input
                        id="oauth-client-name"
                        data-testid="oauth-client-name-input"
                        placeholder="Pi Durable Agent"
                        value={newClientName}
                        onChange={(e) => setNewClientName(e.target.value)}
                        required
                      />
                    </div>
                    <div className="space-y-1.5">
                      <Label htmlFor="oauth-client-id">Custom client_id (optional)</Label>
                      <Input
                        id="oauth-client-id"
                        data-testid="oauth-client-id-input"
                        placeholder="Auto-generated cli_..."
                        value={newClientId}
                        onChange={(e) => setNewClientId(e.target.value)}
                      />
                    </div>
                  </div>

                  <div className="space-y-1.5">
                    <Label>Client type</Label>
                    <div className="flex flex-wrap gap-2">
                      <Button
                        type="button"
                        size="sm"
                        variant={newClientType === "confidential" ? "default" : "outline"}
                        data-testid="oauth-client-type-confidential"
                        onClick={() => {
                          setNewClientType("confidential");
                          setGrantClientCreds(true);
                        }}
                      >
                        <Bot className="size-3.5" />
                        Confidential / Agent (client_secret)
                      </Button>
                      <Button
                        type="button"
                        size="sm"
                        variant={newClientType === "public" ? "default" : "outline"}
                        data-testid="oauth-client-type-public"
                        onClick={() => {
                          setNewClientType("public");
                          setGrantClientCreds(false);
                          setGrantAuthCode(true);
                          setGrantRefreshToken(true);
                        }}
                      >
                        <KeyRound className="size-3.5" />
                        Public PKCE (no secret)
                      </Button>
                    </div>
                  </div>

                  <div className="space-y-1.5">
                    <Label>Grant types</Label>
                    <div className="flex flex-wrap gap-4">
                      {newClientType === "confidential" && (
                        <div className="flex items-center gap-2">
                          <Checkbox
                            id="grant-cc"
                            checked={grantClientCreds}
                            onCheckedChange={(v) => setGrantClientCreds(v === true)}
                          />
                          <Label htmlFor="grant-cc" className="text-xs font-mono cursor-pointer">
                            client_credentials
                          </Label>
                        </div>
                      )}
                      <div className="flex items-center gap-2">
                        <Checkbox
                          id="grant-ac"
                          checked={grantAuthCode}
                          onCheckedChange={(v) => setGrantAuthCode(v === true)}
                        />
                        <Label htmlFor="grant-ac" className="text-xs font-mono cursor-pointer">
                          authorization_code
                        </Label>
                      </div>
                      <div className="flex items-center gap-2">
                        <Checkbox
                          id="grant-rt"
                          checked={grantRefreshToken}
                          onCheckedChange={(v) => setGrantRefreshToken(v === true)}
                        />
                        <Label htmlFor="grant-rt" className="text-xs font-mono cursor-pointer">
                          refresh_token
                        </Label>
                      </div>
                    </div>
                  </div>

                  {grantAuthCode && (
                    <div className="space-y-1.5">
                      <Label htmlFor="oauth-redirect-uris">
                        Redirect URIs (comma or newline separated)
                      </Label>
                      <Input
                        id="oauth-redirect-uris"
                        data-testid="oauth-client-redirect-uris-input"
                        placeholder="https://client.example.com/callback, http://127.0.0.1/callback"
                        value={newRedirectUris}
                        onChange={(e) => setNewRedirectUris(e.target.value)}
                        required={grantAuthCode}
                      />
                    </div>
                  )}

                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <div className="space-y-1.5">
                      <Label htmlFor="oauth-scopes">Scopes (space-separated, optional)</Label>
                      <Input
                        id="oauth-scopes"
                        data-testid="oauth-client-scopes-input"
                        placeholder="mcp:read mcp:write"
                        value={newScopes}
                        onChange={(e) => setNewScopes(e.target.value)}
                      />
                    </div>
                    <div className="space-y-1.5">
                      <Label htmlFor="oauth-resources">
                        Allowed resources (optional, comma-separated)
                      </Label>
                      <Input
                        id="oauth-resources"
                        placeholder={`${app!.origin}/mcp`}
                        value={newAllowedResources}
                        onChange={(e) => setNewAllowedResources(e.target.value)}
                      />
                    </div>
                  </div>

                  {orgs.length > 0 && (
                    <div className="space-y-1.5">
                      <Label htmlFor="oauth-org-id">Organization scope (optional)</Label>
                      <select
                        id="oauth-org-id"
                        value={newClientOrgId}
                        onChange={(e) => setNewClientOrgId(e.target.value)}
                        className="flex h-9 w-full rounded-md border-2 border-border bg-background px-3 py-1 text-sm"
                      >
                        <option value="">App-wide (no fixed org)</option>
                        {orgs.map((o) => (
                          <option key={o.id} value={o.id}>
                            {o.name} ({o.id})
                          </option>
                        ))}
                      </select>
                    </div>
                  )}

                  {newClientType === "confidential" && (
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                      <div className="space-y-1.5">
                        <Label htmlFor="oauth-agent-name">Agent name (optional)</Label>
                        <Input
                          id="oauth-agent-name"
                          data-testid="oauth-client-agent-name-input"
                          placeholder="Pi Durable"
                          value={newAgentName}
                          onChange={(e) => setNewAgentName(e.target.value)}
                        />
                      </div>
                      <div className="space-y-1.5">
                        <Label htmlFor="oauth-agent-kind">Agent kind (optional)</Label>
                        <Input
                          id="oauth-agent-kind"
                          data-testid="oauth-client-agent-kind-input"
                          placeholder="pi-durable"
                          value={newAgentKind}
                          onChange={(e) => setNewAgentKind(e.target.value)}
                        />
                      </div>
                      <div className="space-y-1.5">
                        <Label htmlFor="oauth-agent-role">Token role</Label>
                        <Input
                          id="oauth-agent-role"
                          placeholder="member"
                          value={newClientRole}
                          onChange={(e) => setNewClientRole(e.target.value)}
                        />
                      </div>
                      <div className="space-y-1.5">
                        <Label htmlFor="oauth-agent-perms">
                          Extra permissions (space/comma separated)
                        </Label>
                        <Input
                          id="oauth-agent-perms"
                          placeholder="mcp:tools:run projects:read"
                          value={newClientPermissions}
                          onChange={(e) => setNewClientPermissions(e.target.value)}
                        />
                      </div>
                    </div>
                  )}

                  {createClientMutation.error && (
                    <Alert variant="destructive">
                      {createClientMutation.error instanceof Error
                        ? createClientMutation.error.message
                        : "Failed to create OAuth client"}
                    </Alert>
                  )}

                  <Button
                    type="submit"
                    disabled={createClientMutation.isPending}
                    data-testid="create-oauth-client-button"
                  >
                    <Plus className="size-4" />
                    {createClientMutation.isPending ? "Creating…" : "Create OAuth Client"}
                  </Button>
                </form>
              </CardContent>
            </Card>

            <Card>
              <CardHeader className="pb-3">
                <CardTitle className="text-base">
                  Registered static clients ({oauthClients.length})
                </CardTitle>
                <CardDescription>
                  Pre-registered public PKCE and confidential agent clients for {app!.origin}.
                </CardDescription>
              </CardHeader>
              <CardContent className="divide-y">
                {oauthClients.length === 0 ? (
                  <div className="py-8 text-center text-sm text-muted-foreground">
                    No static OAuth clients registered for this app yet.
                  </div>
                ) : (
                  oauthClients.map((client) => (
                    <div
                      key={client.clientId}
                      className="flex flex-col sm:flex-row sm:items-start justify-between gap-3 py-3 first:pt-0 last:pb-0"
                      data-testid={`oauth-client-row-${client.clientId}`}
                    >
                      <div className="space-y-1 min-w-0">
                        <div className="flex items-center gap-2 flex-wrap">
                          <span className="font-semibold text-sm">{client.clientName}</span>
                          <Badge
                            variant={client.clientType === "confidential" ? "secondary" : "outline"}
                          >
                            {client.clientType}
                          </Badge>
                          {client.agentKind && (
                            <Badge variant="outline" className="font-mono text-[11px]">
                              {client.agentKind}
                            </Badge>
                          )}
                          {client.orgId && (
                            <Badge variant="outline" className="text-[11px]">
                              org: {orgNameById.get(client.orgId) || client.orgId}
                            </Badge>
                          )}
                        </div>
                        <div className="text-xs font-mono text-muted-foreground break-all">
                          client_id: {client.clientId}
                          {client.clientSecretPrefix ? ` · secret: ${client.clientSecretPrefix}…` : ""}
                        </div>
                        <div className="flex flex-wrap gap-1.5 pt-0.5">
                          {client.grantTypes.map((g) => (
                            <Badge key={g} variant="outline" className="font-mono text-[10px]">
                              {g}
                            </Badge>
                          ))}
                          {client.scopes.map((s) => (
                            <Badge key={s} variant="secondary" className="font-mono text-[10px]">
                              scope:{s}
                            </Badge>
                          ))}
                        </div>
                      </div>

                      <div className="flex items-center gap-1.5 shrink-0">
                        {client.clientType === "confidential" && (
                          <Button
                            size="sm"
                            variant="outline"
                            onClick={() => rotateClientSecretMutation.mutate(client.clientId)}
                            disabled={rotateClientSecretMutation.isPending}
                            data-testid={`rotate-client-secret-${client.clientId}`}
                          >
                            <RefreshCw className="size-3.5" />
                            Rotate secret
                          </Button>
                        )}
                        <Button
                          size="icon"
                          variant="ghost"
                          onClick={() => deleteClientMutation.mutate(client.clientId)}
                          disabled={deleteClientMutation.isPending}
                          title="Delete client"
                          data-testid={`delete-oauth-client-${client.clientId}`}
                        >
                          <Trash2 className="size-3.5 text-muted-foreground" />
                        </Button>
                      </div>
                    </div>
                  ))
                )}
              </CardContent>
            </Card>
          </TabsContent>

          <TabsContent value="audit" className="space-y-4">
            <AuditLogPanel scope="app" appId={appId} />
          </TabsContent>

          <TabsContent value="settings" className="space-y-4">
            <Card>
              <CardHeader>
                <CardTitle className="text-base">Display &amp; Policy</CardTitle>
                <CardDescription>
                  The app's name, privacy policy, waitlist, admins and roles come from the policy
                  in its /.well-known/bouncer.json.
                </CardDescription>
              </CardHeader>
              <CardContent>
                <form
                  className="space-y-4"
                  onSubmit={(e) => {
                    e.preventDefault();
                    updateMutation.mutate();
                  }}
                >
                  <div
                    className="rounded-md border-2 border-border p-3 space-y-1"
                    data-testid="app-privacy-policy"
                  >
                    <div className="text-sm font-medium">Privacy policy</div>
                    {app!.privacyPolicyUri ? (
                      <a
                        href={app!.privacyPolicyUri}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="block font-mono text-xs break-all underline underline-offset-2"
                        data-testid="app-privacy-policy-link"
                      >
                        {app!.privacyPolicyUri}
                      </a>
                    ) : (
                      <p className="text-xs text-muted-foreground">
                        Not set. Publish one and set <code>privacyPolicyUri</code> (sealed as{" "}
                        <code>privacy_policy_uri</code>): Bouncer links it on the sign-in and
                        device approval screens.
                      </p>
                    )}
                  </div>

                  <div
                    className="rounded-md border-2 border-border p-3 space-y-1"
                    data-testid="app-appearance"
                  >
                    <div className="text-sm font-medium">Login appearance</div>
                    {app!.appearance ? (
                      <p className="text-xs text-muted-foreground font-mono">
                        style: {app!.appearance.style} · radius: {app!.appearance.radius} · scheme:{" "}
                        {app!.appearance.colorScheme}
                        {app!.appearance.fonts.display
                          ? ` · display: ${app!.appearance.fonts.display}`
                          : ""}
                        {app!.appearance.fonts.sans ? ` · sans: ${app!.appearance.fonts.sans}` : ""}
                        {app!.appearance.iconUrl ? " · icon" : ""}
                        {app!.appearance.backgroundImageUrl
                          ? " · blurred background"
                          : app!.appearance.backgroundStyle !== "solid"
                            ? ` · ${app!.appearance.backgroundStyle} backdrop`
                            : ""}
                      </p>
                    ) : (
                      <p className="text-xs text-muted-foreground">
                        Default Bouncer theme. Set <code>appearance</code> in your app config to
                        customize colors, surface style, allowlisted Google Fonts, or blurred
                        same-origin imagery on sign-in screens.
                      </p>
                    )}
                  </div>

                  <div className="flex items-center justify-between rounded-md border-2 border-border p-3">
                    <div className="space-y-0.5 pr-4">
                      <Label htmlFor="edit-remember" className="cursor-pointer">
                        Allow &ldquo;Remember me on this computer&rdquo;
                      </Label>
                    </div>
                    <Switch
                      id="edit-remember"
                      checked={allowRememberMe}
                      onCheckedChange={setAllowRememberMe}
                    />
                  </div>

                  {updateMutation.error && (
                    <Alert variant="destructive">
                      {updateMutation.error instanceof Error
                        ? updateMutation.error.message
                        : "Failed to save"}
                    </Alert>
                  )}
                  {updateMutation.isSuccess && <Alert variant="success">Saved.</Alert>}

                  <Button
                    type="submit"
                    disabled={updateMutation.isPending}
                    data-testid="save-app-settings-button"
                  >
                    {updateMutation.isPending ? "Saving…" : "Save"}
                  </Button>
                </form>

                {!app!.isSystemApp && !app!.disabled && (
                  <>
                    <Separator className="my-6" />
                    <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                      <div>
                        <div className="text-sm font-medium text-red-700 dark:text-red-400">
                          Remove app
                        </div>
                        <div className="text-xs text-muted-foreground">
                          Deletes this origin&apos;s waitlist and revokes active tokens.
                        </div>
                      </div>
                      <Button
                        variant="destructive"
                        size="sm"
                        onClick={() => deleteMutation.mutate()}
                        disabled={deleteMutation.isPending}
                        data-testid="delete-app-button"
                      >
                        <Trash2 className="size-3.5" />
                        Delete
                      </Button>
                    </div>
                  </>
                )}

                {app!.isPrivate && meQuery.data?.user?.isSuperadmin && (
                  <>
                    <Separator className="my-6" />
                    <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                      <div>
                        <div className="text-sm font-medium text-red-700 dark:text-red-400">
                          Disable private app
                        </div>
                        <div className="text-xs text-muted-foreground">
                          Retires this key for good (e.g. it leaked): sign-in, tokens and new
                          registrations stop, whoever holds the key. Users move to a new key.
                        </div>
                      </div>
                      <Button
                        variant="destructive"
                        size="sm"
                        onClick={() => disableMutation.mutate()}
                        disabled={disableMutation.isPending || app!.disabled}
                        data-testid="disable-private-app-button"
                      >
                        {app!.disabled ? "Disabled" : "Disable"}
                      </Button>
                    </div>
                    {disableMutation.error && (
                      <Alert variant="destructive" className="mt-3">
                        {disableMutation.error.message}
                      </Alert>
                    )}
                  </>
                )}
              </CardContent>
            </Card>
          </TabsContent>
        </Tabs>
      </main>
    </div>
  );
}
