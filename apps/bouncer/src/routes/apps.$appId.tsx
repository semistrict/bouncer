import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, createFileRoute, useNavigate } from "@tanstack/react-router";
import {
  ArrowLeft,
  CheckCircle2,
  Clock,
  Trash2,
  UserPlus,
  XCircle,
} from "lucide-react";
import { useEffect, useState } from "react";
import { AppHeader } from "@/components/AppHeader";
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
  deleteAppFn,
  getAppDetailFn,
  getMeFn,
  inviteMemberFn,
  removeMemberFn,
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

  const detailQuery = useQuery({
    queryKey: ["app-detail", appId],
    queryFn: () => getAppDetailFn({ data: { appId } }),
  });

  const [inviteEmail, setInviteEmail] = useState("");
  const [inviteNotify, setInviteNotify] = useState(true);
  const [statusFilter, setStatusFilter] = useState<"all" | "waitlisted" | "approved" | "denied">(
    "all",
  );

  const [name, setName] = useState("");
  const [allowRememberMe, setAllowRememberMe] = useState(true);

  const app = detailQuery.data?.app;
  useEffect(() => {
    if (app) {
      setName(app.name);
      setAllowRememberMe(app.allowRememberMe);
    }
  }, [app]);

  const inviteMutation = useMutation({
    mutationFn: () =>
      inviteMemberFn({
        data: {
          appId,
          email: inviteEmail,
          role: "member",
          notifyEmail: inviteNotify,
        },
      }),
    onSuccess: async () => {
      setInviteEmail("");
      await queryClient.invalidateQueries({ queryKey: ["app-detail", appId] });
      await queryClient.invalidateQueries({ queryKey: ["apps"] });
    },
  });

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
      await queryClient.invalidateQueries({ queryKey: ["apps"] });
    },
  });

  const removeMutation = useMutation({
    mutationFn: (memberId: string) => removeMemberFn({ data: { appId, memberId } }),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: ["app-detail", appId] });
      await queryClient.invalidateQueries({ queryKey: ["apps"] });
    },
  });

  const updateMutation = useMutation({
    mutationFn: () =>
      updateAppFn({
        data: {
          appId,
          name,
          allowRememberMe,
        },
      }),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: ["app-detail", appId] });
      await queryClient.invalidateQueries({ queryKey: ["apps"] });
    },
  });

  const deleteMutation = useMutation({
    mutationFn: () => deleteAppFn({ data: { appId } }),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: ["apps"] });
      await navigate({ to: "/" });
    },
  });

  if (detailQuery.isPending) {
    return (
      <div className="min-h-screen bg-background">
        <AppHeader user={meQuery.data?.user ?? null} />
        <div className="mx-auto max-w-5xl px-4 py-12 text-sm text-muted-foreground">
          Loading…
        </div>
      </div>
    );
  }

  if (detailQuery.isError || !detailQuery.data) {
    return (
      <div className="min-h-screen bg-background">
        <AppHeader user={meQuery.data?.user ?? null} />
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

  const { members } = detailQuery.data;
  const waitlistedCount = members.filter((m) => m.status === "waitlisted").length;
  const approvedCount = members.filter((m) => m.status === "approved").length;
  const deniedCount = members.filter((m) => m.status === "denied").length;
  const filteredMembers =
    statusFilter === "all" ? members : members.filter((m) => m.status === statusFilter);

  return (
    <div className="min-h-screen bg-background">
      <AppHeader user={meQuery.data?.user ?? null} />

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
              {app!.policyHash ? ` · policy ${app!.policyHash.slice(0, 14)}…` : ""}
            </p>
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
            <TabsTrigger value="settings" data-testid="app-tab-settings">
              Settings
            </TabsTrigger>
          </TabsList>

          <TabsContent value="members" className="space-y-4">
            <Card>
              <CardHeader className="pb-4">
                <CardTitle className="text-base">Pre-approve email</CardTitle>
                <CardDescription>
                  Pre-approved users skip the waitlist and sign in right away.
                </CardDescription>
              </CardHeader>
              <CardContent>
                <form
                  className="space-y-3"
                  onSubmit={(e) => {
                    e.preventDefault();
                    inviteMutation.mutate();
                  }}
                >
                  <div className="flex flex-col sm:flex-row gap-2.5">
                    <Input
                      type="email"
                      placeholder="friend@example.com"
                      value={inviteEmail}
                      onChange={(e) => setInviteEmail(e.target.value)}
                      data-testid="invite-email-input"
                      required
                    />
                    <Button
                      type="submit"
                      disabled={inviteMutation.isPending}
                      data-testid="invite-email-submit"
                    >
                      <UserPlus className="size-4" />
                      {inviteMutation.isPending ? "Approving…" : "Approve Email"}
                    </Button>
                  </div>
                  <div className="flex items-center gap-2">
                    <Checkbox
                      id="invite-notify"
                      checked={inviteNotify}
                      onCheckedChange={(v) => setInviteNotify(v === true)}
                    />
                    <Label
                      htmlFor="invite-notify"
                      className="text-xs text-muted-foreground cursor-pointer"
                    >
                      Send approval email notification
                    </Label>
                  </div>
                  {inviteMutation.error && (
                    <Alert variant="destructive">
                      {inviteMutation.error instanceof Error
                        ? inviteMutation.error.message
                        : "Failed to approve email"}
                    </Alert>
                  )}
                </form>
              </CardContent>
            </Card>

            <Card>
              <CardHeader className="pb-3 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 space-y-0">
                <div>
                  <CardTitle className="text-base">People ({members.length})</CardTitle>
                  <CardDescription>
                    Approve waitlisted users or revoke access anytime.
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
                          {member.role === "admin" && <Badge variant="outline">admin</Badge>}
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

          <TabsContent value="settings" className="space-y-4">
            <Card>
              <CardHeader>
                <CardTitle className="text-base">Display &amp; Policy</CardTitle>
                <CardDescription>
                  Waitlist mode and admin emails are cryptographically committed by the client on
                  each sign-in request.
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
                  <div className="space-y-1.5">
                    <Label htmlFor="edit-name">Display label</Label>
                    <Input
                      id="edit-name"
                      value={name}
                      onChange={(e) => setName(e.target.value)}
                      required
                    />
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

                {!app!.isSystemApp && (
                  <>
                    <Separator className="my-6" />
                    <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                      <div>
                        <div className="text-sm font-medium text-red-700 dark:text-red-400">
                          Remove origin bucket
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
              </CardContent>
            </Card>
          </TabsContent>
        </Tabs>
      </main>
    </div>
  );
}
