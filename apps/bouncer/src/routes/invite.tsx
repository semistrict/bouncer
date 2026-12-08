import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { createFileRoute } from "@tanstack/react-router";
import { Building2, CheckCircle2, ExternalLink, Loader2, ShieldAlert } from "lucide-react";
import { useState } from "react";
import { z } from "zod";
import { AppHeader } from "@/components/AppHeader";
import { AppThemeShell } from "@/components/AppThemeShell";
import { MagicLoginCard } from "@/components/MagicLoginCard";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  acceptInvitationFn,
  getInvitationContextFn,
  getMeFn,
  switchAccountFn,
} from "@/lib/server-fns";

const inviteSearchSchema = z.object({
  token: z.string().optional().default(""),
});

export const Route = createFileRoute("/invite")({
  validateSearch: (search) => inviteSearchSchema.parse(search),
  component: InviteAcceptPage,
});

function InviteAcceptPage() {
  const { token } = Route.useSearch();
  const queryClient = useQueryClient();

  const meQuery = useQuery({
    queryKey: ["me"],
    queryFn: () => getMeFn(),
  });

  const inviteQuery = useQuery({
    queryKey: ["invite-context", token],
    queryFn: () => getInvitationContextFn({ data: { token } }),
    enabled: Boolean(token),
  });

  const acceptMutation = useMutation({
    mutationFn: () => acceptInvitationFn({ data: { token } }),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: ["me"] });
    },
  });

  // Signing in to the invited account, keeping the one signed in.
  const [addingAccount, setAddingAccount] = useState(false);
  const switchMutation = useMutation({
    mutationFn: (userId: string) => switchAccountFn({ data: { userId } }),
    onSuccess: async () => {
      await queryClient.invalidateQueries();
    },
  });

  const user = meQuery.data?.authenticated ? meQuery.data.user : null;
  const inv = inviteQuery.data;
  /** The invited account, when it is signed in to this browser too. */
  const invitedAccount =
    inv?.valid && meQuery.data?.authenticated
      ? meQuery.data.accounts.find((a) => a.email.toLowerCase() === inv.email.toLowerCase())
      : undefined;

  return (
    <AppThemeShell display={inv?.valid ? inv.appearance : null}>
      <AppHeader me={meQuery.data} />
      <main className="mx-auto max-w-md px-4 sm:px-6 py-10 sm:py-14">
        {!token ? (
          <Card data-testid="invite-invalid">
            <CardHeader>
              <CardTitle>Missing invitation token</CardTitle>
              <CardDescription>Open the invitation link sent to your email.</CardDescription>
            </CardHeader>
          </Card>
        ) : inviteQuery.isPending || meQuery.isPending ? (
          <Card>
            <CardContent className="flex items-center justify-center gap-2 py-12 text-sm text-muted-foreground">
              <Loader2 className="size-4 animate-spin" />
              Checking invitation…
            </CardContent>
          </Card>
        ) : acceptMutation.isSuccess && acceptMutation.data ? (
          <Card className="brutal-card-accent" data-testid="invite-accepted-card">
            <CardHeader>
              <div className="flex items-center gap-2">
                <CheckCircle2 className="size-5 text-emerald-600 dark:text-emerald-400" />
                <CardTitle>You joined {acceptMutation.data.orgName}</CardTitle>
              </div>
              <CardDescription>
                Role: <span className="font-mono">{acceptMutation.data.roleSlugs.join(", ")}</span>
              </CardDescription>
            </CardHeader>
            <CardContent>
              <a href={acceptMutation.data.appOrigin}>
                <Button className="w-full">
                  Open {acceptMutation.data.appName}
                  <ExternalLink className="size-4" />
                </Button>
              </a>
            </CardContent>
          </Card>
        ) : inv && !inv.valid ? (
          <Card data-testid="invite-invalid">
            <CardHeader>
              <CardTitle className="flex items-center gap-2 text-red-700 dark:text-red-400">
                <ShieldAlert className="size-5" />
                Invitation unavailable
              </CardTitle>
            </CardHeader>
            <CardContent>
              <Alert variant="destructive">{inv.error}</Alert>
            </CardContent>
          </Card>
        ) : inv && inv.valid ? (
          <Card className="brutal-card-accent" data-testid="invite-card">
            <CardHeader className="space-y-2">
              <div className="flex items-center gap-2">
                <Building2 className="size-5" />
                <CardTitle>Join {inv.orgName}</CardTitle>
              </div>
              <CardDescription>
                You&apos;re invited to <strong className="text-foreground">{inv.orgName}</strong> on{" "}
                <span className="font-mono text-foreground">{inv.appName}</span> as{" "}
                <Badge variant="outline" className="font-mono text-[11px] ml-1">
                  {inv.roleSlugs.join(", ")}
                </Badge>
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              {!user || (addingAccount && user.email.toLowerCase() !== inv.email.toLowerCase()) ? (
                <div className="space-y-3">
                  <Alert variant="info" className="text-xs">
                    Sign in as <strong className="font-mono">{inv.email}</strong> to accept this
                    invitation.
                  </Alert>
                  <MagicLoginCard
                    returnTo={`/invite?token=${encodeURIComponent(token)}`}
                    defaultEmail={inv.email}
                    onAuthenticated={async () => {
                      setAddingAccount(false);
                      await queryClient.invalidateQueries();
                    }}
                  />
                </div>
              ) : user.email.toLowerCase() !== inv.email.toLowerCase() ? (
                <div className="space-y-3">
                  <Alert variant="warning" className="text-xs">
                    You&apos;re signed in as <strong className="font-mono">{user.email}</strong>,
                    but this invitation is for <strong className="font-mono">{inv.email}</strong>.
                  </Alert>
                  {invitedAccount ? (
                    <Button
                      variant="outline"
                      className="w-full"
                      onClick={() => switchMutation.mutate(invitedAccount.id)}
                      disabled={switchMutation.isPending}
                      data-testid="invite-switch-account-button"
                    >
                      Switch to {invitedAccount.email}
                    </Button>
                  ) : (
                    <Button
                      variant="outline"
                      className="w-full"
                      onClick={() => setAddingAccount(true)}
                      data-testid="invite-add-account-button"
                    >
                      Sign in as {inv.email}
                    </Button>
                  )}
                </div>
              ) : (
                <div className="space-y-3">
                  {acceptMutation.error && (
                    <Alert variant="destructive">
                      {acceptMutation.error instanceof Error
                        ? acceptMutation.error.message
                        : "Could not accept invitation"}
                    </Alert>
                  )}
                  <Button
                    className="w-full"
                    size="lg"
                    onClick={() => acceptMutation.mutate()}
                    disabled={acceptMutation.isPending}
                    data-testid="accept-invitation-button"
                  >
                    {acceptMutation.isPending ? (
                      <>
                        <Loader2 className="size-4 animate-spin" />
                        Accepting…
                      </>
                    ) : (
                      `Accept invitation as ${user.email}`
                    )}
                  </Button>
                </div>
              )}
            </CardContent>
          </Card>
        ) : null}
      </main>
    </AppThemeShell>
  );
}
