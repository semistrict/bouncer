import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { createFileRoute } from "@tanstack/react-router";
import {
  ArrowUpRight,
  Bot,
  Building2,
  Calendar,
  CheckCircle2,
  Clock,
  EyeOff,
  Globe,
  Loader2,
  ShieldAlert,
  Sparkles,
} from "lucide-react";
import { useEffect, useState } from "react";
import { z } from "zod";
import { AccountChooser } from "@/components/AccountChooser";
import { AppThemeShell } from "@/components/AppThemeShell";
import { BouncerLogo } from "@/components/BouncerLogo";
import { HostUrlDisplay } from "@/components/HostUrlDisplay";
import { ImpersonationNotice } from "@/components/ImpersonationNotice";
import { MagicLoginCard } from "@/components/MagicLoginCard";
import { PrivacyPolicyLink } from "@/components/PrivacyPolicyLink";
import { ThemeToggle } from "@/components/ThemeToggle";
import {
  type PartyTrust,
  UnverifiedAppNotice,
  UnverifiedBadge,
} from "@/components/UnverifiedAppNotice";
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
import { parseHostDisplay } from "@/lib/host-display";
import {
  claimTemporaryAccountFn,
  getTemporaryClaimContextFn,
} from "@/lib/server-fns";

const claimSearchSchema = z.object({
  token: z.string().optional().default(""),
});

export const Route = createFileRoute("/claim")({
  validateSearch: (search) => claimSearchSchema.parse(search),
  component: ClaimPage,
});

function formatRemainingTime(expiresAt: number): string {
  const diffSec = Math.max(0, Math.floor((expiresAt - Date.now()) / 1000));
  if (diffSec < 60) return `${diffSec}s remaining`;
  const mins = Math.floor(diffSec / 60);
  if (mins < 60) return `${mins}m remaining`;
  const hours = Math.floor(mins / 60);
  const remMins = mins % 60;
  return remMins > 0 ? `${hours}h ${remMins}m remaining` : `${hours}h remaining`;
}

function ClaimPage() {
  const { token } = Route.useSearch();
  const queryClient = useQueryClient();

  const [requestedAccount, setRequestedAccount] = useState<string | null>(null);
  const [view, setView] = useState<"claim" | "choose" | "add">("claim");
  const [workspaceName, setWorkspaceName] = useState("");
  const [workspaceNameDirty, setWorkspaceNameDirty] = useState(false);
  const [revokeAgentTokens, setRevokeAgentTokens] = useState(false);
  const [dateOfBirth, setDateOfBirth] = useState("");

  const [outcome, setOutcome] = useState<
    | {
        status: "claimed";
        appName: string;
        mode: "org" | "personal";
        workspaceName: string | null;
        orgId: string | null;
        agentTokensRevoked: boolean;
        returnTo: { uri: string; party: PartyTrust } | null;
      }
    | { status: "waitlisted"; appName: string }
    | { status: "denied"; appName: string }
    | { status: "age_restricted"; appName: string; minAge: number }
    | { status: "already_has_account"; appName: string }
    | { status: "already_claimed" | "expired" | "invalid" | "disabled"; error: string }
    | null
  >(null);

  const claimQuery = useQuery({
    queryKey: ["temporary-claim-context", token, requestedAccount],
    queryFn: () =>
      getTemporaryClaimContextFn({
        data: { token, account: requestedAccount ?? undefined },
      }),
    enabled: Boolean(token.trim()),
  });

  const ctx = claimQuery.data;

  useEffect(() => {
    if (ctx?.valid && ctx.mode === "org" && !workspaceNameDirty) {
      setWorkspaceName(ctx.workspaceName);
    }
  }, [ctx, workspaceNameDirty]);

  const claimMutation = useMutation({
    mutationFn: () =>
      claimTemporaryAccountFn({
        data: {
          token,
          account: ctx?.valid ? ctx.currentUser?.id : undefined,
          ...(ctx?.valid && ctx.mode === "org"
            ? {
                workspace_name: workspaceName.trim() || undefined,
                revoke_agent_tokens: revokeAgentTokens,
              }
            : {}),
          ...(ctx?.valid && ctx.minAge && !ctx.userHasDateOfBirth
            ? { date_of_birth: dateOfBirth.trim() }
            : {}),
        },
      }),
    onSuccess: async (res) => {
      if (res.status === "claimed") {
        setOutcome({
          status: "claimed",
          appName: res.appName,
          mode: res.mode,
          workspaceName: res.workspaceName,
          orgId: res.orgId,
          agentTokensRevoked: res.agentTokensRevoked,
          returnTo: res.returnTo,
        });
        await queryClient.invalidateQueries({ queryKey: ["me"] });
      } else if (res.status === "waitlisted") {
        setOutcome({ status: "waitlisted", appName: res.appName });
      } else if (res.status === "denied") {
        setOutcome({ status: "denied", appName: res.appName });
      } else if (res.status === "age_restricted") {
        setOutcome({ status: "age_restricted", appName: res.appName, minAge: res.minAge });
      } else if (res.status === "already_has_account") {
        setOutcome({ status: "already_has_account", appName: res.appName });
      } else {
        setOutcome({ status: res.status, error: res.error });
      }
    },
  });

  const continueWithAccount = (accountId: string) => {
    setDateOfBirth("");
    setRequestedAccount(accountId);
    setView("claim");
  };

  return (
    <AppThemeShell
      display={ctx?.valid ? ctx.appearance : null}
      className="flex flex-col items-center justify-center px-4 py-12"
    >
      <div className="absolute right-4 top-4 z-20">
        <ThemeToggle />
      </div>
      <div className="w-full max-w-md space-y-5">
        <div className="flex items-center justify-center gap-2.5">
          <BouncerLogo size="md" />
          <span className="font-display tracking-tight text-lg uppercase">Bouncer</span>
        </div>

        {!token.trim() ? (
          <Card data-testid="claim-invalid">
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <ShieldAlert className="size-5 text-red-600 dark:text-red-400" />
                Missing claim link
              </CardTitle>
              <CardDescription>
                Open the claim URL printed by your agent or CLI to claim a temporary workspace.
              </CardDescription>
            </CardHeader>
          </Card>
        ) : outcome ? (
          <ClaimOutcomeCard outcome={outcome} />
        ) : claimQuery.isPending ? (
          <Card>
            <CardContent className="flex items-center justify-center gap-2 py-12 text-sm text-muted-foreground">
              <Loader2 className="size-4 animate-spin" />
              Checking temporary workspace…
            </CardContent>
          </Card>
        ) : claimQuery.isError ? (
          <Card data-testid="claim-lookup-error">
            <CardContent className="space-y-3 py-6">
              <Alert variant="destructive">
                {claimQuery.error instanceof Error
                  ? claimQuery.error.message
                  : "Could not load this claim link."}
              </Alert>
              <Button variant="outline" className="w-full" onClick={() => claimQuery.refetch()}>
                Try again
              </Button>
            </CardContent>
          </Card>
        ) : ctx && !ctx.valid ? (
          <Card data-testid={`claim-${ctx.status}`}>
            <CardHeader>
              <CardTitle className="flex items-center gap-2 text-red-700 dark:text-red-400">
                <ShieldAlert className="size-5" />
                {ctx.status === "already_claimed"
                  ? "Already claimed"
                  : ctx.status === "expired"
                    ? "Temporary workspace expired"
                    : "Claim link unavailable"}
              </CardTitle>
            </CardHeader>
            <CardContent>
              <Alert variant="destructive">{ctx.error}</Alert>
            </CardContent>
          </Card>
        ) : ctx && ctx.valid ? (
          (() => {
            const appHost = parseHostDisplay(ctx.target.origin ?? "");
            const remaining = formatRemainingTime(ctx.expiresAt);
            return (
              <Card className="brutal-card-accent" data-testid="claim-card">
                <CardHeader className="space-y-3">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <Badge variant="secondary" className="gap-1">
                      <Sparkles className="size-3" />
                      Temporary {ctx.mode === "org" ? "Workspace" : "Account"}
                    </Badge>
                    <Badge variant="outline" className="gap-1 font-mono text-[11px]" data-testid="claim-expiry-badge">
                      <Clock className="size-3" />
                      {remaining}
                    </Badge>
                    <UnverifiedBadge party={ctx.target} testId="claim-app-unverified" />
                    {ctx.accessMode === "waitlist" && <Badge variant="warning">Waitlist</Badge>}
                    {ctx.minAge && (
                      <Badge variant="warning" className="gap-1">
                        <Calendar className="size-3" />
                        {ctx.minAge}+ Age Check
                      </Badge>
                    )}
                    {appHost.isPrivatePublicSuffix && appHost.publicSuffix && (
                      <Badge variant="outline" className="gap-1 font-mono text-[11px]">
                        <Globe className="size-3 shrink-0" />
                        Shared host · {appHost.publicSuffix}
                      </Badge>
                    )}
                  </div>

                  <div className="space-y-1.5 min-w-0">
                    <CardTitle className="leading-snug break-words" data-testid="claim-title">
                      Claim temporary {ctx.mode === "org" ? "workspace" : "account"} on{" "}
                      <span className="break-all">{ctx.target.name}</span>
                    </CardTitle>
                    <div className="rounded-md border border-border/70 bg-muted/60 px-2.5 py-1.5 flex flex-wrap items-center justify-between gap-2">
                      {ctx.target.origin ? <HostUrlDisplay url={ctx.target.origin} /> : <span />}
                      {ctx.agentName && (
                        <span
                          className="inline-flex items-center gap-1 font-mono text-[11px] text-muted-foreground"
                          data-testid="claim-agent-name"
                        >
                          <Bot className="size-3" />
                          {ctx.agentName}
                        </span>
                      )}
                    </div>
                  </div>

                  <UnverifiedAppNotice party={ctx.target} testId="claim-app-notice" />
                  {ctx.impersonationSupported && <ImpersonationNotice appName={ctx.target.name} />}

                  <Alert variant="warning" className="text-xs" data-testid="claim-security-notice">
                    <ShieldAlert className="size-4 shrink-0 mt-0.5" />
                    <span>
                      {ctx.mode === "org" ? (
                        <>
                          Claiming promotes{" "}
                          <strong className="text-foreground">{ctx.workspaceName}</strong> to a
                          permanent organization with you as its admin. Only claim workspaces you
                          (or an agent you ran) created.
                        </>
                      ) : (
                        <>
                          Claiming transfers this temporary account&apos;s identity on{" "}
                          <strong className="text-foreground">{ctx.target.name}</strong> to your
                          Bouncer account and immediately revokes the agent&apos;s temporary tokens.
                          Only claim accounts you (or an agent you ran) created.
                        </>
                      )}
                    </span>
                  </Alert>

                  <Alert variant="info" className="text-xs">
                    <EyeOff className="size-4 shrink-0 mt-0.5 text-muted-foreground" />
                    <span>
                      Your <strong>email address will NOT be shared</strong> with {ctx.target.name}
                      {ctx.minAge
                        ? ` — only an anonymous app-specific ID and confirmation that you are ${ctx.minAge}+ (your date of birth is never shared).`
                        : " — only an anonymous app-specific ID."}
                    </span>
                  </Alert>

                  <PrivacyPolicyLink link={ctx.privacyPolicy} />
                </CardHeader>

                <CardContent className="space-y-4">
                  {view === "add" || ctx.accounts.length === 0 ? (
                    <div className="space-y-3">
                      <MagicLoginCard
                        returnTo={`/claim?token=${encodeURIComponent(token)}`}
                        allowRememberMe={ctx.allowRememberMe}
                        onAuthenticated={async ({ userId }) => {
                          continueWithAccount(userId);
                          await queryClient.invalidateQueries({ queryKey: ["me"] });
                          await queryClient.invalidateQueries({
                            queryKey: ["temporary-claim-context"],
                          });
                        }}
                      />
                      {view === "add" && ctx.accounts.length > 0 && (
                        <Button
                          variant="ghost"
                          size="sm"
                          className="w-full"
                          onClick={() => setView("choose")}
                          data-testid="back-to-accounts-button"
                        >
                          Back to signed-in accounts
                        </Button>
                      )}
                    </div>
                  ) : view === "choose" || !ctx.currentUser ? (
                    <div className="space-y-3">
                      <AccountChooser
                        accounts={ctx.accounts}
                        currentId={ctx.currentUser?.id ?? null}
                        description={<>to claim this temporary workspace on {ctx.target.name}.</>}
                        onChoose={continueWithAccount}
                        onAddAccount={() => setView("add")}
                      />
                      {ctx.currentUser && (
                        <Button
                          variant="ghost"
                          size="sm"
                          className="w-full"
                          onClick={() => setView("claim")}
                          data-testid="account-chooser-cancel"
                        >
                          Cancel
                        </Button>
                      )}
                    </div>
                  ) : (
                    <div className="space-y-3">
                      <div
                        className="rounded-md border-2 border-border bg-muted px-3 py-2 text-xs flex items-center justify-between gap-2"
                        data-testid="claim-signed-in-as"
                      >
                        <span className="font-mono break-all">
                          Signed in as {ctx.currentUser.email}
                        </span>
                        <button
                          type="button"
                          onClick={() => setView("choose")}
                          className="shrink-0 font-medium underline underline-offset-2 text-muted-foreground hover:text-foreground cursor-pointer"
                          data-testid="switch-account-button"
                        >
                          Switch
                        </button>
                      </div>

                      {ctx.alreadyHasPersonalAccount ? (
                        <Alert variant="destructive" data-testid="claim-already-has-account-preview">
                          This Bouncer account already has an account on {ctx.target.name}. Switch
                          to another account or sign in with a new email to claim this temporary
                          account.
                        </Alert>
                      ) : ctx.minAge && ctx.userHasDateOfBirth && ctx.ageRequirementMet === false ? (
                        <Alert variant="destructive" data-testid="claim-age-restricted-preview">
                          {ctx.target.name} requires users to be at least {ctx.minAge} years old.
                          Your date of birth was not shared.
                        </Alert>
                      ) : (
                        <>
                          {ctx.mode === "org" && (
                            <div className="space-y-3">
                              <div className="space-y-1">
                                <Label
                                  htmlFor="claim-workspace-name"
                                  className="text-xs flex items-center gap-1.5"
                                >
                                  <Building2 className="size-3.5 text-muted-foreground" />
                                  Workspace name
                                </Label>
                                <Input
                                  id="claim-workspace-name"
                                  data-testid="claim-workspace-name"
                                  value={workspaceName}
                                  onChange={(e) => {
                                    setWorkspaceNameDirty(true);
                                    setWorkspaceName(e.target.value);
                                  }}
                                  maxLength={80}
                                  placeholder="My Workspace"
                                />
                              </div>

                              <label
                                className="flex items-start gap-2 rounded-md border-2 border-border bg-card px-3 py-2 text-xs cursor-pointer"
                                htmlFor="claim-revoke-agent"
                              >
                                <Checkbox
                                  id="claim-revoke-agent"
                                  data-testid="claim-revoke-agent"
                                  checked={revokeAgentTokens}
                                  onCheckedChange={(v) => setRevokeAgentTokens(v === true)}
                                  className="mt-0.5"
                                />
                                <span>
                                  Revoke the agent&apos;s tokens immediately (otherwise the agent
                                  keeps access scoped only to this workspace).
                                </span>
                              </label>
                            </div>
                          )}

                          {ctx.minAge && !ctx.userHasDateOfBirth && (
                            <div className="space-y-1">
                              <Label htmlFor="claim-dob" className="text-xs">
                                Date of birth ({ctx.minAge}+ required)
                              </Label>
                              <Input
                                id="claim-dob"
                                data-testid="claim-dob-input"
                                type="date"
                                value={dateOfBirth}
                                onChange={(e) => setDateOfBirth(e.target.value)}
                                max={new Date().toISOString().slice(0, 10)}
                                required
                              />
                            </div>
                          )}

                          {claimMutation.error && (
                            <Alert variant="destructive" data-testid="claim-error">
                              {claimMutation.error instanceof Error
                                ? claimMutation.error.message
                                : "Could not claim this temporary workspace."}
                            </Alert>
                          )}

                          <Button
                            className="w-full"
                            size="lg"
                            onClick={() => claimMutation.mutate()}
                            disabled={
                              claimMutation.isPending ||
                              (Boolean(ctx.minAge) && !ctx.userHasDateOfBirth && !dateOfBirth.trim())
                            }
                            data-testid="claim-submit-button"
                          >
                            {claimMutation.isPending ? (
                              <>
                                <Loader2 className="size-4 animate-spin" />
                                Claiming…
                              </>
                            ) : ctx.mode === "org" ? (
                              `Claim workspace as ${ctx.currentUser.email}`
                            ) : (
                              `Claim account as ${ctx.currentUser.email}`
                            )}
                          </Button>
                        </>
                      )}
                    </div>
                  )}
                </CardContent>
              </Card>
            );
          })()
        ) : null}
      </div>
    </AppThemeShell>
  );
}

function ClaimOutcomeCard({
  outcome,
}: {
  outcome:
    | {
        status: "claimed";
        appName: string;
        mode: "org" | "personal";
        workspaceName: string | null;
        orgId: string | null;
        agentTokensRevoked: boolean;
        returnTo: { uri: string; party: PartyTrust } | null;
      }
    | { status: "waitlisted"; appName: string }
    | { status: "denied"; appName: string }
    | { status: "age_restricted"; appName: string; minAge: number }
    | { status: "already_has_account"; appName: string }
    | { status: "already_claimed" | "expired" | "invalid" | "disabled"; error: string };
}) {
  if (outcome.status === "claimed") {
    return (
      <Card className="brutal-card-accent" data-testid="claim-success">
        <CardHeader className="text-center space-y-2">
          <div className="mx-auto flex size-11 items-center justify-center rounded-md border-2 border-border bg-highlight text-highlight-foreground">
            <CheckCircle2 className="size-5" />
          </div>
          <CardTitle>
            {outcome.mode === "org"
              ? `Claimed ${outcome.workspaceName ?? "workspace"}`
              : `Account claimed on ${outcome.appName}`}
          </CardTitle>
          <CardDescription>
            {outcome.mode === "org"
              ? outcome.agentTokensRevoked
                ? `This workspace is now permanent under your account and the agent's tokens were revoked.`
                : `This workspace is now permanent under your account. Your agent's tokens remain active for this workspace only.`
              : `Your Bouncer account now owns this identity on ${outcome.appName}, and the temporary agent's tokens have been revoked.`}
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-2">
          {outcome.returnTo && (
            <>
              <Button
                asChild
                className="w-full"
                variant={outcome.returnTo.party.unverified ? "outline" : "default"}
              >
                <a href={outcome.returnTo.uri} rel="noreferrer" data-testid="claim-return-link">
                  Open{" "}
                  {outcome.returnTo.party.unverified
                    ? `“${outcome.returnTo.party.claimedName}”`
                    : outcome.returnTo.party.name}
                  <ArrowUpRight className="size-4" />
                </a>
              </Button>
              <p
                className="text-center font-mono text-[11px] text-muted-foreground break-all"
                data-testid="claim-return-uri"
              >
                Opens {outcome.returnTo.uri}
              </p>
              {outcome.returnTo.party.unverified && (
                <p
                  className="flex items-start justify-center gap-1 text-center text-xs text-amber-800 dark:text-amber-300"
                  data-testid="claim-return-unverified"
                >
                  <ShieldAlert className="size-3.5 shrink-0 mt-px" aria-hidden />
                  Linked by this unverified app: Bouncer has not checked who runs it or what opens
                  this link.
                </p>
              )}
            </>
          )}
        </CardContent>
      </Card>
    );
  }

  if (outcome.status === "waitlisted") {
    return (
      <Card className="brutal-card-accent" data-testid="claim-waitlisted">
        <CardHeader className="text-center space-y-2">
          <div className="mx-auto flex size-11 items-center justify-center rounded-md border-2 border-border bg-highlight text-highlight-foreground">
            <Clock className="size-5" />
          </div>
          <CardTitle>Waitlisted for {outcome.appName}</CardTitle>
          <CardDescription>
            You need approved access to {outcome.appName} before claiming a temporary workspace. An
            admin will email you once approved.
          </CardDescription>
        </CardHeader>
      </Card>
    );
  }

  if (outcome.status === "age_restricted") {
    return (
      <Card className="brutal-card-accent" data-testid="claim-age-restricted">
        <CardHeader className="text-center space-y-2">
          <div className="mx-auto flex size-11 items-center justify-center rounded-md border-2 border-border bg-highlight text-highlight-foreground">
            <ShieldAlert className="size-5" />
          </div>
          <CardTitle>Age requirement not met</CardTitle>
          <CardDescription>
            {outcome.appName} requires users to be at least {outcome.minAge} years old. Your date of
            birth was not shared.
          </CardDescription>
        </CardHeader>
      </Card>
    );
  }

  if (outcome.status === "already_has_account") {
    return (
      <Card className="brutal-card-accent" data-testid="claim-already-has-account">
        <CardHeader className="text-center space-y-2">
          <div className="mx-auto flex size-11 items-center justify-center rounded-md border-2 border-border bg-highlight text-highlight-foreground">
            <ShieldAlert className="size-5" />
          </div>
          <CardTitle>Account already exists</CardTitle>
          <CardDescription>
            Your signed-in Bouncer account already has an account on {outcome.appName}, so it cannot
            adopt a separate temporary personal account.
          </CardDescription>
        </CardHeader>
      </Card>
    );
  }

  return (
    <Card data-testid={`claim-${outcome.status}`}>
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-red-700 dark:text-red-400">
          <ShieldAlert className="size-5" />
          {outcome.status === "denied"
            ? `Access denied on ${outcome.appName}`
            : outcome.status === "already_claimed"
              ? "Already claimed"
              : outcome.status === "expired"
                ? "Temporary workspace expired"
                : "Could not claim workspace"}
        </CardTitle>
      </CardHeader>
      <CardContent>
        <Alert variant="destructive">
          {outcome.status === "denied"
            ? `Your account does not have permission to access ${outcome.appName}.`
            : outcome.error}
        </Alert>
      </CardContent>
    </Card>
  );
}
