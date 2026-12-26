import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { createFileRoute } from "@tanstack/react-router";
import { AlertCircle, Building2, Clock, Loader2, Search, ShieldAlert, User, UserCog } from "lucide-react";
import { type ReactNode, useEffect, useMemo, useState } from "react";
import { z } from "zod";
import { BouncerLogo } from "@/components/BouncerLogo";
import { MagicLoginCard } from "@/components/MagicLoginCard";
import { ThemeToggle } from "@/components/ThemeToggle";
import { UnverifiedAppNotice, UnverifiedBadge } from "@/components/UnverifiedAppNotice";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import {
  approveImpersonationFn,
  getImpersonationContextFn,
  getImpersonationTargetFn,
} from "@/lib/impersonation-fns";
import { leavePage } from "@/lib/leave-page";

/**
 * Where an app's admin confirms an impersonation (docs/impersonation-design.md): after a fresh
 * email proof, they pick a user of the app and one of that user's workspaces (or an organization
 * to enter as themselves), and confirm. Only then does Bouncer issue the app a code.
 */

const searchSchema = z.object({
  client_id: z.string().optional().default(""),
  redirect_uri: z.string().optional().default(""),
  response_type: z.string().optional().default("code"),
  scope: z.string().optional().default(""),
  state: z.string().optional(),
  nonce: z.string().optional(),
  code_challenge: z.string().optional(),
  code_challenge_method: z.string().optional(),
  target_sub: z.string().optional(),
  organization_id: z.string().optional(),
  resource: z.string().optional(),
});

export const Route = createFileRoute("/impersonate")({
  validateSearch: (search) => searchSchema.parse(search),
  component: ImpersonatePage,
});

/** The personal workspace, as a picker choice. */
const PERSONAL = "__personal__";

function ImpersonatePage() {
  const search = Route.useSearch();
  const queryClient = useQueryClient();
  const [query, setQuery] = useState("");
  const [debouncedQuery, setDebouncedQuery] = useState("");
  const [mode, setMode] = useState<"user" | "org">("user");
  const [targetSub, setTargetSub] = useState<string | null>(search.target_sub ?? null);
  const [workspace, setWorkspace] = useState<string>("");
  const [enterOrgId, setEnterOrgId] = useState<string>(search.organization_id ?? "");
  const [refusal, setRefusal] = useState<string | null>(null);

  useEffect(() => {
    const t = window.setTimeout(() => setDebouncedQuery(query.trim()), 220);
    return () => window.clearTimeout(t);
  }, [query]);

  const contextQuery = useQuery({
    queryKey: ["impersonate-context", search, debouncedQuery],
    queryFn: () => getImpersonationContextFn({ data: { ...search, query: debouncedQuery || undefined } }),
    placeholderData: (previous) => previous,
  });
  const ctx = contextQuery.data;
  const ready = ctx?.valid && !ctx.needsReauth ? ctx : null;

  const targetQuery = useQuery({
    queryKey: ["impersonate-target", search, targetSub],
    queryFn: () =>
      getImpersonationTargetFn({ data: { ...search, target_sub: targetSub!, account: ready!.actor.id } }),
    enabled: Boolean(ready && targetSub && mode === "user"),
  });
  const target = targetQuery.data ?? null;

  // The app's requested org, else the user's only workspace, is preselected.
  useEffect(() => {
    if (!target) return;
    const choices = [...target.workspaces.orgs.map((o) => o.id), ...(target.workspaces.personal ? [PERSONAL] : [])];
    // An organization the app asked for is preselected, and never silently swapped for another.
    setWorkspace((current) =>
      choices.includes(current)
        ? current
        : search.organization_id
          ? choices.includes(search.organization_id)
            ? search.organization_id
            : ""
          : choices.length === 1
            ? choices[0]
            : "",
    );
  }, [target, search.organization_id]);

  /** This page again, after a fresh email sign-in. */
  const returnTo = useMemo(() => {
    const params = new URLSearchParams();
    for (const [key, value] of Object.entries(search)) {
      if (typeof value === "string" && value) params.set(key, value);
    }
    return `/impersonate?${params.toString()}`;
  }, [search]);

  const cancelUrl = useMemo(() => {
    try {
      const url = new URL(search.redirect_uri);
      url.searchParams.set("error", "access_denied");
      url.searchParams.set("error_description", "The admin cancelled the impersonation");
      if (search.state) url.searchParams.set("state", search.state);
      return url.toString();
    } catch {
      return null;
    }
  }, [search]);

  const approve = useMutation({
    mutationFn: () =>
      approveImpersonationFn({
        data: {
          ...search,
          // Exactly the admin this page shows, whatever another tab chose meanwhile.
          account: ready?.actor.id,
          kind: mode,
          target_sub: mode === "user" ? (targetSub ?? undefined) : undefined,
          org_id: mode === "user" ? (workspace && workspace !== PERSONAL ? workspace : null) : enterOrgId || null,
        },
      }),
    onSuccess: async (res) => {
      if (res.status === "redirect") {
        await leavePage(res.redirectUrl);
      } else if (res.status === "reauth") {
        await queryClient.invalidateQueries({ queryKey: ["impersonate-context"] });
      } else {
        setRefusal(res.message);
      }
    },
  });

  const canConfirm =
    mode === "user" ? Boolean(target && workspace) : Boolean(enterOrgId);
  const chosenOrgName =
    mode === "user"
      ? target?.workspaces.orgs.find((o) => o.id === workspace)?.name
      : ready?.orgs.find((o) => o.id === enterOrgId)?.name;

  return (
    <div className="relative min-h-screen flex flex-col items-center justify-center px-4 py-10 sm:py-12">
      <div className="absolute right-4 top-4">
        <ThemeToggle />
      </div>
      <div className="w-full max-w-md space-y-5">
        <div className="flex items-center justify-center gap-2.5">
          <BouncerLogo size="md" />
          <span className="font-display tracking-tight text-lg uppercase">Bouncer</span>
        </div>

        {contextQuery.isPending && (
          <Card>
            <CardContent className="flex items-center justify-center gap-2.5 py-12 text-sm text-muted-foreground">
              <Loader2 className="size-4 animate-spin" />
              Loading…
            </CardContent>
          </Card>
        )}

        {ctx && !ctx.valid && (
          <Card data-testid="impersonate-invalid">
            <CardHeader>
              <CardTitle className="flex items-center gap-2 text-red-700 dark:text-red-400">
                <AlertCircle className="size-5" />
                Cannot impersonate
              </CardTitle>
              <CardDescription className="font-mono text-xs">{ctx.error}</CardDescription>
            </CardHeader>
            <CardContent>
              <Alert variant="destructive">{ctx.errorDescription}</Alert>
            </CardContent>
          </Card>
        )}

        {ctx?.valid && ctx.needsReauth && (
          <Card data-testid="impersonate-reauth">
            <CardHeader className="space-y-2">
              <div className="flex flex-wrap items-center gap-1.5">
                <UnverifiedBadge party={ctx.party} />
              </div>
              <CardTitle className="flex items-center gap-2">
                <UserCog className="size-5" />
                Confirm it's you
              </CardTitle>
              <CardDescription>
                Acting as a user of <strong className="break-all">{ctx.party.name}</strong> needs an email
                sign-in from the last 10 minutes, in this browser. Enter the code from the email here, or
                open its link in this browser.
              </CardDescription>
            </CardHeader>
            <CardContent>
              <MagicLoginCard
                returnTo={returnTo}
                defaultEmail={ctx.actor?.email ?? ""}
                allowRememberMe={false}
                allowScanTransfer={false}
                allowPollHandoff={false}
                onAuthenticated={async () => {
                  await queryClient.invalidateQueries({ queryKey: ["impersonate-context"] });
                }}
              />
            </CardContent>
          </Card>
        )}

        {ready && (
          <Card className="brutal-card-accent" data-testid="impersonate-card">
            <CardHeader className="space-y-3">
              <div className="flex flex-wrap items-center gap-1.5">
                <Badge variant="warning" className="gap-1">
                  <ShieldAlert className="size-3" />
                  Admin access
                </Badge>
                <UnverifiedBadge party={ready.party} />
              </div>
              <CardTitle className="text-lg leading-snug break-words">
                Use <span className="break-all">{ready.party.name}</span> as someone else
              </CardTitle>
              <CardDescription>
                Signed in as <span className="font-mono">{ready.actor.email}</span>
                {ready.actor.isSuperadmin ? " (Bouncer's administrator)" : " (an admin of this app)"}.
              </CardDescription>
              <UnverifiedAppNotice party={ready.party} />
            </CardHeader>

            <CardContent className="space-y-4">
              {!search.target_sub && ready.orgs.length > 0 && (
                <div className="grid grid-cols-2 gap-1.5" role="tablist">
                  <Choice active={mode === "user"} onClick={() => setMode("user")} testId="mode-user">
                    <User className="size-3.5" /> A user
                  </Choice>
                  <Choice active={mode === "org"} onClick={() => setMode("org")} testId="mode-org">
                    <Building2 className="size-3.5" /> An organization as you
                  </Choice>
                </div>
              )}

              {mode === "user" && !search.target_sub && (
                <div className="space-y-2" data-testid="impersonate-user-picker">
                  <div className="relative">
                    <Search className="absolute left-2.5 top-1/2 size-3.5 -translate-y-1/2 text-muted-foreground" />
                    <Input
                      className="pl-8"
                      placeholder="Search users by email"
                      value={query}
                      onChange={(e) => setQuery(e.target.value)}
                      data-testid="impersonate-search"
                    />
                  </div>
                  <div className="max-h-56 overflow-y-auto space-y-1.5">
                    {ready.candidates.length === 0 && (
                      <p className="text-xs text-muted-foreground">
                        No users. Only users who signed in to this app themselves, and are not its admins, can be
                        impersonated.
                      </p>
                    )}
                    {ready.candidates.map((c) => (
                      <Choice
                        key={c.sub}
                        active={targetSub === c.sub}
                        onClick={() => setTargetSub(c.sub)}
                        testId={`impersonate-candidate-${c.email}`}
                      >
                        <span className="font-mono text-xs truncate">{c.email}</span>
                      </Choice>
                    ))}
                  </div>
                </div>
              )}

              {mode === "user" && targetSub && (
                <div className="space-y-2" data-testid="impersonate-target">
                  {targetQuery.isPending && (
                    <div className="flex items-center gap-2 text-xs text-muted-foreground">
                      <Loader2 className="size-3.5 animate-spin" /> Loading…
                    </div>
                  )}
                  {targetQuery.error && <Alert variant="destructive">{targetQuery.error.message}</Alert>}
                  {target && (
                    <>
                      <div className="text-xs">
                        As <span className="font-mono font-semibold" data-testid="impersonate-target-email">{target.email}</span>, in:
                      </div>
                      {target.workspaces.orgs.map((o) => (
                        <Choice
                          key={o.id}
                          active={workspace === o.id}
                          onClick={() => setWorkspace(o.id)}
                          testId={`impersonate-workspace-${o.id}`}
                        >
                          <Building2 className="size-3.5 shrink-0" />
                          <span className="font-semibold truncate">{o.name}</span>
                          <Badge variant="outline" className="ml-auto font-mono text-[11px]">
                            {o.roles.join(", ")}
                          </Badge>
                        </Choice>
                      ))}
                      {target.workspaces.personal && (
                        <Choice
                          active={workspace === PERSONAL}
                          onClick={() => setWorkspace(PERSONAL)}
                          testId="impersonate-workspace-personal"
                        >
                          <User className="size-3.5 shrink-0" />
                          Their personal workspace (no organization)
                        </Choice>
                      )}
                    </>
                  )}
                </div>
              )}

              {mode === "org" && (
                <div className="space-y-1.5 max-h-56 overflow-y-auto" data-testid="impersonate-org-picker">
                  {ready.orgs.map((o) => (
                    <Choice
                      key={o.id}
                      active={enterOrgId === o.id}
                      onClick={() => setEnterOrgId(o.id)}
                      testId={`impersonate-enter-org-${o.id}`}
                    >
                      <Building2 className="size-3.5 shrink-0" />
                      <span className="font-semibold truncate">{o.name}</span>
                    </Choice>
                  ))}
                </div>
              )}

              {canConfirm && (
                <Alert variant="warning" className="text-xs" data-testid="impersonate-warning">
                  <Clock className="size-4 shrink-0 mt-0.5" />
                  <span className="min-w-0 break-words">
                    {mode === "user" ? (
                      <>
                        You will use the app as <strong>{target?.email}</strong>
                        {chosenOrgName ? <> in <strong>{chosenOrgName}</strong></> : " in their personal workspace"},
                        with their permissions, for at most 60 minutes. The app knows it is you acting.{" "}
                        {target?.email} will see this on their Bouncer home page, and it is recorded in the audit log.
                      </>
                    ) : (
                      <>
                        You will enter <strong>{chosenOrgName}</strong> as yourself, with its admin role, for at most
                        60 minutes. The app knows you are not a member, and it is recorded in the audit log.
                      </>
                    )}
                  </span>
                </Alert>
              )}

              {refusal && (
                <Alert variant="destructive" data-testid="impersonate-refused">
                  {refusal}
                </Alert>
              )}
              {approve.error && <Alert variant="destructive">{approve.error.message}</Alert>}
            </CardContent>

            <CardFooter className="flex flex-col gap-2">
              <Button
                className="w-full"
                disabled={!canConfirm || approve.isPending}
                onClick={() => {
                  setRefusal(null);
                  approve.mutate();
                }}
                data-testid="impersonate-confirm"
              >
                {approve.isPending ? <Loader2 className="size-4 animate-spin" /> : <ShieldAlert className="size-4" />}
                {mode === "user" ? "Impersonate" : "Enter organization"}
              </Button>
              {cancelUrl && (
                <Button
                  variant="ghost"
                  size="sm"
                  className="w-full"
                  onClick={() => window.location.assign(cancelUrl)}
                  data-testid="impersonate-cancel"
                >
                  Cancel
                </Button>
              )}
            </CardFooter>
          </Card>
        )}
      </div>
    </div>
  );
}

function Choice({
  active,
  onClick,
  testId,
  children,
}: {
  active: boolean;
  onClick: () => void;
  testId: string;
  children: ReactNode;
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      data-testid={testId}
      aria-pressed={active}
      className={`w-full rounded-md border-2 px-3 py-2 text-left text-sm flex items-center gap-2 transition-colors ${
        active
          ? "border-border bg-highlight text-highlight-foreground shadow-[2px_2px_0_0_var(--brutal-shadow)]"
          : "border-border bg-card hover:bg-muted text-foreground"
      }`}
    >
      {children}
    </button>
  );
}
