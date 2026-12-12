import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, createFileRoute } from "@tanstack/react-router";
import {
  Clock,
  KeyRound,
  Laptop,
  ScrollText,
  ShieldCheck,
  Trash2,
  Users,
} from "lucide-react";
import { useState } from "react";
import { AppHeader } from "@/components/AppHeader";
import { AuditLogPanel } from "@/components/AuditLogPanel";
import { BouncerLogo } from "@/components/BouncerLogo";
import { BrowserAccountsCard, SignInPhoneCard } from "@/components/BrowserAccountsCard";
import { DevicesCard } from "@/components/DevicesCard";
import { MyImpersonationsCard } from "@/components/MyImpersonationsCard";
import { HomeLandingOverview } from "@/components/DocsContent";
import { MagicLoginCard } from "@/components/MagicLoginCard";
import { SignupRulesCard } from "@/components/SignupRulesCard";
import { WaitlistBypassCard } from "@/components/WaitlistBypassCard";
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
import { Input } from "@/components/ui/input";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import {
  getMeFn,
  getSuperadminOverviewFn,
  listAppsFn,
  revokeSessionFn,
  updateProfileFn,
} from "@/lib/server-fns";
import { formatRelativeTime } from "@/lib/utils";

export const Route = createFileRoute("/")({
  component: HomePage,
});

function HomePage() {
  const queryClient = useQueryClient();
  const meQuery = useQuery({
    queryKey: ["me"],
    queryFn: () => getMeFn(),
  });

  const me = meQuery.data;

  if (meQuery.isPending) {
    return (
      <div className="min-h-screen bg-background">
        <AppHeader me={me} />
        <div className="mx-auto max-w-5xl px-4 py-16 text-center text-sm text-muted-foreground">
          Loading…
        </div>
      </div>
    );
  }

  if (!me?.authenticated || !me.user) {
    return (
      <div className="min-h-screen bg-background">
        <AppHeader me={me} />
        <main className="mx-auto max-w-5xl px-4 sm:px-6 py-8 sm:py-14">
          <div className="grid grid-cols-1 gap-8 sm:gap-10 lg:grid-cols-[minmax(0,1.15fr)_minmax(0,0.85fr)] lg:items-start">
            <HomeLandingOverview />

            <Card
              className="min-w-0 lg:sticky lg:top-20 brutal-card-accent"
              data-testid="home-login-card"
            >
              <CardHeader>
                <div className="flex items-center gap-2.5 mb-1">
                  <BouncerLogo size="sm" />
                  <CardTitle>Sign in</CardTitle>
                </div>
                <CardDescription>
                  Enter your email to get a sign-in link and 6-digit code.
                </CardDescription>
              </CardHeader>
              <CardContent>
                <MagicLoginCard
                  returnTo="/"
                  autoFocusEmail={false}
                  onAuthenticated={async () => {
                    await queryClient.invalidateQueries({ queryKey: ["me"] });
                  }}
                />
              </CardContent>
            </Card>
          </div>
        </main>
      </div>
    );
  }

  return <DashboardView key={me.user.id} me={me} />;
}

function DashboardView({
  me,
}: {
  me: Extract<Awaited<ReturnType<typeof getMeFn>>, { authenticated: true }>;
}) {
  const queryClient = useQueryClient();
  const [displayName, setDisplayName] = useState(me.user.name || "");

  const appsQuery = useQuery({
    queryKey: ["apps", me.user.id],
    queryFn: () => listAppsFn(),
    enabled: me.hasManagedApps,
  });

  const superadminQuery = useQuery({
    queryKey: ["superadmin-overview", me.user.id],
    queryFn: () => getSuperadminOverviewFn(),
    enabled: me.user.isSuperadmin,
  });

  const profileMutation = useMutation({
    mutationFn: () => updateProfileFn({ data: { name: displayName } }),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: ["me"] });
      await queryClient.invalidateQueries({ queryKey: ["global-audit-logs"] });
    },
  });

  const revokeSessionMutation = useMutation({
    mutationFn: (sessionId: string) => revokeSessionFn({ data: { sessionId } }),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: ["me"] });
      await queryClient.invalidateQueries({ queryKey: ["superadmin-overview"] });
      await queryClient.invalidateQueries({ queryKey: ["global-audit-logs"] });
    },
  });

  const apps = appsQuery.data?.apps ?? [];

  if (!me.hasManagedApps) {
    const isDenied = me.consoleAccess === "denied";
    return (
      <div className="min-h-screen bg-background">
        <AppHeader me={me} />
        <main className="mx-auto max-w-2xl px-4 sm:px-6 py-12 space-y-6">
          <Card data-testid="bouncer-waitlist-gate">
            <CardHeader className="space-y-2">
              <div className="flex items-center justify-between gap-2">
                <CardTitle className="text-xl">
                  {isDenied ? "Access not granted" : "Bouncer Console is invite-only"}
                </CardTitle>
                <Badge variant={isDenied ? "destructive" : "warning"}>
                  <Clock className="size-3" />
                  {isDenied ? "Denied" : "Waitlisted"}
                </Badge>
              </div>
              <CardDescription>
                Signed in as <span className="font-mono text-foreground">{me.user.email}</span>
                {me.session.rememberMe
                  ? " · Remembered on this computer"
                  : " · Browser session only"}
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4 text-sm text-muted-foreground">
              <p className="leading-relaxed">
                {isDenied
                  ? "An admin has not granted console access for this email address."
                  : "You're on the waitlist for the Bouncer console. You can still use this account to sign in to any app or CLI that uses Bouncer (no app registration is ever needed)."}
              </p>
              <div className="flex flex-wrap gap-2">
                <Link to="/docs">
                  <Button variant="outline" size="sm">
                    Read Docs
                  </Button>
                </Link>
              </div>
            </CardContent>
          </Card>

          <SignInPhoneCard currentAccount={me.user} accounts={me.accounts} />
          <BrowserAccountsCard currentAccount={me.user} accounts={me.accounts} />

          <Card>
            <CardHeader>
              <CardTitle className="text-base">Active sessions ({me.sessions.length})</CardTitle>
              <CardDescription>
                Manage computers where you&apos;re signed in.
              </CardDescription>
            </CardHeader>
            <CardContent className="divide-y">
              {me.sessions.map((s) => (
                <div
                  key={s.id}
                  className="flex items-center justify-between gap-4 py-3 first:pt-0 last:pb-0"
                >
                  <div className="min-w-0 space-y-0.5">
                    <div className="flex flex-wrap items-center gap-1.5 text-sm font-medium">
                      {s.isCurrent && <Badge variant="success">This browser</Badge>}
                      <Badge variant={s.rememberMe ? "default" : "secondary"}>
                        {s.rememberMe ? "Remembered (30d)" : "Session only"}
                      </Badge>
                    </div>
                    <div className="text-xs text-muted-foreground">
                      Active {formatRelativeTime(s.lastSeenAt)} · Expires{" "}
                      {formatRelativeTime(s.expiresAt)}
                    </div>
                  </div>
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() => revokeSessionMutation.mutate(s.id)}
                    disabled={revokeSessionMutation.isPending}
                  >
                    <Trash2 className="size-3.5" />
                    Revoke
                  </Button>
                </div>
              ))}
            </CardContent>
          </Card>
          <DevicesCard userId={me.user.id} />
          <MyImpersonationsCard userId={me.user.id} />
        </main>
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-background">
      <AppHeader me={me} />

      <main className="mx-auto max-w-5xl px-4 sm:px-6 py-8 space-y-6">
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
          <div>
            <h1 className="font-display text-2xl sm:text-3xl tracking-tight">Bouncer Console</h1>
            <p className="text-sm text-muted-foreground">
              Signed in as <span className="font-mono text-foreground">{me.user.email}</span>
              {me.session.rememberMe ? " · Remembered on this computer" : " · Browser session only"}
            </p>
          </div>
          <Link to="/docs">
            <Button variant="outline" size="sm">
              Integration Docs
            </Button>
          </Link>
        </div>

        <Tabs defaultValue="apps">
          <TabsList>
            <TabsTrigger value="apps" data-testid="tab-apps">
              Apps ({countOf(appsQuery, apps.length)})
            </TabsTrigger>
            <TabsTrigger value="sessions" data-testid="tab-sessions">
              Account &amp; Sessions ({me.sessions.length})
            </TabsTrigger>
            {me.user.isSuperadmin && (
              <>
                <TabsTrigger value="audit" data-testid="tab-global-audit-logs">
                  <ScrollText className="size-3.5 mr-1.5" />
                  Audit Logs
                </TabsTrigger>
                <TabsTrigger value="superadmin" data-testid="tab-superadmin">
                  <ShieldCheck className="size-3.5 mr-1.5" />
                  Superadmin
                </TabsTrigger>
              </>
            )}
          </TabsList>

          <TabsContent value="apps" className="space-y-4">
            <Alert variant="info" className="text-xs">
              <span>
                <strong className="font-bold text-foreground">No registration needed.</strong> Apps
                appear here automatically when they sign in with Bouncer — including any app where
                your email is listed in <code className="font-mono font-semibold">admins</code>.{" "}
                <Link to="/docs" className="underline underline-offset-4 font-bold">
                  See docs
                </Link>
              </span>
            </Alert>

            <QueryStatus query={appsQuery} what="apps" testId="apps" />
            {!hasData(appsQuery) ? null : apps.length === 0 ? (
              <Card>
                <CardContent className="py-12 text-center space-y-3">
                  <KeyRound className="size-8 mx-auto text-muted-foreground" />
                  <div className="font-medium">No apps yet</div>
                  <p className="text-sm text-muted-foreground max-w-md mx-auto">
                    Point any app or CLI at Bouncer with your email in{" "}
                    <code className="font-mono">admins</code> and it will appear here automatically.
                  </p>
                </CardContent>
              </Card>
            ) : (
              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                {apps.map((app) => (
                  <Link
                    key={app.id}
                    to="/apps/$appId"
                    params={{ appId: app.id }}
                    className="block group"
                    data-testid={`app-card-${app.id}`}
                  >
                    <Card className="h-full transition-transform group-hover:-translate-y-0.5">
                      <CardHeader className="pb-3">
                        <div className="flex items-start justify-between gap-2">
                          <CardTitle className="group-hover:underline underline-offset-4 flex flex-wrap items-center gap-2 min-w-0 break-all">
                            <span>{app.name}</span>
                            {app.isSystemApp && <Badge variant="outline">System</Badge>}
                            {app.isPrivate && <Badge variant="warning">Private · unverified</Badge>}
                          </CardTitle>
                        </div>
                        <CardDescription className="font-mono text-xs break-all">
                          {app.origin}
                        </CardDescription>
                      </CardHeader>
                      <CardContent className="space-y-2 text-xs text-muted-foreground">
                        <div className="flex items-center gap-3 flex-wrap">
                          <span className="inline-flex items-center gap-1">
                            <Users className="size-3.5" />
                            {app.approvedCount} approved
                          </span>
                          {app.waitlistCount > 0 && (
                            <Badge variant="warning" className="text-[11px]">
                              {app.waitlistCount} waiting
                            </Badge>
                          )}
                        </div>
                      </CardContent>
                    </Card>
                  </Link>
                ))}
              </div>
            )}
          </TabsContent>

          <TabsContent value="sessions" className="space-y-4">
            <Card>
              <CardHeader>
                <CardTitle>Profile</CardTitle>
                <CardDescription>Display name shown inside Bouncer.</CardDescription>
              </CardHeader>
              <CardContent>
                <form
                  className="flex flex-col sm:flex-row gap-3 max-w-md"
                  onSubmit={(e) => {
                    e.preventDefault();
                    profileMutation.mutate();
                  }}
                >
                  <Input
                    value={displayName}
                    onChange={(e) => setDisplayName(e.target.value)}
                    placeholder="Your display name"
                    data-testid="profile-name-input"
                  />
                  <Button type="submit" disabled={profileMutation.isPending}>
                    {profileMutation.isPending ? "Saving…" : "Save"}
                  </Button>
                </form>
              </CardContent>
            </Card>

            <SignInPhoneCard currentAccount={me.user} accounts={me.accounts} />
            <BrowserAccountsCard currentAccount={me.user} accounts={me.accounts} />

            <Card>
              <CardHeader>
                <CardTitle>Active sessions</CardTitle>
                <CardDescription>Revoke any browser at any time.</CardDescription>
              </CardHeader>
              <CardContent className="divide-y">
                {me.sessions.map((s) => (
                  <div
                    key={s.id}
                    className="flex items-center justify-between gap-4 py-3 first:pt-0 last:pb-0"
                    data-testid={`session-row-${s.id}`}
                  >
                    <div className="flex items-start gap-3 min-w-0">
                      <Laptop className="size-4 mt-0.5 text-muted-foreground shrink-0" />
                      <div className="min-w-0 space-y-0.5">
                        <div className="flex flex-wrap items-center gap-1.5 text-sm font-medium">
                          {s.isCurrent && <Badge variant="success">This browser</Badge>}
                          <Badge variant={s.rememberMe ? "default" : "secondary"}>
                            {s.rememberMe ? "Remembered (30d)" : "Session only"}
                          </Badge>
                          {s.ipCountry && (
                            <span className="text-xs text-muted-foreground font-mono">
                              {s.ipCountry}
                            </span>
                          )}
                        </div>
                        <div className="text-xs text-muted-foreground truncate">
                          {s.userAgent || "Unknown browser"}
                        </div>
                        <div className="text-xs text-muted-foreground">
                          Active {formatRelativeTime(s.lastSeenAt)} · Expires{" "}
                          {formatRelativeTime(s.expiresAt)}
                        </div>
                      </div>
                    </div>
                    <Button
                      variant="outline"
                      size="sm"
                      onClick={() => revokeSessionMutation.mutate(s.id)}
                      disabled={revokeSessionMutation.isPending}
                    >
                      <Trash2 className="size-3.5" />
                      Revoke
                    </Button>
                  </div>
                ))}
              </CardContent>
            </Card>
            <DevicesCard userId={me.user.id} />
            <MyImpersonationsCard userId={me.user.id} />
          </TabsContent>

          {me.user.isSuperadmin && (
            <TabsContent value="audit" className="space-y-4">
              <AuditLogPanel scope="global" apps={apps} />
            </TabsContent>
          )}

          {me.user.isSuperadmin && (
            <TabsContent value="superadmin" className="space-y-4" data-testid="superadmin-panel">
              <Alert variant="info">
                <ShieldCheck className="size-4 shrink-0 mt-0.5" />
                <span>
                  Superadmin active for <strong className="font-mono">{me.user.email}</strong>. You
                  can manage every app waitlist, user, and active session.
                </span>
              </Alert>

              <SignupRulesCard apps={apps.filter((app) => !app.isSystemApp)} />

              <AuditLogPanel
                scope="sign-ins"
                title="Sign-in history"
                description="Bouncer logins and app sign-ins appear separately, even after a session ends."
                apps={apps.filter((app) => !app.isSystemApp)}
                testId="sign-in-history"
              />

              <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
                <Card className="min-w-0">
                  <CardHeader>
                    <CardTitle>Users ({countOf(superadminQuery, superadminQuery.data?.users.length ?? 0)})</CardTitle>
                  </CardHeader>
                  <CardContent className="divide-y text-sm">
                    <QueryStatus query={superadminQuery} what="users" testId="superadmin-users" />
                    {(superadminQuery.data?.users ?? []).map((u) => (
                      <div key={u.id} className="py-2.5 flex items-center justify-between gap-2">
                        <div className="min-w-0">
                          <div className="font-mono text-xs truncate">{u.email}</div>
                          <div className="text-xs text-muted-foreground">
                            Last login {formatRelativeTime(u.lastLoginAt)}
                          </div>
                        </div>
                        <Badge variant="outline" className="font-mono text-[11px]">
                          {u.id}
                        </Badge>
                      </div>
                    ))}
                  </CardContent>
                </Card>

                <Card>
                  <CardHeader>
                    <CardTitle>
                      Active Sessions ({countOf(superadminQuery, superadminQuery.data?.sessions.length ?? 0)})
                    </CardTitle>
                  </CardHeader>
                  <CardContent className="divide-y text-sm">
                    <QueryStatus query={superadminQuery} what="sessions" testId="superadmin-sessions" />
                    {(superadminQuery.data?.sessions ?? []).map((s) => (
                      <div key={s.id} className="py-2.5 flex items-center justify-between gap-2">
                        <div className="min-w-0">
                          <div className="font-mono text-xs truncate">{s.userEmail}</div>
                          <div className="text-xs text-muted-foreground">
                            {s.rememberMe ? "Remembered (30d)" : "Session only"} ·{" "}
                            {formatRelativeTime(s.lastSeenAt)}
                          </div>
                        </div>
                        <Button
                          variant="outline"
                          size="sm"
                          onClick={() => revokeSessionMutation.mutate(s.id)}
                        >
                          Revoke
                        </Button>
                      </div>
                    ))}
                  </CardContent>
                </Card>
              </div>

              <WaitlistBypassCard />
            </TabsContent>
          )}
        </Tabs>
      </main>
    </div>
  );
}
