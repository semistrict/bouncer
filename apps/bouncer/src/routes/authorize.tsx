import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { createFileRoute } from "@tanstack/react-router";
import {
  AlertCircle,
  ArrowRight,
  AtSign,
  Building2,
  Calendar,
  CheckCircle2,
  Clock,
  EyeOff,
  Globe,
  KeyRound,
  Loader2,
  Server,
  ShieldAlert,
  ShieldCheck,
  User,
  UserCheck,
  XCircle,
} from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { z } from "zod";
import { BouncerLogo } from "@/components/BouncerLogo";
import { HostUrlDisplay } from "@/components/HostUrlDisplay";
import { UnverifiedAppNotice, UnverifiedBadge } from "@/components/UnverifiedAppNotice";
import { MagicLoginCard } from "@/components/MagicLoginCard";
import { ThemeToggle } from "@/components/ThemeToggle";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardFooter,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Separator } from "@/components/ui/separator";
import { parseHostDisplay } from "@/lib/host-display";
import {
  approveAuthorizeFn,
  checkUsernameAvailabilityFn,
  getAuthorizeContextFn,
  logoutFn,
} from "@/lib/server-fns";

const authorizeSearchSchema = z.object({
  client_id: z.string().optional().default(""),
  redirect_uri: z.string().optional().default(""),
  response_type: z.string().optional().default("code"),
  scope: z.string().optional().default("openid"),
  state: z.string().optional(),
  nonce: z.string().optional(),
  code_challenge: z.string().optional(),
  code_challenge_method: z.string().optional(),
  prompt: z.string().optional(),
  login_hint: z.string().optional(),
  max_age: z.coerce.number().int().nonnegative().optional(),
  organization_id: z.string().optional(),
  resource: z.string().optional(),
});

export const Route = createFileRoute("/authorize")({
  validateSearch: (search) => authorizeSearchSchema.parse(search),
  component: AuthorizePage,
});

function AuthorizePage() {
  const search = Route.useSearch();
  const queryClient = useQueryClient();
  const [switchAccount, setSwitchAccount] = useState(false);
  const [selectedOrgId, setSelectedOrgId] = useState<string>(search.organization_id || "");
  const [firstName, setFirstName] = useState("");
  const [lastName, setLastName] = useState("");
  const [editingName, setEditingName] = useState(false);
  const [username, setUsername] = useState("");
  const [debouncedUsername, setDebouncedUsername] = useState("");
  const [dateOfBirth, setDateOfBirth] = useState("");
  const [blockedResult, setBlockedResult] = useState<{
    status: "waitlisted" | "denied" | "age_restricted";
    appName: string;
    cancelUrl: string;
    minAge?: number;
  } | null>(null);

  const returnToAfterMagic = useMemo(() => {
    const params = new URLSearchParams();
    if (search.client_id) params.set("client_id", search.client_id);
    if (search.redirect_uri) params.set("redirect_uri", search.redirect_uri);
    if (search.response_type) params.set("response_type", search.response_type);
    if (search.scope) params.set("scope", search.scope);
    if (search.state) params.set("state", search.state);
    if (search.nonce) params.set("nonce", search.nonce);
    if (search.code_challenge) params.set("code_challenge", search.code_challenge);
    if (search.code_challenge_method) {
      params.set("code_challenge_method", search.code_challenge_method);
    }
    if (search.login_hint) params.set("login_hint", search.login_hint);
    if (search.max_age !== undefined) params.set("max_age", String(search.max_age));
    if (search.organization_id) params.set("organization_id", search.organization_id);
    if (search.resource) params.set("resource", search.resource);
    return `/authorize?${params.toString()}`;
  }, [search]);

  const contextQuery = useQuery({
    queryKey: ["authorize-context", search],
    queryFn: () => getAuthorizeContextFn({ data: search }),
  });

  const ctx = contextQuery.data;

  const savedFirstName = ctx?.valid ? ctx.currentUser?.firstName?.trim() || "" : "";
  const savedLastName = ctx?.valid ? ctx.currentUser?.lastName?.trim() || "" : "";
  const hasSavedName = Boolean(savedFirstName && savedLastName);
  const effectiveFirstName = (editingName || !hasSavedName ? firstName : savedFirstName).trim();
  const effectiveLastName = (editingName || !hasSavedName ? lastName : savedLastName).trim();
  const savedUsername = ctx?.valid ? ctx.currentUser?.username?.trim() || "" : "";
  const hasSavedUsername = Boolean(savedUsername);

  useEffect(() => {
    if (!ctx?.valid) return;
    if (ctx.requestedOrgId) {
      setSelectedOrgId(ctx.requestedOrgId);
    } else if (ctx.userOrgs.length === 1) {
      setSelectedOrgId(ctx.userOrgs[0].id);
    } else if (ctx.userOrgs.length > 1 && !ctx.userOrgs.some((o) => o.id === selectedOrgId)) {
      setSelectedOrgId(ctx.userOrgs[0].id);
    }
    if (ctx.currentUser) {
      setFirstName((prev) => prev || ctx.currentUser?.firstName || "");
      setLastName((prev) => prev || ctx.currentUser?.lastName || "");
    }
  }, [ctx]);

  useEffect(() => {
    const trimmed = username.trim();
    if (!trimmed) {
      setDebouncedUsername("");
      return;
    }
    const t = window.setTimeout(() => setDebouncedUsername(trimmed), 220);
    return () => window.clearTimeout(t);
  }, [username]);

  const usernameCheckQuery = useQuery({
    queryKey: [
      "username-availability",
      ctx?.valid ? ctx.client.appId : "",
      debouncedUsername,
    ],
    queryFn: () =>
      checkUsernameAvailabilityFn({
        data: {
          appId: ctx && ctx.valid ? ctx.client.appId : "",
          username: debouncedUsername,
        },
      }),
    enabled: Boolean(
      ctx?.valid &&
        ctx.client.requestUsername &&
        !hasSavedUsername &&
        ctx.currentUser &&
        !switchAccount &&
        debouncedUsername.length > 0,
    ),
    staleTime: 10_000,
  });

  const approveMutation = useMutation({
    mutationFn: () =>
      approveAuthorizeFn({
        data: {
          ...search,
          organization_id: selectedOrgId || search.organization_id,
          // Tells Bouncer which disclosures this page showed: approval releases no more.
          ...(ctx?.valid && ctx.client.requestName
            ? {
                requested_name: true,
                first_name: effectiveFirstName,
                last_name: effectiveLastName,
              }
            : {}),
          ...(ctx?.valid && ctx.client.requestUsername && !hasSavedUsername
            ? { username: username.trim() }
            : {}),
          ...(ctx?.valid && ctx.client.minAge && !ctx.currentUser?.hasDateOfBirth
            ? { date_of_birth: dateOfBirth.trim() }
            : {}),
        },
      }),
    onSuccess: (res) => {
      if (res.status === "redirect") {
        window.location.assign(res.redirectUrl);
      } else {
        setBlockedResult({
          status: res.status,
          appName: res.appName,
          cancelUrl: res.cancelUrl,
          minAge: "minAge" in res ? res.minAge : undefined,
        });
      }
    },
  });

  const switchMutation = useMutation({
    mutationFn: () => logoutFn(),
    onSuccess: async () => {
      setBlockedResult(null);
      setFirstName("");
      setLastName("");
      setEditingName(false);
      setUsername("");
      setDebouncedUsername("");
      setDateOfBirth("");
      setSwitchAccount(true);
      await queryClient.invalidateQueries({ queryKey: ["authorize-context"] });
      await queryClient.invalidateQueries({ queryKey: ["me"] });
    },
  });

  const offlineAccess = (ctx?.valid ? ctx.effectiveScope : "").split(/\s+/).includes("offline_access");
  const targetUrl = ctx?.valid ? search.redirect_uri || ctx.client.origin : "";
  const hostInfo = useMemo(() => parseHostDisplay(targetUrl), [targetUrl]);
  const resourceHostInfo = useMemo(
    () => (ctx?.valid && ctx.resource ? parseHostDisplay(ctx.resource) : null),
    [ctx],
  );
  // An app (public or private) signs users in to itself; any other client asks for authorization.
  const isAppClient = Boolean(
    ctx?.valid && (ctx.client.clientKind === "origin" || ctx.client.clientKind === "private"),
  );
  const isOAuthClient = Boolean(ctx?.valid && (!isAppClient || ctx.resource));
  // A private app's name is only a claim: its title is always its host, the name sits in the warning.
  const showSeparateDisplayName =
    Boolean(ctx?.valid) &&
    Boolean(ctx?.valid && ctx.client.displayName) &&
    ctx?.valid &&
    ctx.client.clientKind !== "private" &&
    (!isAppClient ||
      ctx.client.displayName.toLowerCase() !== hostInfo.fullHostname.toLowerCase());
  const privacyRecipientLabel = resourceHostInfo
    ? resourceHostInfo.fullHostname
    : ctx?.valid && !isAppClient
      ? ctx.client.displayName
      : hostInfo.fullHostname;
  const customOrResourceScopes = useMemo(() => {
    if (!ctx?.valid) return [];
    const list = ctx.scopes ?? [];
    if (ctx.resource || !(ctx.client.clientKind === "origin" || ctx.client.clientKind === "private")) {
      return list;
    }
    const hasCustom = list.some((s) => s !== "openid" && s !== "offline_access");
    return hasCustom ? list : [];
  }, [ctx]);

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
          <Card data-testid="authorize-invalid">
            <CardHeader>
              <CardTitle className="flex items-center gap-2 text-red-700 dark:text-red-400">
                <AlertCircle className="size-5" />
                Invalid sign-in request
              </CardTitle>
              <CardDescription className="font-mono text-xs">{ctx.error}</CardDescription>
            </CardHeader>
            <CardContent>
              <Alert variant="destructive">{ctx.errorDescription}</Alert>
            </CardContent>
          </Card>
        )}

        {ctx && ctx.valid && blockedResult && (
          <Card data-testid={`authorize-${blockedResult.status}`}>
            <CardHeader className="text-center space-y-2">
              <div className="mx-auto flex size-11 items-center justify-center rounded-md border-2 border-border bg-highlight text-highlight-foreground">
                {blockedResult.status === "waitlisted" ? (
                  <Clock className="size-5" />
                ) : (
                  <ShieldAlert className="size-5 text-red-700" />
                )}
              </div>
              <CardTitle className="break-words">
                {blockedResult.status === "waitlisted"
                  ? `You're on the waitlist for ${blockedResult.appName}`
                  : blockedResult.status === "age_restricted"
                    ? `Age requirement not met for ${blockedResult.appName}`
                    : `Access not granted for ${blockedResult.appName}`}
              </CardTitle>
              <CardDescription>
                {blockedResult.status === "waitlisted"
                  ? `Your email (${ctx.currentUser?.email}) is on the waitlist. An admin will email you once approved.`
                  : blockedResult.status === "age_restricted"
                    ? `${blockedResult.appName} requires users to be at least ${blockedResult.minAge} years old. Your birth date was not shared with the app.`
                    : `An admin for ${blockedResult.appName} denied access for ${ctx.currentUser?.email}.`}
              </CardDescription>
            </CardHeader>
            <CardContent className="flex justify-center">
              <Badge variant={blockedResult.status === "waitlisted" ? "warning" : "destructive"}>
                {blockedResult.status === "waitlisted"
                  ? "Pending admin approval"
                  : blockedResult.status === "age_restricted"
                    ? `${blockedResult.minAge}+ required`
                    : "Access denied"}
              </Badge>
            </CardContent>
            <CardFooter className="flex flex-col gap-2">
              <Button
                variant="outline"
                className="w-full"
                onClick={() => window.location.assign(blockedResult.cancelUrl)}
                data-testid="waitlist-return-button"
              >
                Return to {blockedResult.appName}
              </Button>
              <Button
                variant="ghost"
                size="sm"
                className="w-full"
                onClick={() => switchMutation.mutate()}
              >
                Use another email
              </Button>
            </CardFooter>
          </Card>
        )}

        {ctx && ctx.valid && !blockedResult && (
          <Card className="brutal-card-accent" data-testid="authorize-card">
            <CardHeader className="space-y-3">
              <div className="flex flex-wrap items-center gap-1.5">
                <Badge variant="secondary" className="gap-1" data-testid="unregistered-badge">
                  <EyeOff className="size-3" />
                  Anonymous ID
                </Badge>
                <UnverifiedBadge
                  party={ctx.client.party}
                />
                {ctx.client.clientKind === "dynamic" && (
                  <Badge variant="outline" className="gap-1" data-testid="client-kind-badge">
                    <KeyRound className="size-3" />
                    Dynamic OAuth Client
                  </Badge>
                )}
                {ctx.client.clientKind === "cimd" && (
                  <Badge variant="outline" className="gap-1" data-testid="client-kind-badge">
                    <ShieldCheck className="size-3" />
                    Verified Client Metadata
                  </Badge>
                )}
                {ctx.client.clientKind === "static" && (
                  <Badge variant="outline" className="gap-1" data-testid="client-kind-badge">
                    <KeyRound className="size-3" />
                    Registered Client
                  </Badge>
                )}
                {ctx.client.accessMode === "waitlist" && (
                  <Badge variant="warning" className="gap-1" data-testid="waitlist-badge">
                    <Clock className="size-3" />
                    Waitlist
                  </Badge>
                )}
                {ctx.client.requestName && (
                  <Badge variant="outline" className="gap-1" data-testid="request-name-badge">
                    <User className="size-3" />
                    Name requested
                  </Badge>
                )}
                {ctx.client.requestUsername && (
                  <Badge variant="outline" className="gap-1" data-testid="request-username-badge">
                    <AtSign className="size-3" />
                    Username requested
                  </Badge>
                )}
                {ctx.client.minAge && (
                  <Badge variant="warning" className="gap-1" data-testid="min-age-badge">
                    <Calendar className="size-3" />
                    {ctx.client.minAge}+ Age Check
                  </Badge>
                )}
                {hostInfo.isPrivatePublicSuffix && hostInfo.publicSuffix && (
                  <Badge
                    variant="outline"
                    className="gap-1 font-mono text-[11px]"
                    data-testid="shared-host-badge"
                  >
                    <Globe className="size-3 shrink-0" />
                    Shared host · {hostInfo.publicSuffix}
                  </Badge>
                )}
              </div>

              <div className="space-y-2 min-w-0">
                <CardTitle
                  className="text-lg leading-snug break-words"
                  data-testid="authorize-hostname"
                >
                  {isOAuthClient ? "Authorize " : "Continue to "}
                  <span className="break-all">
                    {showSeparateDisplayName ? ctx.client.displayName : hostInfo.fullHostname}
                  </span>
                </CardTitle>

                {ctx.resource && (
                  <div
                    className="rounded-md border-2 border-border bg-card px-3 py-2 space-y-1"
                    data-testid="authorize-resource"
                  >
                    <div className="flex items-center justify-between gap-2 text-[11px] font-semibold uppercase tracking-wide text-muted-foreground">
                      <span className="inline-flex items-center gap-1.5">
                        <Server className="size-3.5" />
                        Target resource
                      </span>
                      {/* A resource must publish /.well-known/bouncer.json, so it is always verified. */}
                      <Badge
                        variant="success"
                        className="text-[10px] px-1.5 py-0"
                        data-testid="authorize-resource-verified"
                      >
                        Verified
                      </Badge>
                    </div>
                    <HostUrlDisplay url={ctx.resource} testId="authorize-resource-url" />
                  </div>
                )}

                <div className="rounded-md border border-border/70 bg-muted/60 px-2.5 py-1.5 space-y-0.5">
                  {ctx.resource && (
                    <div className="text-[10px] font-semibold uppercase tracking-wide text-muted-foreground">
                      Redirect callback
                    </div>
                  )}
                  <HostUrlDisplay url={targetUrl} testId="authorize-full-url" />
                </div>

                {customOrResourceScopes.length > 0 && (
                  <div
                    className="rounded-md border border-border/70 bg-card px-2.5 py-2 space-y-1.5"
                    data-testid="authorize-scopes"
                  >
                    <div className="text-[11px] font-semibold text-muted-foreground">
                      Requested scopes
                    </div>
                    <div className="flex flex-wrap gap-1.5">
                      {customOrResourceScopes.map((scope) => (
                        <Badge
                          key={scope}
                          variant="outline"
                          className="font-mono text-[11px]"
                          data-testid={`authorize-scope-${scope}`}
                        >
                          {scope}
                        </Badge>
                      ))}
                    </div>
                  </div>
                )}

                {hostInfo.isPrivatePublicSuffix && hostInfo.publicSuffix && (
                  <p className="text-[11px] text-muted-foreground leading-snug">
                    Hosted on a shared public-suffix domain (
                    <span className="font-mono">{hostInfo.publicSuffix}</span>). Verify the full
                    hostname above before continuing.
                  </p>
                )}
              </div>

              <UnverifiedAppNotice
                party={ctx.client.party}
              />

              <Alert variant="info" className="text-xs" data-testid="privacy-notice">
                <EyeOff className="size-4 shrink-0 mt-0.5 text-muted-foreground" />
                <span className="min-w-0 break-words">
                  Your <strong>email address will NOT be shared</strong> —{" "}
                  <span className="font-mono break-all">{privacyRecipientLabel}</span>{" "}
                  {ctx.client.requestName && ctx.client.requestUsername
                    ? "receives your first & last name, your chosen username, and an anonymous, app-specific ID"
                    : ctx.client.requestName
                      ? "receives your first & last name and an anonymous, app-specific ID"
                      : ctx.client.requestUsername
                        ? "receives your chosen username (unique to this app) and an anonymous, app-specific ID"
                        : "only receives an anonymous, app-specific ID"}
                  {ctx.client.minAge
                    ? `, plus confirmation that you are ${ctx.client.minAge}+ (your date of birth is never shared)`
                    : ""}
                  {offlineAccess ? " and a refresh token for offline access." : "."}
                </span>
              </Alert>
            </CardHeader>

            <CardContent className="space-y-4">
              {ctx.currentUser && !switchAccount ? (
                <div className="space-y-4" data-testid="account-chooser">
                  <div className="rounded-md border-2 border-border bg-muted p-3.5 flex items-center justify-between gap-3">
                    <div className="flex items-center gap-3 min-w-0">
                      <div className="flex size-9 shrink-0 items-center justify-center rounded-md border-2 border-border bg-highlight text-highlight-foreground font-display text-sm uppercase">
                        {ctx.currentUser.email[0]}
                      </div>
                      <div className="min-w-0">
                        <div className="text-sm font-semibold truncate">
                          {ctx.currentUser.name || ctx.currentUser.email}
                        </div>
                        <div className="text-xs text-muted-foreground font-mono truncate">
                          {ctx.currentUser.email}
                        </div>
                      </div>
                    </div>
                    {ctx.currentUser.rememberMe && (
                      <Badge variant="outline" className="shrink-0 text-[11px]">
                        Remembered
                      </Badge>
                    )}
                  </div>

                  {ctx.userOrgs.length > 1 && !ctx.requestedOrgId && (
                    <div className="space-y-2" data-testid="org-picker">
                      <div className="text-xs font-semibold text-foreground flex items-center gap-1.5">
                        <Building2 className="size-3.5" />
                        Choose organization
                      </div>
                      <div className="space-y-1.5">
                        {ctx.userOrgs.map((org) => {
                          const active = selectedOrgId === org.id;
                          return (
                            <button
                              key={org.id}
                              type="button"
                              onClick={() => setSelectedOrgId(org.id)}
                              data-testid={`org-option-${org.id}`}
                              className={`w-full rounded-md border-2 px-3 py-2.5 text-left flex items-center justify-between gap-2 transition-colors ${
                                active
                                  ? "border-border bg-highlight text-highlight-foreground shadow-[2px_2px_0_0_var(--brutal-shadow)]"
                                  : "border-border bg-card hover:bg-muted text-foreground"
                              }`}
                            >
                              <div className="min-w-0">
                                <div className="text-sm font-semibold truncate">{org.name}</div>
                                <div className="text-[11px] font-mono opacity-80 truncate">
                                  {org.roles.join(", ")}
                                </div>
                              </div>
                              {active && <Badge variant="secondary">Selected</Badge>}
                            </button>
                          );
                        })}
                      </div>
                    </div>
                  )}

                  {ctx.userOrgs.length === 1 && (
                    <div
                      className="rounded-md border-2 border-border bg-card px-3 py-2 flex items-center justify-between gap-2 text-xs"
                      data-testid="selected-org-banner"
                    >
                      <span className="inline-flex items-center gap-1.5 font-semibold truncate">
                        <Building2 className="size-3.5 shrink-0" />
                        <span className="truncate">{ctx.userOrgs[0].name}</span>
                      </span>
                      <Badge variant="outline" className="font-mono text-[11px] shrink-0">
                        {ctx.userOrgs[0].roles.join(", ")}
                      </Badge>
                    </div>
                  )}

                  {ctx.client.minAge &&
                  ctx.currentUser.hasDateOfBirth &&
                  ctx.currentUser.ageRequirementMet === false ? (
                    <div className="space-y-3" data-testid="authorize-age_restricted">
                      <Alert variant="destructive">
                        {hostInfo.fullHostname} requires users to be at least {ctx.client.minAge}{" "}
                        years old. Your date of birth was not shared with the app.
                      </Alert>
                      <Button
                        variant="outline"
                        className="w-full"
                        onClick={() => {
                          const url = new URL(search.redirect_uri);
                          url.searchParams.set("error", "access_denied");
                          url.searchParams.set(
                            "error_description",
                            `You must be at least ${ctx.client.minAge} years old to access this app`,
                          );
                          if (search.state) url.searchParams.set("state", search.state);
                          window.location.assign(url.toString());
                        }}
                        data-testid="age-blocked-return-button"
                      >
                        Return to {hostInfo.fullHostname}
                      </Button>
                    </div>
                  ) : ctx.requestedOrgBlocked ? (
                    <div className="space-y-3" data-testid="org-access-blocked">
                      <Alert variant="destructive">
                        You are not an active member of the requested organization.
                      </Alert>
                      <Button
                        variant="outline"
                        className="w-full"
                        onClick={() => {
                          const url = new URL(search.redirect_uri);
                          url.searchParams.set("error", "access_denied");
                          url.searchParams.set(
                            "error_description",
                            "You are not an active member of the requested organization.",
                          );
                          if (search.state) url.searchParams.set("state", search.state);
                          window.location.assign(url.toString());
                        }}
                        data-testid="org-blocked-return-button"
                      >
                        Return to {hostInfo.fullHostname}
                      </Button>
                    </div>
                  ) : (
                    <>
                      {ctx.client.requestName &&
                        (hasSavedName && !editingName ? (
                          <div
                            className="rounded-md border-2 border-border bg-card px-3 py-2 flex items-center justify-between gap-2 text-xs"
                            data-testid="authorize-name-summary"
                          >
                            <span className="inline-flex items-center gap-1.5 min-w-0">
                              <User className="size-3.5 shrink-0 text-muted-foreground" />
                              <span className="text-muted-foreground shrink-0">Name:</span>
                              <span
                                className="font-semibold text-foreground truncate"
                                data-testid="authorize-name-value"
                              >
                                {savedFirstName} {savedLastName}
                              </span>
                            </span>
                            <button
                              type="button"
                              onClick={() => {
                                setFirstName(savedFirstName);
                                setLastName(savedLastName);
                                setEditingName(true);
                              }}
                              className="text-xs font-medium underline underline-offset-2 text-muted-foreground hover:text-foreground shrink-0 cursor-pointer"
                              data-testid="authorize-name-edit"
                            >
                              Edit
                            </button>
                          </div>
                        ) : (
                          <div
                            className="rounded-md border-2 border-border bg-card p-3.5 space-y-3"
                            data-testid="authorize-name-fields"
                          >
                            <div className="flex items-center justify-between gap-2">
                              <div className="text-xs font-semibold flex items-center gap-1.5">
                                <User className="size-3.5" />
                                Name to share with {hostInfo.fullHostname}
                              </div>
                              {hasSavedName && (
                                <button
                                  type="button"
                                  onClick={() => {
                                    setFirstName(savedFirstName);
                                    setLastName(savedLastName);
                                    setEditingName(false);
                                  }}
                                  className="text-xs font-medium underline underline-offset-2 text-muted-foreground hover:text-foreground shrink-0 cursor-pointer"
                                  data-testid="authorize-name-cancel"
                                >
                                  Cancel
                                </button>
                              )}
                            </div>
                            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                              <div className="space-y-1">
                                <Label htmlFor="bouncer-first-name" className="text-xs">
                                  First name
                                </Label>
                                <Input
                                  id="bouncer-first-name"
                                  data-testid="authorize-first-name"
                                  value={firstName}
                                  onChange={(e) => setFirstName(e.target.value)}
                                  placeholder="Ada"
                                  autoComplete="given-name"
                                  required
                                />
                              </div>
                              <div className="space-y-1">
                                <Label htmlFor="bouncer-last-name" className="text-xs">
                                  Last name
                                </Label>
                                <Input
                                  id="bouncer-last-name"
                                  data-testid="authorize-last-name"
                                  value={lastName}
                                  onChange={(e) => setLastName(e.target.value)}
                                  placeholder="Lovelace"
                                  autoComplete="family-name"
                                  required
                                />
                              </div>
                            </div>
                          </div>
                        ))}

                      {ctx.client.requestUsername &&
                        (hasSavedUsername ? (
                          <div
                            className="rounded-md border-2 border-border bg-card px-3 py-2 flex items-center justify-between gap-2 text-xs"
                            data-testid="authorize-username-locked"
                          >
                            <span className="inline-flex items-center gap-1.5 min-w-0">
                              <AtSign className="size-3.5 shrink-0 text-muted-foreground" />
                              <span className="text-muted-foreground shrink-0">Username:</span>
                              <span
                                className="font-mono font-semibold text-foreground truncate"
                                data-testid="authorize-username-value"
                              >
                                @{savedUsername}
                              </span>
                            </span>
                          </div>
                        ) : (
                          <div
                            className="rounded-md border-2 border-border bg-card p-3.5 space-y-2"
                            data-testid="authorize-username-field"
                          >
                            <Label
                              htmlFor="bouncer-username"
                              className="text-xs font-semibold flex items-center gap-1.5"
                            >
                              <AtSign className="size-3.5" />
                              Username for {hostInfo.fullHostname}
                            </Label>
                            <div className="relative flex items-center">
                              <span className="pointer-events-none absolute left-3 text-sm font-mono text-muted-foreground">
                                @
                              </span>
                              <Input
                                id="bouncer-username"
                                data-testid="authorize-username"
                                value={username}
                                onChange={(e) => setUsername(e.target.value)}
                                placeholder="ada_lovelace"
                                autoComplete="username"
                                className="pl-7 font-mono"
                                required
                              />
                            </div>
                            <div className="min-h-4 text-[11px] flex items-center gap-1.5">
                              {!username.trim() ? (
                                <span className="text-muted-foreground">
                                  Unique to {hostInfo.fullHostname} and cannot be changed later.
                                  3–32 letters, numbers, <code className="font-mono">_</code>, or{" "}
                                  <code className="font-mono">-</code>.
                                </span>
                              ) : usernameCheckQuery.isFetching ||
                                debouncedUsername !== username.trim() ? (
                                <span className="text-muted-foreground inline-flex items-center gap-1">
                                  <Loader2 className="size-3 animate-spin" />
                                  Checking availability…
                                </span>
                              ) : usernameCheckQuery.data?.available ? (
                                <span
                                  className="text-emerald-600 dark:text-emerald-400 inline-flex items-center gap-1 font-medium"
                                  data-testid="username-status-available"
                                >
                                  <CheckCircle2 className="size-3 shrink-0" />
                                  {usernameCheckQuery.data.ownedByCurrentUser
                                    ? `@${usernameCheckQuery.data.normalized} is your username for this app`
                                    : `@${usernameCheckQuery.data.normalized} is available`}
                                </span>
                              ) : usernameCheckQuery.data ? (
                                <span
                                  className="text-red-600 dark:text-red-400 inline-flex items-center gap-1 font-medium"
                                  data-testid="username-status-taken"
                                >
                                  <XCircle className="size-3 shrink-0" />
                                  {usernameCheckQuery.data.error || "Username is unavailable"}
                                </span>
                              ) : null}
                            </div>
                          </div>
                        ))}

                      {ctx.client.minAge && !ctx.currentUser.hasDateOfBirth && (
                        <div
                          className="rounded-md border-2 border-border bg-card p-3.5 space-y-2"
                          data-testid="authorize-dob-field"
                        >
                          <Label
                            htmlFor="bouncer-dob"
                            className="text-xs font-semibold flex items-center gap-1.5"
                          >
                            <Calendar className="size-3.5" />
                            Date of birth ({ctx.client.minAge}+ required)
                          </Label>
                          <Input
                            id="bouncer-dob"
                            type="date"
                            data-testid="authorize-dob"
                            value={dateOfBirth}
                            onChange={(e) => setDateOfBirth(e.target.value)}
                            max={new Date().toISOString().slice(0, 10)}
                            required
                          />
                          <p className="text-[11px] text-muted-foreground leading-snug">
                            Saved privately on your Bouncer account and never shared with apps.
                            Only used to verify you are at least {ctx.client.minAge} years old.
                          </p>
                        </div>
                      )}

                      {ctx.client.minAge &&
                        ctx.currentUser.hasDateOfBirth &&
                        ctx.currentUser.ageRequirementMet && (
                          <div
                            className="rounded-md border-2 border-border bg-card px-3 py-2 flex items-center gap-2 text-xs"
                            data-testid="authorize-age-verified-pill"
                          >
                            <CheckCircle2 className="size-3.5 text-emerald-600 dark:text-emerald-400 shrink-0" />
                            <span>
                              Age requirement ({ctx.client.minAge}+) verified — your birth date is
                              not shared.
                            </span>
                          </div>
                        )}

                      {approveMutation.error && (
                        <Alert variant="destructive" data-testid="authorize-error">
                          {approveMutation.error instanceof Error
                            ? approveMutation.error.message
                            : "Authorization failed"}
                        </Alert>
                      )}

                      <Button
                        className="w-full"
                        size="lg"
                        onClick={() => approveMutation.mutate()}
                        disabled={
                          approveMutation.isPending ||
                          (ctx.client.requestName && (!effectiveFirstName || !effectiveLastName)) ||
                          (ctx.client.requestUsername &&
                            !hasSavedUsername &&
                            (!username.trim() ||
                              (debouncedUsername === username.trim() &&
                                usernameCheckQuery.data !== undefined &&
                                !usernameCheckQuery.data.available))) ||
                          (Boolean(ctx.client.minAge) &&
                            !ctx.currentUser.hasDateOfBirth &&
                            !dateOfBirth.trim())
                        }
                        data-testid="authorize-continue-button"
                      >
                        {approveMutation.isPending ? (
                          <>
                            <Loader2 className="size-4 animate-spin" />
                            Continuing…
                          </>
                        ) : (
                          <>
                            <UserCheck className="size-4" />
                            Continue as {ctx.currentUser.email}
                            <ArrowRight className="size-4" />
                          </>
                        )}
                      </Button>
                    </>
                  )}

                  <Separator />

                  <div className="flex items-center justify-between text-xs">
                    <Button
                      variant="ghost"
                      size="sm"
                      onClick={() => switchMutation.mutate()}
                      disabled={switchMutation.isPending}
                      data-testid="use-another-email-button"
                    >
                      Use another email
                    </Button>
                    <Button
                      variant="ghost"
                      size="sm"
                      onClick={() => {
                        const url = new URL(search.redirect_uri);
                        url.searchParams.set("error", "access_denied");
                        if (search.state) url.searchParams.set("state", search.state);
                        window.location.assign(url.toString());
                      }}
                    >
                      Cancel
                    </Button>
                  </div>
                </div>
              ) : (
                <MagicLoginCard
                  returnTo={returnToAfterMagic}
                  allowRememberMe={ctx.client.allowRememberMe}
                  defaultEmail={search.login_hint || ""}
                  onAuthenticated={async () => {
                    setSwitchAccount(false);
                    await queryClient.invalidateQueries({ queryKey: ["authorize-context"] });
                    await queryClient.invalidateQueries({ queryKey: ["me"] });
                  }}
                />
              )}
            </CardContent>
          </Card>
        )}
      </div>
    </div>
  );
}
