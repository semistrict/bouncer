import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { createFileRoute } from "@tanstack/react-router";
import {
  AtSign,
  Calendar,
  ArrowUpRight,
  CheckCircle2,
  Clock,
  EyeOff,
  Globe,
  KeyRound,
  Loader2,
  ShieldAlert,
  Terminal,
  User,
} from "lucide-react";
import { useEffect, useState } from "react";
import { z } from "zod";
import { AccountChooser } from "@/components/AccountChooser";
import { AppThemeShell } from "@/components/AppThemeShell";
import { BouncerLogo } from "@/components/BouncerLogo";
import { DelegatedAppsPanel } from "@/components/DelegatedAppsPanel";
import { HostUrlDisplay } from "@/components/HostUrlDisplay";
import { ImpersonationNotice } from "@/components/ImpersonationNotice";
import { type PartyTrust, UnverifiedAppNotice, UnverifiedBadge } from "@/components/UnverifiedAppNotice";
import { MagicLoginCard } from "@/components/MagicLoginCard";
import { OrgPicker, initialOrgChoice } from "@/components/OrgPicker";
import { PrivacyPolicyLink } from "@/components/PrivacyPolicyLink";
import { ThemeToggle } from "@/components/ThemeToggle";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { parseHostDisplay } from "@/lib/host-display";
import {
  approveDeviceCodeFn,
  getDeviceCodeContextFn,
} from "@/lib/server-fns";

/** The shortest input looked up as a device code (codes look like ABCD-1234). */
const MIN_USER_CODE_LENGTH = 4;

const deviceSearchSchema = z.object({
  // The router parses an all-digit value ("12", from a submit before hydration) as a number.
  code: z.union([z.string(), z.number()]).transform(String).optional().default(""),
});

export const Route = createFileRoute("/device")({
  validateSearch: (search) => deviceSearchSchema.parse(search),
  component: DevicePage,
});

function DevicePage() {
  const { code: initialCode } = Route.useSearch();
  const queryClient = useQueryClient();
  const [userCodeInput, setUserCodeInput] = useState(initialCode);
  const [submittedCode, setSubmittedCode] = useState(initialCode);
  const [firstName, setFirstName] = useState("");
  const [lastName, setLastName] = useState("");
  const [editingName, setEditingName] = useState(false);
  const [username, setUsername] = useState("");
  const [dateOfBirth, setDateOfBirth] = useState("");
  // Which code and keys the user confirmed: a confirmation never carries over to another code.
  const [confirmedKeys, setConfirmedKeys] = useState<string | null>(null);
  // The picker's choice: an org id, or "auto_domain" for the org approving would create.
  const [selectedOrgId, setSelectedOrgId] = useState("");
  const [result, setResult] = useState<
    | { status: "approved"; appName: string; returnTo: { uri: string; party: PartyTrust } | null }
    | { status: "waitlisted"; appName: string }
    | { status: "age_restricted"; appName: string; minAge: number }
    | { status: "denied"; appName?: string }
    | null
  >(null);

  // The account the user picked here (or just signed in to), over the one the device's app uses.
  const [requestedAccount, setRequestedAccount] = useState<string | null>(null);
  // "choose": the account chooser, asked for; "add": signing in to another account.
  const [view, setView] = useState<"consent" | "choose" | "add">("consent");

  // A code too short to be one is never looked up: the form stays, saying so.
  const lookupable = submittedCode.trim().length >= MIN_USER_CODE_LENGTH;
  const codeQuery = useQuery({
    queryKey: ["device-context", submittedCode, requestedAccount],
    queryFn: () =>
      getDeviceCodeContextFn({
        data: { userCode: submittedCode, account: requestedAccount ?? undefined },
      }),
    enabled: lookupable,
  });

  const ctx = codeQuery.data;
  const shownKeys = ctx?.valid && ctx.deviceFingerprint ? `${ctx.userCode} ${ctx.deviceFingerprint}` : null;
  const fingerprintConfirmed = shownKeys !== null && confirmedKeys === shownKeys;

  const savedFirstName = ctx?.valid ? ctx.userFirstName?.trim() || "" : "";
  const savedLastName = ctx?.valid ? ctx.userLastName?.trim() || "" : "";
  const hasSavedName = Boolean(savedFirstName && savedLastName);
  const effectiveFirstName = (editingName || !hasSavedName ? firstName : savedFirstName).trim();
  const effectiveLastName = (editingName || !hasSavedName ? lastName : savedLastName).trim();
  const savedUsername = ctx?.valid ? ctx.userUsername?.trim() || "" : "";
  const hasSavedUsername = Boolean(savedUsername);

  const decisionMutation = useMutation({
    mutationFn: (approve: boolean) =>
      approveDeviceCodeFn({
        data: {
          userCode: submittedCode,
          approve,
          // Exactly the account this page shows, whatever another tab chose meanwhile.
          account: ctx?.valid ? ctx.currentUser?.id : undefined,
          // Tells Bouncer which disclosures this page showed: approval releases no more.
          ...(approve && ctx?.valid && ctx.requestName
            ? {
                requested_name: true,
                first_name: effectiveFirstName,
                last_name: effectiveLastName,
              }
            : {}),
          ...(approve && ctx?.valid && ctx.requestUsername && !hasSavedUsername
            ? { username: username.trim() }
            : {}),
          ...(approve && ctx?.valid && ctx.minAge && !ctx.userHasDateOfBirth
            ? { date_of_birth: dateOfBirth.trim() }
            : {}),
          // The fingerprint this page showed: Bouncer certifies only those keys.
          ...(approve && ctx?.valid && ctx.deviceFingerprint && fingerprintConfirmed
            ? { device_fingerprint: ctx.deviceFingerprint }
            : {}),
          // A code bound to an org keeps it; otherwise the user's pick, if any.
          ...(approve && ctx?.valid && !ctx.requestedOrgId && selectedOrgId
            ? { org_choice: selectedOrgId }
            : {}),
        },
      }),
    onSuccess: (res) => {
      if (res.status === "approved") {
        setResult({ status: "approved", appName: res.appName, returnTo: res.returnTo });
      } else if (res.status === "waitlisted") {
        setResult({ status: "waitlisted", appName: res.appName });
      } else if (res.status === "age_restricted") {
        setResult({ status: "age_restricted", appName: res.appName, minAge: res.minAge });
      } else {
        setResult({ status: "denied" });
      }
    },
  });

  /** Continues with another account: what was entered for the previous one does not carry over. */
  const continueWithAccount = (accountId: string) => {
    setSelectedOrgId("");
    setFirstName("");
    setLastName("");
    setEditingName(false);
    setUsername("");
    setDateOfBirth("");
    setRequestedAccount(accountId);
    setView("consent");
  };

  useEffect(() => {
    if (!ctx?.valid) return;
    setSelectedOrgId((current) => initialOrgChoice(ctx.userOrgs, ctx.requestedOrgId, current));
    if (ctx.userFirstName) setFirstName((prev) => prev || ctx.userFirstName || "");
    if (ctx.userLastName) setLastName((prev) => prev || ctx.userLastName || "");
  }, [ctx]);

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

        {result ? (
          <Card className="brutal-card-accent" data-testid={`device-${result.status}`}>
            <CardHeader className="text-center space-y-2">
              <div className="mx-auto flex size-11 items-center justify-center rounded-md border-2 border-border bg-highlight text-highlight-foreground">
                {result.status === "approved" ? (
                  <CheckCircle2 className="size-5" />
                ) : result.status === "waitlisted" ? (
                  <Clock className="size-5" />
                ) : (
                  <ShieldAlert className="size-5" />
                )}
              </div>
              <CardTitle>
                {result.status === "approved"
                  ? "Device approved"
                  : result.status === "waitlisted"
                    ? `Waitlisted for ${result.appName}`
                    : result.status === "age_restricted"
                      ? `Age requirement not met`
                      : "Request denied"}
              </CardTitle>
              <CardDescription>
                {result.status === "approved"
                  ? result.returnTo
                    ? // The app returned to is the one signed in, to the app it asked for when that is another.
                      result.returnTo.party.name === result.appName
                      ? `${result.appName} is now signed in.`
                      : `${result.returnTo.party.name} is now signed in to ${result.appName}.`
                    : `You can return to your terminal — ${result.appName} is now signed in.`
                  : result.status === "waitlisted"
                    ? `You're on the waitlist for ${result.appName}. An admin will email you once approved.`
                    : result.status === "age_restricted"
                      ? `${result.appName} requires users to be at least ${result.minAge} years old. Your date of birth was not shared.`
                      : "The device sign-in request was denied."}
              </CardDescription>
            </CardHeader>
            {result.status === "approved" && result.returnTo && (
              <CardContent className="space-y-2">
                <ReturnToAppLink {...result.returnTo} />
              </CardContent>
            )}
          </Card>
        ) : !lookupable || (ctx && !ctx.valid) ? (
          <Card className="brutal-card-accent" data-testid="device-code-form">
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Terminal className="size-4" />
                Authorize CLI / Device
              </CardTitle>
              <CardDescription>
                Enter the code shown in your terminal.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <form
                className="space-y-3"
                onSubmit={(e) => {
                  e.preventDefault();
                  setSubmittedCode(userCodeInput.trim());
                }}
              >
                <div className="space-y-1.5">
                  <Label htmlFor="device-user-code">Device code</Label>
                  <Input
                    id="device-user-code"
                    // Submitted before hydration, the form still lands here as ?code=…
                    name="code"
                    data-testid="device-code-input"
                    placeholder="ABCD-1234"
                    value={userCodeInput}
                    onChange={(e) => setUserCodeInput(e.target.value.toUpperCase())}
                    className="text-center font-mono text-lg tracking-[0.2em] uppercase"
                    required
                  />
                </div>
                {submittedCode && !lookupable && (
                  <Alert variant="destructive" data-testid="device-code-too-short">
                    Enter the full code shown in your terminal.
                  </Alert>
                )}
                {ctx && !ctx.valid && <Alert variant="destructive">{ctx.error}</Alert>}
                <Button type="submit" className="w-full" data-testid="device-code-continue">
                  Continue
                </Button>
              </form>
            </CardContent>
          </Card>
        ) : codeQuery.isError ? (
          <Card data-testid="device-lookup-error">
            <CardContent className="space-y-3 py-6">
              <Alert variant="destructive">
                {codeQuery.error instanceof Error ? codeQuery.error.message : "Could not check this code."}
              </Alert>
              <Button variant="outline" className="w-full" onClick={() => codeQuery.refetch()}>
                Try again
              </Button>
            </CardContent>
          </Card>
        ) : codeQuery.isPending ? (
          <Card>
            <CardContent className="flex items-center justify-center gap-2 py-12 text-sm text-muted-foreground">
              <Loader2 className="size-4 animate-spin" />
              Checking code…
            </CardContent>
          </Card>
        ) : ctx && ctx.valid ? (() => {
          const deviceHost = parseHostDisplay(ctx.requester.origin ?? "");
          return (
          <Card className="brutal-card-accent" data-testid="device-approve-card">
            <CardHeader className="space-y-3">
              <div className="flex flex-wrap items-center gap-1.5">
                <Badge variant="secondary" data-testid="device-client-kind">
                  {ctx.returnsToApp ? "App" : "CLI"}
                </Badge>
                <UnverifiedBadge party={ctx.requester} testId="device-requester-unverified" />
                {ctx.accessMode === "waitlist" && <Badge variant="warning">Waitlist</Badge>}
                {ctx.requestName && (
                  <Badge variant="outline" className="gap-1">
                    <User className="size-3" />
                    Name requested
                  </Badge>
                )}
                {ctx.requestUsername && (
                  <Badge variant="outline" className="gap-1">
                    <AtSign className="size-3" />
                    Username requested
                  </Badge>
                )}
                {ctx.minAge && (
                  <Badge variant="warning" className="gap-1">
                    <Calendar className="size-3" />
                    {ctx.minAge}+ Age Check
                  </Badge>
                )}
                {deviceHost.isPrivatePublicSuffix && deviceHost.publicSuffix && (
                  <Badge variant="outline" className="gap-1 font-mono text-[11px]">
                    <Globe className="size-3 shrink-0" />
                    Shared host · {deviceHost.publicSuffix}
                  </Badge>
                )}
              </div>
              <div className="space-y-1.5 min-w-0">
                <CardTitle className="leading-snug break-words" data-testid="device-requester">
                  Authorize <span className="break-all">{ctx.requester.name}</span>
                  {!ctx.sameParty && (
                    <>
                      {" "}for <span className="break-all" data-testid="device-target">{ctx.target.name}</span>
                    </>
                  )}
                </CardTitle>
                <div className="rounded-md border border-border/70 bg-muted/60 px-2.5 py-1.5 flex flex-wrap items-center justify-between gap-2">
                  {ctx.requester.origin ? (
                    <HostUrlDisplay url={ctx.requester.origin} />
                  ) : (
                    <span />
                  )}
                  <span className="font-mono text-[11px] text-muted-foreground shrink-0">
                    Code {ctx.userCode}
                  </span>
                </div>
              </div>
              {(ctx.deviceName || ctx.deviceFingerprint) && (
                <DeviceKeysPanel
                  deviceName={ctx.deviceName}
                  fingerprint={ctx.deviceFingerprint}
                  appName={ctx.target.name}
                />
              )}
              <DelegatedAppsPanel primaryAppName={ctx.requester.name} apps={ctx.delegatedApps} />
              <UnverifiedAppNotice party={ctx.requester} testId="device-requester-notice" />
              {!ctx.sameParty && (
                <UnverifiedAppNotice party={ctx.target} testId="device-target-notice" />
              )}
              {ctx.impersonationSupported && <ImpersonationNotice appName={ctx.target.name} />}
              <Alert variant="info" className="text-xs">
                <EyeOff className="size-4 shrink-0 mt-0.5 text-muted-foreground" />
                <span>
                  Your <strong>email address will NOT be shared</strong> —{" "}
                  {ctx.requestName && ctx.requestUsername
                    ? "your first & last name, your chosen username, and an anonymous app-specific ID"
                    : ctx.requestName
                      ? "your first & last name and an anonymous app-specific ID"
                      : ctx.requestUsername
                        ? "your chosen username (unique to this app) and an anonymous app-specific ID"
                        : "only an anonymous app-specific ID"}
                  {ctx.minAge
                    ? `, plus confirmation that you are ${ctx.minAge}+ (your date of birth is never shared)`
                    : ""}
                  {ctx.offlineAccess ? " and offline refresh token" : ""}.
                </span>
              </Alert>
              <PrivacyPolicyLink link={ctx.privacyPolicy} showAppHost={!ctx.sameParty} />
            </CardHeader>
            <CardContent className="space-y-4">
              {view === "add" || ctx.accounts.length === 0 ? (
                <div className="space-y-3">
                  <MagicLoginCard
                    returnTo={`/device?code=${encodeURIComponent(ctx.userCode)}`}
                    allowRememberMe={ctx.allowRememberMe}
                    onAuthenticated={async ({ userId }) => {
                      continueWithAccount(userId);
                      await queryClient.invalidateQueries({ queryKey: ["me"] });
                      await queryClient.invalidateQueries({ queryKey: ["device-context"] });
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
                    description={<>to approve signing in {ctx.target.name}.</>}
                    onChoose={continueWithAccount}
                    onAddAccount={() => setView("add")}
                  />
                  {ctx.currentUser && (
                    <Button
                      variant="ghost"
                      size="sm"
                      className="w-full"
                      onClick={() => setView("consent")}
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
                    data-testid="device-signed-in-as"
                  >
                    <span className="font-mono break-all">Signed in as {ctx.currentUser.email}</span>
                    <button
                      type="button"
                      onClick={() => setView("choose")}
                      className="shrink-0 font-medium underline underline-offset-2 text-muted-foreground hover:text-foreground cursor-pointer"
                      data-testid="switch-account-button"
                    >
                      Switch
                    </button>
                  </div>
                  <OrgPicker
                    orgs={ctx.userOrgs}
                    requestedOrgId={ctx.requestedOrgId}
                    selected={selectedOrgId}
                    onSelect={setSelectedOrgId}
                  />
                  {ctx.requestedOrgBlocked ? (
                    <div className="space-y-3">
                      <Alert variant="destructive" data-testid="device-org-blocked">
                        You are not an active member of the organization this device signs in to.
                      </Alert>
                      <Button
                        variant="outline"
                        className="w-full"
                        onClick={() => decisionMutation.mutate(false)}
                        disabled={decisionMutation.isPending}
                        data-testid="device-deny-button"
                      >
                        Deny
                      </Button>
                    </div>
                  ) : ctx.minAge && ctx.userHasDateOfBirth && ctx.ageRequirementMet === false ? (
                    <Alert variant="destructive">
                      {ctx.appName} requires users to be at least {ctx.minAge} years
                      old. Your date of birth was not shared.
                    </Alert>
                  ) : (
                    <>
                      {ctx.requestName &&
                        (hasSavedName && !editingName ? (
                          <div
                            className="rounded-md border-2 border-border bg-card px-3 py-2 flex items-center justify-between gap-2 text-xs"
                            data-testid="device-name-summary"
                          >
                            <span className="inline-flex items-center gap-1.5 min-w-0">
                              <User className="size-3.5 shrink-0 text-muted-foreground" />
                              <span className="text-muted-foreground shrink-0">Name:</span>
                              <span
                                className="font-semibold text-foreground truncate"
                                data-testid="device-name-value"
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
                              data-testid="device-name-edit"
                            >
                              Edit
                            </button>
                          </div>
                        ) : (
                          <div className="space-y-2" data-testid="device-name-fields">
                            {hasSavedName && (
                              <div className="flex justify-end">
                                <button
                                  type="button"
                                  onClick={() => {
                                    setFirstName(savedFirstName);
                                    setLastName(savedLastName);
                                    setEditingName(false);
                                  }}
                                  className="text-xs font-medium underline underline-offset-2 text-muted-foreground hover:text-foreground cursor-pointer"
                                  data-testid="device-name-cancel"
                                >
                                  Cancel
                                </button>
                              </div>
                            )}
                            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                              <div className="space-y-1">
                                <Label htmlFor="device-first-name" className="text-xs">
                                  First name
                                </Label>
                                <Input
                                  id="device-first-name"
                                  value={firstName}
                                  onChange={(e) => setFirstName(e.target.value)}
                                  placeholder="Ada"
                                  required
                                />
                              </div>
                              <div className="space-y-1">
                                <Label htmlFor="device-last-name" className="text-xs">
                                  Last name
                                </Label>
                                <Input
                                  id="device-last-name"
                                  value={lastName}
                                  onChange={(e) => setLastName(e.target.value)}
                                  placeholder="Lovelace"
                                  required
                                />
                              </div>
                            </div>
                          </div>
                        ))}
                      {ctx.requestUsername &&
                        (hasSavedUsername ? (
                          <div
                            className="rounded-md border-2 border-border bg-card px-3 py-2 flex items-center justify-between gap-2 text-xs"
                            data-testid="device-username-locked"
                          >
                            <span className="inline-flex items-center gap-1.5 min-w-0">
                              <AtSign className="size-3.5 shrink-0 text-muted-foreground" />
                              <span className="text-muted-foreground shrink-0">Username:</span>
                              <span
                                className="font-mono font-semibold text-foreground truncate"
                                data-testid="device-username-value"
                              >
                                @{savedUsername}
                              </span>
                            </span>
                          </div>
                        ) : (
                          <div className="space-y-1">
                            <Label htmlFor="device-username" className="text-xs">
                              Username (unique to {ctx.appName})
                            </Label>
                            <Input
                              id="device-username"
                              value={username}
                              onChange={(e) => setUsername(e.target.value)}
                              placeholder="ada_lovelace"
                              className="font-mono"
                              required
                            />
                            <p className="text-[11px] text-muted-foreground">
                              Cannot be changed later.
                            </p>
                          </div>
                        ))}
                      {ctx.minAge && !ctx.userHasDateOfBirth && (
                        <div className="space-y-1">
                          <Label htmlFor="device-dob" className="text-xs">
                            Date of birth ({ctx.minAge}+ required)
                          </Label>
                          <Input
                            id="device-dob"
                            type="date"
                            value={dateOfBirth}
                            onChange={(e) => setDateOfBirth(e.target.value)}
                            max={new Date().toISOString().slice(0, 10)}
                            required
                          />
                        </div>
                      )}
                      {ctx.deviceFingerprint && (
                        <label
                          className="flex items-start gap-2 rounded-md border-2 border-border bg-card px-3 py-2 text-xs cursor-pointer"
                          htmlFor="device-fingerprint-confirm"
                        >
                          <Checkbox
                            id="device-fingerprint-confirm"
                            data-testid="device-fingerprint-confirm"
                            checked={fingerprintConfirmed}
                            onCheckedChange={(v) => setConfirmedKeys(v === true ? shownKeys : null)}
                            className="mt-0.5"
                          />
                          <span>
                            The device in front of me shows the fingerprint{" "}
                            <span className="font-mono font-semibold">{ctx.deviceFingerprint}</span>
                          </span>
                        </label>
                      )}
                      {decisionMutation.error && (
                        <Alert variant="destructive" data-testid="device-error">
                          {decisionMutation.error instanceof Error
                            ? decisionMutation.error.message
                            : "Failed to authorize device"}
                        </Alert>
                      )}
                      <div className="flex gap-2">
                        <Button
                          className="flex-1"
                          onClick={() => decisionMutation.mutate(true)}
                          disabled={
                            decisionMutation.isPending ||
                            (ctx.requestName && (!effectiveFirstName || !effectiveLastName)) ||
                            (ctx.requestUsername && !hasSavedUsername && !username.trim()) ||
                            (Boolean(ctx.minAge) && !ctx.userHasDateOfBirth && !dateOfBirth.trim()) ||
                            (Boolean(ctx.deviceFingerprint) && !fingerprintConfirmed)
                          }
                          data-testid="device-approve-button"
                        >
                          Approve
                        </Button>
                        <Button
                          variant="outline"
                          onClick={() => decisionMutation.mutate(false)}
                          disabled={decisionMutation.isPending}
                          data-testid="device-deny-button"
                        >
                          Deny
                        </Button>
                      </div>
                    </>
                  )}
                </div>
              )}
            </CardContent>
          </Card>
          );
        })() : null}
      </div>
    </AppThemeShell>
  );
}

/**
 * Back to the app that asked, at the place it declared in its policy (docs/app-protocol.md, "Back
 * to the app"). A link the user follows, never a redirect: an app cannot pull itself to the front,
 * but a click hands the URL to whichever app claims it. No referrer, so the app never sees this
 * page's URL. The target is spelled out, so a custom scheme reads as opening an app. A private
 * app's link is marked like its privacy policy link: nobody verified who runs the app that chose
 * it, so the button names the app as the claim it is and an outline replaces the primary style.
 */
function ReturnToAppLink({ uri, party }: { uri: string; party: PartyTrust }) {
  return (
    <>
      <Button asChild className="w-full" variant={party.unverified ? "outline" : "default"}>
        <a href={uri} rel="noreferrer" data-testid="device-return-link">
          Return to {party.unverified ? `“${party.claimedName}”` : party.name}
          <ArrowUpRight className="size-4" />
        </a>
      </Button>
      <p className="text-center font-mono text-[11px] text-muted-foreground break-all" data-testid="device-return-uri">
        Opens {uri}
      </p>
      {party.unverified && (
        <p
          className="flex items-start justify-center gap-1 text-center text-xs text-amber-800 dark:text-amber-300"
          data-testid="device-return-unverified"
        >
          <ShieldAlert className="size-3.5 shrink-0 mt-px" aria-hidden />
          Linked by this unverified app: Bouncer has not checked who runs it or what opens this link.
        </p>
      )}
    </>
  );
}

/**
 * What the device says about itself, and the keys Bouncer will certify. The name is the device's
 * own claim; the fingerprint is what the user compares against the device in front of them.
 */
function DeviceKeysPanel({
  deviceName,
  fingerprint,
  appName,
}: {
  deviceName: string | null;
  fingerprint: string | null;
  appName: string;
}) {
  return (
    <div
      className="rounded-md border-2 border-border bg-muted/60 px-3 py-2.5 space-y-2 text-xs"
      data-testid="device-keys-panel"
    >
      {deviceName && (
        <div className="flex flex-wrap items-baseline gap-x-1.5 min-w-0">
          <span className="text-muted-foreground shrink-0">Device name (set by the device):</span>
          <span className="font-semibold text-foreground break-all" data-testid="device-name-claimed">
            {deviceName}
          </span>
        </div>
      )}
      {fingerprint && (
        <>
          <div className="flex items-center gap-1.5 text-muted-foreground">
            <KeyRound className="size-3.5 shrink-0" />
            End-to-end encryption keys
          </div>
          <div
            className="font-mono text-lg font-semibold tracking-wider text-foreground break-all"
            data-testid="device-fingerprint"
          >
            {fingerprint}
          </div>
          <p className="leading-relaxed">
            Approving lets this device read and send <strong>end-to-end encrypted data in {appName}</strong>{" "}
            as you. Approve only if you started this sign-in yourself, just now, on a device in front of
            you, and it shows this same fingerprint. Never approve a fingerprint or code someone sent you.
          </p>
        </>
      )}
    </div>
  );
}
