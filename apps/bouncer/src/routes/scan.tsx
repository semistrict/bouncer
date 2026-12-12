import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, createFileRoute, useNavigate } from "@tanstack/react-router";
import {
  Camera,
  CheckCircle2,
  Loader2,
  QrCode,
  RefreshCw,
  ShieldCheck,
  Smartphone,
  XCircle,
} from "lucide-react";
import { type ReactNode, useEffect, useState } from "react";
import { AccountChooser, type AccountOption } from "@/components/AccountChooser";
import { AppHeader } from "@/components/AppHeader";
import { MagicLoginCard } from "@/components/MagicLoginCard";
import { PushLoginPanel } from "@/components/PushLoginPanel";
import { QrCameraScanner } from "@/components/QrCameraScanner";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Label } from "@/components/ui/label";
import { useRememberMe } from "@/components/use-remember-me";
import {
  LOGIN_TRANSFER_TTL_MS,
  isLoginTransferToken,
  parseScanHash,
} from "@/lib/login-transfer-core";
import {
  approveLoginTransferFn,
  cancelPushTransferClaimerFn,
  claimLoginTransferFn,
  getMeFn,
  lookupLoginTransferFn,
  pollPushTransferClaimerFn,
  updatePushTransferClaimerRememberMeFn,
} from "@/lib/server-fns";

export const Route = createFileRoute("/scan")({
  component: ScanTransferPage,
});

// Keeps a scanned pull-transfer token across signing in on this phone, which may finish in another tab.
const PENDING_TOKEN_KEY = "bouncer.scan.pendingToken";
// Keeps a claimed push-transfer poll session in this tab across page reloads while awaiting approval.
const PENDING_PUSH_KEY = "bouncer.scan.pendingPush";

interface PendingPushSession {
  transferId: string;
  claimerPollToken: string;
  confirmCode: string;
  expiresAt: number;
}

function rememberPendingToken(token: string) {
  try {
    localStorage.setItem(
      PENDING_TOKEN_KEY,
      JSON.stringify({ token, expiresAt: Date.now() + LOGIN_TRANSFER_TTL_MS }),
    );
  } catch {
    // Storage unavailable (private mode): the code still works in this tab.
  }
}

function recallPendingToken(): string | null {
  try {
    const raw = localStorage.getItem(PENDING_TOKEN_KEY);
    if (!raw) return null;
    const saved = JSON.parse(raw) as { token?: unknown; expiresAt?: unknown };
    if (typeof saved.token !== "string" || typeof saved.expiresAt !== "number") return null;
    return saved.expiresAt > Date.now() && isLoginTransferToken(saved.token) ? saved.token : null;
  } catch {
    return null;
  }
}

function forgetPendingToken() {
  try {
    localStorage.removeItem(PENDING_TOKEN_KEY);
  } catch {
    // Nothing to clean up.
  }
}

function rememberPendingPush(session: PendingPushSession) {
  try {
    sessionStorage.setItem(PENDING_PUSH_KEY, JSON.stringify(session));
  } catch {
    // Storage unavailable: the session still works in memory for this tab.
  }
}

function recallPendingPush(): PendingPushSession | null {
  try {
    const raw = sessionStorage.getItem(PENDING_PUSH_KEY);
    if (!raw) return null;
    const saved = JSON.parse(raw) as Partial<PendingPushSession>;
    if (
      typeof saved.transferId !== "string" ||
      typeof saved.claimerPollToken !== "string" ||
      typeof saved.confirmCode !== "string" ||
      typeof saved.expiresAt !== "number"
    ) {
      return null;
    }
    return saved.expiresAt > Date.now()
      ? {
          transferId: saved.transferId,
          claimerPollToken: saved.claimerPollToken,
          confirmCode: saved.confirmCode,
          expiresAt: saved.expiresAt,
        }
      : null;
  } catch {
    return null;
  }
}

function forgetPendingPush() {
  try {
    sessionStorage.removeItem(PENDING_PUSH_KEY);
  } catch {
    // Nothing to clean up.
  }
}

type InitialScanState =
  | { kind: "loading" }
  | { kind: "idle" }
  | { kind: "token"; token: string }
  | { kind: "push"; push: PendingPushSession };

/**
 * Reads any scanned `#t=<token>` out of the URL (stripping it so reloads, history and screenshots
 * do not carry it), falling back to an in-flight push session or pending pull token.
 */
function useScanEntry(): [
  InitialScanState,
  (next: InitialScanState) => void,
] {
  const [entry, setEntry] = useState<InitialScanState>({ kind: "loading" });
  useEffect(() => {
    const fromHash = parseScanHash(window.location.hash);
    if (fromHash) {
      forgetPendingPush();
      rememberPendingToken(fromHash);
      history.replaceState(history.state, "", window.location.pathname + window.location.search);
      setEntry({ kind: "token", token: fromHash });
      return;
    }
    const savedPush = recallPendingPush();
    if (savedPush) {
      setEntry({ kind: "push", push: savedPush });
      return;
    }
    const savedToken = recallPendingToken();
    if (savedToken) {
      setEntry({ kind: "token", token: savedToken });
      return;
    }
    setEntry({ kind: "idle" });
  }, []);
  return [entry, setEntry];
}

function ScanTransferPage() {
  const queryClient = useQueryClient();
  const [entry, setEntry] = useScanEntry();
  const [rememberMe, setRememberMe] = useRememberMe();

  const meQuery = useQuery({
    queryKey: ["me"],
    queryFn: () => getMeFn(),
  });
  const user = meQuery.data?.authenticated ? meQuery.data.user : null;
  const accounts = meQuery.data?.authenticated ? meQuery.data.accounts : [];

  const token = entry.kind === "token" ? entry.token : null;

  // Claim immediately so the rotating QR code cannot go stale. Never auto-retry so a single-claim
  // push token is never sent twice; the error card offers an explicit retry button.
  const claimQuery = useQuery({
    queryKey: ["transfer-claim", token],
    queryFn: () => claimLoginTransferFn({ data: { token: token!, rememberMe } }),
    enabled: token !== null,
    staleTime: Number.POSITIVE_INFINITY,
    retry: false,
  });

  // Once a scanned token is identified as a push transfer, switch to the push-claimer session and
  // clear the raw token from localStorage so reloads resume polling cleanly instead of re-claiming.
  useEffect(() => {
    if (claimQuery.data?.valid === true && claimQuery.data.direction === "push") {
      const push: PendingPushSession = {
        transferId: claimQuery.data.transferId,
        claimerPollToken: claimQuery.data.claimerPollToken,
        confirmCode: claimQuery.data.confirmCode,
        expiresAt: Date.now() + LOGIN_TRANSFER_TTL_MS,
      };
      forgetPendingToken();
      rememberPendingPush(push);
      setEntry({ kind: "push", push });
    }
  }, [claimQuery.data, setEntry]);

  // Only the server turning the code down retires it; a failed request keeps it for another try.
  const claimRejection = claimQuery.data?.valid === false ? claimQuery.data.error : null;
  useEffect(() => {
    if (claimRejection) forgetPendingToken();
  }, [claimRejection]);

  const claimedPull = claimQuery.data?.valid === true && claimQuery.data.direction === "pull";

  return (
    <div className="min-h-screen bg-background">
      <AppHeader me={meQuery.data} />
      <main className="mx-auto max-w-md px-4 sm:px-6 py-8 sm:py-12 space-y-5">
        {meQuery.isLoading || entry.kind === "loading" || (token !== null && claimQuery.isLoading) ? (
          <div className="flex items-center justify-center py-20 text-muted-foreground">
            <Loader2 className="size-5 animate-spin" />
          </div>
        ) : entry.kind === "push" ? (
          <PushClaimerCard
            push={entry.push}
            rememberMe={rememberMe}
            onRememberMeChange={setRememberMe}
            existingAccountsCount={accounts.length}
            onReset={() => {
              forgetPendingPush();
              setEntry({ kind: "idle" });
            }}
          />
        ) : claimRejection ? (
          <>
            <ScanErrorCard
              error={claimRejection}
              signedIn={Boolean(user)}
              onShowQr={() => setEntry({ kind: "idle" })}
            />
          </>
        ) : token !== null && claimQuery.isError ? (
          <Card className="brutal-card-accent" data-testid="scan-claim-failed">
            <CardHeader>
              <CardTitle>Could not reach Bouncer</CardTitle>
              <CardDescription>
                {claimQuery.error instanceof Error ? claimQuery.error.message : "Request failed"}
              </CardDescription>
            </CardHeader>
            <CardContent>
              <Button className="w-full" onClick={() => void claimQuery.refetch()}>
                <RefreshCw className="size-4" />
                Try again
              </Button>
            </CardContent>
          </Card>
        ) : token !== null && claimedPull ? (
          !user ? (
            <Card className="brutal-card-accent" data-testid="scan-sign-in-card">
              <CardHeader>
                <CardTitle>Sign in on this phone</CardTitle>
                <CardDescription>
                  Sign in here first, then approve signing in the other device.
                </CardDescription>
              </CardHeader>
              <CardContent>
                <MagicLoginCard
                  returnTo="/scan"
                  allowScanTransfer={false}
                  onAuthenticated={async () => {
                    await queryClient.invalidateQueries({ queryKey: ["me"] });
                  }}
                />
              </CardContent>
            </Card>
          ) : (
            <PullApproveCard token={token} currentAccount={user} accounts={accounts} />
          )
        ) : user ? (
          <>
            <Card className="brutal-card-accent" data-testid="scan-push-card">
              <CardHeader>
                <div className="flex items-center gap-2">
                  <QrCode className="size-5" />
                  <CardTitle>Sign in on your phone</CardTitle>
                </div>
                <CardDescription>
                  Scan this QR code with your phone&apos;s camera to sign in there as the same
                  account.
                </CardDescription>
              </CardHeader>
              <CardContent>
                <PushLoginPanel currentAccount={user} accounts={accounts} />
              </CardContent>
            </Card>
            <ScanInstructions
              error={null}
              signedIn
              onScannedToken={(scannedToken) => {
                forgetPendingPush();
                rememberPendingToken(scannedToken);
                setEntry({ kind: "token", token: scannedToken });
              }}
            />
          </>
        ) : (
          <ScanInstructions
            error={null}
            signedIn={false}
            onScannedToken={(scannedToken) => {
              forgetPendingPush();
              rememberPendingToken(scannedToken);
              setEntry({ kind: "token", token: scannedToken });
            }}
          />
        )}
      </main>
    </div>
  );
}

/**
 * The phone side of a push QR transfer: displays the 4-digit confirmation code to match against
 * the logged-in computer, lets the user adjust "Remember me", and signs this browser in as soon
 * as the computer approves (preserving any accounts already signed in here).
 */
function PushClaimerCard({
  push,
  rememberMe,
  onRememberMeChange,
  existingAccountsCount,
  onReset,
}: {
  push: PendingPushSession;
  rememberMe: boolean;
  onRememberMeChange: (next: boolean) => void;
  existingAccountsCount: number;
  onReset: () => void;
}) {
  const queryClient = useQueryClient();
  const navigate = useNavigate();
  const [syncedRememberMe, setSyncedRememberMe] = useState(rememberMe);
  const [cancelled, setCancelled] = useState(false);

  const pollQuery = useQuery({
    queryKey: ["push-claimer-poll", push.transferId],
    queryFn: () =>
      pollPushTransferClaimerFn({
        data: { transferId: push.transferId, claimerPollToken: push.claimerPollToken },
      }),
    enabled: !cancelled,
    refetchInterval: (query) => {
      const s = query.state.data?.status;
      if (s === "authenticated" || s === "denied" || s === "expired" || s === "consumed") {
        return false;
      }
      return 1200;
    },
    refetchIntervalInBackground: false,
  });

  const cancelMutation = useMutation({
    mutationFn: () =>
      cancelPushTransferClaimerFn({
        data: { transferId: push.transferId, claimerPollToken: push.claimerPollToken },
      }),
    onSuccess: () => {
      forgetPendingPush();
      setCancelled(true);
    },
  });

  useEffect(() => {
    if (syncedRememberMe === rememberMe || cancelled) return;
    setSyncedRememberMe(rememberMe);
    void updatePushTransferClaimerRememberMeFn({
      data: {
        transferId: push.transferId,
        claimerPollToken: push.claimerPollToken,
        rememberMe,
      },
    });
  }, [rememberMe, syncedRememberMe, cancelled, push.transferId, push.claimerPollToken]);

  useEffect(() => {
    const status = pollQuery.data?.status;
    if (status === "authenticated") {
      forgetPendingPush();
      queryClient.clear();
      void navigate({ to: "/" });
    } else if (status === "denied" || status === "expired" || status === "consumed") {
      forgetPendingPush();
    }
  }, [pollQuery.data, queryClient, navigate]);

  const status = cancelled ? "denied" : (pollQuery.data?.status ?? "scanned");

  if (status === "authenticated") {
    return (
      <Card className="brutal-card-accent" data-testid="scan-push-complete">
        <CardHeader>
          <div className="flex items-center gap-2">
            <CheckCircle2 className="size-5 text-emerald-600 dark:text-emerald-400" />
            <CardTitle>Signed in</CardTitle>
          </div>
          <CardDescription>Redirecting to Bouncer…</CardDescription>
        </CardHeader>
      </Card>
    );
  }

  if (status === "denied") {
    return (
      <Card className="brutal-card-accent" data-testid="scan-push-denied-card">
        <CardHeader>
          <div className="flex items-center gap-2">
            <XCircle className="size-5 text-destructive" />
            <CardTitle>Sign-in declined</CardTitle>
          </div>
          <CardDescription>
            {cancelled
              ? "You cancelled this sign-in request."
              : "The sign-in was declined on the other device."}
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          <Alert variant="destructive" data-testid="scan-push-denied-alert">
            {cancelled
              ? "Sign-in was cancelled on this device."
              : "Sign-in was declined on the other device."}
          </Alert>
          <Button variant="outline" className="w-full" onClick={onReset}>
            Done
          </Button>
        </CardContent>
      </Card>
    );
  }

  if (status === "expired" || status === "consumed") {
    return (
      <Card className="brutal-card-accent" data-testid="scan-push-expired-card">
        <CardHeader>
          <CardTitle>Sign-in code expired</CardTitle>
          <CardDescription>Scan a fresh QR code on the other device to sign in.</CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          <Alert variant="destructive" data-testid="scan-invalid-alert">
            {status === "consumed"
              ? "This sign-in code was already used."
              : "This sign-in code expired. Scan the code on the other screen again."}
          </Alert>
          <Button variant="outline" className="w-full" onClick={onReset}>
            Done
          </Button>
        </CardContent>
      </Card>
    );
  }

  return (
    <Card className="brutal-card-accent" data-testid="scan-push-waiting">
      <CardHeader>
        <div className="flex items-center gap-2">
          <Smartphone className="size-5" />
          <CardTitle>Confirm on your other device</CardTitle>
        </div>
        <CardDescription>
          Check that the verification code below matches the screen you scanned, then tap Approve
          there.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="flex flex-col items-center gap-2 rounded-lg border-2 border-border bg-muted p-5 text-center">
          <div className="text-[11px] font-semibold uppercase tracking-wide text-muted-foreground">
            Verification code
          </div>
          <div
            className="rounded-md border-2 border-border bg-card px-5 py-2 font-mono text-3xl font-bold tracking-[0.2em] text-foreground"
            data-testid="push-claimer-confirm-code"
          >
            {push.confirmCode}
          </div>
          <div className="flex items-center gap-1.5 pt-1 text-xs text-muted-foreground">
            <Loader2 className="size-3.5 animate-spin" />
            Waiting for approval…
          </div>
        </div>

        {existingAccountsCount > 0 && (
          <Alert variant="info" className="text-xs" data-testid="push-multi-account-note">
            <span>
              Your existing signed-in {existingAccountsCount === 1 ? "account" : "accounts"} on this
              device will stay signed in. You can switch between accounts any time.
            </span>
          </Alert>
        )}

        <div className="flex items-center gap-2.5 rounded-md border-2 border-border bg-muted px-3 py-2.5">
          <Checkbox
            id="push-remember-me"
            data-testid="push-remember-me-checkbox"
            checked={rememberMe}
            onCheckedChange={(checked) => onRememberMeChange(checked === true)}
          />
          <Label htmlFor="push-remember-me" className="cursor-pointer font-medium text-sm">
            Remember me on this device
          </Label>
        </div>

        <Button
          type="button"
          variant="outline"
          className="w-full"
          disabled={cancelMutation.isPending}
          onClick={() => cancelMutation.mutate()}
          data-testid="push-cancel-button"
        >
          Cancel
        </Button>
      </CardContent>
    </Card>
  );
}

/**
 * The phone side of a pull QR transfer: lets a signed-in phone choose which signed-in account
 * to share (or add another account) and approves signing in the other device.
 */
function PullApproveCard({
  token,
  currentAccount,
  accounts,
}: {
  token: string;
  currentAccount: AccountOption;
  accounts: readonly AccountOption[];
}) {
  const queryClient = useQueryClient();
  const [selectedAccountId, setSelectedAccountId] = useState(currentAccount.id);
  const [view, setView] = useState<"confirm" | "choose" | "add">("confirm");

  useEffect(() => {
    setSelectedAccountId(currentAccount.id);
  }, [currentAccount.id]);

  const activeAccount = accounts.find((a) => a.id === selectedAccountId) ?? currentAccount;

  const lookupQuery = useQuery({
    queryKey: ["transfer-lookup", token],
    queryFn: () => lookupLoginTransferFn({ data: { token } }),
    staleTime: Number.POSITIVE_INFINITY,
    retry: false,
  });

  const approveMutation = useMutation({
    mutationFn: (approve: boolean) =>
      approveLoginTransferFn({ data: { token, approve, account: activeAccount.id } }),
    onSuccess: () => forgetPendingToken(),
  });

  if (approveMutation.data) {
    return <DecisionCard status={approveMutation.data.status} />;
  }

  return (
    <Card className="brutal-card-accent" data-testid="scan-confirm-card">
      <CardHeader>
        <CardTitle>Sign in another device?</CardTitle>
        <CardDescription>
          Only approve if you are signing in on a screen in front of you.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {lookupQuery.isPending ? (
          <div className="flex items-center justify-center py-8 gap-2 text-sm text-muted-foreground">
            <Loader2 className="size-4 animate-spin" />
            Checking sign-in code…
          </div>
        ) : lookupQuery.error || !lookupQuery.data.valid ? (
          <Alert variant="destructive" data-testid="scan-invalid-alert">
            {lookupQuery.error instanceof Error
              ? lookupQuery.error.message
              : lookupQuery.data?.valid === false
                ? lookupQuery.data.error
                : "Lookup failed"}
          </Alert>
        ) : view === "add" ? (
          <div className="space-y-3">
            <MagicLoginCard
              returnTo="/scan"
              allowScanTransfer={false}
              onAuthenticated={async ({ userId }) => {
                setSelectedAccountId(userId);
                setView("confirm");
                await queryClient.invalidateQueries({ queryKey: ["me"] });
              }}
            />
            <Button
              type="button"
              variant="ghost"
              size="sm"
              className="w-full"
              onClick={() => setView("choose")}
              data-testid="back-to-accounts-button"
            >
              Back to signed-in accounts
            </Button>
          </div>
        ) : view === "choose" ? (
          <div className="space-y-3">
            <AccountChooser
              accounts={accounts}
              currentId={activeAccount.id}
              description="Choose which account to sign in on the other device."
              onChoose={(id) => {
                setSelectedAccountId(id);
                setView("confirm");
              }}
              onAddAccount={() => setView("add")}
            />
            <Button
              type="button"
              variant="ghost"
              size="sm"
              className="w-full"
              onClick={() => setView("confirm")}
              data-testid="account-chooser-cancel"
            >
              Cancel
            </Button>
          </div>
        ) : (
          <>
            <div className="rounded-md border-2 border-border bg-muted p-3.5 space-y-2 text-xs">
              <DetailRow label="Account">
                <span className="inline-flex items-center gap-2 min-w-0">
                  <span className="font-mono font-semibold text-foreground truncate">
                    {activeAccount.email}
                  </span>
                  <button
                    type="button"
                    onClick={() => setView("choose")}
                    className="shrink-0 font-medium underline underline-offset-2 text-muted-foreground hover:text-foreground cursor-pointer"
                    data-testid="scan-switch-account-button"
                  >
                    Switch
                  </button>
                </span>
              </DetailRow>
              <DetailRow label="Target device">
                <span className="font-medium text-foreground">
                  {lookupQuery.data.targetDevice}
                  {lookupQuery.data.targetCountry ? ` (${lookupQuery.data.targetCountry})` : ""}
                </span>
              </DetailRow>
              {lookupQuery.data.appName && (
                <DetailRow label="App">
                  <Badge variant="secondary">{lookupQuery.data.appName}</Badge>
                </DetailRow>
              )}
              <DetailRow label="Session">
                <span className="font-medium text-foreground">
                  {lookupQuery.data.rememberMe ? "Remembered (30 days)" : "Browser session only"}
                </span>
              </DetailRow>
            </div>

            {approveMutation.error && (
              <Alert variant="destructive">
                {approveMutation.error instanceof Error
                  ? approveMutation.error.message
                  : "Approval failed"}
              </Alert>
            )}

            <div className="grid grid-cols-2 gap-2.5">
              <Button
                variant="outline"
                disabled={approveMutation.isPending}
                onClick={() => approveMutation.mutate(false)}
                data-testid="scan-deny-button"
              >
                Cancel
              </Button>
              <Button
                disabled={approveMutation.isPending}
                onClick={() => approveMutation.mutate(true)}
                data-testid="scan-approve-button"
              >
                {approveMutation.isPending ? (
                  <Loader2 className="size-4 animate-spin" />
                ) : (
                  <ShieldCheck className="size-4" />
                )}
                Approve sign-in
              </Button>
            </div>
          </>
        )}
      </CardContent>
    </Card>
  );
}

function ScanErrorCard({
  error,
  signedIn,
  onShowQr,
}: {
  error: string;
  signedIn: boolean;
  onShowQr: () => void;
}) {
  return (
    <Card className="brutal-card-accent" data-testid="scan-instructions">
      <CardHeader>
        <div className="flex items-center gap-2">
          <Camera className="size-5" />
          <CardTitle>Could not use sign-in code</CardTitle>
        </div>
        <CardDescription>
          Point your phone&apos;s camera at a live QR code on the other device and open the link it
          shows.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-3">
        <Alert variant="destructive" data-testid="scan-invalid-alert">
          {error}
        </Alert>
        {signedIn && (
          <Button variant="outline" className="w-full" onClick={onShowQr}>
            <QrCode className="size-4" />
            Show QR code for this account
          </Button>
        )}
      </CardContent>
    </Card>
  );
}

function ScanInstructions({
  error,
  signedIn,
  onScannedToken,
}: {
  error: string | null;
  signedIn: boolean;
  onScannedToken?: (token: string) => void;
}) {
  const [cameraOpen, setCameraOpen] = useState(false);

  return (
    <Card className={signedIn ? undefined : "brutal-card-accent"} data-testid="scan-instructions">
      <CardHeader>
        <div className="flex items-center gap-2">
          <Camera className="size-5" />
          <CardTitle className={signedIn ? "text-base" : undefined}>
            {signedIn
              ? "Scan a QR code with this device"
              : "Scan a QR code to sign in"}
          </CardTitle>
        </div>
        <CardDescription>
          {signedIn
            ? "Signing in another device? Open Show QR there and scan its code with this camera (or your phone's Camera app)."
            : "Already signed in on another device? Open Scan there and point this camera at its QR code, or sign in with email."}
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-3">
        {error && (
          <Alert variant="destructive" data-testid="scan-invalid-alert">
            {error}
          </Alert>
        )}
        {onScannedToken &&
          (cameraOpen ? (
            <div className="space-y-3">
              <QrCameraScanner
                onToken={(tok) => {
                  setCameraOpen(false);
                  onScannedToken(tok);
                }}
              />
              <Button
                type="button"
                variant="ghost"
                size="sm"
                className="w-full"
                onClick={() => setCameraOpen(false)}
              >
                Close camera
              </Button>
            </div>
          ) : (
            <Button
              type="button"
              variant={signedIn ? "outline" : "default"}
              className="w-full"
              onClick={() => setCameraOpen(true)}
              data-testid="scan-open-camera-button"
            >
              <Camera className="size-4" />
              Open camera scanner
            </Button>
          ))}
        {!signedIn && (
          <Link to="/login" className="block">
            <Button variant="outline" className="w-full">
              Sign in with email
            </Button>
          </Link>
        )}
      </CardContent>
    </Card>
  );
}

function DecisionCard({ status }: { status: "approved" | "denied" }) {
  return (
    <Card className="brutal-card-accent" data-testid={`scan-result-${status}`}>
      <CardHeader>
        <div className="flex items-center gap-2">
          {status === "approved" ? (
            <CheckCircle2 className="size-5 text-emerald-600 dark:text-emerald-400" />
          ) : (
            <XCircle className="size-5 text-destructive" />
          )}
          <CardTitle>{status === "approved" ? "Device signed in" : "Sign-in declined"}</CardTitle>
        </div>
        <CardDescription>
          {status === "approved"
            ? "The other device will sign in automatically."
            : "The other device was not signed in."}
        </CardDescription>
      </CardHeader>
    </Card>
  );
}

function DetailRow({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex items-center justify-between gap-2">
      <span className="text-muted-foreground">{label}</span>
      {children}
    </div>
  );
}
