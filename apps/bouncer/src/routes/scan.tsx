import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { createFileRoute } from "@tanstack/react-router";
import { Camera, CheckCircle2, Loader2, RefreshCw, ShieldCheck, XCircle } from "lucide-react";
import { type ReactNode, useEffect, useState } from "react";
import { AppHeader } from "@/components/AppHeader";
import { MagicLoginCard } from "@/components/MagicLoginCard";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  LOGIN_TRANSFER_TTL_MS,
  isLoginTransferToken,
  parseScanHash,
} from "@/lib/login-transfer-core";
import {
  approveLoginTransferFn,
  claimLoginTransferFn,
  getMeFn,
  lookupLoginTransferFn,
} from "@/lib/server-fns";

export const Route = createFileRoute("/scan")({
  component: ScanTransferPage,
});

// Keeps a scanned code across signing in on this phone, which may finish in another tab.
const PENDING_TOKEN_KEY = "bouncer.scan.pendingToken";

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

/**
 * Takes the scanned token out of the URL (so reloads, history and screenshots
 * do not carry it), falling back to one saved before signing in. Undefined
 * until the browser location has been read.
 */
function useScannedToken(): string | null | undefined {
  const [token, setToken] = useState<string | null | undefined>(undefined);
  useEffect(() => {
    const fromHash = parseScanHash(window.location.hash);
    if (fromHash) {
      rememberPendingToken(fromHash);
      history.replaceState(history.state, "", window.location.pathname + window.location.search);
    }
    setToken(fromHash ?? recallPendingToken());
  }, []);
  return token;
}

function ScanTransferPage() {
  const queryClient = useQueryClient();
  const meQuery = useQuery({
    queryKey: ["me"],
    queryFn: () => getMeFn(),
  });
  const user = meQuery.data?.authenticated ? meQuery.data.user : null;
  const token = useScannedToken();

  // Claim right away, before signing in here, so the code cannot change under us meanwhile.
  // Claiming again with the same token is harmless, so failed requests are retried.
  const claimQuery = useQuery({
    queryKey: ["transfer-claim", token],
    queryFn: () => claimLoginTransferFn({ data: { token: token! } }),
    enabled: typeof token === "string",
    staleTime: Number.POSITIVE_INFINITY,
  });
  const claimed = claimQuery.data?.valid === true;

  const lookupQuery = useQuery({
    queryKey: ["transfer-lookup", token],
    queryFn: () => lookupLoginTransferFn({ data: { token: token! } }),
    enabled: claimed && user !== null,
    staleTime: Number.POSITIVE_INFINITY,
    retry: false,
  });

  const approveMutation = useMutation({
    mutationFn: (approve: boolean) => approveLoginTransferFn({ data: { token: token!, approve } }),
    onSuccess: () => forgetPendingToken(),
  });

  // Only the server turning the code down retires it; a failed request keeps it for another try.
  const claimRejection = claimQuery.data?.valid === false ? claimQuery.data.error : null;
  useEffect(() => {
    if (claimRejection) forgetPendingToken();
  }, [claimRejection]);

  return (
    <div className="min-h-screen bg-background">
      <AppHeader me={meQuery.data} />
      <main className="mx-auto max-w-md px-4 sm:px-6 py-8 sm:py-12">
        {meQuery.isLoading || token === undefined || claimQuery.isLoading ? (
          <div className="flex items-center justify-center py-20 text-muted-foreground">
            <Loader2 className="size-5 animate-spin" />
          </div>
        ) : !token || claimRejection ? (
          <ScanInstructions error={claimRejection} />
        ) : claimQuery.isError ? (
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
        ) : !user ? (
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
        ) : approveMutation.data ? (
          <DecisionCard status={approveMutation.data.status} />
        ) : (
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
              ) : (
                <>
                  <div className="rounded-md border-2 border-border bg-muted p-3.5 space-y-2 text-xs">
                    <DetailRow label="Account">
                      <span className="font-mono font-semibold text-foreground">{user.email}</span>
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
        )}
      </main>
    </div>
  );
}

function ScanInstructions({ error }: { error: string | null }) {
  return (
    <Card className="brutal-card-accent" data-testid="scan-instructions">
      <CardHeader>
        <div className="flex items-center gap-2">
          <Camera className="size-5" />
          <CardTitle>Scan to sign in another device</CardTitle>
        </div>
        <CardDescription>
          On the other device, choose “Scan with phone”. Then point this phone’s camera app at the
          QR code and open the link it shows.
        </CardDescription>
      </CardHeader>
      {error && (
        <CardContent>
          <Alert variant="destructive" data-testid="scan-invalid-alert">
            {error}
          </Alert>
        </CardContent>
      )}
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
