import { useMutation, useQuery } from "@tanstack/react-query";
import { CheckCircle2, Loader2, RefreshCw, ShieldCheck, Smartphone, XCircle } from "lucide-react";
import { useEffect, useState } from "react";
import { AccountCard, AccountChooser, type AccountOption } from "@/components/AccountChooser";
import { CopyButton } from "@/components/CopyButton";
import { ScanLoginQr } from "@/components/ScanLoginQr";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { type LoginTransferCode, buildScanUrl } from "@/lib/login-transfer-core";
import {
  decidePushLoginTransferFn,
  pollPushLoginTransferFn,
  rotateLoginTransferTokenFn,
  startPushLoginTransferFn,
} from "@/lib/server-fns";

interface PushSession {
  transferId: string;
  pollToken: string;
  code: LoginTransferCode;
  startedAt: number;
  account: AccountOption;
}

const POLL_INTERVAL_MS = 1200;
const FINAL_STATUSES = new Set(["denied", "expired", "consumed"]);

/**
 * The signed-in side of push QR login: shows a rotating QR code for one of this browser's
 * signed-in accounts so a phone (or another device) can scan it, match the 4-digit code, and
 * sign in as that same account once confirmed here.
 */
export function PushLoginPanel({
  currentAccount,
  accounts,
}: {
  currentAccount: AccountOption;
  accounts: readonly AccountOption[];
}) {
  const [selectedAccountId, setSelectedAccountId] = useState(currentAccount.id);
  const [choosingAccount, setChoosingAccount] = useState(false);
  const [session, setSession] = useState<PushSession | null>(null);
  const [decisionStatus, setDecisionStatus] = useState<"approved" | "denied" | null>(null);

  // Follow the header's active account if it switches (or if the picked account signed out).
  useEffect(() => {
    setSelectedAccountId(currentAccount.id);
    setChoosingAccount(false);
  }, [currentAccount.id]);

  const selectedAccount =
    accounts.find((a) => a.id === selectedAccountId) ?? currentAccount;

  const startMutation = useMutation({
    mutationFn: (accountId: string) => startPushLoginTransferFn({ data: { account: accountId } }),
    onSuccess: (res) => {
      setDecisionStatus(null);
      setSession({
        transferId: res.transferId,
        pollToken: res.pollToken,
        code: res.code,
        startedAt: Date.now(),
        account: res.account,
      });
    },
  });
  const startFor = startMutation.mutate;

  useEffect(() => {
    setSession(null);
    setDecisionStatus(null);
    startFor(selectedAccount.id);
  }, [selectedAccount.id, startFor]);

  const poller = session ? { transferId: session.transferId, pollToken: session.pollToken } : null;

  const pollQuery = useQuery({
    queryKey: ["push-transfer-poll", session?.transferId],
    queryFn: () => pollPushLoginTransferFn({ data: poller! }),
    enabled: poller !== null,
    refetchInterval: (query) =>
      FINAL_STATUSES.has(query.state.data?.status ?? "") ? false : POLL_INTERVAL_MS,
    refetchIntervalInBackground: false,
  });
  const status = pollQuery.data?.status ?? "pending";

  const codeQuery = useQuery({
    queryKey: ["push-transfer-code", session?.transferId],
    queryFn: async () => (await rotateLoginTransferTokenFn({ data: poller! })).code,
    enabled: poller !== null && status === "pending",
    initialData: session?.code,
    initialDataUpdatedAt: session?.startedAt,
    staleTime: (query) => query.state.data?.rotateInMs ?? 0,
    refetchInterval: (query) => query.state.data?.rotateInMs ?? false,
    refetchIntervalInBackground: false,
  });
  const code = codeQuery.data ?? null;
  const scanUrl = code && typeof window !== "undefined" ? buildScanUrl(window.location.origin, code.token) : null;

  const decideMutation = useMutation({
    mutationFn: (approve: boolean) => {
      if (!session) throw new Error("No active sign-in code");
      return decidePushLoginTransferFn({
        data: {
          transferId: session.transferId,
          pollToken: session.pollToken,
          approve,
        },
      });
    },
    onSuccess: (res) => {
      setDecisionStatus(res.status);
      void pollQuery.refetch();
    },
  });

  // Automatically replace an expired transfer while still waiting for a scan.
  useEffect(() => {
    if (
      status === "expired" &&
      !decisionStatus &&
      !startMutation.isPending &&
      !startMutation.isError
    ) {
      startFor(selectedAccount.id);
    }
  }, [status, decisionStatus, startMutation.isPending, startMutation.isError, startFor, selectedAccount.id]);

  const restart = () => {
    decideMutation.reset();
    setDecisionStatus(null);
    setSession(null);
    startFor(selectedAccount.id);
  };

  if (choosingAccount && accounts.length > 1) {
    return (
      <div className="space-y-3" data-testid="push-account-chooser">
        <AccountChooser
          accounts={accounts}
          currentId={selectedAccount.id}
          description="Choose which account to sign in on your other device."
          onChoose={(id) => {
            setSelectedAccountId(id);
            setChoosingAccount(false);
          }}
          onAddAccount={() => {
            window.location.assign("/login?add=true&returnTo=%2Fscan");
          }}
        />
        <Button
          type="button"
          variant="ghost"
          size="sm"
          className="w-full"
          onClick={() => setChoosingAccount(false)}
        >
          Cancel
        </Button>
      </div>
    );
  }

  if (startMutation.error) {
    return (
      <div className="space-y-3">
        <Alert variant="destructive">
          {startMutation.error instanceof Error
            ? startMutation.error.message
            : "Could not prepare QR code"}
        </Alert>
        <Button
          type="button"
          variant="outline"
          size="sm"
          className="w-full"
          onClick={restart}
          disabled={startMutation.isPending}
          data-testid="push-new-code-button"
        >
          <RefreshCw className="size-3.5" />
          Try again
        </Button>
      </div>
    );
  }

  if (!session || (status === "expired" && !decisionStatus)) {
    return (
      <div className="flex flex-col items-center justify-center py-10 gap-2 text-xs text-muted-foreground">
        <Loader2 className="size-5 animate-spin" />
        Preparing QR code…
      </div>
    );
  }

  if (status === "consumed" || status === "approved" || decisionStatus === "approved") {
    const done = status === "consumed";
    return (
      <div
        className="flex flex-col items-center gap-3 rounded-lg border-2 border-border bg-muted p-6 text-center"
        data-testid="push-result-approved"
      >
        <CheckCircle2 className="size-7 text-emerald-600 dark:text-emerald-400" />
        <div className="space-y-1">
          <div className="font-display text-sm text-foreground">
            {done ? "Device signed in" : "Sign-in approved"}
          </div>
          <p className="text-xs text-muted-foreground leading-relaxed">
            {done ? (
              <>
                Your other device is now signed in as{" "}
                <span className="font-mono font-semibold text-foreground">{session.account.email}</span>.
              </>
            ) : (
              <>
                Finishing sign-in as{" "}
                <span className="font-mono font-semibold text-foreground">{session.account.email}</span>{" "}
                on your other device…
              </>
            )}
          </p>
        </div>
        <Button
          type="button"
          variant="outline"
          size="sm"
          onClick={restart}
          disabled={startMutation.isPending}
          data-testid="push-new-code-button"
        >
          <RefreshCw className="size-3.5" />
          Sign in another device
        </Button>
      </div>
    );
  }

  if (status === "denied" || decisionStatus === "denied") {
    return (
      <div
        className="flex flex-col items-center gap-3 rounded-lg border-2 border-border bg-muted p-6 text-center"
        data-testid="push-result-denied"
      >
        <XCircle className="size-7 text-destructive" />
        <div className="space-y-1">
          <div className="font-display text-sm text-foreground">Sign-in declined</div>
          <p className="text-xs text-muted-foreground">The other device was not signed in.</p>
        </div>
        <Button
          type="button"
          variant="outline"
          size="sm"
          onClick={restart}
          disabled={startMutation.isPending}
          data-testid="push-new-code-button"
        >
          <RefreshCw className="size-3.5" />
          New code
        </Button>
      </div>
    );
  }

  if (pollQuery.data?.status === "scanned") {
    const scanned = pollQuery.data;
    return (
      <div className="space-y-4" data-testid="push-confirm-panel">
        <div className="flex flex-col items-center gap-2 rounded-lg border-2 border-border bg-muted p-4 text-center">
          <div className="flex size-9 items-center justify-center rounded-md border-2 border-border bg-highlight text-highlight-foreground">
            <Smartphone className="size-4" />
          </div>
          <div className="font-display text-sm text-foreground">Code scanned — confirm sign-in</div>
          <p className="text-xs text-muted-foreground">
            Make sure the other device shows this same verification code:
          </p>
          <div
            className="mt-1 rounded-md border-2 border-border bg-card px-4 py-1.5 font-mono text-2xl font-bold tracking-[0.2em] text-foreground"
            data-testid="push-confirm-code"
          >
            {scanned.confirmCode}
          </div>
        </div>

        <div className="rounded-md border-2 border-border bg-muted p-3.5 space-y-2 text-xs">
          <div className="flex items-center justify-between gap-2">
            <span className="text-muted-foreground">Account</span>
            <span className="font-mono font-semibold text-foreground">{session.account.email}</span>
          </div>
          <div className="flex items-center justify-between gap-2">
            <span className="text-muted-foreground">Device</span>
            <span className="font-medium text-foreground">
              {scanned.targetDevice}
              {scanned.targetCountry ? ` (${scanned.targetCountry})` : ""}
            </span>
          </div>
          {scanned.appName && (
            <div className="flex items-center justify-between gap-2">
              <span className="text-muted-foreground">App</span>
              <Badge variant="secondary">{scanned.appName}</Badge>
            </div>
          )}
          <div className="flex items-center justify-between gap-2">
            <span className="text-muted-foreground">Session</span>
            <span className="font-medium text-foreground">
              {scanned.rememberMe ? "Remembered (30 days)" : "Browser session only"}
            </span>
          </div>
        </div>

        {decideMutation.error && (
          <Alert variant="destructive">
            {decideMutation.error instanceof Error
              ? decideMutation.error.message
              : "Could not complete approval"}
          </Alert>
        )}

        <div className="grid grid-cols-2 gap-2.5">
          <Button
            type="button"
            variant="outline"
            disabled={decideMutation.isPending}
            onClick={() => decideMutation.mutate(false)}
            data-testid="push-deny-button"
          >
            Decline
          </Button>
          <Button
            type="button"
            disabled={decideMutation.isPending}
            onClick={() => decideMutation.mutate(true)}
            data-testid="push-approve-button"
          >
            {decideMutation.isPending ? (
              <Loader2 className="size-4 animate-spin" />
            ) : (
              <ShieldCheck className="size-4" />
            )}
            Approve sign-in
          </Button>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-4" data-testid="push-login-panel-code">
      <AccountCard account={session.account}>
        {accounts.length > 1 && (
          <button
            type="button"
            onClick={() => setChoosingAccount(true)}
            className="shrink-0 text-xs font-medium underline underline-offset-2 text-muted-foreground hover:text-foreground cursor-pointer"
            data-testid="push-switch-account-button"
          >
            Switch
          </button>
        )}
      </AccountCard>

      <div className="flex flex-col items-center gap-3">
        {code && scanUrl ? (
          <>
            <ScanLoginQr value={scanUrl} changesInMs={code.rotateInMs} />
            <CopyButton value={scanUrl} label="Copy link" data-testid="copy-push-link-button" />
          </>
        ) : (
          <Loader2 className="size-5 animate-spin text-muted-foreground" />
        )}
        <p className="text-center text-xs text-muted-foreground leading-relaxed max-w-xs">
          Point your phone&apos;s camera at this code and open the link, then confirm here. The code
          refreshes automatically.
        </p>
      </div>
    </div>
  );
}
