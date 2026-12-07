import { useMutation, useQuery } from "@tanstack/react-query";
import { Loader2, RefreshCw, Smartphone } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { CopyButton } from "@/components/CopyButton";
import type { SignedIn } from "@/components/MagicLoginCard";
import { ScanLoginQr } from "@/components/ScanLoginQr";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { type LoginTransferCode, buildScanUrl } from "@/lib/login-transfer-core";
import {
  pollLoginTransferFn,
  rotateLoginTransferTokenFn,
  startLoginTransferFn,
  updateLoginTransferRememberMeFn,
} from "@/lib/server-fns";

interface TransferSession {
  transferId: string;
  pollToken: string;
  code: LoginTransferCode;
  startedAt: number;
  /** The "remember me" choice the server holds for this transfer. */
  rememberMe: boolean;
}

const POLL_INTERVAL_MS = 1200;
const FINAL_STATUSES = new Set(["authenticated", "denied", "expired", "consumed"]);

/**
 * The sign-in side of scan-to-sign-in: shows a QR code that re-keys itself while
 * waiting, and signs this browser in once a signed-in phone approves. An expired
 * transfer is replaced by a fresh one without asking.
 */
export function ScanLoginPanel({
  rememberMe,
  returnTo,
  onAuthenticated,
}: {
  rememberMe: boolean;
  returnTo: string;
  onAuthenticated: (signedIn: SignedIn) => void | Promise<void>;
}) {
  const [session, setSession] = useState<TransferSession | null>(null);

  const startMutation = useMutation({
    mutationFn: async () => {
      const sent = rememberMe;
      const res = await startLoginTransferFn({ data: { rememberMe: sent, returnTo } });
      return { ...res, rememberMe: sent };
    },
    onSuccess: (res) => setSession({ ...res, startedAt: Date.now() }),
  });
  const start = startMutation.mutate;

  const started = useRef(false);
  useEffect(() => {
    if (started.current) return;
    started.current = true;
    start();
  }, [start]);

  const poller = session ? { transferId: session.transferId, pollToken: session.pollToken } : null;

  const pollQuery = useQuery({
    queryKey: ["transfer-poll", session?.transferId],
    queryFn: () => pollLoginTransferFn({ data: poller! }),
    enabled: poller !== null,
    refetchInterval: (query) =>
      FINAL_STATUSES.has(query.state.data?.status ?? "") ? false : POLL_INTERVAL_MS,
    refetchIntervalInBackground: false,
  });
  const status = pollQuery.data?.status ?? "pending";

  // The QR code: re-keyed on the server's schedule while nobody has scanned it.
  // Hidden tabs pause, and a stale code is replaced as soon as the tab is visible again.
  const codeQuery = useQuery({
    queryKey: ["transfer-code", session?.transferId],
    queryFn: async () => (await rotateLoginTransferTokenFn({ data: poller! })).code,
    enabled: poller !== null && status === "pending",
    initialData: session?.code,
    initialDataUpdatedAt: session?.startedAt,
    staleTime: (query) => query.state.data?.rotateInMs ?? 0,
    refetchInterval: (query) => query.state.data?.rotateInMs ?? false,
    refetchIntervalInBackground: false,
  });
  const code = codeQuery.data ?? null;
  const scanUrl = code ? buildScanUrl(window.location.origin, code.token) : null;

  useEffect(() => {
    if (status === "expired" && !startMutation.isPending && !startMutation.isError) start();
  }, [status, start, startMutation.isPending, startMutation.isError]);

  useEffect(() => {
    if (pollQuery.data?.status === "authenticated") {
      void onAuthenticated({ userId: pollQuery.data.userId, returnTo: pollQuery.data.returnTo });
    }
  }, [pollQuery.data, onAuthenticated]);

  // Keeps the server's "remember me" in line with the checkbox, including toggles made
  // while the transfer was still being created.
  useEffect(() => {
    if (!session || session.rememberMe === rememberMe) return;
    setSession({ ...session, rememberMe });
    void updateLoginTransferRememberMeFn({
      data: { transferId: session.transferId, pollToken: session.pollToken, rememberMe },
    });
  }, [session, rememberMe]);

  if (startMutation.error) {
    return (
      <div className="space-y-3">
        <Alert variant="destructive">
          {startMutation.error instanceof Error
            ? startMutation.error.message
            : "Could not start scan sign-in"}
        </Alert>
        <NewCodeButton onClick={() => start()} disabled={startMutation.isPending} />
      </div>
    );
  }

  if (!session || status === "expired") {
    return (
      <div className="flex flex-col items-center justify-center py-12 gap-2 text-xs text-muted-foreground">
        <Loader2 className="size-5 animate-spin" />
        Preparing QR code…
      </div>
    );
  }

  if (status === "scanned" || status === "authenticated") {
    return (
      <div
        className="flex flex-col items-center gap-3 rounded-lg border-2 border-border bg-muted p-6 text-center"
        data-testid="scan-login-scanned"
      >
        <div className="flex size-10 items-center justify-center rounded-md border-2 border-border bg-highlight text-highlight-foreground">
          <Smartphone className="size-5" />
        </div>
        <div className="font-display text-sm text-foreground">Scanned</div>
        <p className="text-xs text-muted-foreground">Confirm the sign-in on your phone.</p>
        {status === "scanned" && (
          <NewCodeButton onClick={() => start()} disabled={startMutation.isPending} />
        )}
      </div>
    );
  }

  if (status === "denied" || status === "consumed") {
    return (
      <div className="flex flex-col items-center gap-3">
        <Alert variant="destructive" className="w-full" data-testid="transfer-denied-alert">
          {status === "denied"
            ? "Sign-in was declined on the other device."
            : "This sign-in code was already used."}
        </Alert>
        <NewCodeButton onClick={() => start()} disabled={startMutation.isPending} />
      </div>
    );
  }

  return (
    <div className="flex flex-col items-center gap-3" data-testid="scan-login-panel-code">
      {code && scanUrl ? (
        <>
          <ScanLoginQr value={scanUrl} changesInMs={code.rotateInMs} />
          <CopyButton value={scanUrl} label="Copy link" data-testid="copy-scan-link-button" />
        </>
      ) : (
        <Loader2 className="size-5 animate-spin text-muted-foreground" />
      )}
      <p className="text-center text-xs text-muted-foreground leading-relaxed max-w-xs">
        Point the camera of a phone where you are signed in at this code, or copy the link and open
        it there. Both change every few seconds.
      </p>
    </div>
  );
}

function NewCodeButton({ onClick, disabled }: { onClick: () => void; disabled: boolean }) {
  return (
    <Button
      type="button"
      variant="outline"
      size="sm"
      onClick={onClick}
      disabled={disabled}
      data-testid="refresh-scan-code-button"
    >
      <RefreshCw className="size-3.5" />
      New code
    </Button>
  );
}
