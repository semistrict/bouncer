import { useMutation, useQuery } from "@tanstack/react-query";
import { Loader2, RefreshCw, Smartphone } from "lucide-react";
import { useEffect, useState } from "react";
import type { SignedIn } from "@/components/MagicLoginCard";
import { QrCameraScanner } from "@/components/QrCameraScanner";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import {
  cancelPushTransferClaimerFn,
  claimLoginTransferFn,
  pollPushTransferClaimerFn,
  updatePushTransferClaimerRememberMeFn,
} from "@/lib/server-fns";

interface ClaimedPush {
  transferId: string;
  claimerPollToken: string;
  confirmCode: string;
  rememberMe: boolean;
}

const POLL_INTERVAL_MS = 1200;

/**
 * The camera side inside `MagicLoginCard`: scans a push QR code shown on an already signed-in
 * device (e.g. a computer on `/scan`), displays the matching 4-digit confirmation code, and signs
 * this browser in right in place (preserving `returnTo` and any existing signed-in accounts).
 */
export function CameraLoginPanel({
  rememberMe,
  returnTo,
  onAuthenticated,
}: {
  rememberMe: boolean;
  returnTo: string;
  onAuthenticated: (signedIn: SignedIn) => void | Promise<void>;
}) {
  const [claimed, setClaimed] = useState<ClaimedPush | null>(null);
  const [claimError, setClaimError] = useState<string | null>(null);
  const [cancelled, setCancelled] = useState(false);

  const claimMutation = useMutation({
    mutationFn: async (token: string) => {
      const sentRememberMe = rememberMe;
      const res = await claimLoginTransferFn({
        data: {
          token,
          rememberMe: sentRememberMe,
          returnTo,
          expectedDirection: "push",
        },
      });
      return { res, sentRememberMe };
    },
    onSuccess: ({ res, sentRememberMe }) => {
      if (!res.valid) {
        setClaimError(res.error);
        return;
      }
      if (res.direction !== "push") {
        setClaimError(
          "That QR code is for signing in another device. Open Scan on a signed-in device instead.",
        );
        return;
      }
      setClaimError(null);
      setCancelled(false);
      setClaimed({
        transferId: res.transferId,
        claimerPollToken: res.claimerPollToken,
        confirmCode: res.confirmCode,
        rememberMe: sentRememberMe,
      });
    },
    onError: (err) => {
      setClaimError(err instanceof Error ? err.message : "Could not check sign-in code.");
    },
  });

  const pollQuery = useQuery({
    queryKey: ["camera-push-poll", claimed?.transferId],
    queryFn: () =>
      pollPushTransferClaimerFn({
        data: {
          transferId: claimed!.transferId,
          claimerPollToken: claimed!.claimerPollToken,
        },
      }),
    enabled: claimed !== null && !cancelled,
    refetchInterval: (query) => {
      const s = query.state.data?.status;
      if (s === "authenticated" || s === "denied" || s === "expired" || s === "consumed") {
        return false;
      }
      return POLL_INTERVAL_MS;
    },
    refetchIntervalInBackground: false,
  });

  const cancelMutation = useMutation({
    mutationFn: () => {
      if (!claimed) return Promise.resolve({ ok: true as const });
      return cancelPushTransferClaimerFn({
        data: {
          transferId: claimed.transferId,
          claimerPollToken: claimed.claimerPollToken,
        },
      });
    },
    onSuccess: () => {
      setCancelled(true);
    },
  });

  useEffect(() => {
    if (!claimed || claimed.rememberMe === rememberMe || cancelled) return;
    setClaimed({ ...claimed, rememberMe });
    void updatePushTransferClaimerRememberMeFn({
      data: {
        transferId: claimed.transferId,
        claimerPollToken: claimed.claimerPollToken,
        rememberMe,
      },
    });
  }, [claimed, rememberMe, cancelled]);

  useEffect(() => {
    if (pollQuery.data?.status === "authenticated") {
      void onAuthenticated({
        userId: pollQuery.data.userId,
        returnTo: pollQuery.data.returnTo,
      });
    }
  }, [pollQuery.data, onAuthenticated]);

  const reset = () => {
    claimMutation.reset();
    cancelMutation.reset();
    setClaimed(null);
    setClaimError(null);
    setCancelled(false);
  };

  if (claimMutation.isPending) {
    return (
      <div className="flex flex-col items-center justify-center py-12 gap-2 text-xs text-muted-foreground">
        <Loader2 className="size-5 animate-spin" />
        Checking sign-in code…
      </div>
    );
  }

  if (claimError) {
    return (
      <div className="space-y-3" data-testid="camera-claim-error">
        <Alert variant="destructive">{claimError}</Alert>
        <Button
          type="button"
          variant="outline"
          size="sm"
          className="w-full"
          onClick={reset}
          data-testid="camera-scan-again-button"
        >
          <RefreshCw className="size-3.5" />
          Scan again
        </Button>
      </div>
    );
  }

  if (claimed) {
    const status = cancelled ? "denied" : (pollQuery.data?.status ?? "scanned");

    if (status === "denied" || status === "expired" || status === "consumed") {
      return (
        <div className="space-y-3" data-testid="camera-push-ended">
          <Alert variant="destructive" data-testid="camera-push-ended-alert">
            {cancelled
              ? "Sign-in was cancelled."
              : status === "denied"
                ? "Sign-in was declined on the other device."
                : status === "consumed"
                  ? "This sign-in code was already used."
                  : "This sign-in code expired. Scan a fresh code on your other device."}
          </Alert>
          <Button
            type="button"
            variant="outline"
            size="sm"
            className="w-full"
            onClick={reset}
            data-testid="camera-scan-again-button"
          >
            <RefreshCw className="size-3.5" />
            Scan again
          </Button>
        </div>
      );
    }

    return (
      <div className="space-y-3" data-testid="camera-push-waiting">
        <div className="flex flex-col items-center gap-2 rounded-lg border-2 border-border bg-muted p-5 text-center">
          <div className="flex size-9 items-center justify-center rounded-md border-2 border-border bg-highlight text-highlight-foreground">
            <Smartphone className="size-4" />
          </div>
          <div className="font-display text-sm text-foreground">Confirm on your other device</div>
          <p className="text-xs text-muted-foreground leading-relaxed">
            Make sure your other device shows this same code, then tap Approve there:
          </p>
          <div
            className="mt-1 rounded-md border-2 border-border bg-card px-5 py-2 font-mono text-2xl font-bold tracking-[0.2em] text-foreground"
            data-testid="camera-confirm-code"
          >
            {claimed.confirmCode}
          </div>
          <div className="flex items-center gap-1.5 pt-1 text-xs text-muted-foreground">
            <Loader2 className="size-3.5 animate-spin" />
            Waiting for approval…
          </div>
        </div>
        <Button
          type="button"
          variant="outline"
          size="sm"
          className="w-full"
          disabled={cancelMutation.isPending}
          onClick={() => cancelMutation.mutate()}
          data-testid="camera-cancel-button"
        >
          Cancel
        </Button>
      </div>
    );
  }

  return (
    <QrCameraScanner
      onToken={(token) => claimMutation.mutate(token)}
      hint="Open Scan on a device where you are already signed in, then point this camera at its QR code."
    />
  );
}
