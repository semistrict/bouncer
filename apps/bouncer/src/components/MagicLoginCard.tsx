import { useMutation, useQuery } from "@tanstack/react-query";
import { ArrowLeft, Camera, Loader2, Mail, QrCode } from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import { CameraLoginPanel } from "@/components/CameraLoginPanel";
import { ScanLoginPanel } from "@/components/ScanLoginPanel";
import { TurnstileWidget, type TurnstileWidgetHandle } from "@/components/TurnstileWidget";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { useRememberMe } from "@/components/use-remember-me";
import { TURNSTILE_LOGIN_ACTION, solvePowChallenge } from "@/lib/bot-guard-core";
import {
  getLoginChallengeFn,
  pollMagicChallengeFn,
  startMagicLoginFn,
  verifyMagicCodeFn,
} from "@/lib/server-fns";

/** A sign-in completed on this page. */
export interface SignedIn {
  userId: string;
  returnTo: string;
}

interface SolvedLoginChallenge {
  challengeToken: string;
  powNonce: string;
  turnstileSiteKey: string | null;
}

export function MagicLoginCard({
  returnTo = "/",
  allowRememberMe = true,
  defaultEmail = "",
  allowScanTransfer = true,
  allowPollHandoff = true,
  autoFocusEmail = true,
  onAuthenticated,
}: {
  returnTo?: string;
  allowRememberMe?: boolean;
  defaultEmail?: string;
  allowScanTransfer?: boolean;
  /**
   * Sign this page in when the emailed link is opened elsewhere (default `true`). `false` takes only
   * the code entered here, or the link opened in this browser: a handed-off session is not a direct
   * email proof, and must not replace one (impersonation needs a direct proof).
   */
  allowPollHandoff?: boolean;
  autoFocusEmail?: boolean;
  /** The account just signed in (its user id) and the page the sign-in continues to. */
  onAuthenticated: (signedIn: SignedIn) => void | Promise<void>;
}) {
  const [mode, setMode] = useState<"email" | "scan" | "camera">("email");
  const [email, setEmail] = useState(defaultEmail);
  const [honeypot, setHoneypot] = useState("");
  const [hydrated, setHydrated] = useState(false);
  const emailInputRef = useRef<HTMLInputElement>(null);
  const [rememberMe, setRememberMe] = useRememberMe();

  const [turnstileSiteKey, setTurnstileSiteKey] = useState<string | null>(null);
  const [turnstileToken, setTurnstileToken] = useState<string | null>(null);
  const [turnstileError, setTurnstileError] = useState(false);
  const turnstileRef = useRef<TurnstileWidgetHandle>(null);

  const solvedChallengePromiseRef = useRef<Promise<SolvedLoginChallenge> | null>(null);
  const powAbortRef = useRef<AbortController | null>(null);

  const prepareLoginChallenge = useCallback((): Promise<SolvedLoginChallenge> => {
    powAbortRef.current?.abort();
    const controller = new AbortController();
    powAbortRef.current = controller;

    const promise = (async () => {
      const cfg = await getLoginChallengeFn();
      if (!controller.signal.aborted) {
        setTurnstileSiteKey(cfg.turnstileSiteKey);
      }
      const powNonce = await solvePowChallenge(cfg.powSalt, cfg.powBits, controller.signal);
      return {
        challengeToken: cfg.challengeToken,
        powNonce,
        turnstileSiteKey: cfg.turnstileSiteKey,
      };
    })();

    solvedChallengePromiseRef.current = promise;
    // Prevent unhandled rejection noise when aborted on unmount
    promise.catch(() => {});
    return promise;
  }, []);

  useEffect(() => {
    setHydrated(true);
    if (emailInputRef.current && emailInputRef.current.value && !email) {
      setEmail(emailInputRef.current.value);
    }
    void prepareLoginChallenge();
    return () => {
      powAbortRef.current?.abort();
    };
  }, [prepareLoginChallenge]);

  const [code, setCode] = useState("");
  const lastSubmittedCodeRef = useRef<string | null>(null);
  const [challenge, setChallenge] = useState<{
    challengeId: string;
    pollToken: string;
    email: string;
    expiresAt: number;
  } | null>(null);

  const startMutation = useMutation({
    mutationFn: async () => {
      let solved: SolvedLoginChallenge;
      const pending = solvedChallengePromiseRef.current;
      solvedChallengePromiseRef.current = null;
      try {
        solved = pending ? await pending : await prepareLoginChallenge();
      } catch {
        solved = await prepareLoginChallenge();
      }

      const activeTurnstileToken = turnstileToken;
      return startMagicLoginFn({
        data: {
          email,
          rememberMe: allowRememberMe ? rememberMe : false,
          returnTo,
          botChallengeToken: solved.challengeToken,
          botPowNonce: solved.powNonce,
          turnstileToken: activeTurnstileToken,
          honeypot: honeypot || undefined,
          webdriver: typeof navigator !== "undefined" && navigator.webdriver === true,
        },
      });
    },
    onSuccess: (res) => {
      setChallenge(res);
      setCode("");
      lastSubmittedCodeRef.current = null;
      setTurnstileToken(null);
      turnstileRef.current?.reset();
      void prepareLoginChallenge();
    },
    onError: () => {
      setTurnstileToken(null);
      turnstileRef.current?.reset();
      void prepareLoginChallenge();
    },
  });

  const verifyCodeMutation = useMutation({
    mutationFn: (codeToVerify?: string) => {
      if (!challenge) throw new Error("No active challenge");
      return verifyMagicCodeFn({
        data: {
          challengeId: challenge.challengeId,
          pollToken: challenge.pollToken,
          code: codeToVerify ?? code,
        },
      });
    },
    onSuccess: async (res) => {
      await onAuthenticated({ userId: res.userId, returnTo: res.returnTo });
    },
  });

  const handleCodeChange = (raw: string) => {
    const digits = raw.replace(/\D/g, "").slice(0, 6);
    setCode(digits);
    if (digits.length < 6) {
      lastSubmittedCodeRef.current = null;
      if (verifyCodeMutation.isError) {
        verifyCodeMutation.reset();
      }
      return;
    }
    if (
      digits.length === 6 &&
      !verifyCodeMutation.isPending &&
      lastSubmittedCodeRef.current !== digits
    ) {
      lastSubmittedCodeRef.current = digits;
      verifyCodeMutation.mutate(digits);
    }
  };

  const pollQuery = useQuery({
    queryKey: ["magic-poll", challenge?.challengeId],
    queryFn: async () => {
      if (!challenge) return { status: "pending" as const };
      return pollMagicChallengeFn({
        data: {
          challengeId: challenge.challengeId,
          pollToken: challenge.pollToken,
        },
      });
    },
    enabled: Boolean(challenge) && allowPollHandoff,
    refetchInterval: (query) => {
      const status = query.state.data?.status;
      if (status === "authenticated" || status === "expired" || status === "consumed") {
        return false;
      }
      return 2000;
    },
    refetchIntervalInBackground: false,
  });

  useEffect(() => {
    if (pollQuery.data?.status === "authenticated") {
      void onAuthenticated({ userId: pollQuery.data.userId, returnTo: pollQuery.data.returnTo });
    }
  }, [pollQuery.data, onAuthenticated]);

  const waitingForTurnstile = Boolean(turnstileSiteKey) && !turnstileToken;

  if (challenge) {
    return (
      <div className="space-y-5" data-testid="magic-check-email">
        <div className="rounded-lg border-2 border-border bg-muted p-4 text-center space-y-2">
          <div className="mx-auto flex size-10 items-center justify-center rounded-md border-2 border-border bg-highlight text-highlight-foreground">
            <Mail className="size-5" />
          </div>
          <div className="font-display text-sm text-foreground">Check your email</div>
          <p className="text-xs text-muted-foreground leading-relaxed break-words">
            We sent a magic link and a 6-digit code to{" "}
            <span className="font-mono font-medium text-foreground break-all">{challenge.email}</span>.
            Click the link in your email or enter the code below.
          </p>
          <div className="flex items-center justify-center gap-1.5 pt-1 text-xs text-muted-foreground">
            <Loader2 className="size-3 animate-spin" />
            Waiting for confirmation…
          </div>
        </div>

        <form
          className="space-y-3"
          onSubmit={(e) => {
            e.preventDefault();
            const digits = code.replace(/\D/g, "");
            if (digits.length === 6 && !verifyCodeMutation.isPending) {
              lastSubmittedCodeRef.current = digits;
              verifyCodeMutation.mutate(digits);
            }
          }}
        >
          <div className="space-y-1.5">
            <Label htmlFor="magic-code">6-digit code</Label>
            <Input
              id="magic-code"
              data-testid="magic-code-input"
              inputMode="numeric"
              autoComplete="one-time-code"
              autoFocus
              placeholder="123456"
              maxLength={7}
              value={code}
              onChange={(e) => handleCodeChange(e.target.value)}
              disabled={verifyCodeMutation.isPending}
              className="text-center font-mono text-lg tracking-[0.25em]"
              required
            />
            <p className="text-[11px] text-muted-foreground">
              This code only works from the same network where you requested it.
            </p>
          </div>

          {verifyCodeMutation.isPending && (
            <div className="flex items-center justify-center gap-2 text-xs text-muted-foreground">
              <Loader2 className="size-3.5 animate-spin" />
              Verifying code…
            </div>
          )}

          {verifyCodeMutation.error && (
            <Alert variant="destructive" data-testid="magic-code-error">
              {verifyCodeMutation.error instanceof Error
                ? verifyCodeMutation.error.message
                : "Invalid code"}
            </Alert>
          )}

          {startMutation.error && (
            <Alert variant="destructive" data-testid="magic-start-error">
              {startMutation.error instanceof Error
                ? startMutation.error.message
                : "Could not resend magic link"}
            </Alert>
          )}

          {pollQuery.data?.status === "expired" && (
            <Alert variant="warning">
              That magic link expired. Go back to send a fresh one.
            </Alert>
          )}
        </form>

        <div className="flex items-center justify-between pt-1">
          <Button
            type="button"
            variant="ghost"
            size="sm"
            onClick={() => {
              setChallenge(null);
              verifyCodeMutation.reset();
              startMutation.reset();
            }}
          >
            <ArrowLeft className="size-3.5" />
            Use another email
          </Button>
          <Button
            type="button"
            variant="ghost"
            size="sm"
            disabled={startMutation.isPending}
            onClick={() => {
              if (turnstileSiteKey) {
                // Turnstile tokens are single-use; return to the form so a fresh token is issued.
                setChallenge(null);
                verifyCodeMutation.reset();
                startMutation.reset();
                return;
              }
              startMutation.mutate();
            }}
          >
            Resend email
          </Button>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-4">
      {allowScanTransfer && (
        <div
          className="grid grid-cols-3 gap-1 rounded-md border-2 border-border bg-muted p-1"
          role="tablist"
          aria-label="Sign-in method"
        >
          <button
            type="button"
            role="tab"
            aria-selected={mode === "email"}
            data-testid="tab-email-login"
            onClick={() => setMode("email")}
            className={`inline-flex items-center justify-center gap-1.5 rounded px-2 py-1.5 text-xs font-semibold transition-colors cursor-pointer ${
              mode === "email"
                ? "bg-card text-foreground border-2 border-border shadow-[2px_2px_0_0_var(--shadow-color)]"
                : "text-muted-foreground hover:text-foreground border-2 border-transparent"
            }`}
          >
            <Mail className="size-3.5 shrink-0" />
            <span>Email</span>
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={mode === "scan"}
            data-testid="tab-scan-login"
            onClick={() => setMode("scan")}
            className={`inline-flex items-center justify-center gap-1.5 rounded px-2 py-1.5 text-xs font-semibold transition-colors cursor-pointer ${
              mode === "scan"
                ? "bg-card text-foreground border-2 border-border shadow-[2px_2px_0_0_var(--shadow-color)]"
                : "text-muted-foreground hover:text-foreground border-2 border-transparent"
            }`}
          >
            <QrCode className="size-3.5 shrink-0" />
            <span>Show QR</span>
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={mode === "camera"}
            data-testid="tab-camera-login"
            onClick={() => setMode("camera")}
            className={`inline-flex items-center justify-center gap-1.5 rounded px-2 py-1.5 text-xs font-semibold transition-colors cursor-pointer ${
              mode === "camera"
                ? "bg-card text-foreground border-2 border-border shadow-[2px_2px_0_0_var(--shadow-color)]"
                : "text-muted-foreground hover:text-foreground border-2 border-transparent"
            }`}
          >
            <Camera className="size-3.5 shrink-0" />
            <span>Scan QR</span>
          </button>
        </div>
      )}

      {mode === "scan" ? (
        <div className="space-y-4" data-testid="scan-login-panel">
          <ScanLoginPanel
            rememberMe={allowRememberMe ? rememberMe : false}
            returnTo={returnTo}
            onAuthenticated={onAuthenticated}
          />

          {allowRememberMe && (
            <div className="flex items-center gap-2.5 rounded-md border-2 border-border bg-muted px-3 py-2.5">
              <Checkbox
                id="remember-me-scan"
                data-testid="remember-me-checkbox"
                checked={rememberMe}
                onCheckedChange={(checked) => setRememberMe(checked === true)}
              />
              <Label htmlFor="remember-me-scan" className="cursor-pointer font-medium text-sm">
                Remember me on this computer
              </Label>
            </div>
          )}
        </div>
      ) : mode === "camera" ? (
        <div className="space-y-4" data-testid="camera-login-panel">
          <CameraLoginPanel
            rememberMe={allowRememberMe ? rememberMe : false}
            returnTo={returnTo}
            onAuthenticated={onAuthenticated}
          />

          {allowRememberMe && (
            <div className="flex items-center gap-2.5 rounded-md border-2 border-border bg-muted px-3 py-2.5">
              <Checkbox
                id="remember-me-camera"
                data-testid="remember-me-checkbox"
                checked={rememberMe}
                onCheckedChange={(checked) => setRememberMe(checked === true)}
              />
              <Label htmlFor="remember-me-camera" className="cursor-pointer font-medium text-sm">
                Remember me on this device
              </Label>
            </div>
          )}
        </div>
      ) : (
        <form
          className="space-y-4"
          data-hydrated={hydrated ? "true" : "false"}
          onSubmit={(e) => {
            e.preventDefault();
            if (!email.trim() || waitingForTurnstile) return;
            startMutation.mutate();
          }}
        >
          {/* Honeypot field: visually hidden for humans, catches automated form-filling bots */}
          <div
            aria-hidden="true"
            style={{
              position: "absolute",
              width: 0,
              height: 0,
              overflow: "hidden",
              opacity: 0,
              pointerEvents: "none",
            }}
          >
            <label htmlFor="bouncer-company-website">Company website</label>
            <input
              id="bouncer-company-website"
              name="company_website"
              type="text"
              tabIndex={-1}
              autoComplete="off"
              data-testid="login-honeypot"
              value={honeypot}
              onChange={(e) => setHoneypot(e.target.value)}
            />
          </div>

          <div className="space-y-1.5">
            <Label htmlFor="bouncer-email">Email address</Label>
            <Input
              ref={emailInputRef}
              id="bouncer-email"
              data-testid="email-input"
              type="email"
              placeholder="you@example.com"
              autoComplete="email"
              autoFocus={autoFocusEmail}
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              required
            />
          </div>

          {allowRememberMe && (
            <div className="flex items-center gap-2.5 rounded-md border-2 border-border bg-muted px-3 py-2.5">
              <Checkbox
                id="remember-me"
                data-testid="remember-me-checkbox"
                checked={rememberMe}
                onCheckedChange={(checked) => setRememberMe(checked === true)}
              />
              <Label htmlFor="remember-me" className="cursor-pointer font-medium text-sm">
                Remember me on this computer
              </Label>
            </div>
          )}

          {turnstileSiteKey && (
            <TurnstileWidget
              ref={turnstileRef}
              siteKey={turnstileSiteKey}
              action={TURNSTILE_LOGIN_ACTION}
              onToken={(tok) => {
                setTurnstileToken(tok);
                if (tok) setTurnstileError(false);
              }}
              onError={() => setTurnstileError(true)}
            />
          )}

          {turnstileError && (
            <Alert variant="destructive" data-testid="turnstile-error">
              Verification widget failed to load. Please refresh the page and try again.
            </Alert>
          )}

          {startMutation.error && (
            <Alert variant="destructive" data-testid="magic-start-error">
              {startMutation.error instanceof Error
                ? startMutation.error.message
                : "Could not send magic link"}
            </Alert>
          )}

          <Button
            type="submit"
            className="w-full"
            disabled={startMutation.isPending || waitingForTurnstile}
            data-testid="send-magic-link-button"
          >
            {startMutation.isPending ? (
              <>
                <Loader2 className="size-4 animate-spin" />
                Sending link…
              </>
            ) : waitingForTurnstile ? (
              <>
                <Loader2 className="size-4 animate-spin" />
                Verifying browser…
              </>
            ) : (
              <>
                <Mail className="size-4" />
                Continue with email
              </>
            )}
          </Button>
        </form>
      )}
    </div>
  );
}
