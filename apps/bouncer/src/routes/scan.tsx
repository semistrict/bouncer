import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { createFileRoute } from "@tanstack/react-router";
import { Camera, CheckCircle2, Loader2, RefreshCw, ShieldCheck, XCircle } from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import { AppHeader } from "@/components/AppHeader";
import { MagicLoginCard } from "@/components/MagicLoginCard";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { approveLoginTransferFn, getMeFn, lookupLoginTransferFn } from "@/lib/server-fns";
import {
  VISUAL_TOTAL_FRAMES,
  VisualTransferAssembler,
  decodeVisualFrameFromRGBA,
} from "@/lib/visual-code";

export const Route = createFileRoute("/scan")({
  component: ScanTransferPage,
});

function ScanTransferPage() {
  const queryClient = useQueryClient();
  const meQuery = useQuery({
    queryKey: ["me"],
    queryFn: () => getMeFn(),
  });

  const videoRef = useRef<HTMLVideoElement>(null);
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const assemblerRef = useRef(new VisualTransferAssembler());
  const streamRef = useRef<MediaStream | null>(null);
  const rafRef = useRef<number | null>(null);

  const [cameraState, setCameraState] = useState<"idle" | "starting" | "scanning" | "error">("idle");
  const [cameraError, setCameraError] = useState<string | null>(null);
  const [receivedFrames, setReceivedFrames] = useState<boolean[]>([false, false, false, false]);
  const [scannedToken, setScannedToken] = useState<string | null>(null);
  const [decisionStatus, setDecisionStatus] = useState<"approved" | "denied" | null>(null);

  const lookupMutation = useMutation({
    mutationFn: (tokenHex: string) => lookupLoginTransferFn({ data: { tokenHex } }),
  });

  const approveMutation = useMutation({
    mutationFn: (approve: boolean) => {
      if (!scannedToken) throw new Error("No scanned transfer token");
      return approveLoginTransferFn({
        data: { tokenHex: scannedToken, approve },
      });
    },
    onSuccess: (res) => {
      setDecisionStatus(res.status);
    },
  });

  const stopCamera = useCallback(() => {
    if (rafRef.current !== null) {
      cancelAnimationFrame(rafRef.current);
      rafRef.current = null;
    }
    if (streamRef.current) {
      for (const track of streamRef.current.getTracks()) {
        track.stop();
      }
      streamRef.current = null;
    }
  }, []);

  const startCamera = useCallback(async () => {
    stopCamera();
    assemblerRef.current.reset();
    setReceivedFrames([false, false, false, false]);
    setScannedToken(null);
    setDecisionStatus(null);
    lookupMutation.reset();
    approveMutation.reset();
    setCameraError(null);
    setCameraState("starting");

    if (!navigator.mediaDevices?.getUserMedia) {
      setCameraState("error");
      setCameraError("Camera access is not supported in this browser.");
      return;
    }

    try {
      const stream = await navigator.mediaDevices.getUserMedia({
        video: {
          facingMode: { ideal: "environment" },
          width: { ideal: 1280 },
          height: { ideal: 720 },
        },
        audio: false,
      });
      streamRef.current = stream;

      const video = videoRef.current;
      if (!video) {
        stopCamera();
        return;
      }
      video.srcObject = stream;
      await video.play();
      setCameraState("scanning");

      let lastDecodeAt = 0;
      const tick = (now: number) => {
        if (!streamRef.current || !videoRef.current || !canvasRef.current) return;
        const vid = videoRef.current;
        if (now - lastDecodeAt >= 65 && vid.readyState >= 2 && vid.videoWidth > 0) {
          lastDecodeAt = now;
          const side = Math.min(vid.videoWidth, vid.videoHeight);
          const sx = Math.floor((vid.videoWidth - side) / 2);
          const sy = Math.floor((vid.videoHeight - side) / 2);
          const target = Math.min(320, side);

          const canvas = canvasRef.current;
          if (canvas.width !== target || canvas.height !== target) {
            canvas.width = target;
            canvas.height = target;
          }
          const ctx = canvas.getContext("2d", { willReadFrequently: true });
          if (ctx) {
            ctx.drawImage(vid, sx, sy, side, side, 0, 0, target, target);
            const img = ctx.getImageData(0, 0, target, target);
            const decoded = decodeVisualFrameFromRGBA(img.data, target, target);
            if (decoded) {
              const prog = assemblerRef.current.push(decoded);
              setReceivedFrames([...prog.receivedFrames]);
              if (prog.complete && prog.tokenHex) {
                stopCamera();
                setCameraState("idle");
                setScannedToken(prog.tokenHex);
                if (typeof navigator.vibrate === "function") {
                  navigator.vibrate(40);
                }
                lookupMutation.mutate(prog.tokenHex);
                return;
              }
            }
          }
        }
        rafRef.current = requestAnimationFrame(tick);
      };

      rafRef.current = requestAnimationFrame(tick);
    } catch (err) {
      stopCamera();
      setCameraState("error");
      setCameraError(
        err instanceof Error
          ? err.message
          : "Camera permission was denied. Allow camera access and try again.",
      );
    }
  }, [stopCamera]);

  useEffect(() => {
    if (meQuery.data?.authenticated && !scannedToken && !decisionStatus) {
      void startCamera();
    }
    return () => stopCamera();
  }, [meQuery.data?.authenticated]);

  const user = meQuery.data?.authenticated ? meQuery.data.user : null;
  const collectedCount = receivedFrames.filter(Boolean).length;

  return (
    <div className="min-h-screen bg-background">
      <AppHeader user={user} />
      <main className="mx-auto max-w-md px-4 sm:px-6 py-8 sm:py-12">
        {meQuery.isLoading ? (
          <div className="flex items-center justify-center py-20 text-muted-foreground">
            <Loader2 className="size-5 animate-spin" />
          </div>
        ) : !user ? (
          <Card className="brutal-card-accent">
            <CardHeader>
              <CardTitle>Sign in first</CardTitle>
              <CardDescription>
                Sign in on this device before scanning another screen to transfer your login.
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
        ) : decisionStatus ? (
          <Card className="brutal-card-accent" data-testid={`scan-result-${decisionStatus}`}>
            <CardHeader>
              <div className="flex items-center gap-2">
                {decisionStatus === "approved" ? (
                  <CheckCircle2 className="size-5 text-emerald-600 dark:text-emerald-400" />
                ) : (
                  <XCircle className="size-5 text-destructive" />
                )}
                <CardTitle>
                  {decisionStatus === "approved" ? "Device signed in" : "Sign-in declined"}
                </CardTitle>
              </div>
              <CardDescription>
                {decisionStatus === "approved"
                  ? "The other device will sign in automatically."
                  : "The transfer request was rejected."}
              </CardDescription>
            </CardHeader>
            <CardContent>
              <Button className="w-full" variant="outline" onClick={() => void startCamera()}>
                <Camera className="size-4" />
                Scan another device
              </Button>
            </CardContent>
          </Card>
        ) : scannedToken ? (
          <Card className="brutal-card-accent" data-testid="scan-confirm-card">
            <CardHeader>
              <CardTitle>Sign in another device?</CardTitle>
              <CardDescription>
                Confirm that you want to transfer your Bouncer session.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              {lookupMutation.isPending ? (
                <div className="flex items-center justify-center py-8 gap-2 text-sm text-muted-foreground">
                  <Loader2 className="size-4 animate-spin" />
                  Checking transfer code…
                </div>
              ) : lookupMutation.error ? (
                <div className="space-y-3">
                  <Alert variant="destructive">
                    {lookupMutation.error instanceof Error
                      ? lookupMutation.error.message
                      : "Lookup failed"}
                  </Alert>
                  <Button className="w-full" variant="outline" onClick={() => void startCamera()}>
                    <RefreshCw className="size-4" />
                    Scan again
                  </Button>
                </div>
              ) : lookupMutation.data && !lookupMutation.data.valid ? (
                <div className="space-y-3">
                  <Alert variant="destructive" data-testid="scan-invalid-alert">
                    {lookupMutation.data.error}
                  </Alert>
                  <Button className="w-full" variant="outline" onClick={() => void startCamera()}>
                    <RefreshCw className="size-4" />
                    Scan again
                  </Button>
                </div>
              ) : lookupMutation.data && lookupMutation.data.valid ? (
                <>
                  <div className="rounded-md border-2 border-border bg-muted p-3.5 space-y-2 text-xs">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-muted-foreground">Account</span>
                      <span className="font-mono font-semibold text-foreground">{user.email}</span>
                    </div>
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-muted-foreground">Target device</span>
                      <span className="font-medium text-foreground">
                        {lookupMutation.data.targetDevice}
                        {lookupMutation.data.targetCountry
                          ? ` (${lookupMutation.data.targetCountry})`
                          : ""}
                      </span>
                    </div>
                    {lookupMutation.data.appName && (
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-muted-foreground">App</span>
                        <Badge variant="secondary">{lookupMutation.data.appName}</Badge>
                      </div>
                    )}
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-muted-foreground">Session</span>
                      <span className="font-medium text-foreground">
                        {lookupMutation.data.rememberMe
                          ? "Remembered (30 days)"
                          : "Browser session only"}
                      </span>
                    </div>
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
              ) : null}
            </CardContent>
          </Card>
        ) : (
          <Card className="brutal-card-accent" data-testid="scan-camera-card">
            <CardHeader>
              <CardTitle>Scan to sign in another device</CardTitle>
              <CardDescription>
                Center the animated circle from the other screen inside the ring.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="relative aspect-square w-full overflow-hidden rounded-lg border-2 border-border bg-black">
                <video
                  ref={videoRef}
                  playsInline
                  muted
                  autoPlay
                  className="h-full w-full object-cover"
                  data-testid="scan-video"
                />
                <canvas ref={canvasRef} className="hidden" />

                {/* Circular alignment viewfinder + 4-quadrant frame lock progress */}
                <svg
                  viewBox="0 0 200 200"
                  className="pointer-events-none absolute inset-0 h-full w-full"
                  aria-hidden="true"
                >
                  <defs>
                    <mask id="bouncer-reticle-mask">
                      <rect width="200" height="200" fill="white" />
                      <circle cx="100" cy="100" r="76" fill="black" />
                    </mask>
                  </defs>
                  <rect
                    width="200"
                    height="200"
                    fill="rgba(0,0,0,0.45)"
                    mask="url(#bouncer-reticle-mask)"
                  />
                  <circle
                    cx="100"
                    cy="100"
                    r="76"
                    fill="none"
                    stroke="rgba(255,255,255,0.45)"
                    strokeWidth="2.5"
                    strokeDasharray="6 6"
                  />
                  {Array.from({ length: VISUAL_TOTAL_FRAMES }).map((_, i) => {
                    const startDeg = i * 90 - 84;
                    const endDeg = (i + 1) * 90 - 96;
                    const startRad = (startDeg * Math.PI) / 180;
                    const endRad = (endDeg * Math.PI) / 180;
                    const r = 82;
                    const x1 = 100 + r * Math.cos(startRad);
                    const y1 = 100 + r * Math.sin(startRad);
                    const x2 = 100 + r * Math.cos(endRad);
                    const y2 = 100 + r * Math.sin(endRad);
                    return (
                      <path
                        key={i}
                        d={`M ${x1} ${y1} A ${r} ${r} 0 0 1 ${x2} ${y2}`}
                        fill="none"
                        stroke={receivedFrames[i] ? "#facc15" : "rgba(255,255,255,0.22)"}
                        strokeWidth="5"
                        strokeLinecap="round"
                      />
                    );
                  })}
                </svg>

                {cameraState === "starting" && (
                  <div className="absolute inset-0 flex flex-col items-center justify-center gap-2 bg-black/70 text-white text-xs">
                    <Loader2 className="size-5 animate-spin" />
                    Starting camera…
                  </div>
                )}
              </div>

              {cameraState === "error" && cameraError ? (
                <div className="space-y-3">
                  <Alert variant="destructive" data-testid="scan-camera-error">
                    {cameraError}
                  </Alert>
                  <Button className="w-full" onClick={() => void startCamera()}>
                    <Camera className="size-4" />
                    Try camera again
                  </Button>
                </div>
              ) : (
                <div className="flex items-center justify-between text-xs text-muted-foreground">
                  <span data-testid="scan-progress-text">
                    {collectedCount === 0
                      ? "Looking for visual code…"
                      : `Capturing frames (${collectedCount}/${VISUAL_TOTAL_FRAMES})…`}
                  </span>
                  <span className="font-mono text-foreground">{user.email}</span>
                </div>
              )}
            </CardContent>
          </Card>
        )}
      </main>
    </div>
  );
}
