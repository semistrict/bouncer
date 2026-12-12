import { Camera, CameraOff, Link2, Loader2, RefreshCw } from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { parseScanUrlToken } from "@/lib/login-transfer-core";

interface BarcodeDetectorLike {
  detect(source: ImageBitmapSource): Promise<Array<{ rawValue?: string }>>;
}

interface BarcodeDetectorCtor {
  new (options?: { formats?: string[] }): BarcodeDetectorLike;
  getSupportedFormats?: () => Promise<string[]>;
}

const SCAN_INTERVAL_MS = 180;
const MAX_DECODE_DIM = 640;

type CameraState =
  | { status: "starting" }
  | { status: "active" }
  | { status: "unavailable"; message: string };

/**
 * In-browser rear-camera QR viewfinder for Bouncer sign-in codes.
 *
 * Uses native `BarcodeDetector` when the browser supports QR decoding, falling back to a lazily
 * loaded `jsqr` decoder over a downscaled offscreen canvas so iOS Safari and Firefox work out of
 * the box. Always validates that the QR points to `${window.location.origin}/scan#t=<token>`,
 * stops all media tracks on detection or unmount, and offers a paste-link fallback.
 */
export function QrCameraScanner({
  onToken,
  hint,
}: {
  onToken: (token: string) => void;
  hint?: string;
}) {
  const videoRef = useRef<HTMLVideoElement | null>(null);
  const onTokenRef = useRef(onToken);
  onTokenRef.current = onToken;

  const [attempt, setAttempt] = useState(0);
  const [camera, setCamera] = useState<CameraState>({ status: "starting" });
  const [foreignCodeNotice, setForeignCodeNotice] = useState(false);
  const [pastedLink, setPastedLink] = useState("");
  const [pasteError, setPasteError] = useState<string | null>(null);

  const stopStream = useCallback((stream: MediaStream | null) => {
    if (!stream) return;
    for (const track of stream.getTracks()) {
      track.stop();
    }
  }, []);

  useEffect(() => {
    let cancelled = false;
    let stream: MediaStream | null = null;
    let timerId: number | null = null;

    const cleanup = () => {
      cancelled = true;
      if (timerId !== null) {
        window.clearTimeout(timerId);
        timerId = null;
      }
      if (videoRef.current) {
        videoRef.current.srcObject = null;
      }
      stopStream(stream);
      stream = null;
    };

    const start = async () => {
      setCamera({ status: "starting" });
      setForeignCodeNotice(false);

      if (typeof navigator === "undefined" || !navigator.mediaDevices?.getUserMedia) {
        setCamera({
          status: "unavailable",
          message: "Camera access isn't available in this browser. Paste a sign-in link below instead.",
        });
        return;
      }

      try {
        stream = await navigator.mediaDevices.getUserMedia({
          video: { facingMode: { ideal: "environment" } },
          audio: false,
        });
      } catch (err) {
        if (cancelled) return;
        const name = err instanceof Error ? err.name : "";
        const message =
          name === "NotAllowedError" || name === "PermissionDeniedError"
            ? "Camera permission was denied. Allow camera access in your browser settings, or paste the sign-in link below."
            : name === "NotFoundError" || name === "DevicesNotFoundError"
              ? "No camera was found on this device. Paste the sign-in link below instead."
              : "Could not start the camera. You can retry or paste the sign-in link below.";
        setCamera({ status: "unavailable", message });
        return;
      }

      if (cancelled) {
        stopStream(stream);
        return;
      }

      const video = videoRef.current;
      if (!video) {
        stopStream(stream);
        return;
      }
      video.srcObject = stream;
      try {
        await video.play();
      } catch {
        // Autoplay can settle once metadata arrives; keep going.
      }
      if (cancelled) {
        cleanup();
        return;
      }
      setCamera({ status: "active" });

      // Prefer hardware-accelerated BarcodeDetector when QR is supported; otherwise load jsQR.
      let detector: BarcodeDetectorLike | null = null;
      const DetectorCtor = (window as unknown as { BarcodeDetector?: BarcodeDetectorCtor })
        .BarcodeDetector;
      if (DetectorCtor) {
        try {
          const formats = DetectorCtor.getSupportedFormats
            ? await DetectorCtor.getSupportedFormats()
            : ["qr_code"];
          if (formats.includes("qr_code")) {
            detector = new DetectorCtor({ formats: ["qr_code"] });
          }
        } catch {
          detector = null;
        }
      }

      let jsQrDecode: ((data: Uint8ClampedArray, w: number, h: number, opts?: { inversionAttempts?: "attemptBoth" }) => { data: string } | null) | null =
        null;
      let canvas: HTMLCanvasElement | null = null;
      let ctx: CanvasRenderingContext2D | null = null;

      if (!detector) {
        try {
          const mod = await import("jsqr");
          jsQrDecode = mod.default;
          canvas = document.createElement("canvas");
          ctx = canvas.getContext("2d", { willReadFrequently: true });
        } catch {
          if (!cancelled) {
            setCamera({
              status: "unavailable",
              message: "QR decoder could not load. Paste the sign-in link below instead.",
            });
          }
          cleanup();
          return;
        }
      }

      const origin = window.location.origin;

      const tick = async () => {
        if (cancelled) return;
        const el = videoRef.current;
        if (el && el.readyState >= HTMLMediaElement.HAVE_CURRENT_DATA && el.videoWidth > 0 && el.videoHeight > 0) {
          let rawValue: string | null = null;
          try {
            if (detector) {
              const found = await detector.detect(el);
              rawValue = found.find((b) => typeof b.rawValue === "string" && b.rawValue)?.rawValue ?? null;
            } else if (jsQrDecode && canvas && ctx) {
              const scale = Math.min(1, MAX_DECODE_DIM / Math.max(el.videoWidth, el.videoHeight));
              const width = Math.max(1, Math.round(el.videoWidth * scale));
              const height = Math.max(1, Math.round(el.videoHeight * scale));
              if (canvas.width !== width || canvas.height !== height) {
                canvas.width = width;
                canvas.height = height;
              }
              ctx.drawImage(el, 0, 0, width, height);
              const frame = ctx.getImageData(0, 0, width, height);
              rawValue = jsQrDecode(frame.data, width, height, { inversionAttempts: "attemptBoth" })?.data ?? null;
            }
          } catch {
            rawValue = null;
          }

          if (rawValue && !cancelled) {
            const token = parseScanUrlToken(rawValue, origin);
            if (token) {
              cleanup();
              onTokenRef.current(token);
              return;
            }
            setForeignCodeNotice(true);
          }
        }
        if (!cancelled) {
          timerId = window.setTimeout(() => {
            void tick();
          }, SCAN_INTERVAL_MS);
        }
      };

      timerId = window.setTimeout(() => {
        void tick();
      }, SCAN_INTERVAL_MS);
    };

    void start();
    return cleanup;
  }, [attempt, stopStream]);

  const handlePasteSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const token = parseScanUrlToken(pastedLink, window.location.origin);
    if (!token) {
      setPasteError("Paste a valid Bouncer sign-in link copied from your other device.");
      return;
    }
    setPasteError(null);
    onToken(token);
  };

  return (
    <div className="space-y-3" data-testid="qr-camera-scanner">
      {camera.status === "unavailable" ? (
        <div
          className="rounded-lg border-2 border-border bg-muted p-4 text-center space-y-2.5"
          data-testid="qr-camera-unavailable"
        >
          <div className="mx-auto flex size-10 items-center justify-center rounded-md border-2 border-border bg-card text-muted-foreground">
            <CameraOff className="size-5" />
          </div>
          <p className="text-xs text-muted-foreground leading-relaxed">{camera.message}</p>
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => setAttempt((n) => n + 1)}
            data-testid="qr-camera-retry-button"
          >
            <RefreshCw className="size-3.5" />
            Try camera again
          </Button>
        </div>
      ) : (
        <div className="relative mx-auto aspect-square w-64 max-w-full overflow-hidden rounded-lg border-2 border-border bg-black">
          <video
            ref={videoRef}
            playsInline
            muted
            autoPlay
            className="h-full w-full object-cover"
            data-testid="qr-camera-video"
          />
          {camera.status === "starting" && (
            <div className="absolute inset-0 flex flex-col items-center justify-center gap-2 bg-muted/95 text-xs text-muted-foreground">
              <Loader2 className="size-5 animate-spin" />
              Starting camera…
            </div>
          )}
          {camera.status === "active" && (
            <>
              <div
                aria-hidden="true"
                className="pointer-events-none absolute inset-6 rounded-md border-2 border-white/80 shadow-[0_0_0_9999px_rgba(0,0,0,0.32)]"
              />
              <div className="pointer-events-none absolute bottom-2 left-1/2 -translate-x-1/2 inline-flex items-center gap-1.5 rounded-full border border-border bg-card/90 px-2.5 py-0.5 text-[11px] font-medium text-foreground">
                <Camera className="size-3" />
                Scanning…
              </div>
            </>
          )}
        </div>
      )}

      {foreignCodeNotice && (
        <Alert variant="warning" className="text-xs" data-testid="qr-camera-foreign-code">
          That isn&apos;t a Bouncer sign-in QR code. Point at the code shown under Scan on your
          signed-in device.
        </Alert>
      )}

      {hint && (
        <p className="text-center text-xs text-muted-foreground leading-relaxed">{hint}</p>
      )}

      <form onSubmit={handlePasteSubmit} className="space-y-2 pt-1">
        <div className="flex gap-2">
          <Input
            type="url"
            value={pastedLink}
            onChange={(e) => {
              setPastedLink(e.target.value);
              if (pasteError) setPasteError(null);
            }}
            placeholder="Or paste copied sign-in link…"
            aria-label="Paste sign-in link"
            data-testid="camera-paste-link-input"
            className="text-xs font-mono"
          />
          <Button
            type="submit"
            variant="outline"
            size="sm"
            disabled={!pastedLink.trim()}
            data-testid="camera-paste-link-submit"
            className="shrink-0"
          >
            <Link2 className="size-3.5" />
            Use link
          </Button>
        </div>
        {pasteError && (
          <Alert variant="destructive" className="text-xs" data-testid="camera-paste-error">
            {pasteError}
          </Alert>
        )}
      </form>
    </div>
  );
}
