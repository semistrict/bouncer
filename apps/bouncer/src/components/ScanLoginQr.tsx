import { useMemo } from "react";
import { encodeQrModules, qrModulesToPath } from "@/lib/qr";

/**
 * A standard QR code for `value`, with a bar counting down to its next change.
 * Remounting on each new value replays a short morph-in animation.
 */
export function ScanLoginQr({ value, changesInMs }: { value: string; changesInMs: number }) {
  const modules = useMemo(() => encodeQrModules(value), [value]);
  const path = useMemo(() => qrModulesToPath(modules), [modules]);
  const n = modules.length;

  return (
    <div className="flex w-56 max-w-[68vw] flex-col items-center gap-2">
      <svg
        key={value}
        viewBox={`0 0 ${n} ${n}`}
        shapeRendering="crispEdges"
        role="img"
        aria-label="QR code to sign in with your phone"
        data-testid="scan-login-qr"
        className="block h-auto w-full rounded-md brutal-card motion-safe:animate-scan-code-in"
      >
        <rect width={n} height={n} className="fill-scan-paper" />
        <path d={path} className="fill-scan-ink" />
      </svg>
      <div className="h-1.5 w-full overflow-hidden rounded-full border border-border bg-muted" aria-hidden="true">
        <div
          key={value}
          className="h-full origin-left bg-primary"
          style={{ animation: `scan-code-countdown ${changesInMs}ms linear forwards` }}
        />
      </div>
    </div>
  );
}
