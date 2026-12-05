import { useEffect, useMemo, useRef, useState } from "react";
import {
  VISUAL_FRAME_INTERVAL_MS,
  VISUAL_TOTAL_FRAMES,
  encodeVisualFrames,
  hexToBytes,
  renderVisualFrameToCanvas,
} from "@/lib/visual-code";

export function VisualTransferCode({
  tokenHex,
  size = 248,
}: {
  tokenHex: string;
  size?: number;
}) {
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const [frameIndex, setFrameIndex] = useState(0);

  const frames = useMemo(() => encodeVisualFrames(hexToBytes(tokenHex)), [tokenHex]);

  useEffect(() => {
    setFrameIndex(0);
    const timer = window.setInterval(() => {
      setFrameIndex((prev) => (prev + 1) % VISUAL_TOTAL_FRAMES);
    }, VISUAL_FRAME_INTERVAL_MS);
    return () => window.clearInterval(timer);
  }, [frames]);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const dpr = Math.min(2, window.devicePixelRatio || 2);
    const px = Math.round(size * dpr);
    if (canvas.width !== px || canvas.height !== px) {
      canvas.width = px;
      canvas.height = px;
    }
    const ctx = canvas.getContext("2d");
    if (!ctx) return;
    renderVisualFrameToCanvas(ctx, px, frames[frameIndex], frameIndex);
  }, [frames, frameIndex, size]);

  return (
    <div className="flex flex-col items-center gap-3 w-full" data-testid="visual-transfer-code">
      <div className="relative rounded-full p-2 bg-highlight border-2 border-border shadow-[4px_4px_0_0_var(--shadow-color)] max-w-full">
        <canvas
          ref={canvasRef}
          style={{ width: size, height: size, maxWidth: "min(232px, 68vw)", maxHeight: "min(232px, 68vw)" }}
          className="block rounded-full bg-white"
          data-testid="visual-transfer-canvas"
          data-frame-index={frameIndex}
          aria-label="Animated visual sign-in code"
        />
      </div>

      <div className="flex items-center gap-1.5" aria-hidden="true">
        {Array.from({ length: VISUAL_TOTAL_FRAMES }).map((_, idx) => (
          <span
            key={idx}
            className={
              idx === frameIndex
                ? "h-2 w-5 rounded-full bg-primary border border-border transition-all duration-150"
                : "h-2 w-2 rounded-full bg-muted border border-border transition-all duration-150"
            }
          />
        ))}
      </div>
    </div>
  );
}
