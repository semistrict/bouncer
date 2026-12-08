import type * as React from "react";
import { useEffect, useMemo, useRef, useState } from "react";
import {
  type AppAppearance,
  computeThemeCssVars,
  googleFontsStylesheetUrl,
} from "@/lib/app-appearance";
import { cn } from "@/lib/utils";

/**
 * Resolved appearance payload delivered from Bouncer's server functions to auth pages.
 * Only populated for verified public apps (never private/unverified apps).
 */
export interface AppAppearanceDisplay {
  appearance: AppAppearance;
  iconProxyUrl: string | null;
  backgroundImageProxyUrl: string | null;
}

function useDocumentDarkMode(): boolean {
  const [isDark, setIsDark] = useState(() =>
    typeof document !== "undefined"
      ? document.documentElement.classList.contains("dark")
      : false,
  );

  useEffect(() => {
    const el = document.documentElement;
    const sync = () => setIsDark(el.classList.contains("dark"));
    sync();
    const observer = new MutationObserver(sync);
    observer.observe(el, { attributes: true, attributeFilter: ["class"] });
    return () => observer.disconnect();
  }, []);

  return isDark;
}

/**
 * Downscales a proxied background image into a 24×24 canvas and renders it heavily blurred
 * behind a tinted scrim. Downscaling to 24×24 mathematically destroys any text that might be
 * embedded in the source image while preserving its ambient color palette.
 */
function BlurredBackgroundCanvas({ src }: { src: string }) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const [ready, setReady] = useState(false);

  useEffect(() => {
    let cancelled = false;
    setReady(false);
    const img = new Image();
    img.decoding = "async";
    img.onload = () => {
      if (cancelled) return;
      const canvas = canvasRef.current;
      if (!canvas) return;
      const ctx = canvas.getContext("2d");
      if (!ctx) return;
      ctx.imageSmoothingEnabled = true;
      ctx.imageSmoothingQuality = "low";
      ctx.clearRect(0, 0, canvas.width, canvas.height);
      ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
      setReady(true);
    };
    img.onerror = () => {
      if (!cancelled) setReady(false);
    };
    img.src = src;
    return () => {
      cancelled = true;
    };
  }, [src]);

  return (
    <div
      aria-hidden="true"
      className={cn(
        "pointer-events-none fixed inset-0 overflow-hidden transition-opacity duration-300",
        ready ? "opacity-100" : "opacity-0",
      )}
      data-testid="app-blurred-background"
    >
      <canvas
        ref={canvasRef}
        width={24}
        height={24}
        className="h-full w-full scale-125 object-cover blur-3xl saturate-125"
      />
      <div className="absolute inset-0 bg-background/65" />
    </div>
  );
}

/**
 * Renders a verified app's proxied icon inside a tightly bounded 36×36 square with a light blur
 * so embedded text cannot be read while brand colors and shapes remain recognizable.
 */
export function AppIconBadge({
  src,
  alt,
  className,
}: {
  src: string | null | undefined;
  alt: string;
  className?: string;
}) {
  const [failed, setFailed] = useState(false);
  useEffect(() => {
    setFailed(false);
  }, [src]);

  if (!src || failed) return null;

  return (
    <span
      className={cn(
        "inline-flex size-9 shrink-0 items-center justify-center overflow-hidden rounded-md border border-border/30 bg-card",
        className,
      )}
      data-testid="app-icon-badge"
    >
      <img
        src={src}
        alt={alt}
        width={36}
        height={36}
        loading="eager"
        decoding="async"
        onError={() => setFailed(true)}
        className="size-9 object-cover blur-[1px]"
      />
    </span>
  );
}

/**
 * Scopes an app's validated `AppAppearance` tokens, Google Fonts, surface style, corner radius,
 * and blurred ambient backdrop around a sign-in or consent page without mutating `:root` or
 * overriding Bouncer's security chrome.
 */
export function AppThemeShell({
  display,
  className,
  children,
}: {
  display: AppAppearanceDisplay | null | undefined;
  className?: string;
  children: React.ReactNode;
}) {
  const docDark = useDocumentDarkMode();
  const appearance = display?.appearance ?? null;

  const effectiveMode: "light" | "dark" = useMemo(() => {
    if (!appearance || appearance.colorScheme === "auto") {
      return docDark ? "dark" : "light";
    }
    return appearance.colorScheme;
  }, [appearance, docDark]);

  const fontHref = useMemo(
    () => (appearance ? googleFontsStylesheetUrl(appearance.fonts) : null),
    [appearance],
  );

  useEffect(() => {
    if (!fontHref) return;
    const selector = `link[data-bouncer-app-fonts="${CSS.escape(fontHref)}"]`;
    if (document.head.querySelector(selector)) return;
    const link = document.createElement("link");
    link.rel = "stylesheet";
    link.href = fontHref;
    link.setAttribute("data-bouncer-app-fonts", fontHref);
    document.head.appendChild(link);
    return () => {
      link.remove();
    };
  }, [fontHref]);

  const styleVars = useMemo(() => {
    if (!appearance) return undefined;
    const vars = computeThemeCssVars(appearance, effectiveMode);
    return {
      ...vars,
      colorScheme: effectiveMode,
    } as React.CSSProperties;
  }, [appearance, effectiveMode]);

  const proceduralBackdrop = useMemo<React.CSSProperties | undefined>(() => {
    if (!appearance || display?.backgroundImageProxyUrl) return undefined;
    if (appearance.backgroundStyle === "gradient") {
      return {
        backgroundImage:
          "linear-gradient(135deg, color-mix(in srgb, var(--primary) 16%, var(--background)) 0%, var(--background) 55%, color-mix(in srgb, var(--accent) 22%, var(--background)) 100%)",
      };
    }
    if (appearance.backgroundStyle === "mesh") {
      return {
        backgroundImage:
          "radial-gradient(at 18% 18%, color-mix(in srgb, var(--primary) 22%, transparent) 0px, transparent 55%), radial-gradient(at 84% 22%, color-mix(in srgb, var(--accent) 28%, transparent) 0px, transparent 50%), radial-gradient(at 50% 88%, color-mix(in srgb, var(--primary) 14%, transparent) 0px, transparent 55%)",
      };
    }
    return undefined;
  }, [appearance, display?.backgroundImageProxyUrl]);

  return (
    <div
      style={{ ...styleVars, ...proceduralBackdrop }}
      data-app-themed={appearance ? "true" : undefined}
      data-app-style={appearance?.style}
      data-app-radius={appearance?.radius}
      className={cn(
        "relative min-h-screen bg-background text-foreground font-sans",
        appearance && effectiveMode === "dark" && "dark",
        className,
      )}
    >
      {display?.backgroundImageProxyUrl && (
        <BlurredBackgroundCanvas src={display.backgroundImageProxyUrl} />
      )}
      <div className="relative z-10">{children}</div>
    </div>
  );
}
