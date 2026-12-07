import { forwardRef, useEffect, useImperativeHandle, useRef } from "react";

const TURNSTILE_ONLOAD_CALLBACK = "__bouncerTurnstileOnload";
const TURNSTILE_SCRIPT_BASE = "https://challenges.cloudflare.com/turnstile/v0/api.js";
const TURNSTILE_SCRIPT_SRC = `${TURNSTILE_SCRIPT_BASE}?render=explicit&onload=${TURNSTILE_ONLOAD_CALLBACK}`;
const TURNSTILE_LOAD_TIMEOUT_MS = 15_000;

interface TurnstileRenderOptions {
  sitekey: string;
  action?: string;
  theme?: "light" | "dark" | "auto";
  callback?: (token: string) => void;
  "expired-callback"?: () => void;
  "error-callback"?: (errorCode?: string) => void;
  "timeout-callback"?: () => void;
}

interface TurnstileApi {
  render: (container: HTMLElement, options: TurnstileRenderOptions) => string;
  reset: (widgetId?: string) => void;
  remove: (widgetId?: string) => void;
}

declare global {
  interface Window {
    turnstile?: TurnstileApi;
    __bouncerTurnstileOnload?: () => void;
  }
}

export interface TurnstileWidgetHandle {
  reset: () => void;
}

let turnstileLoadPromise: Promise<TurnstileApi> | null = null;

function loadTurnstileApi(): Promise<TurnstileApi> {
  if (typeof window === "undefined") {
    return Promise.reject(new Error("Turnstile requires a browser environment"));
  }
  if (window.turnstile && typeof window.turnstile.render === "function") {
    return Promise.resolve(window.turnstile);
  }
  if (turnstileLoadPromise) {
    return turnstileLoadPromise;
  }

  turnstileLoadPromise = new Promise<TurnstileApi>((resolve, reject) => {
    let settled = false;
    const timeoutId = window.setTimeout(() => {
      if (settled) return;
      settled = true;
      turnstileLoadPromise = null;
      reject(new Error("Timed out loading Cloudflare Turnstile"));
    }, TURNSTILE_LOAD_TIMEOUT_MS);

    const resolveReady = () => {
      if (settled) return;
      if (window.turnstile && typeof window.turnstile.render === "function") {
        settled = true;
        window.clearTimeout(timeoutId);
        resolve(window.turnstile);
      }
    };

    const fail = () => {
      if (settled) return;
      settled = true;
      window.clearTimeout(timeoutId);
      turnstileLoadPromise = null;
      reject(new Error("Failed to load Cloudflare Turnstile script"));
    };

    window[TURNSTILE_ONLOAD_CALLBACK] = resolveReady;

    const existing = document.querySelector<HTMLScriptElement>(
      `script[src^="${TURNSTILE_SCRIPT_BASE}"]`,
    );
    if (existing) {
      resolveReady();
      existing.addEventListener("load", resolveReady, { once: true });
      existing.addEventListener("error", fail, { once: true });
      return;
    }

    const script = document.createElement("script");
    script.src = TURNSTILE_SCRIPT_SRC;
    script.async = true;
    script.defer = true;
    script.addEventListener("load", resolveReady, { once: true });
    script.addEventListener("error", fail, { once: true });
    document.head.appendChild(script);
  });

  return turnstileLoadPromise;
}

function currentTurnstileTheme(): "light" | "dark" {
  if (typeof document === "undefined") return "light";
  return document.documentElement.classList.contains("dark") ? "dark" : "light";
}

export const TurnstileWidget = forwardRef<
  TurnstileWidgetHandle,
  {
    siteKey: string;
    action: string;
    onToken: (token: string | null) => void;
    onError?: () => void;
  }
>(function TurnstileWidget({ siteKey, action, onToken, onError }, ref) {
  const containerRef = useRef<HTMLDivElement>(null);
  const widgetIdRef = useRef<string | null>(null);
  const onTokenRef = useRef(onToken);
  const onErrorRef = useRef(onError);

  onTokenRef.current = onToken;
  onErrorRef.current = onError;

  useImperativeHandle(ref, () => ({
    reset() {
      onTokenRef.current(null);
      if (widgetIdRef.current && window.turnstile) {
        try {
          window.turnstile.reset(widgetIdRef.current);
        } catch {
          // Ignore reset errors if widget was already removed
        }
      }
    },
  }));

  useEffect(() => {
    let active = true;

    void loadTurnstileApi()
      .then((api) => {
        if (!active || !containerRef.current || widgetIdRef.current) return;
        // Call api.render() directly once loaded via onload callback (never api.ready()).
        widgetIdRef.current = api.render(containerRef.current, {
          sitekey: siteKey,
          action,
          theme: currentTurnstileTheme(),
          callback: (token) => {
            if (active) onTokenRef.current(token);
          },
          "expired-callback": () => {
            if (active) onTokenRef.current(null);
          },
          "timeout-callback": () => {
            if (active) onTokenRef.current(null);
          },
          "error-callback": () => {
            if (active) {
              onTokenRef.current(null);
              onErrorRef.current?.();
            }
          },
        });
      })
      .catch(() => {
        if (active) {
          onTokenRef.current(null);
          onErrorRef.current?.();
        }
      });

    return () => {
      active = false;
      onTokenRef.current(null);
      if (widgetIdRef.current && window.turnstile) {
        try {
          window.turnstile.remove(widgetIdRef.current);
        } catch {
          // Ignore cleanup errors on rapid tab switches
        }
        widgetIdRef.current = null;
      }
    };
  }, [siteKey, action]);

  return (
    <div
      ref={containerRef}
      data-testid="turnstile-widget"
      className="flex justify-center min-h-[65px]"
    />
  );
});
