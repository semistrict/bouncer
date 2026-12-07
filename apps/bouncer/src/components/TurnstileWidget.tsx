import { forwardRef, useEffect, useImperativeHandle, useRef } from "react";

const TURNSTILE_SCRIPT_SRC = "https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit";

interface TurnstileRenderOptions {
  sitekey: string;
  action?: string;
  theme?: "light" | "dark" | "auto";
  callback?: (token: string) => void;
  "expired-callback"?: () => void;
  "error-callback"?: (errorCode?: string) => void;
}

interface TurnstileApi {
  render: (container: HTMLElement, options: TurnstileRenderOptions) => string;
  reset: (widgetId?: string) => void;
  remove: (widgetId?: string) => void;
  ready?: (callback: () => void) => void;
}

declare global {
  interface Window {
    turnstile?: TurnstileApi;
  }
}

export interface TurnstileWidgetHandle {
  reset: () => void;
}

function ensureTurnstileScript(): void {
  if (typeof document === "undefined") return;
  if (document.querySelector(`script[src^="${TURNSTILE_SCRIPT_SRC}"]`)) return;
  const script = document.createElement("script");
  script.src = TURNSTILE_SCRIPT_SRC;
  script.async = true;
  script.defer = true;
  document.head.appendChild(script);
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
        window.turnstile.reset(widgetIdRef.current);
      }
    },
  }));

  useEffect(() => {
    let active = true;
    ensureTurnstileScript();

    const mount = () => {
      if (!active || !containerRef.current || !window.turnstile || widgetIdRef.current) return;
      widgetIdRef.current = window.turnstile.render(containerRef.current, {
        sitekey: siteKey,
        action,
        theme: "auto",
        callback: (token) => {
          if (active) onTokenRef.current(token);
        },
        "expired-callback": () => {
          if (active) onTokenRef.current(null);
        },
        "error-callback": () => {
          if (active) {
            onTokenRef.current(null);
            onErrorRef.current?.();
          }
        },
      });
    };

    let pollId: number | undefined;
    if (window.turnstile) {
      if (window.turnstile.ready) {
        window.turnstile.ready(mount);
      } else {
        mount();
      }
    } else {
      pollId = window.setInterval(() => {
        if (window.turnstile) {
          if (pollId !== undefined) window.clearInterval(pollId);
          if (window.turnstile.ready) {
            window.turnstile.ready(mount);
          } else {
            mount();
          }
        }
      }, 100);
    }

    return () => {
      active = false;
      if (pollId !== undefined) window.clearInterval(pollId);
      if (widgetIdRef.current && window.turnstile) {
        window.turnstile.remove(widgetIdRef.current);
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
