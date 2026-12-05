import { Monitor, Moon, Sun } from "lucide-react";
import { useEffect, useState } from "react";
import { Button } from "@/components/ui/button";

type ThemePref = "system" | "light" | "dark";

const STORAGE_KEY = "bouncer-theme";

function applyTheme(pref: ThemePref) {
  if (typeof window === "undefined") return;
  const isDark =
    pref === "dark" ||
    (pref === "system" && window.matchMedia("(prefers-color-scheme: dark)").matches);
  document.documentElement.classList.toggle("dark", isDark);
}

export function ThemeToggle() {
  const [pref, setPref] = useState<ThemePref>("system");

  useEffect(() => {
    const saved = window.localStorage.getItem(STORAGE_KEY) as ThemePref | null;
    const initial: ThemePref =
      saved === "light" || saved === "dark" || saved === "system" ? saved : "system";
    setPref(initial);
    applyTheme(initial);

    const media = window.matchMedia("(prefers-color-scheme: dark)");
    const listener = () => {
      const current = (window.localStorage.getItem(STORAGE_KEY) as ThemePref | null) ?? "system";
      if (current === "system") applyTheme("system");
    };
    media.addEventListener("change", listener);
    return () => media.removeEventListener("change", listener);
  }, []);

  const cycle = () => {
    const next: ThemePref = pref === "system" ? "dark" : pref === "dark" ? "light" : "system";
    setPref(next);
    window.localStorage.setItem(STORAGE_KEY, next);
    applyTheme(next);
  };

  const label =
    pref === "dark" ? "Dark mode" : pref === "light" ? "Light mode" : "System theme";

  return (
    <Button
      type="button"
      variant="ghost"
      size="icon"
      onClick={cycle}
      title={`Theme: ${label} (click to switch)`}
      aria-label={`Theme: ${label}`}
      data-testid="theme-toggle"
    >
      {pref === "dark" ? (
        <Moon className="size-4" />
      ) : pref === "light" ? (
        <Sun className="size-4" />
      ) : (
        <Monitor className="size-4" />
      )}
    </Button>
  );
}
