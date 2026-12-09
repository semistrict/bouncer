import { useCallback, useEffect, useState } from "react";

/**
 * The "Remember me on this computer" choice of the sign-in forms: on unless this browser last
 * turned it off. A session not remembered ends with the browser, and two hours after sign-in at the
 * latest (sessions.ts), so leaving it off by default had people signing in again all day.
 */

const STORAGE_KEY = "bouncer-remember-me";

function readStoredChoice(): boolean | null {
  try {
    const stored = window.localStorage.getItem(STORAGE_KEY);
    return stored === "on" ? true : stored === "off" ? false : null;
  } catch {
    return null;
  }
}

function storeChoice(rememberMe: boolean): void {
  try {
    window.localStorage.setItem(STORAGE_KEY, rememberMe ? "on" : "off");
  } catch {
    // Storage blocked (private window, site data off): the choice holds for this page only.
  }
}

export function useRememberMe(): [boolean, (rememberMe: boolean) => void] {
  const [rememberMe, setRememberMeState] = useState(true);

  useEffect(() => {
    const stored = readStoredChoice();
    if (stored !== null) setRememberMeState(stored);
  }, []);

  const setRememberMe = useCallback((next: boolean) => {
    setRememberMeState(next);
    storeChoice(next);
  }, []);

  return [rememberMe, setRememberMe];
}
