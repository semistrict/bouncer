/**
 * Sends the browser to `url`, and settles only once this page is usable again (normally never: the
 * page unloads first). `window.location.assign` returns at once while the next page is still
 * loading, so a mutation that awaits this instead stays pending, and its button disabled, until the
 * page is gone.
 *
 * The page is usable again when the user comes back to it from the back/forward cache, which
 * restores it as it was left. A redirect to a native app's own scheme (`cursor://…`) opens that app
 * without unloading the page, so there is nothing to wait for.
 */
export function leavePage(url: string): Promise<void> {
  const { protocol } = new URL(url, window.location.href);
  const unloads = protocol === "https:" || protocol === "http:";
  const usableAgain = unloads ? restoredFromCache() : Promise.resolve();
  window.location.assign(url);
  return usableAgain;
}

function restoredFromCache(): Promise<void> {
  return new Promise((resolve) => {
    const onPageShow = (event: PageTransitionEvent) => {
      // Not persisted: the page's own first load, still finishing.
      if (!event.persisted) return;
      window.removeEventListener("pageshow", onPageShow);
      resolve();
    };
    window.addEventListener("pageshow", onPageShow);
  });
}
