import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { leavePage } from "./leave-page";

const PAGE = "https://bouncer.example/authorize";

class FakeWindow extends EventTarget {
  location = { href: PAGE, assign: vi.fn() };

  pageShow(persisted: boolean) {
    this.dispatchEvent(Object.assign(new Event("pageshow"), { persisted }));
  }
}

/** Whether `promise` has settled once everything already queued has run. */
async function hasSettled(promise: Promise<void>): Promise<boolean> {
  let settled = false;
  void promise.then(() => {
    settled = true;
  });
  await new Promise((resolve) => setImmediate(resolve));
  return settled;
}

describe("leavePage", () => {
  let fakeWindow: FakeWindow;

  beforeEach(() => {
    fakeWindow = new FakeWindow();
    vi.stubGlobal("window", fakeWindow);
  });
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it.each(["https://app.example/callback?code=1", "http://127.0.0.1:4321/callback", "/authorize?client_id=x"])(
    "stays pending while %s loads",
    async (url) => {
      const left = leavePage(url);
      expect(fakeWindow.location.assign).toHaveBeenCalledExactlyOnceWith(url);
      expect(await hasSettled(left)).toBe(false);
      fakeWindow.pageShow(false);
      expect(await hasSettled(left)).toBe(false);
    },
  );

  it("settles when the user comes back to the page from the back/forward cache", async () => {
    const left = leavePage("https://app.example/callback");
    fakeWindow.pageShow(true);
    expect(await hasSettled(left)).toBe(true);
  });

  it("settles at once for a native app's scheme, which leaves the page open", async () => {
    const left = leavePage("cursor://auth/callback?code=1");
    expect(fakeWindow.location.assign).toHaveBeenCalledExactlyOnceWith("cursor://auth/callback?code=1");
    expect(await hasSettled(left)).toBe(true);
  });
});
