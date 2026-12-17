import { signInWithMagicLink } from "./support/bouncer";
import { expect, test } from "./support/fixtures";

/*
 * Cross-app delegation through the SDK's web layer (docs/app-protocol.md, "Cross-app delegation"):
 * one sign-in to a primary app (`web.additionalResources`) also approves a target app whose policy
 * trusts it, and the primary's server exchanges the browser's session for the target's access
 * tokens (`exchangeSessionForApp`) without touching the session.
 */
test.describe("cross-app delegation (web layer)", () => {
  test("one sign-in approves the trusting app, and the session exchanges for its tokens, unchanged", async ({
    page,
    request,
    local,
  }) => {
    // The primary listens first, since the target's policy names its origin; it then publishes the
    // web options naming the target under a new key.
    const primary = await local.app({ name: "Browsish", web: {} });
    const target = await local.app({ name: "Loopin", trustedClients: [primary.origin], web: {} });
    const unapproved = await local.app({ name: "Other App", trustedClients: [primary.origin], web: {} });
    await primary.rotate({ name: "Browsish", web: { additionalResources: [target.origin] } });

    await signInWithMagicLink(page, request, `delegate-${Date.now()}@example.com`);
    await page.goto(`${primary.origin}/auth/login?return_to=%2Fme`);
    await expect(page.getByTestId("delegated-app-item")).toHaveCount(1);
    await expect(page.getByTestId("delegated-app-item")).toContainText("Loopin");
    await page.getByTestId("authorize-continue-button").click();
    await page.waitForURL(`${primary.origin}/me`);
    const me = JSON.parse((await page.locator("body").textContent()) ?? "") as { user: { sub: string } };
    const sessionCookie = async () => (await page.context().cookies(primary.origin)).find((c) => c.name === "bouncer_session")?.value;
    const before = await sessionCookie();
    expect(before).toBeTruthy();

    // The browser's own request, with its session cookie, as a page of the primary would make it.
    const delegate = (resource: string) =>
      page.request.get(`${primary.origin}/delegate?resource=${encodeURIComponent(resource)}`);

    for (let i = 0; i < 2; i++) {
      // Twice: the exchange never spends the session's refresh token.
      const res = await delegate(`${target.origin}/mcp`);
      expect(res.status()).toBe(200);
      expect(res.headers()["set-cookie"]).toBeUndefined();
      const { accessToken } = (await res.json()) as { accessToken: string };
      // The target verifies it as its own token, for the user's pairwise sub there.
      const mcp = await request.get(`${target.origin}/mcp`, { headers: { Authorization: `Bearer ${accessToken}` } });
      expect(mcp.status()).toBe(200);
      const { sub } = (await mcp.json()) as { sub: string };
      expect(sub).toMatch(/^usr_/);
      expect(sub).not.toBe(me.user.sub);
    }
    expect(await sessionCookie()).toBe(before);

    // An app this sign-in did not approve is refused, even though it trusts the primary.
    const refused = await delegate(unapproved.origin);
    expect(refused.status()).toBe(400);
    expect(await refused.json()).toEqual({ error: "invalid_target" });

    // Signed out, there is nothing to exchange.
    const signedOut = await request.get(`${primary.origin}/delegate?resource=${encodeURIComponent(target.origin)}`);
    expect(signedOut.status()).toBe(401);
    expect(await signedOut.json()).toEqual({ error: "session_ended" });
  });
});
