import { renderAvatarSvg } from "../packages/client/src";
import { signInWithMagicLink } from "./support/bouncer";
import { expect, test } from "./support/fixtures";
import { signInToApp } from "./support/test-app";

/*
 * Procedural avatars (docs/avatars-design.md): every user gets one per app, as `user.avatar` and
 * the `picture` claim Bouncer serves, and can pick another on the consent screen.
 */

test.describe("Avatars", () => {
  test("come with every sign-in, differ per app, and change when the user picks another", async ({
    page,
    request,
    local,
  }) => {
    await signInWithMagicLink(page, request, `avatar-${Date.now()}@example.com`);
    const pixelApp = await local.app({
      name: "Pixels",
      avatar: { styles: ["pixel", "critter"], palette: ["#1d3557", "#e63946", "#f1faee"], shape: "square" },
    });
    const plainApp = await local.app({ name: "Plain" });

    const first = await signInToApp(page, pixelApp, {
      beforeContinue: async (p) => {
        await expect(p.getByTestId("authorize-avatar")).toBeVisible();
        await expect(p.getByTestId("privacy-notice")).toContainText("app-specific ID and avatar");
      },
    });
    const avatar = first.user.avatar!;
    expect(avatar).toMatchObject({ style: "pixel", shape: "square", palette: ["#1d3557", "#e63946", "#f1faee"] });

    // The URL serves exactly what the SDK draws, to any origin, without cookies.
    const served = await request.get(avatar.url);
    expect(served.status()).toBe(200);
    expect(served.headers()["content-type"]).toBe("image/svg+xml; charset=utf-8");
    expect(served.headers()["access-control-allow-origin"]).toBe("*");
    expect(served.headers()["set-cookie"]).toBeUndefined();
    expect(await served.text()).toBe(renderAvatarSvg(avatar));

    const plain = await signInToApp(page, plainApp);
    expect(plain.user.avatar!.style).toBe("critter");
    expect(plain.user.avatar!.seed).not.toBe(avatar.seed);

    // Picking another avatar on the next consent: the new tokens carry it.
    const again = await signInToApp(page, pixelApp, {
      beforeContinue: async (p) => {
        await p.getByTestId("authorize-avatar-change").click();
        await p.getByTestId("authorize-avatar-shuffle").click();
        await expect(p.getByTestId("authorize-avatar-option").nth(1)).toBeVisible();
        await p.getByTestId("authorize-avatar-option").nth(1).click();
      },
    });
    expect(again.user.sub).toBe(first.user.sub);
    expect(again.user.avatar!.seed).not.toBe(avatar.seed);

    // And it stays picked on later sign-ins.
    const later = await signInToApp(page, pixelApp);
    expect(later.user.avatar).toEqual(again.user.avatar);
  });
});
