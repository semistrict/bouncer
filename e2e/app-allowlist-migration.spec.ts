import { BASE, SUPERADMIN, signInWithMagicLink } from "./support/bouncer";
import { expect, test } from "./support/fixtures";
import { signInToApp } from "./support/test-app";

/*
 * Moving apps' `allowed_domains` onto the global waitlist bypass (transitional, see
 * apps/bouncer/src/lib/app-allowlist-migration.ts): the superadmin sees each app whose live policy
 * lists the field and adds its domains to the global list, keeping entries already there.
 */

test("The superadmin moves an app's allowed_domains onto the global waitlist bypass", async ({
  page,
  request,
  local,
}) => {
  const ts = Date.now();
  const kept = `kept-${ts}.test`;
  const moved = `moved-${ts}.test`;
  const app = await local.app({ waitlist: true, name: `Allowlist ${ts}`, allowedDomains: [moved, kept] });
  const clientId = await app.client.getClientId();

  await signInWithMagicLink(page, request, SUPERADMIN);
  await signInToApp(page, app); // Bouncer knows an app once someone has signed in to it
  await page.goto(`${BASE}/`);
  await page.getByTestId("tab-superadmin").click();
  const bypass = page.getByTestId("waitlist-bypass-card");
  const allowlists = page.getByTestId("app-allowlists-card");

  try {
    // One of the app's domains is on the global list already, with its own note.
    await bypass.getByTestId("waitlist-bypass-entry-input").fill(kept);
    await bypass.getByTestId("waitlist-bypass-note-input").fill("listed by hand");
    await bypass.getByTestId("waitlist-bypass-add-button").click();
    await expect(bypass.getByTestId(`waitlist-bypass-row-${kept}`)).toBeVisible();

    const row = allowlists.getByTestId(`app-allowlist-row-${clientId}`);
    await expect(row).toContainText(`Allowlist ${ts}`);
    await expect(row).toContainText(`${kept}, ${moved}`);
    await expect(row).toContainText("1 of 2 not on the global list");

    await row.getByTestId(`app-allowlist-move-${clientId}`).click();
    await expect(row).toContainText("All on the global list");
    await expect(row.getByTestId(`app-allowlist-move-${clientId}`)).toBeDisabled();
    await expect(bypass.getByTestId(`waitlist-bypass-row-${moved}`)).toContainText(
      `From Allowlist ${ts}'s allowed_domains`,
    );
    await expect(bypass.getByTestId(`waitlist-bypass-row-${kept}`)).toContainText("listed by hand");
  } finally {
    for (const entry of [kept, moved]) {
      const remove = bypass.getByTestId(`waitlist-bypass-remove-${entry}`);
      if (await remove.count()) await remove.click();
      await expect(bypass.getByTestId(`waitlist-bypass-row-${entry}`)).toHaveCount(0);
    }
  }
});
