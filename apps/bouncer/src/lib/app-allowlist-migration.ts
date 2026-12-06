import { loadOptionalAppManifest } from "./app-manifest";
import { UNBOUND_CLIENTS_ORIGIN, appDisplayName, getAppPolicy } from "./apps";
import { BOUNCER_SELF_APP_ID, getAppStub, getRegistryStub } from "./db";
import { addMissingWaitlistBypass } from "./waitlist-bypass";

/**
 * Moving apps' `allowed_domains` onto the global waitlist bypass (`waitlist-bypass.ts`).
 * Transitional: Bouncer is retiring the policy field so that the global list is the only
 * allowlist. The superadmin moves each app's domains first, so nobody they let in is waitlisted
 * once Bouncer stops reading the field; this module goes with the field.
 */

/** An app whose live policy lists `allowed_domains`. */
export interface AppAllowlist {
  appId: string;
  clientId: string;
  name: string;
  /** The policy's normalized `allowed_domains`. */
  domains: string[];
}

export interface AppAllowlists {
  apps: AppAllowlist[];
  /** Apps whose published policy Bouncer could not read just now (they may list domains too). */
  unreadable: Array<{ appId: string; clientId: string; name: string }>;
}

/** Every app's `allowed_domains`, read from its live policy. */
export async function listAppAllowlists(): Promise<AppAllowlists> {
  const apps = await getRegistryStub().listApps();
  const result: AppAllowlists = { apps: [], unreadable: [] };
  const seen = new Set<string>();
  await Promise.all(
    apps.map(async (app) => {
      // Built-in apps have no published policy; legacy rows of one client_id share its policy.
      if (app.id === BOUNCER_SELF_APP_ID || app.clientId === UNBOUND_CLIENTS_ORIGIN) return;
      if (seen.has(app.clientId)) return;
      seen.add(app.clientId);
      let manifest: Awaited<ReturnType<typeof loadOptionalAppManifest>>;
      try {
        manifest = await loadOptionalAppManifest(app.clientId);
      } catch {
        result.unreadable.push({ appId: app.id, clientId: app.clientId, name: app.name });
        return;
      }
      const domains = manifest?.policy.allowedDomains ?? [];
      if (!manifest || domains.length === 0) return;
      result.apps.push({
        appId: app.id,
        clientId: app.clientId,
        name: appDisplayName(app, manifest.policy),
        domains,
      });
    }),
  );
  result.apps.sort((a, b) => a.name.localeCompare(b.name));
  result.unreadable.sort((a, b) => a.name.localeCompare(b.name));
  return result;
}

/**
 * Adds to the global list those of `shown` (the domains the superadmin was shown for `appId`) that
 * its live policy still lists in `allowed_domains`: never a domain the superadmin did not see,
 * should the policy have changed since. Entries already listed keep their notes. Returns how many
 * it added.
 */
export async function moveAppAllowlist(
  appId: string,
  shown: readonly string[],
  createdBy: string,
): Promise<number> {
  const app = await getAppStub(appId).getConfig();
  if (!app) throw new Error("App not found");
  const policy = await getAppPolicy(app);
  const entries = policy.allowedDomains.filter((d) => shown.includes(d));
  if (entries.length === 0) return 0;
  return addMissingWaitlistBypass({
    entries,
    note: `From ${appDisplayName(app, policy)}'s allowed_domains`,
    createdBy,
  });
}
