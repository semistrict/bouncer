import { waitUntil } from "cloudflare:workers";
import type { AppRecord, MembershipStatus } from "@/do";
import { loadAppManifest, loadOptionalAppManifest, tryLoadAppManifest } from "./app-manifest";
import {
  type AppPolicy,
  DEFAULT_APP_POLICY,
  isPolicyAdmin,
  isPolicyDomainAllowed,
} from "./app-policy";
import { sha256Base64Url } from "./crypto";
import {
  BOUNCER_SELF_APP_ID,
  getAppStub,
  getEnv,
  getMembershipStub,
  getRegistryStub,
  getSuperadminEmail,
  isSuperadminEmail,
} from "./db";
import { IsolateCache } from "./isolate-cache";

/**
 * Apps and their policies. An app is identified by its origin; its policy comes from the
 * origin's `/.well-known/bouncer.json` (see `app-manifest.ts`). Two apps have built-in
 * policies instead: Bouncer's own console app and the placeholder app that dynamically
 * registered MCP clients without a resource sign in to.
 */

/** Bouncer's own console: invite-only. */
export const SELF_APP_POLICY: AppPolicy = Object.freeze({
  ...DEFAULT_APP_POLICY,
  name: "Bouncer",
  waitlist: true,
}) as AppPolicy;

/** Placeholder origin for dynamically registered clients that are not bound to a resource. */
export const UNBOUND_CLIENTS_ORIGIN = "https://mcp.bouncer.local";

const APP_ISOLATE_TTL_MS = 60 * 1000;
const APP_KV_TTL_SEC = 300;
const APP_KV_PREFIX = "app:v1:";

const appsByOrigin = new IsolateCache<AppRecord>(500);

async function appKvKey(origin: string): Promise<string> {
  return `${APP_KV_PREFIX}${await sha256Base64Url(origin)}`;
}

function background(work: Promise<unknown>): void {
  try {
    waitUntil(work);
  } catch {
    void work; // Outside a request (tests): let it run unattended.
  }
}

/**
 * The app for `origin`, cached in the isolate and KV. Created on first sight, so callers must
 * first have validated the origin (a usable manifest, a verified client metadata document, or
 * one of Bouncer's built-in apps): unvalidated origins must never provision apps.
 */
export async function getAppForOrigin(origin: string): Promise<AppRecord> {
  const cached = appsByOrigin.get(origin);
  if (cached.hit) return cached.value;

  const kv = getEnv().CONFIG_KV;
  const key = await appKvKey(origin);
  let app: AppRecord | null = null;
  try {
    app = (await kv.get(key, { type: "json" })) as AppRecord | null;
  } catch {
    app = null; // KV unavailable: ask the registry.
  }
  if (!app || app.origin !== origin) {
    app = await getRegistryStub().ensureAppForOrigin({
      origin,
      name: new URL(origin).hostname,
      ownerEmail: getSuperadminEmail(),
    });
    background(
      kv.put(key, JSON.stringify(app), { expirationTtl: APP_KV_TTL_SEC }).catch(() => {}),
    );
  }
  appsByOrigin.set(origin, app, Date.now() + APP_ISOLATE_TTL_MS);
  return app;
}

/**
 * Whether `app` is still its origin's one app. Grants (codes, refresh tokens) issued to a
 * legacy per-policy app of the same origin are no longer redeemable once another row became
 * canonical: they would carry that row's roles and memberships.
 */
export async function isCanonicalApp(app: AppRecord): Promise<boolean> {
  if (app.id === BOUNCER_SELF_APP_ID) return true;
  return (await getAppForOrigin(app.origin)).id === app.id;
}

/** Drops cached copies of `app` after it changes. */
export async function invalidateAppCache(app: AppRecord): Promise<void> {
  appsByOrigin.delete(app.origin);
  await getEnv().CONFIG_KV.delete(await appKvKey(app.origin));
}

function builtInPolicy(app: AppRecord): AppPolicy | null {
  if (app.id === BOUNCER_SELF_APP_ID) return SELF_APP_POLICY;
  if (app.origin === UNBOUND_CLIENTS_ORIGIN) return DEFAULT_APP_POLICY;
  return null;
}

/**
 * Whether an app's bouncer.json must exist. It is required for origin clients and RFC 8707
 * resources; it is optional only for a client metadata document's own origin, which may publish
 * none (and then gets the default policy). Either way a published-but-broken one is an error.
 */
export type ManifestRequirement = "required" | "optional";

/** The app's policy. Throws `AppManifestError` when its bouncer.json is unusable (or missing but required). */
export async function getAppPolicy(
  app: AppRecord,
  requirement: ManifestRequirement = "required",
): Promise<AppPolicy> {
  const builtIn = builtInPolicy(app);
  if (builtIn) return builtIn;
  if (requirement === "optional") {
    return (await loadOptionalAppManifest(app.origin))?.policy ?? DEFAULT_APP_POLICY;
  }
  return (await loadAppManifest(app.origin)).policy;
}

/** The app's policy, or the default policy when its bouncer.json is unusable (console views). */
export async function getAppPolicyOrDefault(app: AppRecord): Promise<AppPolicy> {
  return builtInPolicy(app) ?? (await tryLoadAppManifest(app.origin))?.policy ?? DEFAULT_APP_POLICY;
}

export function appDisplayName(app: AppRecord, policy: AppPolicy): string {
  return policy.name ?? app.name;
}

/** The name to show for an app on Bouncer's own pages: its policy `name`, else its hostname. */
export async function loadAppDisplayName(app: AppRecord): Promise<string> {
  return appDisplayName(app, await getAppPolicyOrDefault(app));
}

export interface AccessResult {
  allowed: boolean;
  status: MembershipStatus;
  /** `admin` for superadmins, policy admins and approved admin members; else `member`. */
  role: "admin" | "member";
  /** Waitlisted, but the policy returns waitlisted users to the app (`waitlist_mode: "app"`). */
  passthroughWaitlisted: boolean;
}

/**
 * Decides whether `user` may use `app` under `policy`, recording the user's membership
 * (approved, or waitlisted for invite-only apps) on the way.
 */
export async function evaluateAccess(
  app: AppRecord,
  policy: AppPolicy,
  user: { id: string; email: string },
): Promise<AccessResult> {
  const isAdmin = isSuperadminEmail(user.email) || isPolicyAdmin(policy, user.email);
  const decision = await getMembershipStub(app.id, user.email).evaluateAccess({
    appId: app.id,
    email: user.email,
    userId: user.id,
    accessMode: policy.waitlist ? "waitlist" : "open",
    isPolicyAdmin: isAdmin,
    isDomainAllowed: isPolicyDomainAllowed(policy, user.email),
  });
  return {
    allowed: decision.allowed,
    status: decision.status,
    role: isAdmin ? "admin" : decision.role,
    passthroughWaitlisted: decision.status === "waitlisted" && policy.waitlistMode === "app",
  };
}

/** Whether `user` administers `app`: superadmin, a policy admin, or an approved admin member. */
export async function canManageApp(
  app: AppRecord,
  policy: AppPolicy,
  user: { email: string; isSuperadmin: boolean },
): Promise<boolean> {
  if (user.isSuperadmin || isPolicyAdmin(policy, user.email)) return true;
  return (await getAppStub(app.id).getExplicitMemberRole(user.email)) === "admin";
}
