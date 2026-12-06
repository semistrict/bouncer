import type { AppRecord, MembershipStatus } from "@/do";
import { loadAppManifest, loadOptionalAppManifest, tryLoadAppManifest } from "./app-manifest";
import {
  type AppPolicy,
  DEFAULT_APP_POLICY,
  isPolicyAdmin,
  isPolicyDomainAllowed,
} from "./app-policy";
import { background } from "./background";
import { sha256Base64Url } from "./crypto";
import {
  BOUNCER_SELF_APP_ID,
  getEnv,
  getMembershipStub,
  getRegistryStub,
  getSuperadminEmail,
  isSuperadminEmail,
} from "./db";
import { IsolateCache } from "./isolate-cache";
import { isOnWaitlistBypass } from "./waitlist-bypass";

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

/** What identifies an app: its id and its origin. */
export type AppRef = Pick<AppRecord, "id" | "origin">;

/** Placeholder origin for dynamically registered clients that are not bound to a resource. */
export const UNBOUND_CLIENTS_ORIGIN = "https://mcp.bouncer.local";

const APP_ISOLATE_TTL_MS = 60 * 1000;
const APP_KV_TTL_SEC = 300;
const APP_KV_PREFIX = "app:v1:";

const appsByOrigin = new IsolateCache<AppRecord>(500);

async function appKvKey(origin: string): Promise<string> {
  return `${APP_KV_PREFIX}${await sha256Base64Url(origin)}`;
}

/** The app for `origin` from the isolate cache or KV, without asking the registry. */
async function cachedAppForOrigin(origin: string): Promise<AppRecord | null> {
  const cached = appsByOrigin.get(origin);
  if (cached.hit) return cached.value;
  try {
    const app = (await getEnv().CONFIG_KV.get(await appKvKey(origin), { type: "json" })) as AppRecord | null;
    if (app && app.origin === origin) {
      appsByOrigin.set(origin, app, Date.now() + APP_ISOLATE_TTL_MS);
      return app;
    }
  } catch {
    // KV unavailable: the caller asks the registry.
  }
  return null;
}

/**
 * The app for `origin`, cached in the isolate and KV. Created on first sight, so callers must
 * first have validated the origin (a usable manifest, a verified client metadata document, or
 * one of Bouncer's built-in apps): unvalidated origins must never provision apps.
 */
export async function getAppForOrigin(origin: string): Promise<AppRecord> {
  const cached = await cachedAppForOrigin(origin);
  if (cached) return cached;
  const app = await getRegistryStub().ensureAppForOrigin({
    origin,
    name: new URL(origin).hostname,
    ownerEmail: getSuperadminEmail(),
  });
  const key = await appKvKey(origin);
  background(
    getEnv().CONFIG_KV.put(key, JSON.stringify(app), { expirationTtl: APP_KV_TTL_SEC }).catch(() => {}),
  );
  appsByOrigin.set(origin, app, Date.now() + APP_ISOLATE_TTL_MS);
  return app;
}

/**
 * Whether `app` is its origin's one app. Grants and clients bound to a legacy per-policy row of
 * the same origin are not: they would carry that row's roles and memberships. Never provisions
 * an app (the origin's manifest was not checked here).
 */
export async function isCanonicalApp(app: AppRef): Promise<boolean> {
  if (app.id === BOUNCER_SELF_APP_ID) return true;
  const cached = await cachedAppForOrigin(app.origin);
  if (cached) return cached.id === app.id;
  return (await getRegistryStub().getCanonicalAppId(app.origin)) === app.id;
}

/** Drops cached copies of `app` after it changes. */
export async function invalidateAppCache(app: AppRecord): Promise<void> {
  appsByOrigin.delete(app.origin);
  await getEnv().CONFIG_KV.delete(await appKvKey(app.origin));
}

function builtInPolicy(app: AppRef): AppPolicy | null {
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
  app: AppRef,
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

/**
 * Whether `email` administers an app under `policy`: Bouncer's superadmin or one of the policy's
 * `admins`, and nobody else. App-wide rights (the `app_role` claim, the console, app-level
 * management API calls) all follow this one rule.
 */
export function isAppAdmin(policy: AppPolicy, email: string): boolean {
  return isSuperadminEmail(email) || isPolicyAdmin(policy, email);
}

/**
 * Whether `email` skips `policy`'s waitlist without an admin's approval: its domain is one of the
 * policy's `allowed_domains`, or the email or its domain is on Bouncer's global waitlist bypass
 * list. An admin's explicit denial still wins (MembershipDO).
 */
export async function bypassesWaitlist(policy: AppPolicy, email: string): Promise<boolean> {
  return isPolicyDomainAllowed(policy, email) || (await isOnWaitlistBypass(email));
}

export interface AccessResult {
  allowed: boolean;
  status: MembershipStatus;
  /** The user's app role: `admin` exactly when {@link isAppAdmin}. */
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
  const isAdmin = isAppAdmin(policy, user.email);
  const decision = await getMembershipStub(app.id, user.email).evaluateAccess({
    appId: app.id,
    email: user.email,
    userId: user.id,
    accessMode: policy.waitlist ? "waitlist" : "open",
    isAppAdmin: isAdmin,
    bypassesWaitlist: policy.waitlist && !isAdmin && (await bypassesWaitlist(policy, user.email)),
  });
  return {
    allowed: decision.allowed,
    status: decision.status,
    role: isAdmin ? "admin" : "member",
    passthroughWaitlisted: decision.status === "waitlisted" && policy.waitlistMode === "app",
  };
}
