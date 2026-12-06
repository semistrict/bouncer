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
import { isPrivateClientId } from "./private-app-core";

/**
 * Apps and their policies. An app is identified by its `client_id`: a public app's origin, whose
 * policy comes from `<origin>/.well-known/bouncer.json`, or a private app's URN, whose policy comes
 * from the document it registered (see `app-manifest.ts`). Two apps have built-in policies instead:
 * Bouncer's own console app and the placeholder app that dynamically registered MCP clients without
 * a resource sign in to.
 */

/** Bouncer's own console: invite-only. */
export const SELF_APP_POLICY: AppPolicy = Object.freeze({
  ...DEFAULT_APP_POLICY,
  name: "Bouncer",
  waitlist: true,
}) as AppPolicy;

/** What identifies an app: its id, its `client_id`, and where it runs. */
export type AppRef = Pick<AppRecord, "id" | "clientId" | "origin">;

/** Placeholder origin for dynamically registered clients that are not bound to a resource. */
export const UNBOUND_CLIENTS_ORIGIN = "https://mcp.bouncer.local";

const APP_ISOLATE_TTL_MS = 60 * 1000;
const APP_KV_TTL_SEC = 300;
// v2: keyed by `client_id`, records carry it.
const APP_KV_PREFIX = "app:v2:";

const appsByClientId = new IsolateCache<AppRecord>(500);

async function appKvKey(clientId: string): Promise<string> {
  return `${APP_KV_PREFIX}${await sha256Base64Url(clientId)}`;
}

/** The app `clientId` from the isolate cache or KV, without asking the registry. */
async function cachedApp(clientId: string): Promise<AppRecord | null> {
  const cached = appsByClientId.get(clientId);
  if (cached.hit) return cached.value;
  try {
    const app = (await getEnv().CONFIG_KV.get(await appKvKey(clientId), { type: "json" })) as AppRecord | null;
    if (app && app.clientId === clientId) {
      appsByClientId.set(clientId, app, Date.now() + APP_ISOLATE_TTL_MS);
      return app;
    }
  } catch {
    // KV unavailable: the caller asks the registry.
  }
  return null;
}

/**
 * The app whose `client_id` is `ref.clientId`, cached in the isolate and KV. Created on first
 * sight, so callers must first have validated it: a public origin's usable manifest, a verified
 * client metadata document, one of Bouncer's built-in apps, or a private app's signed
 * registration. Unvalidated `client_id`s must never provision apps.
 */
export async function getAppForClient(ref: { clientId: string; origin: string }): Promise<AppRecord> {
  const cached = await cachedApp(ref.clientId);
  if (cached) return cached;
  const app = await getRegistryStub().ensureApp({
    clientId: ref.clientId,
    origin: ref.origin,
    name: new URL(ref.origin).hostname,
    ownerEmail: getSuperadminEmail(),
  });
  const key = await appKvKey(ref.clientId);
  background(
    getEnv().CONFIG_KV.put(key, JSON.stringify(app), { expirationTtl: APP_KV_TTL_SEC }).catch(() => {}),
  );
  appsByClientId.set(ref.clientId, app, Date.now() + APP_ISOLATE_TTL_MS);
  return app;
}

/** The public app of `origin` (its `client_id` is the origin): see {@link getAppForClient}. */
export function getAppForOrigin(origin: string): Promise<AppRecord> {
  return getAppForClient({ clientId: origin, origin });
}

/**
 * Whether `app` is its `client_id`'s one app. Grants and clients bound to a legacy per-policy row
 * of the same origin are not: they would carry that row's roles and memberships. Never provisions
 * an app (nothing was validated here).
 */
export async function isCanonicalApp(app: AppRef): Promise<boolean> {
  if (app.id === BOUNCER_SELF_APP_ID) return true;
  const cached = await cachedApp(app.clientId);
  if (cached) return cached.id === app.id;
  return (await getRegistryStub().getCanonicalAppId(app.clientId)) === app.id;
}

/** Drops cached copies of `app` after it changes. */
export async function invalidateAppCache(app: AppRecord): Promise<void> {
  appsByClientId.delete(app.clientId);
  await getEnv().CONFIG_KV.delete(await appKvKey(app.clientId));
}

function builtInPolicy(app: AppRef): AppPolicy | null {
  if (app.id === BOUNCER_SELF_APP_ID) return SELF_APP_POLICY;
  if (app.clientId === UNBOUND_CLIENTS_ORIGIN) return DEFAULT_APP_POLICY;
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
    return (await loadOptionalAppManifest(app.clientId))?.policy ?? DEFAULT_APP_POLICY;
  }
  return (await loadAppManifest(app.clientId)).policy;
}

/** The app's policy, or the default policy when its bouncer.json is unusable (console views). */
export async function getAppPolicyOrDefault(app: AppRecord): Promise<AppPolicy> {
  return builtInPolicy(app) ?? (await tryLoadAppManifest(app.clientId))?.policy ?? DEFAULT_APP_POLICY;
}

/** Whether `app` is a private app: unverified, identified by its key rather than its origin. */
export function isPrivateApp(app: Pick<AppRecord, "clientId">): boolean {
  return isPrivateClientId(app.clientId);
}

/**
 * The name to show for an app, in pages and emails: its policy `name`, else its host. A private
 * app's name is only a claim, so it always says so and where the app says it runs.
 */
export function appDisplayName(app: Pick<AppRecord, "clientId" | "origin" | "name">, policy: AppPolicy): string {
  const name = policy.name ?? app.name;
  return isPrivateApp(app) ? `${name} (unverified app at ${app.origin})` : name;
}

/** The name to show for an app on Bouncer's own pages (see {@link appDisplayName}). */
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
  /** The app membership this decision was recorded on. */
  membershipId: string;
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
    membershipId: decision.membership.id,
  };
}
