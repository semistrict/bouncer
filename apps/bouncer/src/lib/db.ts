import { env as cfEnv } from "cloudflare:workers";
import {
  type AppConfigRecord,
  type AppRecord,
  REGISTRY_DO_NAME,
  type SigningKeyRecord,
  membershipDoKey,
  orgMembershipDoKey,
  usernameClaimDoKey,
} from "@/do";
import type { PublicJwk } from "./crypto";
import {
  type ComputedPolicy,
  computePolicy,
  extractPolicyRoleConfig,
  hashAdminEmail,
  hashAllowedDomain,
} from "./policy";

export type { AppRecord, SigningKeyRecord };

export const BOUNCER_SELF_APP_ID = "app_bouncer";

export type BouncerEnv = Omit<Env, "DEV_MODE"> & {
  DEV_MODE?: string;
};

export function getEnv(): BouncerEnv {
  return cfEnv as BouncerEnv;
}

export function isDevMode(): boolean {
  return getEnv().DEV_MODE === "true";
}

export function getRegistryStub() {
  return getEnv().REGISTRY.getByName(REGISTRY_DO_NAME);
}

export function getAppStub(appId: string) {
  return getEnv().APP_DO.getByName(appId);
}

export function getUserStub(userId: string) {
  return getEnv().USER_DO.getByName(userId);
}

export function getMembershipStub(appId: string, email: string) {
  return getEnv().MEMBERSHIP_DO.getByName(membershipDoKey(appId, email));
}

export function getOrgStub(orgId: string) {
  return getEnv().ORG_DO.getByName(orgId);
}

export function getOrgMembershipStub(appId: string, orgId: string, email: string) {
  return getEnv().MEMBERSHIP_DO.getByName(orgMembershipDoKey(appId, orgId, email));
}

export function getUsernameClaimStub(appId: string, username: string) {
  return getEnv().MEMBERSHIP_DO.getByName(usernameClaimDoKey(appId, username));
}

export function getIssuer(request?: Request): string {
  const env = getEnv();
  if (isDevMode() && request) {
    return new URL(request.url).origin;
  }
  return (env.ISSUER_URL || "https://bouncer.semistrict.com").replace(/\/+$/, "");
}

export function getSuperadminEmail(): string {
  return (getEnv().SUPERADMIN_EMAIL || "ramon@echophase.com").trim().toLowerCase();
}

export function isSuperadminEmail(email: string | null | undefined): boolean {
  if (!email) return false;
  return email.trim().toLowerCase() === getSuperadminEmail();
}

export async function ensureSigningKey(): Promise<SigningKeyRecord> {
  return getRegistryStub().ensureSigningKey();
}

export async function getPublicJwks(): Promise<{ keys: PublicJwk[] }> {
  return getRegistryStub().getPublicJwks();
}

export async function checkRateLimit(
  key: string,
  maxCount: number,
  windowMs: number,
): Promise<{ allowed: boolean; retryAfterSec: number }> {
  if (isDevMode()) {
    return { allowed: true, retryAfterSec: 0 };
  }
  return getRegistryStub().checkRateLimit(key, maxCount, windowMs);
}

export async function ensureSuperadminUser(): Promise<{ id: string; email: string }> {
  const superadminEmail = getSuperadminEmail();
  const profile = await getRegistryStub().upsertUserByEmail(superadminEmail, {
    defaultName: "Superadmin",
    touchLogin: false,
  });
  return { id: profile.id, email: profile.email };
}

export async function ensureBouncerSelfApp(issuer: string): Promise<AppRecord> {
  const registry = getRegistryStub();
  const existing = await registry.getAppById(BOUNCER_SELF_APP_ID);
  if (existing) {
    return existing;
  }

  const superadmin = await ensureSuperadminUser();
  const app = await registry.ensureApp({
    id: BOUNCER_SELF_APP_ID,
    origin: issuer,
    policyHash: "",
    adminHashes: [],
    name: "Bouncer",
    accessMode: "waitlist",
    allowRememberMe: true,
    ownerUserId: superadmin.id,
  });

  // Only superadmin is approved by default — nobody else is invited
  await getMembershipStub(BOUNCER_SELF_APP_ID, superadmin.email).inviteOrApprove({
    appId: BOUNCER_SELF_APP_ID,
    email: superadmin.email,
    userId: superadmin.id,
    role: "admin",
    note: "Superadmin",
  });

  return app;
}

/**
 * Ensures an isolated (origin, policy_hash) bucket exists in RegistryDO + AppDO.
 * Because policy_hash commits to { waitlist, admin_hashes }, an attacker cannot
 * tamper with waitlist/admins to access another policy bucket's waitlist.
 */
export async function ensureOriginPolicyApp(
  origin: string,
  computed?: ComputedPolicy,
): Promise<AppRecord> {
  const pol = computed ?? (await computePolicy({ waitlist: false, adminHashes: [] }));
  const superadmin = await ensureSuperadminUser();
  const hostname = new URL(origin).hostname;

  return getRegistryStub().ensureApp({
    origin,
    policyHash: pol.policyHash,
    adminHashes: pol.policy.admin_hashes,
    policyConfig: extractPolicyRoleConfig(pol.policy),
    name: hostname,
    accessMode: pol.policy.waitlist ? "waitlist" : "open",
    allowRememberMe: true,
    ownerUserId: superadmin.id,
  });
}

/**
 * Ensures the single stable AppDO for an `origin` when using server-side `config_id`.
 * Uses `policyHash = ""` so updating `config_id` (adding/removing admins, domains, or roles)
 * never splits the app bucket or orphans waitlists/orgs.
 */
export async function ensureOriginConfigApp(cfgRec: AppConfigRecord): Promise<AppRecord> {
  const superadmin = await ensureSuperadminUser();
  const hostname = new URL(cfgRec.origin).hostname;
  const [adminHashes, allowedDomainHashes] = await Promise.all([
    Promise.all(cfgRec.config.admins.map((e) => hashAdminEmail(cfgRec.origin, e))),
    Promise.all(cfgRec.config.allowedDomains.map((d) => hashAllowedDomain(cfgRec.origin, d))),
  ]);

  return getRegistryStub().ensureApp({
    origin: cfgRec.origin,
    policyHash: "",
    activeConfigId: cfgRec.id,
    adminHashes: Array.from(new Set(adminHashes)).sort(),
    policyConfig: {
      allowedDomainHashes: Array.from(new Set(allowedDomainHashes)).sort(),
      waitlistMode: cfgRec.config.waitlistMode,
      orgs: cfgRec.config.orgs,
      defaultRole: cfgRec.config.defaultRole,
      multipleRoles: cfgRec.config.multipleRoles,
      roles: cfgRec.config.roles,
    },
    name: hostname,
    accessMode: cfgRec.config.waitlist ? "waitlist" : "open",
    allowRememberMe: true,
    ownerUserId: superadmin.id,
  });
}

/**
 * Resolves the canonical AppDO for an RFC 8707 resource origin (e.g. `https://flamingo.semistrict.com`),
 * preferring an existing config-backed app (`policyHash = ""`) or creating a default open app so
 * orgs, waitlist, roles, and pairwise `sub` are shared seamlessly with web OIDC logins.
 */
export async function ensureResourceApp(resourceOrigin: string): Promise<AppRecord> {
  const registry = getRegistryStub();
  const existing = await registry.findPreferredAppByOrigin(resourceOrigin);
  if (existing) {
    return existing;
  }
  const superadmin = await ensureSuperadminUser();
  const hostname = new URL(resourceOrigin).hostname;
  return registry.ensureApp({
    origin: resourceOrigin,
    policyHash: "",
    adminHashes: [],
    name: hostname,
    accessMode: "open",
    allowRememberMe: true,
    ownerUserId: superadmin.id,
  });
}
