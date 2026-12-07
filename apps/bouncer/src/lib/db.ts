import { env as cfEnv } from "cloudflare:workers";
import {
  type AppRecord,
  REGISTRY_DO_NAME,
  type SigningKeyRecord,
  membershipDoKey,
  orgMembershipDoKey,
  usernameClaimDoKey,
} from "@/do";

export type { AppRecord, SigningKeyRecord };

export const BOUNCER_SELF_APP_ID = "app_bouncer";

export interface AuditLogStream {
  send(records: Record<string, unknown>[]): Promise<void>;
}

export type BouncerEnv = Omit<Env, "DEV_MODE" | "TURNSTILE_SITE_KEY"> & {
  DEV_MODE?: string;
  /** Optional Cloudflare Basin Pipeline stream binding for cold audit log archival in R2. */
  AUDIT_LOG_STREAM?: AuditLogStream;
  TURNSTILE_SITE_KEY?: string;
  TURNSTILE_SECRET_KEY?: string;
  /** Secret: Bouncer's administrator. Required (see {@link getSuperadminEmail}). */
  SUPERADMIN_EMAIL?: string;
  TURNSTILE_HOSTNAMES?: string;
  /** Optional PoW leading-zero-bits override for temporary account challenges (12..22). */
  TEMP_ACCOUNT_POW_BITS?: string;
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

export function getAuditLogStub(shardName: string) {
  return getEnv().AUDIT_LOG_DO.getByName(shardName);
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

/** Bouncer's administrator: the `SUPERADMIN_EMAIL` secret, which every environment must set. */
export function getSuperadminEmail(): string {
  const configured = getEnv().SUPERADMIN_EMAIL?.trim().toLowerCase();
  if (configured) return configured;
  throw new Error(
    "SUPERADMIN_EMAIL is not set: add it to apps/bouncer/.dev.vars locally, or run `wrangler secret put SUPERADMIN_EMAIL`",
  );
}

export function isSuperadminEmail(email: string | null | undefined): boolean {
  if (!email) return false;
  return email.trim().toLowerCase() === getSuperadminEmail();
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
  const app = await registry.ensureAppWithId({
    id: BOUNCER_SELF_APP_ID,
    origin: issuer,
    name: "Bouncer",
    ownerUserId: superadmin.id,
  });

  // Only superadmin is approved by default — nobody else is invited
  await getMembershipStub(BOUNCER_SELF_APP_ID, superadmin.email).inviteOrApprove({
    appId: BOUNCER_SELF_APP_ID,
    email: superadmin.email,
    userId: superadmin.id,
    note: "Superadmin",
  });

  return app;
}
