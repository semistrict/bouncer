import type { AppRecord, OrgRecord } from "@/do";
import type { AppPolicy } from "./app-policy";
import { getAppPolicyOrDefault, isAppAdmin, isCanonicalApp } from "./apps";
import { getAppStub, getOrgStub, isSuperadminEmail } from "./db";

/**
 * The app a console call acts on, once its caller is shown to administer it: Bouncer's
 * superadmin, or an admin named in the app's policy. A row from before bouncer.json (never the
 * origin's app) answers to the superadmin alone: the origin's current policy says nothing about
 * it, and naming someone there must not open its members and invitations to them.
 */
export async function authorizeAppAdmin(
  appId: string,
  email: string,
): Promise<{ app: AppRecord; policy: AppPolicy }> {
  const app = await getAppStub(appId).getConfig();
  const superadmin = isSuperadminEmail(email);
  if (!app || (!superadmin && !(await isCanonicalApp(app)))) {
    throw new Error("App not found");
  }
  const policy = await getAppPolicyOrDefault(app);
  if (!isAppAdmin(policy, email)) {
    throw new Error("Forbidden: only an admin of this app or superadmin can manage it");
  }
  return { app, policy };
}

/** {@link authorizeAppAdmin}, plus an organization that belongs to that app. */
export async function authorizeAppOrgAdmin(
  appId: string,
  orgId: string,
  email: string,
): Promise<{ app: AppRecord; policy: AppPolicy; org: OrgRecord }> {
  const { app, policy } = await authorizeAppAdmin(appId, email);
  const org = await getOrgStub(orgId).getConfig();
  if (!org || org.appId !== app.id) {
    throw new Error("Organization not found");
  }
  return { app, policy, org };
}
