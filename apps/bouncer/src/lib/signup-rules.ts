import type { AppRecord } from "@/do";
import type { AppPolicy } from "./app-policy";
import { evaluateAccess, getAppPolicy, isCanonicalApp } from "./apps";
import {
  getAppStub,
  getMembershipStub,
  getOrgMembershipStub,
  getOrgStub,
  getRegistryStub,
  getUserStub,
} from "./db";
import { emailDomain, isValidEmail, normalizeEmail, normalizeEmailDomain } from "./email-address";
import { buildAllOrgRolesList, resolvePermissionsForRoles } from "./policy";
import { isTemporaryUserId } from "./temporary-account-core";

async function rulePolicy(appId: string) {
  const app = await getAppStub(appId).getConfig();
  if (!app || !(await isCanonicalApp(app))) throw new Error("App not found");
  const policy = await getAppPolicy(app);
  if (!policy.orgs) throw new Error("This app does not enable organizations");
  return policy;
}

// Always consult the target itself. The app's refs are only a directory and may be stale.
async function signupTarget(appId: string, policy: AppPolicy, orgId: string) {
  const stub = getOrgStub(orgId);
  const [org, custom] = await Promise.all([stub.getConfig(), stub.listCustomRoles()]);
  if (!org || org.appId !== appId || org.temporaryAccountId) return null;
  const { roles } = buildAllOrgRolesList(policy, custom);
  // Memberships store slugs. If a policy and a custom role share a slug the token carries
  // the union of their permissions, so show that same union once in the picker.
  const bySlug = new Map(roles.map((role) => [role.slug, role]));
  const customPermissions = Object.fromEntries(custom.map((r) => [r.slug, r.permissions]));
  return {
    id: org.id,
    name: org.name,
    roles: Array.from(bySlug.values(), ({ slug, name, type }) => ({
      slug,
      name,
      type,
      permissions: resolvePermissionsForRoles([slug], policy.roles, customPermissions),
    })),
  };
}

export async function listSignupTargets(appId: string) {
  const policy = await rulePolicy(appId);
  const refs = await getAppStub(appId).listOrgRefs();
  const targets = await Promise.all(refs.map(({ orgId }) => signupTarget(appId, policy, orgId)));
  return targets.filter((target) => target !== null);
}

export async function saveSignupRule(input: {
  id?: string;
  appId: string;
  orgId: string;
  domain: string;
  role: string;
  enabled: boolean;
}) {
  const domain = normalizeEmailDomain(input.domain);
  if (!domain) throw new Error("Enter a valid email domain");
  const policy = await rulePolicy(input.appId);
  const target = await signupTarget(input.appId, policy, input.orgId);
  if (!target) throw new Error("Organization not found in this app");
  if (!target.roles.some(({ slug }) => slug === input.role)) {
    throw new Error("Choose a role available in this organization");
  }
  await getRegistryStub().saveOrgSignupRule({ ...input, domain });
}

/** Scoped by the membership object (app, org and email). Edits never retry a removed grant. */
const SIGNUP_GRANT = "signup_rule";

/**
 * Match only the signed-in account's verified address. A stale role reserves its target but
 * grants nothing, so an overlapping auto-join cannot substitute a more powerful default role.
 */
export async function matchingSignupRoles(
  appId: string,
  policy: AppPolicy,
  user: { id: string; email: string },
): Promise<Map<string, string | null>> {
  const matches = new Map<string, string | null>();
  if (!policy.orgs || isTemporaryUserId(user.id) || !isValidEmail(user.email)) return matches;
  const rules = await getRegistryStub().matchingOrgSignupRules(appId, emailDomain(user.email));
  if (!rules.length) return matches;
  const identity = await getUserStub(user.id).getIdentity();
  if (identity?.id !== user.id || normalizeEmail(identity.email) !== normalizeEmail(user.email)) return matches;

  await Promise.all(
    rules.map(async ({ orgId, role }) => {
      const [target, eligible] = await Promise.all([
        signupTarget(appId, policy, orgId),
        getOrgMembershipStub(appId, orgId, user.email).canReceiveOrgGrant(user.id, SIGNUP_GRANT),
      ]);
      if (target) matches.set(orgId, eligible && target.roles.some((r) => r.slug === role) ? role : null);
    }),
  );
  return matches;
}

export async function canJoinByRule(
  app: AppRecord,
  policy: AppPolicy,
  user: { id: string; email: string },
) {
  const roles = await matchingSignupRoles(app.id, policy, user);
  return Array.from(roles.values()).some(Boolean);
}

/**
 * Only an interactive sign-in can use a signup rule. Leave the user queued until the org
 * grant succeeds. Refresh, userinfo and management API calls keep using evaluateAccess directly.
 */
export async function planSignInAccess(
  app: AppRecord,
  policy: AppPolicy,
  user: { id: string; email: string },
) {
  const access = await evaluateAccess(app, policy, user);
  const viaSignupRule = access.status === "waitlisted" && await canJoinByRule(app, policy, user);
  return {
    ...access,
    viaSignupRule,
    allowed: access.allowed || viaSignupRule,
    passthroughWaitlisted: access.passthroughWaitlisted && !viaSignupRule,
  };
}

/**
 * Recheck the rules at commit. A waitlisted user must receive an active membership before
 * approval. Return null if their admission fell through and no other grants may proceed.
 */
export async function applySignupRules(
  app: AppRecord,
  policy: AppPolicy,
  user: { id: string; email: string },
  viaSignupRule: boolean,
): Promise<Map<string, string | null> | null> {
  const rules = await matchingSignupRoles(app.id, policy, user);
  if (!rules.size) return viaSignupRule ? null : rules;
  const appMember = getMembershipStub(app.id, user.email);
  if ((await appMember.get())?.status === "denied") return null;

  const joined = await Promise.all(
    Array.from(rules, async ([orgId, role]) => {
      if (!role) return false;
      const { record } = await getOrgMembershipStub(app.id, orgId, user.email).ensureOrgMembership({
        appId: app.id,
        orgId,
        email: user.email,
        userId: user.id,
        status: "active",
        roles: [role],
        once: SIGNUP_GRANT,
      });
      if (record?.status !== "active" || record.userId !== user.id) return false;
      // The org may have been deleted while its membership pointers were being registered.
      return !viaSignupRule || (await getOrgStub(orgId).getConfig())?.appId === app.id;
    }),
  );
  if (viaSignupRule) {
    if (!joined.some(Boolean)) return null;
    const access = await appMember.evaluateAccess({
      appId: app.id,
      email: user.email,
      userId: user.id,
      accessMode: "waitlist",
      isAppAdmin: false,
      bypassesWaitlist: true,
    });
    if (!access.allowed) return null;
  }
  return rules;
}
