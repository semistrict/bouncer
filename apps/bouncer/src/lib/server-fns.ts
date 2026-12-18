import { createServerFn } from "@tanstack/react-start";
import { appendResponseHeader, getRequest } from "@tanstack/react-start/server";
import { z } from "zod";
import { meetsMinAge, validateDateOfBirth } from "./age";
import {
  AUDIT_LOG_CATEGORIES,
  queryAppAuditLogs,
  queryGlobalAuditLogs,
  recordAuditLog,
} from "./audit";
import { issueLoginChallenge } from "./bot-guard";
import { type ConsentForm, consentedName } from "./consent";
import {
  type SignedIn,
  approveLoginTransferByToken,
  cancelPushTransferByClaimer,
  claimLoginTransfer,
  decidePushLoginTransfer,
  isValidEmail,
  lookupLoginTransferByToken,
  normalizeEmail,
  pollLoginTransferStatus,
  pollMagicChallengeStatus,
  pollPushLoginTransferStatus,
  pollPushTransferForClaimer,
  rotateLoginTransferToken,
  startLoginTransfer,
  startMagicLinkChallenge,
  startPushLoginTransfer,
  updateLoginTransferRememberMe,
  updatePushTransferClaimerRememberMe,
  verifyMagicCode,
  verifyMagicLinkToken,
} from "./auth";
import { CONSOLE_CONTEXT, clientContext } from "./accounts-core";
import {
  BrowserAccounts,
  type SignedInAccount,
  accountSummary,
  recordSignOut,
} from "./accounts";
import { type AuthUser, revokeSessionById } from "./sessions";
import { isLoginTransferToken } from "./login-transfer-core";
import {
  RATE_LIMITS,
  RateLimitError,
  enforceAuthorizeRateLimits,
  enforceIpRateLimit,
  enforcePrivateAppEmailBudget,
} from "./rate-limit";
import { deviceKeysFingerprint } from "./device-keys-core";
import {
  BOUNCER_SELF_APP_ID,
  ensureBouncerSelfApp,
  getAppStub,
  getIssuer,
  getMembershipStub,
  getOrgMembershipStub,
  getOrgStub,
  getRegistryStub,
  getUserStub,
} from "./db";
import { sha256Base64Url } from "./crypto";
import { hashTemporaryClaimToken } from "./temporary-account-core";
import { AppManifestError, forgetAppManifest } from "./app-manifest";
import type { AppPolicy } from "./app-policy";
import {
  type AccessResult,
  SELF_APP_POLICY,
  appDisplayName,
  loadAppDisplayName,
  evaluateAccess,
  getAppPolicy,
  getAppPolicyOrDefault,
  isPrivateApp,
  invalidateAppCache,
  isAppAdmin,
  isCanonicalApp,
} from "./apps";
import { authorizeAppAdmin, authorizeAppOrgAdmin } from "./console-access";
import type { AppRecord, AuditLogPage, SharedName } from "@/do";
import { recordNameDecision } from "./impersonation";
import { avatarChoiceOf } from "./avatar";
import { avatarPicker, saveAvatarChoice } from "./avatar-picker";
import { appAppearance, appParty, appPrivacyPolicy, requestingClientParty } from "./client-party";
import { buildAppAssetProxyUrl } from "./app-asset-core";
import { tryLoadAppManifest } from "./app-manifest";
import { isManifestOrigin } from "./app-manifest-core";
import { isDevMode } from "./db";
import { signInAppName } from "./sign-in-label";
import { sendWaitlistApprovedEmail } from "./email";
import { isUnencryptedOrigin, privateClientFingerprint } from "./private-app-core";
import {
  OAuthClientError,
  createStaticOAuthClient,
  updateStaticOAuthClient,
} from "./oauth-clients";
import {
  ApiError,
  type PickerOrg,
  createOrgInvitation,
  planOrgSelection,
  previewUserOrgs,
} from "./orgs";
import { buildAllOrgRolesList } from "./policy";
import { canJoinByRule, listSignupTargets, planSignInAccess, saveSignupRule } from "./signup-rules";
import { type OrgAutoJoinCheck, checkOrgAutoJoinPage } from "./org-backfill";
import {
  checkUsernameAvailability,
  claimAndPersistAppUsername,
  normalizeUsername,
} from "./username-store";
import {
  addWaitlistBypass,
  isOnWaitlistBypass,
  listWaitlistBypass,
  removeWaitlistBypass,
} from "./waitlist-bypass";
import {
  OAuthError,
  type OidcAuthorizeRequest,
  type ResolvedDelegatedTarget,
  buildRedirectUrl,
  issueAuthorizationCode,
  resolveDelegatedTargets,
  resolveRequestedOrg,
  normalizeUserCode,
  resolveOidcClient,
  validateAuthorizeRequest,
} from "./oidc";
import { executeTemporaryAccountClaim } from "./temporary-accounts";

/** Sends `Set-Cookie` values (accounts.ts changes) with the server function's response. */
function sendCookies(setCookies: readonly string[]): void {
  for (const value of setCookies) appendResponseHeader("Set-Cookie", value);
}

/** Sends a completed sign-in's cookies; the page learns who signed in and where to continue. */
function completeSignIn(signedIn: SignedIn) {
  sendCookies(signedIn.setCookies);
  return { email: signedIn.user.email, userId: signedIn.user.id, returnTo: signedIn.returnTo };
}

/** The account Bouncer's own pages use (accounts-core.ts), required. */
async function requireAuth() {
  const request = getRequest();
  const current = await BrowserAccounts.fromRequest(request).resolve(CONSOLE_CONTEXT);
  if (!current) {
    throw new Error("Unauthorized");
  }
  return { ...current, request };
}

/**
 * The account a page acting for an app uses: exactly the one the page showed (`account`, which
 * must still be signed in here), else the one the app's context resolves to.
 */
async function requireAppAccount(
  browser: BrowserAccounts,
  clientId: string,
  account: string | undefined,
): Promise<SignedInAccount> {
  const current = await browser.forPage(clientContext(clientId), account);
  if (!current) {
    throw new Error(account ? "That account was signed out. Choose an account again." : "Please sign in first");
  }
  return current;
}

async function requireSuperadmin() {
  const auth = await requireAuth();
  if (!auth.user.isSuperadmin) {
    throw new Error("Forbidden: superadmin access required");
  }
  return auth;
}

async function requireAppAdmin(appId: string) {
  const auth = await requireAuth();
  return { ...auth, ...(await authorizeAppAdmin(appId, auth.user.email)) };
}

async function requireAppOrgAdmin(appId: string, orgId: string) {
  const auth = await requireAuth();
  return { ...auth, ...(await authorizeAppOrgAdmin(appId, orgId, auth.user.email)) };
}

/**
 * Apps the signed-in user administers: every app for the superadmin; otherwise the apps they
 * belong to whose policy lists them in `admins`.
 */
async function findManagedAppsForUser(user: AuthUser): Promise<
  Array<
    AppRecord & {
      waitlistCount: number;
      approvedCount: number;
    }
  >
> {
  let managed: AppRecord[];
  if (user.isSuperadmin) {
    managed = await getRegistryStub().listApps();
  } else {
    const memberships = await getUserStub(user.id).listAppMemberships();
    const candidates = await Promise.all(
      memberships
        .filter((m) => m.status === "approved")
        .map(async (m): Promise<AppRecord | null> => {
          const app = await getAppStub(m.appId).getConfig();
          // A membership of a row from before bouncer.json is not the origin's app (listApps).
          if (!app || !(await isCanonicalApp(app))) return null;
          const policy = await getAppPolicyOrDefault(app);
          return isAppAdmin(policy, user.email) ? app : null;
        }),
    );
    managed = candidates.filter((app): app is AppRecord => app !== null);
  }
  managed.sort((a, b) => {
    if (a.id === BOUNCER_SELF_APP_ID) return -1;
    if (b.id === BOUNCER_SELF_APP_ID) return 1;
    return b.createdAt - a.createdAt;
  });

  return Promise.all(
    managed.map(async (app) => {
      const [counts, name] = await Promise.all([
        getAppStub(app.id).getCounts(),
        loadAppDisplayName(app),
      ]);
      return {
        ...app,
        name,
        waitlistCount: counts.waitlistCount,
        approvedCount: counts.approvedCount,
      };
    }),
  );
}

/**
 * Whether a consent page should preview the orgs a user would get: a prediction of the access
 * decision approval makes (waitlist, admins, bypass, approval). Only for display; approval
 * decides again with `evaluateAccess` before granting anything.
 */
async function mayJoinOrgs(
  app: AppRecord,
  policy: AppPolicy,
  user: { id: string; email: string },
): Promise<boolean> {
  if (isAppAdmin(policy, user.email)) return true;
  const status = (await getMembershipStub(app.id, user.email).get())?.status;
  if (status === "denied") return false;
  return !policy.waitlist || status === "approved" ||
    (await isOnWaitlistBypass(user.email)) || (await canJoinByRule(app, policy, user));
}

/** The cancel redirect for a user blocked by the app's waitlist or a denial. */
function blockedRedirect(
  access: AccessResult,
  redirectUri: string,
  state: string | null,
): { status: "waitlisted" | "denied"; cancelUrl: string } {
  const status: "waitlisted" | "denied" = access.status === "denied" ? "denied" : "waitlisted";
  return {
    status,
    cancelUrl: buildRedirectUrl(redirectUri, {
      error: "access_denied",
      error_description:
        status === "waitlisted"
          ? "User is on the waitlist pending admin approval"
          : "Access denied by app admin",
      state,
    }),
  };
}

/**
 * Merges profile-disclosure requirements (`requestName`, `minAge`) from delegated targets into
 * the consent policy shown on a single `/authorize` or `/device` card, so cross-app token
 * exchange or web handoff never fails later with `interaction_required` for a target that
 * requested the user's name or minimum age.
 */
function effectiveConsentPolicy(
  primary: AppPolicy,
  delegatedTargets: readonly ResolvedDelegatedTarget[],
): AppPolicy {
  if (delegatedTargets.length === 0) return primary;
  const requestName = primary.requestName || delegatedTargets.some((t) => t.policy.requestName);
  let minAge = primary.minAge;
  for (const target of delegatedTargets) {
    if (target.policy.minAge && (!minAge || target.policy.minAge > minAge)) {
      minAge = target.policy.minAge;
    }
  }
  if (requestName === primary.requestName && minAge === primary.minAge) return primary;
  return { ...primary, requestName, minAge };
}

/** Records the user's name-sharing decision for the primary app and any delegated target requesting it. */
async function recordDelegatedNameDecisions(
  primaryApp: AppRecord,
  primaryPolicy: AppPolicy,
  delegatedTargets: readonly ResolvedDelegatedTarget[],
  user: AuthUser,
  sharedName: SharedName | null,
): Promise<void> {
  await recordNameDecision(primaryApp, user, primaryPolicy.requestName ? sharedName : null);
  for (const target of delegatedTargets) {
    if (target.policy.requestName && sharedName) {
      await recordNameDecision(target.app, user, sharedName);
    }
  }
}

/** Remembers this browser's account choice for the primary client and every approved delegated app. */
async function rememberDelegatedAccounts(
  browser: BrowserAccounts,
  primaryClientId: string,
  delegatedTargets: readonly ResolvedDelegatedTarget[],
  userId: string,
): Promise<void> {
  const clientIds = [primaryClientId, ...delegatedTargets.map((t) => t.app.clientId)];
  let choiceCookies: string[] = [];
  for (const cid of clientIds) {
    const updated = await browser.choose(clientContext(cid), userId);
    if (updated.length > 0) choiceCookies = updated;
  }
  sendCookies(choiceCookies);
}

/**
 * Collects what an app's policy asks for (name, date of birth) from the consent form, saving it
 * on the user's profile. Returns the effective date of birth and whether the user agreed to share
 * their name, which only the disclosures the page showed can establish (lib/consent.ts).
 */
async function collectConsentedProfile(
  user: AuthUser,
  policy: AppPolicy,
  data: ConsentForm & { date_of_birth?: string },
): Promise<{ dob: string | null; shareName: boolean; sharedName: SharedName | null }> {
  const name = consentedName(policy.requestName, data);
  let firstName = user.firstName;
  let lastName = user.lastName;
  let dob = user.dateOfBirth;
  let dirty = false;

  if (name && (name.firstName !== firstName || name.lastName !== lastName)) {
    firstName = name.firstName;
    lastName = name.lastName;
    dirty = true;
  }
  if (policy.minAge && !dob) {
    if (!data.date_of_birth?.trim()) {
      throw new Error("Please enter your date of birth to verify the age requirement.");
    }
    dob = validateDateOfBirth(data.date_of_birth);
    dirty = true;
  }
  if (dirty) {
    const updated = await getUserStub(user.id).updateProfileDetails({
      firstName,
      lastName,
      dateOfBirth: dob,
    });
    if (updated) {
      dob = updated.dateOfBirth ?? dob;
    }
  }
  return {
    dob,
    shareName: name !== null,
    sharedName: name ? { givenName: name.firstName, familyName: name.lastName } : null,
  };
}

async function ensureConsentedUsername(params: {
  appId: string;
  email: string;
  userId: string;
  submittedUsername?: string;
}): Promise<void> {
  const currentMem = await getMembershipStub(params.appId, params.email).get();
  const submitted = params.submittedUsername?.trim() ?? "";
  if (currentMem?.username) {
    if (submitted && normalizeUsername(submitted) !== currentMem.username) {
      throw new Error(
        `Username cannot be changed once set for this app (your username is "@${currentMem.username}").`,
      );
    }
    return;
  }
  await claimAndPersistAppUsername({
    appId: params.appId,
    email: params.email,
    userId: params.userId,
    username: submitted,
  });
}

export const getMeFn = createServerFn({ method: "GET" }).handler(async () => {
  const request = getRequest();
  const issuer = getIssuer(request);
  const browser = BrowserAccounts.fromRequest(request);
  const [current, accounts] = await Promise.all([browser.resolve(CONSOLE_CONTEXT), browser.all()]);
  if (!current) {
    return {
      issuer,
      authenticated: false as const,
      user: null,
      session: null,
      sessions: [],
      accounts: [],
      consoleAccess: null,
      hasManagedApps: false,
    };
  }

  const selfApp = await ensureBouncerSelfApp(issuer);
  const [bouncerAccess, managedApps, activeSessions] = await Promise.all([
    evaluateAccess(selfApp, SELF_APP_POLICY, current.user),
    findManagedAppsForUser(current.user),
    getUserStub(current.user.id).listActiveSessions(),
  ]);

  return {
    issuer,
    authenticated: true as const,
    user: current.user,
    session: current.session,
    consoleAccess: bouncerAccess.status,
    hasManagedApps: current.user.isSuperadmin || managedApps.length > 0,
    sessions: activeSessions.map((s) => ({
      id: s.id,
      rememberMe: s.rememberMe,
      userAgent: s.userAgent,
      ipCountry: s.ipCountry,
      createdAt: s.createdAt,
      lastSeenAt: s.lastSeenAt,
      expiresAt: s.expiresAt,
      isCurrent: s.id === current.session.id,
    })),
    // Every account signed in to this browser, for switching (accounts-core.ts).
    accounts: accounts.map(accountSummary),
  };
});

export const updateProfileFn = createServerFn({ method: "POST" })
  .validator(z.object({ name: z.string().trim().max(100) }))
  .handler(async ({ data }) => {
    const { user, request } = await requireAuth();
    const nextName = data.name || null;
    await Promise.all([
      getUserStub(user.id).updateName(nextName),
      getRegistryStub().updateUserNameIndex(user.id, nextName),
    ]);
    await recordAuditLog({
      action: "user.profile_updated",
      category: "session",
      actor: { type: "user", id: user.id, email: user.email, label: user.email },
      target: { type: "user", id: user.id, label: user.email },
      request,
      metadata: { name: nextName },
    });
    return { ok: true, name: nextName };
  });

/** Signs the account Bouncer's own pages use out of this browser; any other stays signed in. */
export const logoutFn = createServerFn({ method: "POST" }).handler(async () => {
  const request = getRequest();
  const browser = BrowserAccounts.fromRequest(request);
  const current = await browser.resolve(CONSOLE_CONTEXT);
  if (current) {
    const { signedOut, setCookies } = await browser.signOut([current.user.id]);
    sendCookies(setCookies);
    await recordSignOut(signedOut, request, { via: "console" });
  }
  return { ok: true };
});

/** Signs every account out of this browser. */
export const logoutAllFn = createServerFn({ method: "POST" }).handler(async () => {
  const request = getRequest();
  const browser = BrowserAccounts.fromRequest(request);
  const { signedOut, setCookies } = await browser.signOut(
    (await browser.all()).map((a) => a.user.id),
  );
  sendCookies(setCookies);
  await recordSignOut(signedOut, request, { via: "console_all" });
  return { ok: true, signedOut: signedOut.length };
});

/** Signs one specific signed-in account out of this browser without touching the others. */
export const logoutAccountFn = createServerFn({ method: "POST" })
  .validator(z.object({ userId: z.string().min(1).max(64) }))
  .handler(async ({ data }) => {
    const request = getRequest();
    const browser = BrowserAccounts.fromRequest(request);
    const { signedOut, setCookies } = await browser.signOut([data.userId]);
    sendCookies(setCookies);
    if (signedOut.length > 0) {
      await recordSignOut(signedOut, request, { via: "console_account" });
    }
    return { ok: true, signedOut: signedOut.length };
  });

/** Switches Bouncer's own pages to another account signed in to this browser. */
export const switchAccountFn = createServerFn({ method: "POST" })
  .validator(z.object({ userId: z.string().min(1).max(64) }))
  .handler(async ({ data }) => {
    const browser = BrowserAccounts.fromRequest(getRequest());
    const account = await browser.get(data.userId);
    if (!account) {
      throw new Error("That account is not signed in here any more.");
    }
    sendCookies(await browser.choose(CONSOLE_CONTEXT, account.user.id));
    return { ok: true, email: account.user.email };
  });

export const revokeSessionFn = createServerFn({ method: "POST" })
  .validator(z.object({ sessionId: z.string().min(1) }))
  .handler(async ({ data }) => {
    const { user, session, request } = await requireAuth();
    const browser = BrowserAccounts.fromRequest(request);
    const target = await getRegistryStub().lookupSessionById(data.sessionId);
    if (!target) {
      throw new Error("Session not found");
    }
    if (!user.isSuperadmin && target.userId !== user.id) {
      throw new Error("Forbidden");
    }
    // A session of this browser's own accounts also loses its cookie here.
    const inBrowser = (await browser.all()).find((a) => a.session.id === target.sessionId);
    if (inBrowser) {
      sendCookies((await browser.signOut([inBrowser.user.id])).setCookies);
    } else {
      await revokeSessionById(target.userId, target.sessionId);
    }
    const targetUser =
      target.userId === user.id ? user : await getRegistryStub().findUserById(target.userId);
    await recordAuditLog({
      action: "session.revoked",
      category: "session",
      actor: { type: "user", id: user.id, email: user.email, label: user.email },
      target: {
        type: "session",
        id: target.sessionId,
        label: targetUser?.email ?? target.userId,
      },
      request,
      metadata: {
        targetUserId: target.userId,
        revokedSelf: target.userId === user.id,
        revokedCurrent: target.sessionId === session.id,
      },
    });
    return { ok: true, revokedCurrent: target.sessionId === session.id };
  });

export const getLoginChallengeFn = createServerFn({ method: "GET" }).handler(async () => {
  return issueLoginChallenge(getRequest());
});

export const startMagicLoginFn = createServerFn({ method: "POST" })
  .validator(
    z.object({
      email: z.string().min(3),
      rememberMe: z.boolean().default(false),
      returnTo: z.string().optional(),
      botChallengeToken: z.string().max(1024).optional(),
      botPowNonce: z.string().max(64).optional(),
      turnstileToken: z.string().max(2048).nullable().optional(),
      honeypot: z.string().max(512).optional(),
      webdriver: z.boolean().optional(),
    }),
  )
  .handler(async ({ data }) => {
    const request = getRequest();
    return startMagicLinkChallenge({
      email: data.email,
      rememberMe: data.rememberMe,
      returnTo: data.returnTo,
      resolveAppName: signInAppName,
      botProof: {
        challengeToken: data.botChallengeToken,
        powNonce: data.botPowNonce,
        turnstileToken: data.turnstileToken,
        honeypot: data.honeypot,
        webdriver: data.webdriver,
      },
      request,
    });
  });

export const verifyMagicCodeFn = createServerFn({ method: "POST" })
  .validator(
    z.object({
      challengeId: z.string().min(1),
      pollToken: z.string().min(1),
      code: z.string().min(6),
    }),
  )
  .handler(async ({ data }) => {
    const request = getRequest();
    const result = await verifyMagicCode({
      challengeId: data.challengeId,
      pollToken: data.pollToken,
      code: data.code,
      request,
    });
    return { ok: true, ...completeSignIn(result) };
  });

export const pollMagicChallengeFn = createServerFn({ method: "POST" })
  .validator(
    z.object({
      challengeId: z.string().min(1),
      pollToken: z.string().min(1),
    }),
  )
  .handler(async ({ data }) => {
    const request = getRequest();
    const res = await pollMagicChallengeStatus({
      challengeId: data.challengeId,
      pollToken: data.pollToken,
      request,
    });
    if (res.status === "authenticated") {
      return { status: "authenticated" as const, ...completeSignIn(res) };
    }
    return { status: res.status };
  });

export const completeMagicTokenFn = createServerFn({ method: "POST" })
  .validator(z.object({ token: z.string().min(1) }))
  .handler(async ({ data }) => {
    const request = getRequest();
    const res = await verifyMagicLinkToken({ token: data.token, request });
    return { ok: true, ...completeSignIn(res) };
  });

export const startLoginTransferFn = createServerFn({ method: "POST" })
  .validator(
    z.object({
      rememberMe: z.boolean().default(false),
      returnTo: z.string().optional(),
    }),
  )
  .handler(async ({ data }) => {
    const request = getRequest();
    return startLoginTransfer({
      rememberMe: data.rememberMe,
      returnTo: data.returnTo,
      resolveAppName: signInAppName,
      request,
    });
  });

const loginTransferPollerSchema = z.object({
  transferId: z.string().min(1),
  pollToken: z.string().min(1),
});

const loginTransferTokenSchema = z.string().refine(isLoginTransferToken, "Invalid sign-in code");

export const rotateLoginTransferTokenFn = createServerFn({ method: "POST" })
  .validator(loginTransferPollerSchema)
  .handler(async ({ data }) => {
    return { code: await rotateLoginTransferToken({ ...data, request: getRequest() }) };
  });

export const updateLoginTransferRememberMeFn = createServerFn({ method: "POST" })
  .validator(loginTransferPollerSchema.extend({ rememberMe: z.boolean() }))
  .handler(async ({ data }) => {
    await updateLoginTransferRememberMe({ ...data, request: getRequest() });
    return { ok: true };
  });

export const pollLoginTransferFn = createServerFn({ method: "POST" })
  .validator(loginTransferPollerSchema)
  .handler(async ({ data }) => {
    const request = getRequest();
    const res = await pollLoginTransferStatus({
      transferId: data.transferId,
      pollToken: data.pollToken,
      request,
    });
    if (res.status === "authenticated") {
      return { status: "authenticated" as const, ...completeSignIn(res) };
    }
    return { status: res.status };
  });

export const claimLoginTransferFn = createServerFn({ method: "POST" })
  .validator(
    z.object({
      token: loginTransferTokenSchema,
      rememberMe: z.boolean().optional(),
      returnTo: z.string().optional(),
      expectedDirection: z.enum(["pull", "push"]).optional(),
    }),
  )
  .handler(async ({ data }) => {
    return claimLoginTransfer({
      token: data.token,
      rememberMe: data.rememberMe,
      returnTo: data.returnTo,
      resolveAppName: signInAppName,
      expectedDirection: data.expectedDirection,
      request: getRequest(),
    });
  });

export const lookupLoginTransferFn = createServerFn({ method: "POST" })
  .validator(z.object({ token: loginTransferTokenSchema }))
  .handler(async ({ data }) => {
    const { request } = await requireAuth();
    return lookupLoginTransferByToken({ token: data.token, request });
  });

export const approveLoginTransferFn = createServerFn({ method: "POST" })
  .validator(
    z.object({
      token: loginTransferTokenSchema,
      approve: z.boolean().default(true),
      /** Explicit signed-in account shown on `/scan` so cross-tab switches never redirect approval. */
      account: z.string().min(1).max(64).optional(),
    }),
  )
  .handler(async ({ data }) => {
    const request = getRequest();
    const browser = BrowserAccounts.fromRequest(request);
    const current = await browser.forPage(CONSOLE_CONTEXT, data.account);
    if (!current) {
      throw new Error(
        data.account
          ? "That account was signed out. Choose another account."
          : "Unauthorized",
      );
    }
    return approveLoginTransferByToken({
      token: data.token,
      approve: data.approve,
      user: current.user,
      request,
    });
  });

// --- Push Login Transfer (signed-in computer shows QR, phone scans to sign in) ---

export const startPushLoginTransferFn = createServerFn({ method: "POST" })
  .validator(z.object({ account: z.string().min(1).max(64).optional() }).optional())
  .handler(async ({ data }) => {
    const request = getRequest();
    const browser = BrowserAccounts.fromRequest(request);
    const current = await browser.forPage(CONSOLE_CONTEXT, data?.account);
    if (!current) {
      throw new Error(
        data?.account ? "That account is no longer signed in here." : "Unauthorized",
      );
    }
    const res = await startPushLoginTransfer({
      user: current.user,
      session: current.session,
      request,
    });
    return {
      ...res,
      account: accountSummary(current),
    };
  });

export const pollPushLoginTransferFn = createServerFn({ method: "POST" })
  .validator(loginTransferPollerSchema)
  .handler(async ({ data }) => {
    const request = getRequest();
    return pollPushLoginTransferStatus({
      transferId: data.transferId,
      pollToken: data.pollToken,
      browser: BrowserAccounts.fromRequest(request),
      request,
    });
  });

export const decidePushLoginTransferFn = createServerFn({ method: "POST" })
  .validator(loginTransferPollerSchema.extend({ approve: z.boolean() }))
  .handler(async ({ data }) => {
    const request = getRequest();
    return decidePushLoginTransfer({
      transferId: data.transferId,
      pollToken: data.pollToken,
      approve: data.approve,
      browser: BrowserAccounts.fromRequest(request),
      request,
    });
  });

const pushClaimerSchema = z.object({
  transferId: z.string().min(1),
  claimerPollToken: z.string().min(1),
});

export const pollPushTransferClaimerFn = createServerFn({ method: "POST" })
  .validator(pushClaimerSchema)
  .handler(async ({ data }) => {
    const request = getRequest();
    const res = await pollPushTransferForClaimer({
      transferId: data.transferId,
      claimerPollToken: data.claimerPollToken,
      request,
    });
    if (res.status === "authenticated") {
      return { status: "authenticated" as const, ...completeSignIn(res) };
    }
    return { status: res.status };
  });

export const updatePushTransferClaimerRememberMeFn = createServerFn({ method: "POST" })
  .validator(pushClaimerSchema.extend({ rememberMe: z.boolean() }))
  .handler(async ({ data }) => {
    await updatePushTransferClaimerRememberMe({
      transferId: data.transferId,
      claimerPollToken: data.claimerPollToken,
      rememberMe: data.rememberMe,
      request: getRequest(),
    });
    return { ok: true };
  });

export const cancelPushTransferClaimerFn = createServerFn({ method: "POST" })
  .validator(pushClaimerSchema)
  .handler(async ({ data }) => {
    return cancelPushTransferByClaimer({
      transferId: data.transferId,
      claimerPollToken: data.claimerPollToken,
      request: getRequest(),
    });
  });

const authorizeInputSchema = z.object({
  client_id: z.string().default(""),
  redirect_uri: z.string().default(""),
  response_type: z.string().default("code"),
  scope: z.string().default(""),
  state: z.string().optional(),
  nonce: z.string().optional(),
  code_challenge: z.string().optional(),
  code_challenge_method: z.string().optional(),
  prompt: z.string().optional(),
  login_hint: z.string().optional(),
  max_age: z.coerce.number().int().nonnegative().optional(),
  organization_id: z.string().optional(),
  /** The org picker's choice (an org id, or "auto_domain"); `organization_id` wins over it. */
  org_choice: z.string().max(80).optional(),
  resource: z.string().optional(),
  additional_resources: z.string().optional(),
  requested_name: z.boolean().optional(),
  first_name: z.string().optional(),
  last_name: z.string().optional(),
  username: z.string().optional(),
  date_of_birth: z.string().optional(),
  /** The signed-in account the page uses (its user id): the one the user picked, or was shown. */
  account: z.string().max(64).optional(),
  /** The avatar picked on the consent screen (lib/avatar-picker.ts), saved on approval. */
  avatar_style: z.string().max(32).optional(),
  avatar_variant: z.number().int().optional(),
});

/** An authorization request's `prompt` values (space-separated, OIDC Core 3.1.2.1). */
function promptValues(prompt: string | null): Set<string> {
  return new Set((prompt ?? "").split(/\s+/).filter(Boolean));
}

function toOidcAuthorizeRequest(
  data: z.infer<typeof authorizeInputSchema>,
): OidcAuthorizeRequest {
  return {
    clientId: data.client_id,
    redirectUri: data.redirect_uri,
    responseType: data.response_type || "code",
    scope: data.scope || "",
    state: data.state ?? null,
    nonce: data.nonce ?? null,
    codeChallenge: data.code_challenge ?? null,
    codeChallengeMethod: data.code_challenge_method ?? null,
    prompt: data.prompt ?? null,
    loginHint: data.login_hint ?? null,
    maxAge: data.max_age ?? null,
    organizationId: data.organization_id ?? null,
    resource: data.resource ?? null,
    additionalResources: data.additional_resources ?? null,
  };
}

function summarizeDelegatedTargets(targets: ResolvedDelegatedTarget[]) {
  return targets.map(({ app, policy }) => ({
    name: appDisplayName(app, policy),
    origin: app.origin,
    privacyPolicy: appPrivacyPolicy(app, policy),
    impersonationSupported: policy.impersonationSupported,
    waitlist: policy.waitlist,
  }));
}

export const getLoginAppearanceFn = createServerFn({ method: "POST" })
  .validator(z.object({ returnTo: z.string().optional() }))
  .handler(async ({ data }) => {
    const returnTo = data.returnTo?.trim();
    if (!returnTo || !returnTo.startsWith("/authorize?")) return null;
    let params: URLSearchParams;
    try {
      params = new URL(returnTo, "https://bouncer.invalid").searchParams;
    } catch {
      return null;
    }
    const candidate = (params.get("resource") || params.get("client_id") || "").trim();
    if (!candidate || !isManifestOrigin(candidate, isDevMode())) return null;
    const manifest = await tryLoadAppManifest(candidate);
    const appearance = manifest?.policy.appearance;
    if (!manifest || !appearance) return null;
    return {
      appName: manifest.policy.name ?? new URL(candidate).host,
      display: {
        appearance,
        iconProxyUrl: appearance.iconUrl ? buildAppAssetProxyUrl(candidate, "icon") : null,
        backgroundImageProxyUrl: appearance.backgroundImageUrl
          ? buildAppAssetProxyUrl(candidate, "background")
          : null,
      },
    };
  });

export const getAuthorizeContextFn = createServerFn({ method: "POST" })
  .validator(authorizeInputSchema)
  .handler(async ({ data }) => {
    const request = getRequest();
    const params = toOidcAuthorizeRequest(data);

    let client;
    let effectiveScope: string;
    let effectiveRequestedOrgId: string | null;
    try {
      await enforceAuthorizeRateLimits(request, params);
      client = await resolveOidcClient(
        params.clientId,
        params.redirectUri,
        params.resource,
        params.additionalResources,
      );
      const validated = validateAuthorizeRequest(params, client);
      effectiveScope = validated.effectiveScope;
      effectiveRequestedOrgId = resolveRequestedOrg(params.organizationId, client.pinnedOrgId);
    } catch (err) {
      if (err instanceof RateLimitError) {
        return {
          valid: false as const,
          error: "rate_limit_exceeded",
          errorDescription: err.message,
        };
      }
      if (err instanceof OAuthError) {
        return {
          valid: false as const,
          error: err.errorCode,
          errorDescription: err.errorDescription,
        };
      }
      return {
        valid: false as const,
        error: "invalid_request",
        errorDescription: err instanceof Error ? err.message : "Invalid authorization request",
      };
    }

    // The account this app uses here (accounts-core.ts). `prompt=select_account` lets the user
    // choose, whatever the app used before, until they pick one on the page.
    const browser = BrowserAccounts.fromRequest(request);
    const prompts = promptValues(params.prompt);
    const [accounts, current] = await Promise.all([
      browser.all(),
      prompts.has("select_account") && !data.account
        ? null
        : browser.resolve(clientContext(params.clientId), {
            requested: data.account,
            loginHint: params.loginHint,
          }),
    ]);
    const nowSec = Math.floor(Date.now() / 1000);
    const sessionAgeSec = current ? nowSec - Math.floor(current.session.createdAt / 1000) : Infinity;

    const forceReauth =
      prompts.has("login") ||
      (current !== null && params.maxAge !== null && sessionAgeSec > params.maxAge);

    const activeUser = current && !forceReauth ? current.user : null;

    let userOrgs: PickerOrg[] = [];
    let requestedOrgBlocked = false;
    const { policy } = client;
    if (
      activeUser &&
      (policy.orgs || Boolean(client.resource) || Boolean(effectiveRequestedOrgId)) &&
      (await mayJoinOrgs(client.app, policy, activeUser))
    ) {
      // Read only: nothing is joined or created until the user approves.
      userOrgs = await previewUserOrgs(client.app, policy, activeUser);
      if (effectiveRequestedOrgId && !userOrgs.some((o) => o.id === effectiveRequestedOrgId)) {
        requestedOrgBlocked = true;
      }
    }

    const consentPolicy = effectiveConsentPolicy(policy, client.delegatedTargets);
    const requestName = consentPolicy.requestName;
    const requestUsername = policy.requestUsername;
    const minAge = consentPolicy.minAge;
    const hasDateOfBirth = Boolean(activeUser?.dateOfBirth);
    const ageRequirementMet =
      minAge && activeUser && hasDateOfBirth
        ? meetsMinAge(activeUser.dateOfBirth, minAge)
        : null;
    // Read only, like the org preview: the membership approving creates or updates.
    const membership = activeUser
      ? await getMembershipStub(client.app.id, activeUser.email).get()
      : null;
    const existingUsername = requestUsername ? (membership?.username ?? null) : null;
    const avatar = activeUser
      ? await avatarPicker({
          app: client.app,
          policy,
          user: activeUser,
          choice: avatarChoiceOf(membership),
          page: 0,
        })
      : null;

    return {
      valid: true as const,
      client: {
        appId: client.app.id,
        clientId: client.clientId,
        clientKind: client.clientKind,
        origin: client.origin,
        displayName: client.displayName,
        party: {
          name: client.displayName,
          claimedName: client.claimedName,
          origin: client.origin,
          unverified: client.unverified,
          // A private app's own client_id; a static client of one, its parent's (the app it signs
          // in to), so two same-named tenants on one host still differ.
          fingerprint:
            client.clientKind === "private"
              ? privateClientFingerprint(client.clientId)
              : client.unverified
                ? privateClientFingerprint(client.app.clientId)
                : null,
          unencrypted: isUnencryptedOrigin(client.origin),
        },
        accessMode: policy.waitlist ? ("waitlist" as const) : ("open" as const),
        allowRememberMe: client.app.allowRememberMe,
        orgsEnabled: policy.orgs || userOrgs.length > 0,
        requestName,
        requestUsername,
        minAge,
        // The app signed in to (an RFC 8707 resource's, not the requesting client's): its admins can act.
        impersonationApp: policy.impersonationSupported ? appDisplayName(client.app, policy) : null,
      },
      resource: client.resource,
      resourceOrigin: client.resourceOrigin,
      delegatedApps: summarizeDelegatedTargets(client.delegatedTargets),
      // The privacy policy of the app signed in to (the resource's app for RFC 8707 flows).
      privacyPolicy: appPrivacyPolicy(client.app, client.policy),
      appearance: appAppearance(client.app, client.policy),
      effectiveScope,
      scopes: effectiveScope.split(/\s+/).filter(Boolean),
      forceReauth,
      // Every account signed in to this browser, to choose from.
      accounts: accounts.map(accountSummary),
      requestedOrgId: effectiveRequestedOrgId,
      requestedOrgBlocked,
      userOrgs,
      // The user's avatar in the app signed in to, and others to pick from.
      avatar,
      currentUser: activeUser
        ? {
            id: activeUser.id,
            email: activeUser.email,
            name: activeUser.name,
            firstName: activeUser.firstName,
            lastName: activeUser.lastName,
            username: existingUsername,
            hasDateOfBirth,
            ageRequirementMet,
            isSuperadmin: activeUser.isSuperadmin,
            rememberMe: current!.session.rememberMe,
          }
        : null,
    };
  });

export const checkUsernameAvailabilityFn = createServerFn({ method: "POST" })
  .validator(
    z.object({
      appId: z.string().min(1).max(120),
      username: z.string(),
      /** The signed-in account the page asks for. */
      account: z.string().min(1).max(64),
    }),
  )
  .handler(async ({ data }) => {
    const current = await BrowserAccounts.fromRequest(getRequest()).get(data.account);
    if (!current) {
      throw new Error("Please sign in first");
    }
    return checkUsernameAvailability({
      appId: data.appId,
      username: data.username,
      currentUserId: current.user.id,
    });
  });

/**
 * More avatars to pick from on the consent screen: for the account the page shows (required) in
 * the app it signs in to, resolved exactly as approval resolves them.
 */
export const getAvatarCandidatesFn = createServerFn({ method: "POST" })
  .validator(
    authorizeInputSchema.extend({
      account: z.string().min(1).max(64),
      page: z.number().int().min(0),
    }),
  )
  .handler(async ({ data }) => {
    const request = getRequest();
    const params = toOidcAuthorizeRequest(data);
    const browser = BrowserAccounts.fromRequest(request);
    const current = await requireAppAccount(browser, params.clientId, data.account);
    await enforceAuthorizeRateLimits(request, params);
    const client = await resolveOidcClient(
      params.clientId,
      params.redirectUri,
      params.resource,
      params.additionalResources,
    );
    validateAuthorizeRequest(params, client);
    const membership = await getMembershipStub(client.app.id, current.user.email).get();
    return avatarPicker({
      app: client.app,
      policy: client.policy,
      user: current.user,
      choice: avatarChoiceOf(membership),
      page: data.page,
    });
  });

export const approveAuthorizeFn = createServerFn({ method: "POST" })
  // Exactly the account the page showed: never whichever one the app uses by now.
  .validator(authorizeInputSchema.extend({ account: z.string().min(1).max(64) }))
  .handler(async ({ data }) => {
    const request = getRequest();
    const params = toOidcAuthorizeRequest(data);
    const browser = BrowserAccounts.fromRequest(request);
    const current = await requireAppAccount(browser, params.clientId, data.account);

    await enforceAuthorizeRateLimits(request, params);
    const client = await resolveOidcClient(
      params.clientId,
      params.redirectUri,
      params.resource,
      params.additionalResources,
    );
    const { effectiveScope } = validateAuthorizeRequest(params, client);
    const { policy } = client;
    const consentPolicy = effectiveConsentPolicy(policy, client.delegatedTargets);

    const { dob, shareName, sharedName } = await collectConsentedProfile(
      current.user,
      consentPolicy,
      data,
    );
    if (consentPolicy.minAge && !meetsMinAge(dob, consentPolicy.minAge)) {
      await recordAuditLog({
        action: "member.access_denied",
        category: "member",
        app: { id: client.app.id, name: client.displayName, origin: client.app.origin },
        actor: {
          type: "user",
          id: current.user.id,
          email: current.user.email,
          label: current.user.email,
        },
        target: { type: "client", id: client.clientId, label: client.displayName },
        request,
        metadata: { reason: "min_age", minAge: consentPolicy.minAge },
      });
      return {
        status: "age_restricted" as const,
        minAge: consentPolicy.minAge,
        appName: client.displayName,
        cancelUrl: buildRedirectUrl(params.redirectUri, {
          error: "access_denied",
          error_description: `You must be at least ${consentPolicy.minAge} years old to access this app`,
          state: params.state,
        }),
      };
    }

    const access = await planSignInAccess(client.app, policy, current.user);
    if (!access.allowed && !access.passthroughWaitlisted) {
      await recordAuditLog({
        action: access.status === "denied" ? "member.access_denied" : "member.waitlisted",
        category: "member",
        app: { id: client.app.id, name: client.displayName, origin: client.app.origin },
        actor: {
          type: "user",
          id: current.user.id,
          email: current.user.email,
          label: current.user.email,
        },
        target: { type: "client", id: client.clientId, label: client.displayName },
        request,
        metadata: { status: access.status },
      });
      return {
        ...blockedRedirect(access, params.redirectUri, params.state),
        appName: client.displayName,
      };
    }

    // The org is checked first and granted last: a refused choice grants nothing (no username).
    const effectiveRequestedOrgId = resolveRequestedOrg(params.organizationId, client.pinnedOrgId);
    const orgPlan =
      !access.passthroughWaitlisted &&
      (policy.orgs || Boolean(client.resource) || Boolean(effectiveRequestedOrgId))
        ? await planOrgSelection({
            app: client.app,
            policy,
            user: current.user,
            requestedOrgId: effectiveRequestedOrgId,
            choice: data.org_choice ?? null,
            viaSignupRule: access.viaSignupRule,
          })
        : null;

    if (policy.requestUsername) {
      await ensureConsentedUsername({
        appId: client.app.id,
        email: current.user.email,
        userId: current.user.id,
        submittedUsername: data.username,
      });
    }
    if (data.avatar_style !== undefined || data.avatar_variant !== undefined) {
      if (data.avatar_style === undefined || data.avatar_variant === undefined) {
        throw new Error("Choose your avatar again");
      }
      await saveAvatarChoice({
        app: client.app,
        policy,
        user: current.user,
        style: data.avatar_style,
        variant: data.avatar_variant,
      });
    }
    const selectedOrgId = orgPlan ? await orgPlan.commit() : null;

    const code = await issueAuthorizationCode({
      client,
      user: current.user,
      orgId: selectedOrgId,
      redirectUri: params.redirectUri,
      scope: effectiveScope,
      nonce: params.nonce,
      codeChallenge: params.codeChallenge!,
      authTimeSec: Math.floor(current.session.createdAt / 1000),
      shareName,
    });
    // The user's decision, with the names as approved here (lib/impersonation.ts).
    await recordDelegatedNameDecisions(
      client.app,
      policy,
      client.delegatedTargets,
      current.user,
      sharedName,
    );

    await recordAuditLog({
      action: "oauth.authorize_approved",
      category: "oauth",
      app: { id: client.app.id, name: client.displayName, origin: client.app.origin },
      actor: {
        type: "user",
        id: current.user.id,
        email: current.user.email,
        label: current.user.email,
      },
      target: { type: "client", id: client.clientId, label: client.displayName },
      orgId: selectedOrgId,
      request,
      metadata: {
        scope: effectiveScope,
        resource: client.resource,
        waitlisted: access.passthroughWaitlisted ? true : undefined,
      },
    });

    // The app (and any delegated targets approved with it) keeps using this account here until
    // the user chooses another.
    await rememberDelegatedAccounts(browser, params.clientId, client.delegatedTargets, current.user.id);

    const redirectUrl = buildRedirectUrl(params.redirectUri, {
      code,
      state: params.state,
    });

    return {
      status: "redirect" as const,
      redirectUrl,
    };
  });

export const getInvitationContextFn = createServerFn({ method: "POST" })
  .validator(z.object({ token: z.string().min(1) }))
  .handler(async ({ data }) => {
    const tokenHash = await sha256Base64Url(data.token.trim());
    const idx = await getRegistryStub().lookupInvitationByTokenHash(tokenHash);
    if (!idx) {
      return { valid: false as const, error: "Invitation not found." };
    }
    const [org, app, inv] = await Promise.all([
      getOrgStub(idx.orgId).getConfig(),
      getAppStub(idx.appId).getConfig(),
      getOrgStub(idx.orgId).getInvitationByTokenHash(tokenHash),
    ]);
    if (!org || !app || !inv) {
      return { valid: false as const, error: "Invitation not found." };
    }
    if (inv.state === "expired") {
      return { valid: false as const, error: "This invitation has expired." };
    }
    if (inv.state === "revoked") {
      return { valid: false as const, error: "This invitation was revoked." };
    }
    if (inv.state === "accepted") {
      return { valid: false as const, error: "This invitation has already been accepted." };
    }

    const policy = await getAppPolicyOrDefault(app);
    return {
      valid: true as const,
      invitationId: inv.id,
      email: inv.email,
      orgId: org.id,
      orgName: org.name,
      appName: appDisplayName(app, policy),
      appOrigin: app.origin,
      appearance: appAppearance(app, policy),
      roleSlugs: inv.roleSlugs,
      expiresAt: inv.expiresAt,
    };
  });

export const acceptInvitationFn = createServerFn({ method: "POST" })
  .validator(z.object({ token: z.string().min(1) }))
  .handler(async ({ data }) => {
    const { user, request } = await requireAuth();
    const tokenHash = await sha256Base64Url(data.token.trim());
    const idx = await getRegistryStub().lookupInvitationByTokenHash(tokenHash);
    if (!idx) {
      throw new Error("Invitation not found.");
    }
    const orgStub = getOrgStub(idx.orgId);
    const [org, app, inv] = await Promise.all([
      orgStub.getConfig(),
      getAppStub(idx.appId).getConfig(),
      orgStub.getInvitationByTokenHash(tokenHash),
    ]);
    if (!org || !app || !inv) {
      throw new Error("Invitation not found.");
    }
    if (inv.state !== "pending") {
      throw new Error(`Invitation is ${inv.state} and cannot be accepted.`);
    }
    if (user.email.toLowerCase() !== inv.email.toLowerCase()) {
      throw new Error(
        `This invitation was sent to ${inv.email}. Sign in with that email address to accept it.`,
      );
    }

    const accepted = await orgStub.acceptInvitation(inv.id);
    if (!accepted) {
      throw new Error("This invitation is no longer valid.");
    }

    // Activate the org membership (with the invited org roles) and let the user into the app.
    // Org roles never become app-level roles: an org admin can invite people into their org,
    // not make them admins of the whole app. Nor can the admin of an auto domain org (whoever
    // signed in first from a domain) let people past an invite-only app's waitlist: only an org
    // the app created admits its invitees.
    await Promise.all([
      getOrgMembershipStub(app.id, org.id, user.email).upsertOrgMembership({
        appId: app.id,
        orgId: org.id,
        email: user.email,
        userId: user.id,
        status: "active",
        roles: inv.roleSlugs,
      }),
      org.autoDomain === null
        ? getMembershipStub(app.id, user.email).approveForOrgInvitation({
            appId: app.id,
            email: user.email,
            userId: user.id,
            note: `Invited to ${org.name}`,
          })
        : Promise.resolve(),
    ]);

    const appName = await loadAppDisplayName(app);
    await recordAuditLog({
      action: "org.invitation_accepted",
      category: "org",
      app: { id: app.id, name: appName, origin: app.origin },
      actor: { type: "user", id: user.id, email: user.email, label: user.email },
      target: { type: "org_invitation", id: inv.id, label: org.name },
      orgId: org.id,
      request,
      metadata: { orgName: org.name, roles: inv.roleSlugs.join(",") },
    });

    return {
      ok: true,
      orgId: org.id,
      orgName: org.name,
      appName,
      appOrigin: app.origin,
      roleSlugs: inv.roleSlugs,
    };
  });

export const getDeviceCodeContextFn = createServerFn({ method: "POST" })
  .validator(
    z.object({
      userCode: z.string().min(4),
      /** The signed-in account the user picked on the page (its user id). */
      account: z.string().max(64).optional(),
    }),
  )
  .handler(async ({ data }) => {
    // Lookups tell live codes from guesses: budgeted per IP.
    await enforceIpRateLimit(getRequest(), RATE_LIMITS.deviceCodeIp);
    const normalized = normalizeUserCode(data.userCode);
    const row = await getRegistryStub().getDeviceCodeByUserCode(normalized);

    if (!row) {
      return { valid: false as const, error: "Code not found. Check the code printed by your CLI." };
    }
    if (row.expiresAt <= Date.now()) {
      return {
        valid: false as const,
        error: "This device code has expired. Start login again in your CLI.",
      };
    }
    // The account the device's client uses here, as on /authorize (accounts-core.ts).
    const browser = BrowserAccounts.fromRequest(getRequest());
    const [app, accounts, current] = await Promise.all([
      getAppStub(row.appId).getConfig(),
      browser.all(),
      browser.resolve(clientContext(row.clientId), { requested: data.account }),
    ]);
    if (row.status !== "pending") {
      return { valid: false as const, error: "This device code has already been used." };
    }
    if (!app) {
      return { valid: false as const, error: "App not found." };
    }
    let policy: AppPolicy;
    let delegatedTargets: ResolvedDelegatedTarget[] = [];
    try {
      policy = await getAppPolicy(app);
      if (row.additionalResources && row.additionalResources.length > 0) {
        delegatedTargets = await resolveDelegatedTargets({
          clientId: row.clientId,
          primaryResourceOrigin: row.resource ? new URL(row.resource).origin : null,
          additionalResources: row.additionalResources,
        });
      }
    } catch (err) {
      if (err instanceof AppManifestError) {
        return { valid: false as const, error: err.message };
      }
      if (err instanceof OAuthError) {
        return { valid: false as const, error: err.errorDescription };
      }
      throw err;
    }

    const consentPolicy = effectiveConsentPolicy(policy, delegatedTargets);
    const hasDateOfBirth = Boolean(current?.user.dateOfBirth);
    const ageRequirementMet =
      consentPolicy.minAge && current?.user && hasDateOfBirth
        ? meetsMinAge(current.user.dateOfBirth, consentPolicy.minAge)
        : null;
    const userUsername =
      policy.requestUsername && current?.user
        ? ((await getMembershipStub(app.id, current.user.email).get())?.username ?? null)
        : null;

    // The orgs approving would sign the device in to, read only (as on /authorize).
    let userOrgs: PickerOrg[] = [];
    let requestedOrgBlocked = false;
    if (
      current &&
      (policy.orgs || Boolean(row.resource) || Boolean(row.orgId)) &&
      (await mayJoinOrgs(app, policy, current.user))
    ) {
      userOrgs = await previewUserOrgs(app, policy, current.user);
      requestedOrgBlocked = Boolean(row.orgId) && !userOrgs.some((o) => o.id === row.orgId);
    }

    // The client asking (e.g. a private app's CLI) and the app it signs in to (e.g. a public
    // resource) are separate parties, each shown with its own trust status.
    const target = appParty(app, policy);
    const requester = await requestingClientParty(row.clientId);
    return {
      valid: true as const,
      appId: app.id,
      userCode: row.userCode,
      requester,
      target,
      sameParty: requester.name === target.name && requester.origin === target.origin,
      privacyPolicy: appPrivacyPolicy(app, policy),
      appearance: appAppearance(app, policy),
      appName: target.name,
      accessMode: policy.waitlist ? ("waitlist" as const) : ("open" as const),
      allowRememberMe: app.allowRememberMe,
      offlineAccess: row.scope.split(/\s+/).includes("offline_access"),
      requestName: consentPolicy.requestName,
      requestUsername: policy.requestUsername,
      minAge: consentPolicy.minAge,
      impersonationSupported: policy.impersonationSupported,
      accounts: accounts.map(accountSummary),
      currentUser: current ? accountSummary(current) : null,
      userFirstName: current?.user.firstName ?? null,
      userLastName: current?.user.lastName ?? null,
      userUsername,
      userHasDateOfBirth: hasDateOfBirth,
      ageRequirementMet,
      // What the device says it is, and the keys it asks to have certified.
      deviceName: row.deviceName,
      deviceFingerprint: row.deviceKeys ? await deviceKeysFingerprint(row.deviceKeys) : null,
      // An app (not a terminal) asked: approving links back to it.
      returnsToApp: row.returnUri !== null,
      orgsEnabled: policy.orgs || userOrgs.length > 0,
      requestedOrgId: row.orgId,
      requestedOrgBlocked,
      userOrgs,
      delegatedApps: summarizeDelegatedTargets(delegatedTargets),
    };
  });

export const approveDeviceCodeFn = createServerFn({ method: "POST" })
  .validator(
    z.object({
      userCode: z.string().min(4),
      approve: z.boolean().default(true),
      requested_name: z.boolean().optional(),
      first_name: z.string().optional(),
      last_name: z.string().optional(),
      username: z.string().optional(),
      date_of_birth: z.string().optional(),
      /** The device-key fingerprint this page showed and the user confirmed. */
      device_fingerprint: z.string().optional(),
      /** The org picker's choice (an org id, or "auto_domain"); a code bound to an org keeps it. */
      org_choice: z.string().max(80).optional(),
      /** The signed-in account the page showed (its user id): the decision is theirs. */
      account: z.string().max(64).optional(),
    }),
  )
  .handler(async ({ data }) => {
    const request = getRequest();
    await enforceIpRateLimit(request, RATE_LIMITS.deviceCodeIp);
    const registry = getRegistryStub();
    const normalized = normalizeUserCode(data.userCode);

    const row = await registry.getDeviceCodeByUserCode(normalized);
    if (!row || row.expiresAt <= Date.now() || row.status !== "pending") {
      throw new Error("Device code is invalid, expired, or already used.");
    }
    const browser = BrowserAccounts.fromRequest(request);
    const { user, session } = await requireAppAccount(browser, row.clientId, data.account);
    /** Moves the code on; another tab may have decided it first. */
    const decide = async (
      toStatus: "approving" | "approved" | "denied" | "waitlisted",
      extra: { authTime?: number; shareName?: boolean; orgId?: string | null } = {},
      fromStatus: "pending" | "approving" = "pending",
    ) => {
      const moved = await registry.updateDeviceCodeStatus({
        deviceCodeHash: row.deviceCodeHash,
        fromStatus,
        toStatus,
        userId: user.id,
        ...extra,
      });
      if (!moved) throw new Error("This device code was already decided, in another tab or window.");
    };

    if (!data.approve) {
      await decide("denied");
      let deniedApp: AppRecord | null = null;
      let deniedAppName: string | null = null;
      try {
        deniedApp = await getAppStub(row.appId).getConfig();
        if (deniedApp) {
          deniedAppName = await loadAppDisplayName(deniedApp);
        }
      } catch (err) {
        console.error("Failed to enrich device denial audit log:", err);
      }
      await recordAuditLog({
        action: "oauth.device_denied",
        category: "oauth",
        app: {
          id: row.appId,
          name: deniedAppName ?? row.clientId,
          origin: deniedApp?.origin ?? null,
        },
        actor: { type: "user", id: user.id, email: user.email, label: user.email },
        target: { type: "client", id: row.clientId, label: row.clientId },
        orgId: row.orgId,
        request,
      });
      return { status: "denied" as const };
    }
    // Keys are approved only as the page showed them, with the user's confirmation.
    if (row.deviceKeys && data.device_fingerprint !== (await deviceKeysFingerprint(row.deviceKeys))) {
      throw new Error("Confirm the device's key fingerprint before approving.");
    }

    const app = await getAppStub(row.appId).getConfig();
    if (!app) {
      throw new Error("App not found");
    }
    const policy = await getAppPolicy(app);
    let delegatedTargets: ResolvedDelegatedTarget[] = [];
    if (row.additionalResources && row.additionalResources.length > 0) {
      delegatedTargets = await resolveDelegatedTargets({
        clientId: row.clientId,
        primaryResourceOrigin: row.resource ? new URL(row.resource).origin : null,
        additionalResources: row.additionalResources,
      });
    }
    const appName = appDisplayName(app, policy);
    const consentPolicy = effectiveConsentPolicy(policy, delegatedTargets);

    const { dob, shareName, sharedName } = await collectConsentedProfile(user, consentPolicy, data);
    if (consentPolicy.minAge && !meetsMinAge(dob, consentPolicy.minAge)) {
      await decide("denied");
      await recordAuditLog({
        action: "member.access_denied",
        category: "member",
        app: { id: app.id, name: appName, origin: app.origin },
        actor: { type: "user", id: user.id, email: user.email, label: user.email },
        target: { type: "client", id: row.clientId, label: row.clientId },
        orgId: row.orgId,
        request,
        metadata: { reason: "min_age", minAge: consentPolicy.minAge, flow: "device" },
      });
      return { status: "age_restricted" as const, minAge: consentPolicy.minAge, appName };
    }

    const access = await planSignInAccess(app, policy, user);
    if (!access.allowed && !access.passthroughWaitlisted) {
      const nextStatus: "waitlisted" | "denied" =
        access.status === "denied" ? "denied" : "waitlisted";
      await decide(nextStatus);
      await recordAuditLog({
        action: nextStatus === "denied" ? "member.access_denied" : "member.waitlisted",
        category: "member",
        app: { id: app.id, name: appName, origin: app.origin },
        actor: { type: "user", id: user.id, email: user.email, label: user.email },
        target: { type: "client", id: row.clientId, label: row.clientId },
        orgId: row.orgId,
        request,
        metadata: { status: nextStatus, flow: "device" },
      });
      return { status: nextStatus, appName };
    }

    // The org is checked first (read only) and granted last: a refused choice grants nothing.
    // A code bound to an org (an org-bound client, or one the CLI asked for) needs the user's
    // active membership there; redemption checks it again. A waitlisted passthrough gets an
    // org-less token, as on /authorize.
    const orgPlan =
      !access.passthroughWaitlisted && (policy.orgs || Boolean(row.resource) || Boolean(row.orgId))
        ? await planOrgSelection({
            app,
            policy,
            user,
            requestedOrgId: row.orgId,
            choice: data.org_choice ?? null,
            viaSignupRule: access.viaSignupRule,
          })
        : null;

    // Claim the decision before granting anything (a username, orgs): only this request can then
    // decide the code, so a denial in another tab loses rather than racing grants it would leave
    // behind. Released if anything fails here; if the request itself dies, the code stays reserved
    // until it expires (10 minutes) and the device starts its login again.
    await decide("approving");
    let committedOrgId: string | null = row.orgId;
    try {
      if (policy.requestUsername) {
        await ensureConsentedUsername({
          appId: app.id,
          email: user.email,
          userId: user.id,
          submittedUsername: data.username,
        });
      }
      const orgId = orgPlan ? await orgPlan.commit() : row.orgId;
      committedOrgId = orgId;
      await decide(
        "approved",
        { authTime: Math.floor(session.createdAt / 1000), shareName, orgId },
        "approving",
      );
      // The user's decision, with the names as approved here (lib/impersonation.ts).
      await recordDelegatedNameDecisions(app, policy, delegatedTargets, user, sharedName);
    } catch (err) {
      // Back to pending unless the approval was committed after all (only an approving code moves).
      await registry.updateDeviceCodeStatus({
        deviceCodeHash: row.deviceCodeHash,
        fromStatus: "approving",
        toStatus: "pending",
      });
      throw err;
    }

    await recordAuditLog({
      action: "oauth.device_approved",
      category: "oauth",
      app: { id: app.id, name: appName, origin: app.origin },
      actor: { type: "user", id: user.id, email: user.email, label: user.email },
      target: { type: "client", id: row.clientId, label: row.clientId },
      orgId: committedOrgId,
      request,
      metadata: { scope: row.scope, resource: row.resource ?? null },
    });

    // The device's client (and any delegated apps approved with it) keeps using this account here
    // until the user chooses another.
    await rememberDelegatedAccounts(browser, row.clientId, delegatedTargets, user.id);

    // Back to the device's app, at the place it named from its policy (docs/app-protocol.md,
    // "Back to the app"), presented as its approval card presented it: a private app's link is
    // marked, since nobody verified who runs the app that declared it.
    const returnTo = row.returnUri
      ? { uri: row.returnUri, party: await requestingClientParty(row.clientId) }
      : null;
    return { status: "approved" as const, appName, returnTo };
  });

/**
 * Read-only lookup for `/claim?token=...`: resolves the temporary account, its app, policy,
 * remaining expiry, and currently signed-in browser accounts without mutating any state.
 */
export const getTemporaryClaimContextFn = createServerFn({ method: "POST" })
  .validator(
    z.object({
      token: z.string().min(1),
      account: z.string().max(64).optional(),
    }),
  )
  .handler(async ({ data }) => {
    const request = getRequest();
    await enforceIpRateLimit(request, RATE_LIMITS.tempClaimIp);

    const rawToken = data.token.trim();
    if (!rawToken) {
      return {
        valid: false as const,
        status: "invalid" as const,
        error: "Missing claim token.",
      };
    }

    const claimTokenHash = await hashTemporaryClaimToken(rawToken);
    const index = await getRegistryStub().getTemporaryClaimIndex(claimTokenHash);
    if (!index) {
      return {
        valid: false as const,
        status: "invalid" as const,
        error: "This claim link is invalid or has expired.",
      };
    }

    const appStub = getAppStub(index.appId);
    const [app, account] = await Promise.all([
      appStub.getConfig(),
      appStub.getTemporaryAccount(index.tempAccountId),
    ]);
    if (!app || !(await isCanonicalApp(app)) || !account || account.claimTokenHash !== claimTokenHash) {
      return {
        valid: false as const,
        status: "invalid" as const,
        error: "This claim link is invalid or has expired.",
      };
    }

    let policy: AppPolicy;
    try {
      policy = await getAppPolicy(app);
    } catch (err) {
      if (err instanceof AppManifestError) {
        return {
          valid: false as const,
          status: "disabled" as const,
          error: err.message,
        };
      }
      throw err;
    }

    const target = appParty(app, policy);
    if (account.state === "claimed") {
      return {
        valid: false as const,
        status: "already_claimed" as const,
        appName: target.name,
        error: "This temporary workspace has already been claimed.",
      };
    }
    if (account.state === "expired" || account.expiresAt <= Date.now()) {
      return {
        valid: false as const,
        status: "expired" as const,
        appName: target.name,
        error: "This temporary workspace has expired and can no longer be claimed.",
      };
    }
    if (!policy.nativeClients || !policy.temporaryAccounts) {
      return {
        valid: false as const,
        status: "disabled" as const,
        appName: target.name,
        error: `${target.name} does not allow claiming temporary accounts right now.`,
      };
    }

    let workspaceName = account.workspaceName ?? "Temporary Workspace";
    if (account.mode === "org") {
      const org = account.orgId ? await getOrgStub(account.orgId).getConfig() : null;
      if (!org || org.appId !== app.id) {
        return {
          valid: false as const,
          status: "expired" as const,
          appName: target.name,
          error: "This temporary workspace was deleted and can no longer be claimed.",
        };
      }
      workspaceName = org.name;
    }

    const browser = BrowserAccounts.fromRequest(request);
    const [accounts, current] = await Promise.all([
      browser.all(),
      browser.resolve(clientContext(app.clientId), { requested: data.account }),
    ]);

    const hasDateOfBirth = Boolean(current?.user.dateOfBirth);
    const ageRequirementMet =
      policy.minAge && current?.user && hasDateOfBirth
        ? meetsMinAge(current.user.dateOfBirth, policy.minAge)
        : null;
    const alreadyHasPersonalAccount =
      account.mode === "personal" && current?.user
        ? await appStub.hasPersonalAppIdentity(current.user.id, policy.waitlistMode)
        : false;

    return {
      valid: true as const,
      mode: account.mode,
      appId: app.id,
      appName: target.name,
      appOrigin: app.origin,
      target,
      privacyPolicy: appPrivacyPolicy(app, policy),
      appearance: appAppearance(app, policy),
      accessMode: policy.waitlist ? ("waitlist" as const) : ("open" as const),
      allowRememberMe: app.allowRememberMe,
      minAge: policy.minAge,
      impersonationSupported: policy.impersonationSupported,
      workspaceName,
      agentName: account.agentName,
      orgId: account.orgId,
      expiresAt: account.expiresAt,
      accounts: accounts.map(accountSummary),
      currentUser: current ? accountSummary(current) : null,
      userHasDateOfBirth: hasDateOfBirth,
      ageRequirementMet,
      alreadyHasPersonalAccount,
    };
  });

/**
 * Atomically claims a temporary account for the signed-in human account shown on `/claim`.
 */
export const claimTemporaryAccountFn = createServerFn({ method: "POST" })
  .validator(
    z.object({
      token: z.string().min(1),
      account: z.string().max(64).optional(),
      workspace_name: z.string().max(80).optional(),
      revoke_agent_tokens: z.boolean().optional().default(false),
      date_of_birth: z.string().optional(),
    }),
  )
  .handler(async ({ data }) => {
    const request = getRequest();
    await enforceIpRateLimit(request, RATE_LIMITS.tempClaimIp);

    const rawToken = data.token.trim();
    if (!rawToken) {
      return { status: "invalid" as const, error: "Missing claim token." };
    }
    const claimTokenHash = await hashTemporaryClaimToken(rawToken);
    const index = await getRegistryStub().getTemporaryClaimIndex(claimTokenHash);
    if (!index) {
      return { status: "invalid" as const, error: "This claim link is invalid or has expired." };
    }
    const app = await getAppStub(index.appId).getConfig();
    if (!app || !(await isCanonicalApp(app))) {
      return { status: "invalid" as const, error: "This claim link is invalid or has expired." };
    }

    const browser = BrowserAccounts.fromRequest(request);
    const current = await requireAppAccount(browser, app.clientId, data.account);
    const profile = await getUserStub(current.user.id).getProfile();
    if (!profile) {
      throw new Error("Account not found. Please sign in again.");
    }

    const result = await executeTemporaryAccountClaim({
      request,
      rawToken,
      user: profile,
      workspaceName: data.workspace_name,
      revokeAgentTokens: data.revoke_agent_tokens,
      dateOfBirth: data.date_of_birth,
    });

    if (result.status === "claimed") {
      sendCookies(await browser.choose(clientContext(result.appClientId), profile.id));
      const policy = await getAppPolicyOrDefault(app);
      const returnUri = result.returnUri ?? (result.appOrigin || null);
      return {
        ...result,
        returnTo: returnUri ? { uri: returnUri, party: appParty(app, policy) } : null,
      };
    }
    return result;
  });

/**
 * The signed-in user's certified devices (docs/app-protocol.md, "Device certificates"): every
 * device whose keys Bouncer still certifies, in every app.
 */
export const listMyDevicesFn = createServerFn({ method: "GET" }).handler(async () => {
  const { user } = await requireAuth();
  const devices = await getUserStub(user.id).listDevices();
  return Promise.all(
    devices.map(async (d) => {
      const app = await getAppStub(d.appId).getConfig();
      const party = app ? appParty(app, await getAppPolicyOrDefault(app)) : null;
      return {
        appId: d.appId,
        deviceId: d.deviceId,
        deviceName: d.deviceName,
        fingerprint: await deviceKeysFingerprint(d.deviceKeys),
        appName: party?.name ?? d.clientId,
        appOrigin: party?.origin ?? null,
        unverifiedApp: party?.unverified ?? false,
        createdAt: d.createdAt,
        lastRefreshedAt: d.lastRefreshedAt,
      };
    }),
  );
});

/** Removes a certified device: no new certificate or token for it, from any of its sign-ins. */
export const removeMyDeviceFn = createServerFn({ method: "POST" })
  .validator(z.object({ appId: z.string().min(1), deviceId: z.string().regex(/^dev_[A-Za-z0-9_-]{28}$/) }))
  .handler(async ({ data }) => {
    const { user } = await requireAuth();
    const families = await getUserStub(user.id).revokeDevice(data.appId, data.deviceId);
    return { ok: true, families };
  });

export const listAppsFn = createServerFn({ method: "GET" }).handler(async () => {
  const { user, request } = await requireAuth();
  await ensureBouncerSelfApp(getIssuer(request));

  const apps = await findManagedAppsForUser(user);

  return {
    isSuperadmin: user.isSuperadmin,
    apps: apps.map((app) => ({
      ...app,
      isSystemApp: app.id === BOUNCER_SELF_APP_ID,
      isPrivate: isPrivateApp(app),
    })),
  };
});

export const getAppDetailFn = createServerFn({ method: "GET" })
  .validator(z.object({ appId: z.string().min(1) }))
  .handler(async ({ data }) => {
    const { app, policy, request } = await requireAppAdmin(data.appId);
    const [members, orgs, oauthClients] = await Promise.all([
      getAppStub(app.id).listMembers(),
      getAppStub(app.id).listOrgRefs(),
      getRegistryStub().listOAuthClients({ appId: app.id, registrationType: "static" }),
    ]);

    return {
      issuer: getIssuer(request),
      app: {
        id: app.id,
        clientId: app.clientId,
        origin: app.origin,
        isPrivate: isPrivateApp(app),
        disabled: isPrivateApp(app) && (await getAppStub(app.id).isPrivateAppDisabled()),
        adminCount: policy.admins.length,
        impersonationSupported: policy.impersonationSupported,
        // Live ones stay endable from the console even after the policy turned the feature off.
        liveImpersonations: (await getAppStub(app.id).listLiveImpersonations()).length,
        isSystemApp: app.id === BOUNCER_SELF_APP_ID,
        name: appDisplayName(app, policy),
        privacyPolicyUri: policy.privacyPolicyUri,
        appearance: policy.appearance,
        accessMode: policy.waitlist ? ("waitlist" as const) : ("open" as const),
        allowRememberMe: app.allowRememberMe,
        createdAt: app.createdAt,
        updatedAt: app.updatedAt,
      },
      members: members.map((m) => ({
        id: m.id,
        email: m.email,
        userId: m.userId,
        status: m.status,
        isAdmin: isAppAdmin(policy, m.email),
        note: m.note,
        createdAt: m.createdAt,
        updatedAt: m.updatedAt,
      })),
      orgs: orgs.map((o) => ({
        id: o.orgId,
        name: o.name,
        slug: o.slug,
      })),
      oauthClients: oauthClients.map((c) => ({
        clientId: c.clientId,
        clientName: c.clientName,
        clientType: c.clientType,
        tokenEndpointAuthMethod: c.tokenEndpointAuthMethod,
        clientSecretPrefix: c.clientSecretPrefix,
        orgId: c.orgId,
        redirectUris: c.redirectUris,
        grantTypes: c.grantTypes,
        scopes: c.scopes,
        allowedResources: c.allowedResources,
        role: c.role,
        roles: c.roles,
        permissions: c.permissions,
        agentName: c.agentName,
        agentKind: c.agentKind,
        createdAt: c.createdAt,
        updatedAt: c.updatedAt,
      })),
    };
  });

export const createAppOAuthClientFn = createServerFn({ method: "POST" })
  .validator(
    z.object({
      appId: z.string().min(1),
      clientId: z.string().optional(),
      clientName: z.string().trim().min(1).max(120),
      clientType: z.enum(["public", "confidential"]).default("public"),
      orgId: z.string().nullable().optional(),
      redirectUris: z.array(z.string()).default([]),
      grantTypes: z.array(z.string()).default([]),
      scopes: z.string().default(""),
      allowedResources: z.array(z.string()).default([]),
      role: z.string().optional(),
      permissions: z.array(z.string()).default([]),
      agentName: z.string().nullable().optional(),
      agentKind: z.string().nullable().optional(),
    }),
  )
  .handler(async ({ data }) => {
    const { app, policy, user, request } = await requireAppAdmin(data.appId);
    const orgId = data.orgId?.trim() || null;
    if (orgId) {
      const org = await getOrgStub(orgId).getConfig();
      if (!org || org.appId !== app.id) {
        throw new Error("Selected organization does not belong to this app");
      }
    }
    try {
      const { client, clientSecret } = await createStaticOAuthClient({
        appId: app.id,
        orgId,
        createdByUserId: user.id,
        clientId: data.clientId?.trim() || undefined,
        clientName: data.clientName,
        clientType: data.clientType,
        redirectUris: data.redirectUris,
        grantTypes: data.grantTypes.length > 0 ? data.grantTypes : undefined,
        scopes: data.scopes,
        allowedResources: data.allowedResources,
        role: data.role?.trim() || undefined,
        permissions: data.permissions,
        agentName: data.agentName?.trim() || null,
        agentKind: data.agentKind?.trim() || null,
      });
      await recordAuditLog({
        action: "client.created",
        category: "client",
        app: { id: app.id, name: appDisplayName(app, policy), origin: app.origin },
        actor: { type: "user", id: user.id, email: user.email, label: user.email },
        target: { type: "client", id: client.clientId, label: client.clientName },
        orgId: client.orgId,
        request,
        metadata: {
          clientType: client.clientType,
          grantTypes: client.grantTypes.join(","),
          via: "console",
        },
      });
      return {
        ok: true,
        clientId: client.clientId,
        clientName: client.clientName,
        clientType: client.clientType,
        clientSecret,
      };
    } catch (err) {
      if (err instanceof OAuthClientError) {
        throw new Error(err.errorDescription);
      }
      throw err;
    }
  });

export const rotateAppOAuthClientSecretFn = createServerFn({ method: "POST" })
  .validator(
    z.object({
      appId: z.string().min(1),
      clientId: z.string().min(1),
    }),
  )
  .handler(async ({ data }) => {
    const { app, policy, user, request } = await requireAppAdmin(data.appId);
    const existing = await getRegistryStub().getOAuthClient(data.clientId);
    if (!existing || existing.registrationType !== "static" || existing.appId !== app.id) {
      throw new Error("OAuth client not found");
    }
    try {
      const { client, clientSecret } = await updateStaticOAuthClient(existing, {
        rotateSecret: true,
      });
      await recordAuditLog({
        action: "client.secret_rotated",
        category: "client",
        app: { id: app.id, name: appDisplayName(app, policy), origin: app.origin },
        actor: { type: "user", id: user.id, email: user.email, label: user.email },
        target: { type: "client", id: client.clientId, label: client.clientName },
        orgId: client.orgId,
        request,
        metadata: { via: "console" },
      });
      return {
        ok: true,
        clientId: client.clientId,
        clientSecret,
      };
    } catch (err) {
      if (err instanceof OAuthClientError) {
        throw new Error(err.errorDescription);
      }
      throw err;
    }
  });

export const deleteAppOAuthClientFn = createServerFn({ method: "POST" })
  .validator(
    z.object({
      appId: z.string().min(1),
      clientId: z.string().min(1),
    }),
  )
  .handler(async ({ data }) => {
    const { app, policy, user, request } = await requireAppAdmin(data.appId);
    const existing = await getRegistryStub().getOAuthClient(data.clientId);
    if (!existing || existing.registrationType !== "static" || existing.appId !== app.id) {
      throw new Error("OAuth client not found");
    }
    await getRegistryStub().deleteOAuthClient(existing.clientId);
    await recordAuditLog({
      action: "client.deleted",
      category: "client",
      app: { id: app.id, name: appDisplayName(app, policy), origin: app.origin },
      actor: { type: "user", id: user.id, email: user.email, label: user.email },
      target: { type: "client", id: existing.clientId, label: existing.clientName },
      orgId: existing.orgId,
      request,
      metadata: { via: "console" },
    });
    return { ok: true };
  });

export const updateAppFn = createServerFn({ method: "POST" })
  .validator(
    z.object({
      appId: z.string().min(1),
      allowRememberMe: z.boolean(),
    }),
  )
  .handler(async ({ data }) => {
    const { app, policy, user, request } = await requireAppAdmin(data.appId);
    await getAppStub(app.id).updateConfig({ allowRememberMe: data.allowRememberMe });
    await recordAuditLog({
      action: "app.settings_updated",
      category: "app",
      app: { id: app.id, name: appDisplayName(app, policy), origin: app.origin },
      actor: { type: "user", id: user.id, email: user.email, label: user.email },
      target: { type: "app", id: app.id, label: appDisplayName(app, policy) },
      request,
      metadata: {
        allowRememberMe: data.allowRememberMe,
        previousAllowRememberMe: app.allowRememberMe,
      },
    });
    await invalidateAppCache(app);
    return { ok: true };
  });

export const deleteAppFn = createServerFn({ method: "POST" })
  .validator(z.object({ appId: z.string().min(1) }))
  .handler(async ({ data }) => {
    const { app, policy, user, request } = await requireAppAdmin(data.appId);
    if (app.id === BOUNCER_SELF_APP_ID) {
      throw new Error("The built-in Bouncer system app cannot be deleted.");
    }
    const name = appDisplayName(app, policy);
    await getRegistryStub().deleteApp(app.id);
    await recordAuditLog({
      action: "app.deleted",
      category: "app",
      app: { id: app.id, name, origin: app.origin },
      writeToApp: false,
      actor: { type: "user", id: user.id, email: user.email, label: user.email },
      target: { type: "app", id: app.id, label: name },
      request,
      metadata: { origin: app.origin },
    });
    await invalidateAppCache(app);
    return { ok: true };
  });

/**
 * Disables a private app for good: the superadmin's way to retire a leaked key, since the key is
 * the app's identity and anyone holding it could otherwise keep registering it.
 */
export const disablePrivateAppFn = createServerFn({ method: "POST" })
  .validator(z.object({ appId: z.string().min(1) }))
  .handler(async ({ data }) => {
    const { user } = await requireAuth();
    if (!user.isSuperadmin) {
      throw new Error("Forbidden: only the superadmin can disable an app");
    }
    const app = await getAppStub(data.appId).getConfig();
    if (!app) throw new Error("App not found");
    if (!isPrivateApp(app)) {
      throw new Error("Only a private app can be disabled (a public app is its origin's)");
    }
    await getAppStub(app.id).disablePrivateApp();
    await Promise.all([forgetAppManifest(app.clientId), invalidateAppCache(app)]);
    return { ok: true };
  });

export const setMemberStatusFn = createServerFn({ method: "POST" })
  .validator(
    z.object({
      appId: z.string().min(1),
      memberId: z.string().min(1),
      status: z.enum(["approved", "waitlisted", "denied"]),
      notifyEmail: z.boolean().default(true),
    }),
  )
  .handler(async ({ data }) => {
    const { app, policy, user, request } = await requireAppAdmin(data.appId);
    const member = await getAppStub(app.id).findMemberById(data.memberId);
    if (!member) {
      throw new Error("Member not found");
    }

    if (data.status === "approved" && data.notifyEmail) {
      await enforcePrivateAppEmailBudget(request, app);
    }
    const updated = await getMembershipStub(app.id, member.email).setStatus(data.status);
    if (!updated) {
      throw new Error("Member not found");
    }

    const displayName = appDisplayName(app, policy);
    await recordAuditLog({
      action: "member.status_changed",
      category: "member",
      app: { id: app.id, name: displayName, origin: app.origin },
      actor: { type: "user", id: user.id, email: user.email, label: user.email },
      target: { type: "member", id: member.id, label: member.email },
      request,
      metadata: {
        previousStatus: updated.previousStatus,
        status: data.status,
      },
    });

    if (
      data.status === "approved" &&
      updated.previousStatus !== "approved" &&
      data.notifyEmail
    ) {
      await sendWaitlistApprovedEmail({
        to: member.email,
        appName: displayName,
        appUrl: app.origin,
        bouncerUrl: getIssuer(request),
      });
    }

    return { ok: true };
  });

export const removeMemberFn = createServerFn({ method: "POST" })
  .validator(
    z.object({
      appId: z.string().min(1),
      memberId: z.string().min(1),
    }),
  )
  .handler(async ({ data }) => {
    const { app, policy, user, request } = await requireAppAdmin(data.appId);
    const member = await getAppStub(app.id).findMemberById(data.memberId);
    if (member) {
      await getMembershipStub(app.id, member.email).remove();
      await recordAuditLog({
        action: "member.removed",
        category: "member",
        app: { id: app.id, name: appDisplayName(app, policy), origin: app.origin },
        actor: { type: "user", id: user.id, email: user.email, label: user.email },
        target: { type: "member", id: member.id, label: member.email },
        request,
        metadata: { previousStatus: member.status },
      });
    }
    return { ok: true };
  });

/**
 * The app's organizations for its console: config, member count (memberships of any status; the
 * superadmin's Check breaks them down), and auto-join backfill state. An auto domain org's domain is shown to the superadmin only (Bouncer does not show apps the
 * domain).
 */
export const getAppOrgsFn = createServerFn({ method: "GET" })
  .validator(z.object({ appId: z.string().min(1) }))
  .handler(async ({ data }) => {
    const { app, policy, user } = await requireAppAdmin(data.appId);
    const appStub = getAppStub(app.id);
    const [refs, backfills] = await Promise.all([appStub.listOrgRefs(), appStub.listOrgBackfills()]);
    const backfillByOrg = new Map(backfills.map((b) => [b.orgId, b]));
    const orgs = await Promise.all(
      refs.map(async (ref) => {
        const orgStub = getOrgStub(ref.orgId);
        const [org, memberCount, customRoles, listed] = await Promise.all([
          orgStub.getConfig(),
          orgStub.memberCount(),
          orgStub.listCustomRoles(),
          orgStub.listConsoleInvitations(CONSOLE_RECENT_INVITATIONS_PER_ORG),
        ]);
        if (!org || org.appId !== app.id) return null;
        const backfill = backfillByOrg.get(org.id);
        const rolesList = buildAllOrgRolesList(policy, customRoles);
        return {
          id: org.id,
          name: org.name,
          autoJoinDomains: org.autoJoinDomains,
          domains: org.domains,
          autoDomainOrg: org.autoDomain !== null,
          autoDomain: user.isSuperadmin ? org.autoDomain : null,
          memberCount,
          availableRoles: rolesList.roles.map((r) => ({
            slug: r.slug,
            name: r.name,
            type: r.type,
            isDefault: r.is_default,
          })),
          moreInvitations: listed.more,
          invitations: listed.invitations.map((inv) => ({
            id: inv.id,
            email: inv.email,
            roleSlugs: inv.roleSlugs,
            state: inv.state,
            expiresAt: inv.expiresAt,
            createdAt: inv.createdAt,
            acceptedAt: inv.acceptedAt,
          })),
          backfill: backfill
            ? { failures: backfill.failures, requestedAt: backfill.requestedAt }
            : null,
        };
      }),
    );
    return {
      canCheck: user.isSuperadmin,
      defaultRole: policy.defaultRole,
      multipleRoles: policy.multipleRoles,
      orgs: orgs
        .filter((o): o is NonNullable<typeof o> => o !== null)
        .sort((a, b) => a.name.localeCompare(b.name) || a.id.localeCompare(b.id)),
    };
  });

/** Besides its open invitations, how many of each org's latest others the console shows. */
const CONSOLE_RECENT_INVITATIONS_PER_ORG = 20;

/** Creates an organization invitation from the app console (app admins and superadmin). */
export const createAppOrgInvitationFn = createServerFn({ method: "POST" })
  .validator(
    z.object({
      appId: z.string().min(1),
      orgId: z.string().min(1),
      email: z.string().min(3),
      roleSlugs: z.array(z.string()).default([]),
      expiresInDays: z.number().int().min(1).max(30).default(7),
      sendEmail: z.boolean().default(true),
    }),
  )
  .handler(async ({ data }) => {
    const { app, policy, org, user, request } = await requireAppOrgAdmin(data.appId, data.orgId);
    try {
      // The management API's budget, which every invitation it creates also counts against.
      await enforceIpRateLimit(request, RATE_LIMITS.managementApiIp);
      const customRoles = await getOrgStub(org.id).getCustomRolesMap();
      const { invitation, acceptUrl, emailSent } = await createOrgInvitation({
        app,
        policy,
        org,
        customRoles,
        issuer: getIssuer(request),
        request,
        actor: { type: "user", id: user.id, email: user.email, label: user.email },
        email: data.email,
        roleSlugs: data.roleSlugs.length > 0 ? data.roleSlugs : undefined,
        expiresInDays: data.expiresInDays,
        sendEmail: data.sendEmail,
        invitedByUserId: user.id,
      });

      return {
        ok: true,
        id: invitation.id,
        orgId: org.id,
        orgName: org.name,
        email: invitation.email,
        roleSlugs: invitation.roleSlugs,
        acceptInvitationUrl: acceptUrl,
        emailRequested: data.sendEmail,
        emailSent,
      };
    } catch (err) {
      if (err instanceof ApiError || err instanceof RateLimitError) {
        throw new Error(err.message);
      }
      throw err;
    }
  });

/** Revokes a pending organization invitation from the app console (app admins and superadmin). */
export const revokeAppOrgInvitationFn = createServerFn({ method: "POST" })
  .validator(
    z.object({
      appId: z.string().min(1),
      orgId: z.string().min(1),
      invitationId: z.string().min(1),
    }),
  )
  .handler(async ({ data }) => {
    const { app, policy, org, user, request } = await requireAppOrgAdmin(data.appId, data.orgId);
    const revoked = await getOrgStub(org.id).revokeInvitation(data.invitationId);
    if (!revoked) {
      throw new Error("Pending invitation not found");
    }
    await recordAuditLog({
      action: "org.invitation_revoked",
      category: "org",
      app: { id: app.id, name: appDisplayName(app, policy), origin: app.origin },
      actor: { type: "user", id: user.id, email: user.email, label: user.email },
      target: { type: "org_invitation", id: data.invitationId, label: org.name },
      orgId: org.id,
      request,
    });
    return { ok: true };
  });

/** Starts (or restarts) an org's auto-join backfill: the console's "Add matching members now". */
export const requestOrgBackfillFn = createServerFn({ method: "POST" })
  .validator(z.object({ appId: z.string().min(1), orgId: z.string().min(1) }))
  .handler(async ({ data }) => {
    const { app } = await requireAppAdmin(data.appId);
    if (!(await getAppStub(app.id).requestOrgBackfill(data.orgId))) {
      throw new Error("Organization not found");
    }
    return { ok: true };
  });

/**
 * One page of the read-only auto-join check (`checkOrgAutoJoinPage`): counts only. Superadmin only:
 * an auto domain org's counts follow its private domain's app members.
 */
export const checkOrgAutoJoinFn = createServerFn({ method: "POST" })
  .validator(
    z.object({ appId: z.string().min(1), orgId: z.string().min(1), after: z.string().nullable() }),
  )
  .handler(async ({ data }): Promise<{ counts: OrgAutoJoinCheck; next: string | null }> => {
    await requireSuperadmin();
    const app = await getAppStub(data.appId).getConfig();
    if (!app) throw new Error("App not found");
    const org = await getOrgStub(data.orgId).getConfig();
    if (!org || org.appId !== app.id) throw new Error("Organization not found");
    return checkOrgAutoJoinPage(app, await getAppPolicy(app), org.id, data.after);
  });

export const getSuperadminOverviewFn = createServerFn({ method: "GET" }).handler(async () => {
  await requireSuperadmin();
  const registry = getRegistryStub();
  const [users, sessions] = await Promise.all([
    registry.listUsers(100),
    registry.listAllActiveSessions(100),
  ]);

  return { users, sessions };
});

export const listSignupRulesFn = createServerFn({ method: "GET" }).handler(async () => {
  await requireSuperadmin();
  return getRegistryStub().listOrgSignupRules();
});

const ruleId = z.string().min(1).max(100);

export const listSignupTargetsFn = createServerFn({ method: "GET" })
  .validator(z.object({ appId: ruleId }))
  .handler(async ({ data }) => {
    await requireSuperadmin();
    return listSignupTargets(data.appId);
  });

export const saveSignupRuleFn = createServerFn({ method: "POST" })
  .validator(z.object({
    id: ruleId.optional(),
    domain: z.string().min(1).max(254),
    appId: ruleId,
    orgId: ruleId,
    role: z.string().min(1).max(48),
    enabled: z.boolean(),
  }).strict())
  .handler(async ({ data }) => {
    await requireSuperadmin();
    await saveSignupRule(data);
  });

// Disabling must work even if the app is offline or the role was removed.
export const disableSignupRuleFn = createServerFn({ method: "POST" })
  .validator(z.object({ id: ruleId }))
  .handler(async ({ data }) => {
    await requireSuperadmin();
    await getRegistryStub().disableOrgSignupRule(data.id);
  });

export const listWaitlistBypassFn = createServerFn({ method: "GET" }).handler(async () => {
  await requireSuperadmin();
  return { entries: await listWaitlistBypass() };
});

export const addWaitlistBypassFn = createServerFn({ method: "POST" })
  .validator(
    z.object({
      entry: z.string().max(254),
      note: z.string().max(200).optional(),
    }),
  )
  .handler(async ({ data }) => {
    const { user } = await requireSuperadmin();
    return { entries: await addWaitlistBypass({ ...data, createdBy: user.email }) };
  });

export const removeWaitlistBypassFn = createServerFn({ method: "POST" })
  .validator(z.object({ entry: z.string().min(1).max(254) }))
  .handler(async ({ data }) => {
    await requireSuperadmin();
    return { entries: await removeWaitlistBypass(data.entry) };
  });

const auditLogQueryShape = {
  limit: z.number().int().min(1).max(200).optional(),
  beforeCreatedAt: z.number().int().optional(),
  beforeId: z.string().trim().min(1).optional(),
  category: z.enum(AUDIT_LOG_CATEGORIES).optional(),
  action: z.string().trim().max(120).optional(),
  search: z.string().trim().max(200).optional(),
};

const globalAuditLogQuerySchema = z
  .object({
    ...auditLogQueryShape,
    appId: z.string().trim().max(120).optional(),
    signInsOnly: z.boolean().optional(),
  })
  .refine((d) => (d.beforeCreatedAt === undefined) === (d.beforeId === undefined), {
    message: "beforeCreatedAt and beforeId must be provided together",
  });

const appAuditLogQuerySchema = z
  .object({
    ...auditLogQueryShape,
    appId: z.string().min(1),
  })
  .refine((d) => (d.beforeCreatedAt === undefined) === (d.beforeId === undefined), {
    message: "beforeCreatedAt and beforeId must be provided together",
  });

function toPlainAuditLogPage(page: AuditLogPage): AuditLogPage {
  return {
    items: page.items.map((item) => ({
      id: item.id,
      appId: item.appId,
      appName: item.appName,
      appOrigin: item.appOrigin,
      action: item.action,
      category: item.category,
      actorType: item.actorType,
      actorId: item.actorId,
      actorEmail: item.actorEmail,
      actorLabel: item.actorLabel,
      targetType: item.targetType,
      targetId: item.targetId,
      targetLabel: item.targetLabel,
      orgId: item.orgId,
      ipCountry: item.ipCountry,
      userAgent: item.userAgent,
      metadata: { ...item.metadata },
      createdAt: item.createdAt,
    })),
    nextCursor: page.nextCursor
      ? { createdAt: page.nextCursor.createdAt, id: page.nextCursor.id }
      : null,
  };
}

export const getGlobalAuditLogsFn = createServerFn({ method: "GET" })
  .validator(globalAuditLogQuerySchema)
  .handler(async ({ data }): Promise<AuditLogPage> => {
    await requireSuperadmin();
    const page = await queryGlobalAuditLogs({
      limit: data.limit,
      before:
        data.beforeCreatedAt !== undefined && data.beforeId
          ? { createdAt: data.beforeCreatedAt, id: data.beforeId }
          : null,
      category: data.category,
      action: data.action || undefined,
      appId: data.appId || undefined,
      signInsOnly: data.signInsOnly,
      search: data.search || undefined,
    });
    return toPlainAuditLogPage(page);
  });

export const getAppAuditLogsFn = createServerFn({ method: "GET" })
  .validator(appAuditLogQuerySchema)
  .handler(async ({ data }): Promise<AuditLogPage> => {
    const { app } = await requireAppAdmin(data.appId);
    const page = await queryAppAuditLogs(app.id, {
      limit: data.limit,
      before:
        data.beforeCreatedAt !== undefined && data.beforeId
          ? { createdAt: data.beforeCreatedAt, id: data.beforeId }
          : null,
      category: data.category,
      action: data.action || undefined,
      search: data.search || undefined,
    });
    return toPlainAuditLogPage(page);
  });
