import { createServerFn } from "@tanstack/react-start";
import { getRequest, setResponseHeader } from "@tanstack/react-start/server";
import { z } from "zod";
import {
  meetsMinAge,
  normalizePersonNamePart,
  validateDateOfBirth,
} from "./age";
import {
  type AuthUser,
  approveLoginTransferByToken,
  buildClearSessionCookieHeader,
  claimLoginTransfer,
  getSessionFromRequest,
  isValidEmail,
  lookupLoginTransferByToken,
  normalizeEmail,
  pollLoginTransferStatus,
  pollMagicChallengeStatus,
  revokeSessionById,
  rotateLoginTransferToken,
  startLoginTransfer,
  startMagicLinkChallenge,
  updateLoginTransferRememberMe,
  verifyMagicCode,
  verifyMagicLinkToken,
} from "./auth";
import { isLoginTransferToken } from "./login-transfer-core";
import {
  RATE_LIMITS,
  RateLimitError,
  enforceIpRateLimit,
  enforceOriginRateLimit,
  enforceRedirectUrlRateLimit,
} from "./rate-limit";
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
import { getAppConfigByIdCached } from "./config-store";
import { sendWaitlistApprovedEmail } from "./email";
import {
  OAuthClientError,
  createStaticOAuthClient,
  updateStaticOAuthClient,
} from "./oauth-clients";
import { listUserOrgsInApp, provisionAutoJoinOrgs } from "./orgs";
import { checkUsernameAvailability, claimAndPersistAppUsername } from "./username-store";
import {
  OAuthError,
  type OidcAuthorizeRequest,
  type OriginApp,
  buildRedirectUrl,
  evaluateAppAccess,
  evaluateUserAgainstStoredConfig,
  isUserPolicyAdmin,
  issueAuthorizationCode,
  normalizeUserCode,
  resolveOidcClient,
  syncAppActiveConfig,
  validateAuthorizeRequest,
} from "./oidc";
import {
  emailMatchesAdminHashes,
  emailMatchesAllowedDomainHashes,
  hashAdminEmail,
} from "./policy";

async function requireAuth() {
  const request = getRequest();
  const current = await getSessionFromRequest(request);
  if (!current) {
    throw new Error("Unauthorized");
  }
  return { ...current, request };
}

async function requireAppAdmin(appId: string) {
  const auth = await requireAuth();
  const app = await getAppStub(appId).getConfig();
  if (!app) {
    throw new Error("App not found");
  }
  const canManage = await getAppStub(appId).canUserManage(auth.user.email, auth.user.isSuperadmin);
  if (!canManage) {
    throw new Error("Forbidden: only an admin of this app or superadmin can manage it");
  }
  return { ...auth, app };
}

/**
 * Finds all origin policy apps where the signed-in user is an admin
 * (via superadmin, UserDO -> MembershipDO admin role, or matching policy admin_hashes).
 */
async function findManagedAppsForUser(
  user: AuthUser,
): Promise<
  Array<
    OriginApp & {
      waitlistCount: number;
      approvedCount: number;
    }
  >
> {
  const allApps = await getRegistryStub().listApps();
  allApps.sort((a, b) => {
    if (a.id === BOUNCER_SELF_APP_ID) return -1;
    if (b.id === BOUNCER_SELF_APP_ID) return 1;
    return b.createdAt - a.createdAt;
  });

  let managed: OriginApp[];
  if (user.isSuperadmin) {
    managed = allApps;
  } else {
    const memberships = await getUserStub(user.id).listAppMemberships();
    const adminAppIds = new Set(
      memberships
        .filter((m) => m.status === "approved" && m.role === "admin")
        .map((m) => m.appId),
    );

    managed = [];
    for (const app of allApps) {
      if (adminAppIds.has(app.id)) {
        managed.push(app);
        continue;
      }
      if (app.adminHashes.length > 0) {
        if (await emailMatchesAdminHashes(app.origin, user.email, app.adminHashes)) {
          managed.push(app);
        }
      }
    }
  }

  const withCounts = await Promise.all(
    managed.map(async (app) => {
      const counts = await getAppStub(app.id).getCounts();
      return {
        ...app,
        waitlistCount: counts.waitlistCount,
        approvedCount: counts.approvedCount,
      };
    }),
  );

  return withCounts;
}

export const getMeFn = createServerFn({ method: "GET" }).handler(async () => {
  const request = getRequest();
  const issuer = getIssuer(request);
  const current = await getSessionFromRequest(request);
  if (!current) {
    return {
      issuer,
      authenticated: false as const,
      user: null,
      session: null,
      sessions: [],
      consoleAccess: null,
      hasManagedApps: false,
    };
  }

  const selfApp = await ensureBouncerSelfApp(issuer);
  const [bouncerAccess, managedApps, activeSessions] = await Promise.all([
    evaluateAppAccess(selfApp, current.user),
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
  };
});

export const updateProfileFn = createServerFn({ method: "POST" })
  .validator(z.object({ name: z.string().trim().max(100) }))
  .handler(async ({ data }) => {
    const { user } = await requireAuth();
    const nextName = data.name || null;
    await Promise.all([
      getUserStub(user.id).updateName(nextName),
      getRegistryStub().updateUserNameIndex(user.id, nextName),
    ]);
    return { ok: true, name: nextName };
  });

export const logoutFn = createServerFn({ method: "POST" }).handler(async () => {
  const request = getRequest();
  const current = await getSessionFromRequest(request);
  if (current) {
    await revokeSessionById(current.user.id, current.session.id);
  }
  setResponseHeader("Set-Cookie", buildClearSessionCookieHeader(request));
  return { ok: true };
});

export const revokeSessionFn = createServerFn({ method: "POST" })
  .validator(z.object({ sessionId: z.string().min(1) }))
  .handler(async ({ data }) => {
    const { user, session, request } = await requireAuth();
    const target = await getRegistryStub().lookupSessionById(data.sessionId);
    if (!target) {
      throw new Error("Session not found");
    }
    if (!user.isSuperadmin && target.userId !== user.id) {
      throw new Error("Forbidden");
    }
    await revokeSessionById(target.userId, target.sessionId);
    if (target.sessionId === session.id) {
      setResponseHeader("Set-Cookie", buildClearSessionCookieHeader(request));
    }
    return { ok: true, revokedCurrent: target.sessionId === session.id };
  });

export const startMagicLoginFn = createServerFn({ method: "POST" })
  .validator(
    z.object({
      email: z.string().min(3),
      rememberMe: z.boolean().default(false),
      returnTo: z.string().optional(),
      appName: z.string().nullable().optional(),
    }),
  )
  .handler(async ({ data }) => {
    const request = getRequest();
    return startMagicLinkChallenge({
      email: data.email,
      rememberMe: data.rememberMe,
      returnTo: data.returnTo,
      appName: data.appName,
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
    setResponseHeader("Set-Cookie", result.cookieHeader);
    return {
      ok: true,
      email: result.user.email,
      returnTo: result.returnTo,
    };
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
      setResponseHeader("Set-Cookie", res.cookieHeader);
      return {
        status: "authenticated" as const,
        returnTo: res.returnTo,
        email: res.user.email,
      };
    }
    return { status: res.status };
  });

export const completeMagicTokenFn = createServerFn({ method: "POST" })
  .validator(z.object({ token: z.string().min(1) }))
  .handler(async ({ data }) => {
    const request = getRequest();
    const res = await verifyMagicLinkToken({ token: data.token, request });
    setResponseHeader("Set-Cookie", res.cookieHeader);
    return {
      ok: true,
      email: res.user.email,
      returnTo: res.returnTo,
    };
  });

export const startLoginTransferFn = createServerFn({ method: "POST" })
  .validator(
    z.object({
      rememberMe: z.boolean().default(false),
      returnTo: z.string().optional(),
      appName: z.string().nullable().optional(),
    }),
  )
  .handler(async ({ data }) => {
    const request = getRequest();
    return startLoginTransfer({
      rememberMe: data.rememberMe,
      returnTo: data.returnTo,
      appName: data.appName,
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
    return { code: await rotateLoginTransferToken(data) };
  });

export const updateLoginTransferRememberMeFn = createServerFn({ method: "POST" })
  .validator(loginTransferPollerSchema.extend({ rememberMe: z.boolean() }))
  .handler(async ({ data }) => {
    await updateLoginTransferRememberMe(data);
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
      setResponseHeader("Set-Cookie", res.cookieHeader);
      return {
        status: "authenticated" as const,
        returnTo: res.returnTo,
        email: res.user.email,
      };
    }
    return { status: res.status };
  });

export const claimLoginTransferFn = createServerFn({ method: "POST" })
  .validator(z.object({ token: loginTransferTokenSchema }))
  .handler(async ({ data }) => {
    return claimLoginTransfer({ token: data.token, request: getRequest() });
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
    }),
  )
  .handler(async ({ data }) => {
    const { user, request } = await requireAuth();
    return approveLoginTransferByToken({
      token: data.token,
      approve: data.approve,
      user,
      request,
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
  bouncer_policy: z.string().optional(),
  config_id: z.string().optional(),
  organization_id: z.string().optional(),
  resource: z.string().optional(),
  first_name: z.string().optional(),
  last_name: z.string().optional(),
  username: z.string().optional(),
  date_of_birth: z.string().optional(),
});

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
    bouncerPolicy: data.bouncer_policy ?? null,
    configId: data.config_id ?? null,
    organizationId: data.organization_id ?? null,
    resource: data.resource ?? null,
  };
}

export const getAuthorizeContextFn = createServerFn({ method: "POST" })
  .validator(authorizeInputSchema)
  .handler(async ({ data }) => {
    const request = getRequest();
    const params = toOidcAuthorizeRequest(data);

    let client;
    let effectiveScope: string;
    try {
      await enforceIpRateLimit(request, "oauth-authorize", RATE_LIMITS.oauthAuthorizeIp);
      if (params.redirectUri) {
        await enforceRedirectUrlRateLimit(
          request,
          params.redirectUri,
          "authorize",
          RATE_LIMITS.redirectUriAuthorize,
        );
      }
      if (params.clientId) {
        await enforceOriginRateLimit(
          request,
          params.clientId,
          "authorize",
          RATE_LIMITS.originAuthorize,
        );
      }
      client = await resolveOidcClient(
        params.clientId,
        params.redirectUri,
        params.bouncerPolicy,
        params.configId,
        params.resource,
        request,
      );
      const validated = validateAuthorizeRequest(params, client);
      effectiveScope = validated.effectiveScope;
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

    const current = await getSessionFromRequest(request);
    const nowSec = Math.floor(Date.now() / 1000);
    const sessionAgeSec = current ? nowSec - Math.floor(current.session.createdAt / 1000) : Infinity;

    const forceReauth =
      params.prompt === "login" ||
      (params.maxAge !== null && sessionAgeSec > params.maxAge);

    const activeUser = current && !forceReauth ? current.user : null;

    let userOrgs: Array<{
      id: string;
      name: string;
      slug: string;
      role: string;
      roles: string[];
    }> = [];
    let requestedOrgBlocked = false;
    const effectiveRequestedOrgId = params.organizationId ?? client.pinnedOrgId ?? null;
    const orgsEnabled = client.config ? client.config.orgs : client.app.policyConfig.orgs;
    if (activeUser && (orgsEnabled || Boolean(client.resource) || Boolean(effectiveRequestedOrgId))) {
      const canProvisionOrgs =
        (client.config ? !client.config.waitlist : client.app.accessMode !== "waitlist") ||
        (await isUserPolicyAdmin(client.app, activeUser)) ||
        (await emailMatchesAllowedDomainHashes(
          client.app.origin,
          activeUser.email,
          client.app.policyConfig.allowedDomainHashes,
        )) ||
        (await getMembershipStub(client.app.id, activeUser.email).get())?.status === "approved";
      if (canProvisionOrgs) {
        await provisionAutoJoinOrgs(client.app, activeUser);
        const summaries = await listUserOrgsInApp(client.app, activeUser.id, true);
        userOrgs = summaries.map((s) => ({
          id: s.org.id,
          name: s.org.name,
          slug: s.org.slug,
          role: s.membership.role,
          roles: s.membership.roles,
        }));
        if (effectiveRequestedOrgId && !userOrgs.some((o) => o.id === effectiveRequestedOrgId)) {
          requestedOrgBlocked = true;
        }
      }
    }

    const requestName = Boolean(client.config?.requestName);
    const requestUsername = Boolean(client.config?.requestUsername);
    const minAge = client.config?.minAge ?? null;
    const hasDateOfBirth = Boolean(activeUser?.dateOfBirth);
    const ageRequirementMet =
      minAge && activeUser && hasDateOfBirth
        ? meetsMinAge(activeUser.dateOfBirth, minAge)
        : null;
    const existingUsername =
      requestUsername && activeUser
        ? ((await getMembershipStub(client.app.id, activeUser.email).get())?.username ?? null)
        : null;

    return {
      valid: true as const,
      client: {
        appId: client.app.id,
        clientId: client.clientId,
        clientKind: client.clientKind,
        origin: client.origin,
        displayName: client.displayName,
        accessMode: client.config
          ? client.config.waitlist
            ? ("waitlist" as const)
            : ("open" as const)
          : client.app.accessMode,
        allowRememberMe: client.app.allowRememberMe,
        policyHash: client.policy.policyHash,
        orgsEnabled: orgsEnabled || userOrgs.length > 0,
        requestName,
        requestUsername,
        minAge,
      },
      resource: client.resource,
      resourceOrigin: client.resourceOrigin,
      resourceVerified: client.resourceVerified,
      effectiveScope,
      scopes: effectiveScope.split(/\s+/).filter(Boolean),
      forceReauth,
      requestedOrgId: effectiveRequestedOrgId,
      requestedOrgBlocked,
      userOrgs,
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
    }),
  )
  .handler(async ({ data }) => {
    const current = await getSessionFromRequest(getRequest());
    if (!current) {
      throw new Error("Please sign in first");
    }
    return checkUsernameAvailability({
      appId: data.appId,
      username: data.username,
      currentUserId: current.user.id,
    });
  });

export const approveAuthorizeFn = createServerFn({ method: "POST" })
  .validator(authorizeInputSchema)
  .handler(async ({ data }) => {
    const request = getRequest();
    const current = await getSessionFromRequest(request);
    if (!current) {
      throw new Error("Please sign in first");
    }

    const params = toOidcAuthorizeRequest(data);
    await enforceIpRateLimit(request, "oauth-authorize", RATE_LIMITS.oauthAuthorizeIp);
    if (params.redirectUri) {
      await enforceRedirectUrlRateLimit(
        request,
        params.redirectUri,
        "authorize",
        RATE_LIMITS.redirectUriAuthorize,
      );
    }
    if (params.clientId) {
      await enforceOriginRateLimit(
        request,
        params.clientId,
        "authorize",
        RATE_LIMITS.originAuthorize,
      );
    }
    const client = await resolveOidcClient(
      params.clientId,
      params.redirectUri,
      params.bouncerPolicy,
      params.configId,
      params.resource,
      request,
    );
    const { effectiveScope } = validateAuthorizeRequest(params, client);

    const requestName = Boolean(client.config?.requestName);
    const requiredMinAge = client.config?.minAge ?? null;

    let effectiveFirstName = current.user.firstName;
    let effectiveLastName = current.user.lastName;
    let effectiveDob = current.user.dateOfBirth;
    let profileDirty = false;

    if (requestName) {
      const nextFirst = normalizePersonNamePart(
        data.first_name ?? effectiveFirstName ?? "",
        "First name",
      );
      const nextLast = normalizePersonNamePart(
        data.last_name ?? effectiveLastName ?? "",
        "Last name",
      );
      if (nextFirst !== effectiveFirstName || nextLast !== effectiveLastName) {
        effectiveFirstName = nextFirst;
        effectiveLastName = nextLast;
        profileDirty = true;
      }
    }

    if (requiredMinAge) {
      if (!effectiveDob) {
        if (!data.date_of_birth?.trim()) {
          throw new Error("Please enter your date of birth to verify the age requirement.");
        }
        effectiveDob = validateDateOfBirth(data.date_of_birth);
        profileDirty = true;
      }
    }

    if (profileDirty) {
      const updated = await getUserStub(current.user.id).updateProfileDetails({
        firstName: effectiveFirstName,
        lastName: effectiveLastName,
        dateOfBirth: effectiveDob,
      });
      if (updated) {
        effectiveDob = updated.dateOfBirth ?? effectiveDob;
      }
    }

    if (requiredMinAge && !meetsMinAge(effectiveDob, requiredMinAge)) {
      return {
        status: "age_restricted" as const,
        minAge: requiredMinAge,
        appName: client.displayName,
        cancelUrl: buildRedirectUrl(params.redirectUri, {
          error: "access_denied",
          error_description: `You must be at least ${requiredMinAge} years old to access this app`,
          state: params.state,
        }),
      };
    }

    let passthroughWaitlisted = false;
    let requestAdminHash: string | null = null;
    let allowOrgSelection = true;

    if (client.configId && client.config) {
      const isStoredAppAdmin = await getAppStub(client.app.id).canUserManage(
        current.user.email,
        current.user.isSuperadmin,
      );
      if (isStoredAppAdmin && client.configId !== client.app.activeConfigId) {
        const cfgRec = await getAppConfigByIdCached(client.configId);
        if (cfgRec) {
          await syncAppActiveConfig(client.app, cfgRec);
        }
      }

      const isAuthoritative = isStoredAppAdmin || client.app.activeConfigId === client.configId;
      if (isAuthoritative) {
        const decision = await evaluateAppAccess(client.app, current.user);
        passthroughWaitlisted =
          decision.status === "waitlisted" && client.config.waitlistMode === "app";
        if (!decision.allowed && !passthroughWaitlisted) {
          const blockedStatus: "waitlisted" | "denied" =
            decision.status === "denied" ? "denied" : "waitlisted";
          return {
            status: blockedStatus,
            appName: client.displayName,
            cancelUrl: buildRedirectUrl(params.redirectUri, {
              error: "access_denied",
              error_description:
                blockedStatus === "waitlisted"
                  ? "User is on the waitlist pending admin approval"
                  : "Access denied by app admin",
              state: params.state,
            }),
          };
        }
      } else {
        // Unsynced new config (or untrusted config_id): evaluate without polluting AppDO/MembershipDO
        const decision = await evaluateUserAgainstStoredConfig(
          client.app,
          client.config,
          current.user.email,
        );
        passthroughWaitlisted = decision.passthroughWaitlisted;
        allowOrgSelection = decision.allowed && !decision.isConfigAdmin;
        if (!decision.allowed && !passthroughWaitlisted) {
          const blockedStatus: "waitlisted" | "denied" =
            decision.status === "denied" ? "denied" : "waitlisted";
          return {
            status: blockedStatus,
            appName: client.displayName,
            cancelUrl: buildRedirectUrl(params.redirectUri, {
              error: "access_denied",
              error_description:
                blockedStatus === "waitlisted"
                  ? "User is on the waitlist pending admin approval"
                  : "Access denied by app admin",
              state: params.state,
            }),
          };
        }
      }
    } else if (client.config) {
      // Origin-verified RFC 9728 Protected Resource Metadata inline bouncer config
      const decision = await evaluateUserAgainstStoredConfig(
        client.app,
        client.config,
        current.user.email,
      );
      passthroughWaitlisted = decision.passthroughWaitlisted;
      if (!decision.allowed && !passthroughWaitlisted) {
        const blockedStatus: "waitlisted" | "denied" =
          decision.status === "denied" ? "denied" : "waitlisted";
        return {
          status: blockedStatus,
          appName: client.displayName,
          cancelUrl: buildRedirectUrl(params.redirectUri, {
            error: "access_denied",
            error_description:
              blockedStatus === "waitlisted"
                ? "User is on the waitlist pending admin approval"
                : "Access denied by app admin",
            state: params.state,
          }),
        };
      }
    } else if (client.clientKind !== "origin" || client.resource) {
      // Non-origin OAuth 2.1 / MCP client or cross-origin resource flow without verified config:
      // evaluate existing membership status without mutating AppDO adminHashes.
      const decision = await evaluateAppAccess(client.app, current.user);
      passthroughWaitlisted =
        decision.status === "waitlisted" && client.app.policyConfig.waitlistMode === "app";
      if (!decision.allowed && !passthroughWaitlisted) {
        const blockedStatus: "waitlisted" | "denied" =
          decision.status === "denied" ? "denied" : "waitlisted";
        return {
          status: blockedStatus,
          appName: client.displayName,
          cancelUrl: buildRedirectUrl(params.redirectUri, {
            error: "access_denied",
            error_description:
              blockedStatus === "waitlisted"
                ? "User is on the waitlist pending admin approval"
                : "Access denied by app admin",
            state: params.state,
          }),
        };
      }
    } else {
      const requestAdminHashes = client.policy.policy.admin_hashes;
      const [requestAdminMatched, isStoredAppAdmin] = await Promise.all([
        emailMatchesAdminHashes(client.origin, current.user.email, requestAdminHashes),
        getAppStub(client.app.id).canUserManage(current.user.email, current.user.isSuperadmin),
      ]);

      // When a verified app admin signs in with an updated admins list, sync AppDO.adminHashes safely
      if (
        isStoredAppAdmin &&
        JSON.stringify(requestAdminHashes) !== JSON.stringify(client.app.adminHashes)
      ) {
        await getAppStub(client.app.id).syncAdminHashes(requestAdminHashes);
      }

      requestAdminHash = requestAdminMatched
        ? await hashAdminEmail(client.origin, current.user.email)
        : null;

      if (requestAdminMatched && !isStoredAppAdmin) {
        allowOrgSelection = false;
      } else {
        const decision = await evaluateAppAccess(client.app, current.user);
        passthroughWaitlisted =
          decision.status === "waitlisted" && client.app.policyConfig.waitlistMode === "app";
        if (!decision.allowed && !passthroughWaitlisted) {
          const blockedStatus: "waitlisted" | "denied" =
            decision.status === "denied" ? "denied" : "waitlisted";
          return {
            status: blockedStatus,
            appName: client.displayName,
            cancelUrl: buildRedirectUrl(params.redirectUri, {
              error: "access_denied",
              error_description:
                blockedStatus === "waitlisted"
                  ? "User is on the waitlist pending admin approval"
                  : "Access denied by app admin",
              state: params.state,
            }),
          };
        }
      }
    }

    let selectedOrgId: string | null = null;
    const effectiveRequestedOrgId = params.organizationId ?? client.pinnedOrgId ?? null;
    const orgsEnabled = client.config ? client.config.orgs : client.app.policyConfig.orgs;
    if (
      !passthroughWaitlisted &&
      allowOrgSelection &&
      (orgsEnabled || Boolean(client.resource) || Boolean(effectiveRequestedOrgId))
    ) {
      await provisionAutoJoinOrgs(client.app, current.user);
      const summaries = await listUserOrgsInApp(client.app, current.user.id, true);
      if (effectiveRequestedOrgId) {
        const match = summaries.find((s) => s.org.id === effectiveRequestedOrgId);
        if (!match) {
          throw new Error("You are not an active member of the requested organization.");
        }
        selectedOrgId = match.org.id;
      } else if (summaries.length === 1) {
        // WorkOS behavior: automatically select when user belongs to exactly 1 org
        selectedOrgId = summaries[0].org.id;
      } else if (summaries.length > 1) {
        throw new Error("Please choose an organization to continue.");
      }
    }

    if (client.config?.requestUsername) {
      const currentMem = await getMembershipStub(client.app.id, current.user.email).get();
      const desiredUsername = data.username?.trim() || currentMem?.username || "";
      await claimAndPersistAppUsername({
        appId: client.app.id,
        email: current.user.email,
        userId: current.user.id,
        username: desiredUsername,
      });
    }

    const code = await issueAuthorizationCode({
      client,
      user: current.user,
      orgId: selectedOrgId,
      configId: client.configId,
      adminHash: requestAdminHash,
      resource: client.resource,
      redirectUri: params.redirectUri,
      scope: effectiveScope,
      nonce: params.nonce,
      codeChallenge: params.codeChallenge!,
      codeChallengeMethod: params.codeChallengeMethod!,
      authTimeSec: Math.floor(current.session.createdAt / 1000),
      rememberMe: current.session.rememberMe,
    });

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

    return {
      valid: true as const,
      invitationId: inv.id,
      email: inv.email,
      orgId: org.id,
      orgName: org.name,
      appName: app.name,
      appOrigin: app.origin,
      roleSlugs: inv.roleSlugs,
      expiresAt: inv.expiresAt,
    };
  });

export const acceptInvitationFn = createServerFn({ method: "POST" })
  .validator(z.object({ token: z.string().min(1) }))
  .handler(async ({ data }) => {
    const { user } = await requireAuth();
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

    // Activate atomic org membership AND approve app-level access if app has a waitlist
    await Promise.all([
      getOrgMembershipStub(app.id, org.id, user.email).upsertOrgMembership({
        appId: app.id,
        orgId: org.id,
        email: user.email,
        userId: user.id,
        status: "active",
        roles: inv.roleSlugs,
      }),
      getMembershipStub(app.id, user.email).inviteOrApprove({
        appId: app.id,
        email: user.email,
        userId: user.id,
        role: inv.roleSlugs.includes("admin") ? "admin" : "member",
        note: `Invited to ${org.name}`,
      }),
    ]);

    return {
      ok: true,
      orgId: org.id,
      orgName: org.name,
      appName: app.name,
      appOrigin: app.origin,
      roleSlugs: inv.roleSlugs,
    };
  });

export const getDeviceCodeContextFn = createServerFn({ method: "POST" })
  .validator(z.object({ userCode: z.string().min(4) }))
  .handler(async ({ data }) => {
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
    if (row.status !== "pending") {
      return { valid: false as const, error: "This device code has already been used." };
    }

    const [app, cfgRec, current] = await Promise.all([
      getAppStub(row.appId).getConfig(),
      row.configId ? getAppConfigByIdCached(row.configId) : Promise.resolve(null),
      getSessionFromRequest(getRequest()),
    ]);
    if (!app) {
      return { valid: false as const, error: "App not found." };
    }

    const requestName = Boolean(cfgRec?.config.requestName);
    const requestUsername = Boolean(cfgRec?.config.requestUsername);
    const minAge = cfgRec?.config.minAge ?? null;
    const hasDateOfBirth = Boolean(current?.user.dateOfBirth);
    const ageRequirementMet =
      minAge && current?.user && hasDateOfBirth
        ? meetsMinAge(current.user.dateOfBirth, minAge)
        : null;
    const userUsername =
      requestUsername && current?.user
        ? ((await getMembershipStub(app.id, current.user.email).get())?.username ?? null)
        : null;

    return {
      valid: true as const,
      appId: app.id,
      userCode: row.userCode,
      origin: row.clientId,
      appName: app.name,
      accessMode: cfgRec ? (cfgRec.config.waitlist ? ("waitlist" as const) : ("open" as const)) : app.accessMode,
      allowRememberMe: app.allowRememberMe,
      offlineAccess: row.scope.split(/\s+/).includes("offline_access"),
      requestName,
      requestUsername,
      minAge,
      userFirstName: current?.user.firstName ?? null,
      userLastName: current?.user.lastName ?? null,
      userUsername,
      userHasDateOfBirth: hasDateOfBirth,
      ageRequirementMet,
    };
  });

export const approveDeviceCodeFn = createServerFn({ method: "POST" })
  .validator(
    z.object({
      userCode: z.string().min(4),
      approve: z.boolean().default(true),
      first_name: z.string().optional(),
      last_name: z.string().optional(),
      username: z.string().optional(),
      date_of_birth: z.string().optional(),
    }),
  )
  .handler(async ({ data }) => {
    const { user, session } = await requireAuth();
    const registry = getRegistryStub();
    const normalized = normalizeUserCode(data.userCode);

    const row = await registry.getDeviceCodeByUserCode(normalized);
    if (!row || row.expiresAt <= Date.now() || row.status !== "pending") {
      throw new Error("Device code is invalid, expired, or already used.");
    }

    if (!data.approve) {
      await registry.updateDeviceCodeStatus({
        deviceCodeHash: row.deviceCodeHash,
        fromStatus: "pending",
        toStatus: "denied",
        userId: user.id,
      });
      return { status: "denied" as const };
    }

    const app = await getAppStub(row.appId).getConfig();
    if (!app) {
      throw new Error("App not found");
    }

    let requestAdminHash: string | null = null;
    if (row.configId) {
      const cfgRec = await getAppConfigByIdCached(row.configId);
      if (!cfgRec) {
        throw new Error("Configuration not found");
      }

      const requestName = Boolean(cfgRec.config.requestName);
      const requiredMinAge = cfgRec.config.minAge ?? null;
      let effectiveFirstName = user.firstName;
      let effectiveLastName = user.lastName;
      let effectiveDob = user.dateOfBirth;
      let profileDirty = false;

      if (requestName) {
        const nextFirst = normalizePersonNamePart(
          data.first_name ?? effectiveFirstName ?? "",
          "First name",
        );
        const nextLast = normalizePersonNamePart(
          data.last_name ?? effectiveLastName ?? "",
          "Last name",
        );
        if (nextFirst !== effectiveFirstName || nextLast !== effectiveLastName) {
          effectiveFirstName = nextFirst;
          effectiveLastName = nextLast;
          profileDirty = true;
        }
      }
      if (requiredMinAge && !effectiveDob) {
        if (!data.date_of_birth?.trim()) {
          throw new Error("Please enter your date of birth to verify the age requirement.");
        }
        effectiveDob = validateDateOfBirth(data.date_of_birth);
        profileDirty = true;
      }
      if (profileDirty) {
        const updated = await getUserStub(user.id).updateProfileDetails({
          firstName: effectiveFirstName,
          lastName: effectiveLastName,
          dateOfBirth: effectiveDob,
        });
        if (updated) {
          effectiveDob = updated.dateOfBirth ?? effectiveDob;
        }
      }
      if (requiredMinAge && !meetsMinAge(effectiveDob, requiredMinAge)) {
        await registry.updateDeviceCodeStatus({
          deviceCodeHash: row.deviceCodeHash,
          fromStatus: "pending",
          toStatus: "denied",
          userId: user.id,
        });
        return {
          status: "age_restricted" as const,
          minAge: requiredMinAge,
          appName: app.name,
        };
      }
      const isStoredAppAdmin = await getAppStub(app.id).canUserManage(
        user.email,
        user.isSuperadmin,
      );
      if (isStoredAppAdmin && cfgRec.id !== app.activeConfigId) {
        await syncAppActiveConfig(app, cfgRec);
      }
      const isAuthoritative = isStoredAppAdmin || app.activeConfigId === cfgRec.id;
      if (isAuthoritative) {
        const decision = await evaluateAppAccess(app, user);
        const passthroughWaitlisted =
          decision.status === "waitlisted" && cfgRec.config.waitlistMode === "app";
        if (!decision.allowed && !passthroughWaitlisted) {
          const nextStatus: "waitlisted" | "denied" =
            decision.status === "denied" ? "denied" : "waitlisted";
          await registry.updateDeviceCodeStatus({
            deviceCodeHash: row.deviceCodeHash,
            fromStatus: "pending",
            toStatus: nextStatus,
            userId: user.id,
          });
          return { status: nextStatus, appName: app.name };
        }
      } else {
        const decision = await evaluateUserAgainstStoredConfig(app, cfgRec.config, user.email);
        if (!decision.allowed && !decision.passthroughWaitlisted) {
          const nextStatus: "waitlisted" | "denied" =
            decision.status === "denied" ? "denied" : "waitlisted";
          await registry.updateDeviceCodeStatus({
            deviceCodeHash: row.deviceCodeHash,
            fromStatus: "pending",
            toStatus: nextStatus,
            userId: user.id,
          });
          return { status: nextStatus, appName: app.name };
        }
      }
      if (cfgRec.config.requestUsername) {
        const currentMem = await getMembershipStub(app.id, user.email).get();
        const desiredUsername = data.username?.trim() || currentMem?.username || "";
        await claimAndPersistAppUsername({
          appId: app.id,
          email: user.email,
          userId: user.id,
          username: desiredUsername,
        });
      }
    } else {
      const [requestAdminMatched, isStoredAppAdmin] = await Promise.all([
        emailMatchesAdminHashes(app.origin, user.email, row.requestAdminHashes),
        getAppStub(app.id).canUserManage(user.email, user.isSuperadmin),
      ]);
      if (
        isStoredAppAdmin &&
        JSON.stringify(row.requestAdminHashes) !== JSON.stringify(app.adminHashes)
      ) {
        await getAppStub(app.id).syncAdminHashes(row.requestAdminHashes);
      }
      requestAdminHash = requestAdminMatched
        ? await hashAdminEmail(app.origin, user.email)
        : null;

      if (!(requestAdminMatched && !isStoredAppAdmin)) {
        const decision = await evaluateAppAccess(app, user);
        const passthroughWaitlisted =
          decision.status === "waitlisted" && app.policyConfig.waitlistMode === "app";
        if (!decision.allowed && !passthroughWaitlisted) {
          const nextStatus: "waitlisted" | "denied" =
            decision.status === "denied" ? "denied" : "waitlisted";
          await registry.updateDeviceCodeStatus({
            deviceCodeHash: row.deviceCodeHash,
            fromStatus: "pending",
            toStatus: nextStatus,
            userId: user.id,
          });
          return { status: nextStatus, appName: app.name };
        }
      }
    }

    await registry.updateDeviceCodeStatus({
      deviceCodeHash: row.deviceCodeHash,
      fromStatus: "pending",
      toStatus: "approved",
      userId: user.id,
      authTime: Math.floor(session.createdAt / 1000),
      adminHash: requestAdminHash,
    });

    return { status: "approved" as const, appName: app.name };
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
    })),
  };
});

export const getAppDetailFn = createServerFn({ method: "GET" })
  .validator(z.object({ appId: z.string().min(1) }))
  .handler(async ({ data }) => {
    const { app, request } = await requireAppAdmin(data.appId);
    const [members, orgs, oauthClients] = await Promise.all([
      getAppStub(app.id).listMembers(),
      getAppStub(app.id).listOrgRefs(),
      getRegistryStub().listOAuthClients({ appId: app.id, registrationType: "static" }),
    ]);

    return {
      issuer: getIssuer(request),
      app: {
        id: app.id,
        origin: app.origin,
        policyHash: app.policyHash,
        adminCount: app.adminHashes.length,
        isSystemApp: app.id === BOUNCER_SELF_APP_ID,
        name: app.name,
        accessMode: app.accessMode,
        allowRememberMe: app.allowRememberMe,
        createdAt: app.createdAt,
        updatedAt: app.updatedAt,
      },
      members: members.map((m) => ({
        id: m.id,
        email: m.email,
        userId: m.userId,
        status: m.status,
        role: m.role,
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
    const { app, user } = await requireAppAdmin(data.appId);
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
    const { app } = await requireAppAdmin(data.appId);
    const existing = await getRegistryStub().getOAuthClient(data.clientId);
    if (!existing || existing.registrationType !== "static" || existing.appId !== app.id) {
      throw new Error("OAuth client not found");
    }
    try {
      const { client, clientSecret } = await updateStaticOAuthClient(existing, {
        rotateSecret: true,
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
    const { app } = await requireAppAdmin(data.appId);
    const existing = await getRegistryStub().getOAuthClient(data.clientId);
    if (!existing || existing.registrationType !== "static" || existing.appId !== app.id) {
      throw new Error("OAuth client not found");
    }
    await getRegistryStub().deleteOAuthClient(existing.clientId);
    return { ok: true };
  });

export const updateAppFn = createServerFn({ method: "POST" })
  .validator(
    z.object({
      appId: z.string().min(1),
      name: z.string().trim().min(1).max(80),
      allowRememberMe: z.boolean(),
    }),
  )
  .handler(async ({ data }) => {
    const { app } = await requireAppAdmin(data.appId);
    await getAppStub(app.id).updateConfig({
      name: data.name,
      allowRememberMe: data.allowRememberMe,
    });
    return { ok: true };
  });

export const deleteAppFn = createServerFn({ method: "POST" })
  .validator(z.object({ appId: z.string().min(1) }))
  .handler(async ({ data }) => {
    const { app } = await requireAppAdmin(data.appId);
    if (app.id === BOUNCER_SELF_APP_ID) {
      throw new Error("The built-in Bouncer system app cannot be deleted.");
    }
    await getRegistryStub().deleteApp(app.id);
    return { ok: true };
  });

export const inviteMemberFn = createServerFn({ method: "POST" })
  .validator(
    z.object({
      appId: z.string().min(1),
      email: z.string().min(3),
      role: z.enum(["member", "admin"]).default("member"),
      note: z.string().trim().max(200).optional(),
      notifyEmail: z.boolean().default(true),
    }),
  )
  .handler(async ({ data }) => {
    const { app, request } = await requireAppAdmin(data.appId);
    const email = normalizeEmail(data.email);
    if (!isValidEmail(email)) {
      throw new Error("Please enter a valid email address.");
    }

    const existingUser = await getRegistryStub().findUserByEmail(email);

    await getMembershipStub(app.id, email).inviteOrApprove({
      appId: app.id,
      email,
      userId: existingUser?.id ?? null,
      role: data.role,
      note: data.note,
    });

    if (data.notifyEmail) {
      await sendWaitlistApprovedEmail({
        to: email,
        appName: app.name,
        appUrl: app.origin,
        bouncerUrl: getIssuer(request),
      });
    }

    return { ok: true, email };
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
    const { app, request } = await requireAppAdmin(data.appId);
    const member = await getAppStub(app.id).findMemberById(data.memberId);
    if (!member) {
      throw new Error("Member not found");
    }

    const updated = await getMembershipStub(app.id, member.email).setStatus(data.status);
    if (!updated) {
      throw new Error("Member not found");
    }

    if (
      data.status === "approved" &&
      updated.previousStatus !== "approved" &&
      data.notifyEmail
    ) {
      await sendWaitlistApprovedEmail({
        to: member.email,
        appName: app.name,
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
    const { app } = await requireAppAdmin(data.appId);
    const member = await getAppStub(app.id).findMemberById(data.memberId);
    if (member) {
      await getMembershipStub(app.id, member.email).remove();
    }
    return { ok: true };
  });

export const getSuperadminOverviewFn = createServerFn({ method: "GET" }).handler(async () => {
  const { user } = await requireAuth();
  if (!user.isSuperadmin) {
    throw new Error("Forbidden: superadmin access required");
  }
  const registry = getRegistryStub();
  const [users, sessions] = await Promise.all([
    registry.listUsers(100),
    registry.listAllActiveSessions(100),
  ]);

  return { users, sessions };
});
