import type { UserProfileRecord } from "@/do/types";
import { randomId, randomToken, sha256Base64Url } from "./crypto";
import { getRegistryStub, getUserStub, isSuperadminEmail } from "./db";
import type { SessionAuthMethod } from "./impersonation-core";

/**
 * Bouncer sessions as records: created at sign-in, found again by their token, revoked. Which
 * sessions a browser holds (its cookies) is accounts.ts.
 */

export const REMEMBER_ME_TTL_MS = 30 * 24 * 60 * 60 * 1000; // 30 days
export const EPHEMERAL_SESSION_TTL_MS = 2 * 60 * 60 * 1000; // 2 hours

export interface AuthUser {
  id: string;
  email: string;
  name: string | null;
  firstName: string | null;
  lastName: string | null;
  dateOfBirth: string | null;
  isSuperadmin: boolean;
  createdAt: number;
  lastLoginAt: number;
}

export interface AuthSession {
  id: string;
  userId: string;
  rememberMe: boolean;
  userAgent: string | null;
  ipCountry: string | null;
  /** How the session was created; null on sessions from before it was recorded. */
  authMethod: SessionAuthMethod | null;
  createdAt: number;
  lastSeenAt: number;
  expiresAt: number;
}

export interface SessionWithUser {
  session: AuthSession;
  user: AuthUser;
}

export function authUserFromProfile(profile: UserProfileRecord): AuthUser {
  return {
    id: profile.id,
    email: profile.email,
    name: profile.name,
    firstName: profile.firstName ?? null,
    lastName: profile.lastName ?? null,
    dateOfBirth: profile.dateOfBirth ?? null,
    isSuperadmin: isSuperadminEmail(profile.email),
    createdAt: profile.createdAt,
    lastLoginAt: profile.lastLoginAt,
  };
}

/** Starts a session for `user`; its raw token is returned once, for the browser's cookie. */
export async function createSession(params: {
  user: AuthUser;
  rememberMe: boolean;
  /** How the user proved who they are (only a direct email proof can start an impersonation). */
  authMethod: SessionAuthMethod;
  request?: Request;
}): Promise<{ session: AuthSession; rawToken: string }> {
  const now = Date.now();
  const ttl = params.rememberMe ? REMEMBER_ME_TTL_MS : EPHEMERAL_SESSION_TTL_MS;
  const expiresAt = now + ttl;
  const id = randomId("ses_", 12);
  const rawToken = randomToken(32);
  const tokenHash = await sha256Base64Url(rawToken);
  const userAgent = params.request?.headers.get("user-agent")?.slice(0, 240) ?? null;
  const ipCountry =
    params.request?.headers.get("cf-ipcountry") ??
    (params.request as { cf?: { country?: string } } | undefined)?.cf?.country ??
    null;

  const session = await getUserStub(params.user.id).createSession({
    id,
    tokenHash,
    rememberMe: params.rememberMe,
    userAgent,
    ipCountry,
    authMethod: params.authMethod,
    createdAt: now,
    expiresAt,
  });

  await getRegistryStub().registerSessionIndex({
    tokenHash,
    sessionId: id,
    userId: params.user.id,
    userEmail: params.user.email,
    rememberMe: params.rememberMe,
    userAgent,
    ipCountry,
    createdAt: now,
    expiresAt,
  });

  return { session, rawToken };
}

/** The live (unexpired, unrevoked) session a raw token belongs to, with its user. */
export async function verifySessionToken(rawToken: string): Promise<SessionWithUser | null> {
  const tokenHash = await sha256Base64Url(rawToken);
  const idx = await getRegistryStub().lookupSessionByTokenHash(tokenHash);
  if (!idx) return null;
  const verified = await getUserStub(idx.userId).verifySession(tokenHash);
  if (!verified) return null;
  return { session: verified.session, user: authUserFromProfile(verified.profile) };
}

export async function revokeSessionById(userId: string, sessionId: string): Promise<void> {
  await Promise.all([
    getUserStub(userId).revokeSession(sessionId),
    getRegistryStub().markSessionRevoked(sessionId),
  ]);
}
