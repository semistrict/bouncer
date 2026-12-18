import { DurableObject } from "cloudflare:workers";
import { and, desc, eq, gt, isNotNull, isNull, lte, or, sql } from "drizzle-orm";
import { type DrizzleSqliteDODatabase, drizzle } from "drizzle-orm/durable-sqlite";
import { migrate } from "drizzle-orm/durable-sqlite/migrator";
import type { SessionAuthMethod } from "@/lib/impersonation-core";
import { decideRefreshRotation } from "@/lib/refresh-rotation";
import { isTemporaryUserId } from "@/lib/temporary-account-core";
import migrations from "./migrations/user/migrations.js";
import * as schema from "./schema/user";
import {
  type AuthCodeRecord,
  type DeviceBinding,
  type HandoffCodeRecord,
  type MembershipRecord,
  type OrgMembershipRecord,
  type RefreshTokenRecord,
  type SessionRecord,
  type UserDeviceRecord,
  type UserProfileRecord,
} from "./types";

function toProfile(row: typeof schema.profile.$inferSelect): UserProfileRecord {
  return {
    id: row.id,
    email: row.email,
    name: row.name,
    firstName: row.firstName ?? null,
    lastName: row.lastName ?? null,
    dateOfBirth: row.dateOfBirth ?? null,
    createdAt: row.createdAt,
    lastLoginAt: row.lastLoginAt,
  };
}

function toSession(
  userId: string,
  row: typeof schema.sessions.$inferSelect,
): SessionRecord {
  return {
    id: row.id,
    userId,
    rememberMe: row.rememberMe === 1,
    userAgent: row.userAgent,
    ipCountry: row.ipCountry,
    authMethod: (row.authMethod as SessionAuthMethod | null) ?? null,
    createdAt: row.createdAt,
    lastSeenAt: row.lastSeenAt,
    expiresAt: row.expiresAt,
  };
}

function parseStringArray(raw: string | null | undefined): string[] {
  if (!raw) return [];
  try {
    const parsed: unknown = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.filter((v): v is string => typeof v === "string") : [];
  } catch {
    return [];
  }
}

function toRefreshTokenRecord(
  row: typeof schema.refreshTokens.$inferSelect,
  device: DeviceBinding | null,
): RefreshTokenRecord {
  return {
    tokenHash: row.tokenHash,
    clientId: row.clientId,
    appId: row.appId,
    orgId: row.orgId ?? null,
    resource: row.resource ?? null,
    additionalResources: parseStringArray(row.additionalResourcesJson),
    publicClient: row.publicClient === 1,
    nameConsent: row.nameConsent === 1,
    authTime: row.authTime ?? null,
    familyId: row.familyId ?? row.tokenHash,
    rotatedAt: row.rotatedAt ?? null,
    scope: row.scope,
    expiresAt: row.expiresAt,
    createdAt: row.createdAt,
    device,
    impersonationId: row.impersonationId ?? null,
    temporaryAccountId: row.temporaryAccountId ?? null,
  };
}

function toAuthCodeRecord(row: typeof schema.authCodes.$inferSelect): AuthCodeRecord {
  return {
    codeHash: row.codeHash,
    clientId: row.clientId,
    appId: row.appId,
    orgId: row.orgId ?? null,
    resource: row.resource ?? null,
    additionalResources: parseStringArray(row.additionalResourcesJson),
    redirectUri: row.redirectUri,
    scope: row.scope,
    nonce: row.nonce ?? null,
    codeChallenge: row.codeChallenge,
    authTime: row.authTime,
    shareName: row.shareName === 1,
    impersonationId: row.impersonationId ?? null,
    expiresAt: row.expiresAt,
    consumedAt: row.consumedAt ?? null,
  };
}

function toHandoffCodeRecord(row: typeof schema.handoffCodes.$inferSelect): HandoffCodeRecord {
  return {
    codeHash: row.codeHash,
    primaryClientId: row.primaryClientId,
    targetClientId: row.targetClientId,
    targetAppId: row.targetAppId,
    orgId: row.orgId ?? null,
    scope: row.scope,
    authTime: row.authTime,
    shareName: row.shareName === 1,
    expiresAt: row.expiresAt,
    consumedAt: row.consumedAt ?? null,
  };
}

/**
 * How long a device removal is remembered: longer than any device code lives, so a code approved
 * before the removal can never be redeemed after it.
 */
const DEVICE_REMOVAL_RETENTION_MS = 60 * 60 * 1000;

/**
 * Per-user Durable Object keyed by `userId`.
 * Holds the user's global profile across all apps, their sessions, their authorization codes,
 * their refresh tokens (with remembered active orgId), and pointer references
 * (`appRefs`, `orgRefs`) to shared MembershipDO instances.
 */
export class UserDO extends DurableObject<Env> {
  private readonly db: DrizzleSqliteDODatabase<typeof schema>;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.db = drizzle(ctx.storage, { schema });
    ctx.blockConcurrencyWhile(async () => {
      await migrate(this.db, migrations);
    });
  }

  async upsertProfile(input: {
    id: string;
    email: string;
    name?: string | null;
    createdAt?: number;
    touchLogin?: boolean;
  }): Promise<UserProfileRecord> {
    const email = input.email.trim().toLowerCase();
    const now = Date.now();
    const existing = this.db.select().from(schema.profile).limit(1).get();

    if (existing) {
      const nextLastLogin = input.touchLogin ? now : existing.lastLoginAt;
      if (input.touchLogin) {
        this.db
          .update(schema.profile)
          .set({ lastLoginAt: nextLastLogin })
          .where(eq(schema.profile.id, existing.id))
          .run();
      }
      return {
        ...toProfile(existing),
        lastLoginAt: nextLastLogin,
      };
    }

    const createdAt = input.createdAt ?? now;
    this.db
      .insert(schema.profile)
      .values({
        id: input.id,
        email,
        name: input.name ?? null,
        createdAt,
        lastLoginAt: now,
      })
      .run();

    return {
      id: input.id,
      email,
      name: input.name ?? null,
      firstName: null,
      lastName: null,
      dateOfBirth: null,
      createdAt,
      lastLoginAt: now,
    };
  }

  async getProfile(): Promise<UserProfileRecord | null> {
    const row = this.db.select().from(schema.profile).limit(1).get();
    return row ? toProfile(row) : null;
  }

  /** Who the user is and their verified email, and nothing else (no names, no date of birth). */
  async getIdentity(): Promise<{ id: string; email: string } | null> {
    return (
      this.db
        .select({ id: schema.profile.id, email: schema.profile.email })
        .from(schema.profile)
        .limit(1)
        .get() ?? null
    );
  }

  async updateName(name: string | null): Promise<UserProfileRecord | null> {
    const existing = this.db.select().from(schema.profile).limit(1).get();
    if (!existing) return null;
    this.db
      .update(schema.profile)
      .set({ name })
      .where(eq(schema.profile.id, existing.id))
      .run();
    return { ...toProfile(existing), name };
  }

  /**
   * Updates first/last name and (one-time) date of birth on the user's private profile.
   * Date of birth is locked once saved so an underage user cannot alter it to bypass an age gate.
   */
  async updateProfileDetails(input: {
    firstName?: string | null;
    lastName?: string | null;
    dateOfBirth?: string | null;
  }): Promise<UserProfileRecord | null> {
    const existing = this.db.select().from(schema.profile).limit(1).get();
    if (!existing) return null;

    const nextFirstName =
      input.firstName !== undefined ? input.firstName : (existing.firstName ?? null);
    const nextLastName =
      input.lastName !== undefined ? input.lastName : (existing.lastName ?? null);

    let nextDob = existing.dateOfBirth ?? null;
    if (input.dateOfBirth !== undefined && input.dateOfBirth !== null) {
      if (existing.dateOfBirth && existing.dateOfBirth !== input.dateOfBirth) {
        // Ignore attempts to overwrite an already-recorded DOB
        nextDob = existing.dateOfBirth;
      } else if (!existing.dateOfBirth) {
        nextDob = input.dateOfBirth;
      }
    }

    const fullName = [nextFirstName, nextLastName].filter(Boolean).join(" ").trim();
    const nextName = fullName || existing.name;

    this.db
      .update(schema.profile)
      .set({
        firstName: nextFirstName,
        lastName: nextLastName,
        name: nextName,
        dateOfBirth: nextDob,
      })
      .where(eq(schema.profile.id, existing.id))
      .run();

    return {
      ...toProfile(existing),
      firstName: nextFirstName,
      lastName: nextLastName,
      name: nextName,
      dateOfBirth: nextDob,
    };
  }

  async registerAppRef(input: { appId: string; membershipKey: string }): Promise<void> {
    const now = Date.now();
    this.db
      .insert(schema.appRefs)
      .values({
        appId: input.appId,
        membershipKey: input.membershipKey,
        addedAt: now,
      })
      .onConflictDoUpdate({
        target: schema.appRefs.appId,
        set: { membershipKey: input.membershipKey },
      })
      .run();
  }

  async removeAppRef(appId: string): Promise<void> {
    this.db.delete(schema.appRefs).where(eq(schema.appRefs.appId, appId)).run();
  }

  async listAppMemberships(): Promise<MembershipRecord[]> {
    const refs = this.db.select().from(schema.appRefs).all();
    if (refs.length === 0) return [];
    const results = await Promise.all(
      refs.map((ref) => this.env.MEMBERSHIP_DO.getByName(ref.membershipKey).get()),
    );
    const active: MembershipRecord[] = [];
    for (const r of results) {
      if (r !== null) {
        active.push({
          id: r.id,
          appId: r.appId,
          orgId: r.orgId ?? null,
          email: r.email,
          userId: r.userId,
          status: r.status,
          note: r.note,
          createdAt: r.createdAt,
          updatedAt: r.updatedAt,
        });
      }
    }
    return active;
  }

  // --- Organization Membership Pointer Refs ---

  async registerOrgRef(input: {
    orgId: string;
    appId: string;
    membershipKey: string;
  }): Promise<void> {
    this.db
      .insert(schema.orgRefs)
      .values({
        orgId: input.orgId,
        appId: input.appId,
        membershipKey: input.membershipKey,
        addedAt: Date.now(),
      })
      .onConflictDoUpdate({
        target: schema.orgRefs.orgId,
        set: { membershipKey: input.membershipKey },
      })
      .run();
  }

  async removeOrgRef(orgId: string): Promise<void> {
    this.db.delete(schema.orgRefs).where(eq(schema.orgRefs.orgId, orgId)).run();
  }

  async listOrgMemberships(appId?: string): Promise<OrgMembershipRecord[]> {
    const refs = appId
      ? this.db.select().from(schema.orgRefs).where(eq(schema.orgRefs.appId, appId)).all()
      : this.db.select().from(schema.orgRefs).all();
    if (refs.length === 0) return [];
    const results = await Promise.all(
      refs.map((ref) => this.env.MEMBERSHIP_DO.getByName(ref.membershipKey).getOrgMembership()),
    );
    const out: OrgMembershipRecord[] = [];
    for (const r of results) {
      if (r !== null) {
        out.push({
          id: r.id,
          appId: r.appId,
          orgId: r.orgId,
          email: r.email,
          userId: r.userId,
          status: r.status,
          role: r.role,
          roles: [...r.roles],
          customAttributes: { ...r.customAttributes },
          createdAt: r.createdAt,
          updatedAt: r.updatedAt,
        });
      }
    }
    out.sort((a, b) => a.createdAt - b.createdAt);
    return out;
  }

  async createSession(input: {
    id: string;
    tokenHash: string;
    rememberMe: boolean;
    userAgent: string | null;
    ipCountry: string | null;
    authMethod: SessionAuthMethod;
    createdAt: number;
    expiresAt: number;
  }): Promise<SessionRecord> {
    const prof = this.db.select().from(schema.profile).limit(1).get();
    if (!prof) {
      throw new Error("User profile not initialized");
    }

    this.db
      .insert(schema.sessions)
      .values({
        id: input.id,
        tokenHash: input.tokenHash,
        rememberMe: input.rememberMe ? 1 : 0,
        userAgent: input.userAgent,
        ipCountry: input.ipCountry,
        createdAt: input.createdAt,
        lastSeenAt: input.createdAt,
        expiresAt: input.expiresAt,
        revokedAt: null,
        authMethod: input.authMethod,
      })
      .run();

    return {
      id: input.id,
      userId: prof.id,
      rememberMe: input.rememberMe,
      userAgent: input.userAgent,
      ipCountry: input.ipCountry,
      authMethod: input.authMethod,
      createdAt: input.createdAt,
      lastSeenAt: input.createdAt,
      expiresAt: input.expiresAt,
    };
  }

  async verifySession(
    tokenHash: string,
  ): Promise<{ session: SessionRecord; profile: UserProfileRecord } | null> {
    const now = Date.now();
    const prof = this.db.select().from(schema.profile).limit(1).get();
    if (!prof) return null;

    const row = this.db
      .select()
      .from(schema.sessions)
      .where(
        and(
          eq(schema.sessions.tokenHash, tokenHash),
          isNull(schema.sessions.revokedAt),
          gt(schema.sessions.expiresAt, now),
        ),
      )
      .limit(1)
      .get();

    if (!row) return null;

    let lastSeenAt = row.lastSeenAt;
    if (now - row.lastSeenAt > 5 * 60 * 1000) {
      lastSeenAt = now;
      this.db
        .update(schema.sessions)
        .set({ lastSeenAt: now })
        .where(eq(schema.sessions.id, row.id))
        .run();
    }

    return {
      session: { ...toSession(prof.id, row), lastSeenAt },
      profile: toProfile(prof),
    };
  }

  async listActiveSessions(): Promise<SessionRecord[]> {
    const prof = this.db.select().from(schema.profile).limit(1).get();
    if (!prof) return [];
    const now = Date.now();
    const rows = this.db
      .select()
      .from(schema.sessions)
      .where(and(isNull(schema.sessions.revokedAt), gt(schema.sessions.expiresAt, now)))
      .orderBy(desc(schema.sessions.lastSeenAt))
      .all();

    return rows.map((row) => toSession(prof.id, row));
  }

  /** Whether the session `sessionId` is still live: neither revoked nor expired. */
  async isSessionLive(sessionId: string): Promise<boolean> {
    const row = this.db
      .select({ id: schema.sessions.id })
      .from(schema.sessions)
      .where(
        and(
          eq(schema.sessions.id, sessionId),
          isNull(schema.sessions.revokedAt),
          gt(schema.sessions.expiresAt, Date.now()),
        ),
      )
      .limit(1)
      .get();
    return row !== undefined;
  }

  async revokeSession(sessionId: string): Promise<boolean> {
    const existing = this.db
      .select()
      .from(schema.sessions)
      .where(and(eq(schema.sessions.id, sessionId), isNull(schema.sessions.revokedAt)))
      .limit(1)
      .get();
    if (!existing) return false;

    this.db
      .update(schema.sessions)
      .set({ revokedAt: Date.now() })
      .where(eq(schema.sessions.id, sessionId))
      .run();
    return true;
  }

  // --- Authorization Codes ---

  /** Stores a code, pruning this user's expired ones. */
  async createAuthCode(input: Omit<AuthCodeRecord, "consumedAt">): Promise<void> {
    this.db.delete(schema.authCodes).where(lte(schema.authCodes.expiresAt, Date.now())).run();
    this.db
      .insert(schema.authCodes)
      .values({
        codeHash: input.codeHash,
        clientId: input.clientId,
        appId: input.appId,
        orgId: input.orgId,
        resource: input.resource,
        additionalResourcesJson:
          input.additionalResources && input.additionalResources.length > 0
            ? JSON.stringify(input.additionalResources)
            : null,
        redirectUri: input.redirectUri,
        scope: input.scope,
        nonce: input.nonce,
        codeChallenge: input.codeChallenge,
        authTime: input.authTime,
        shareName: input.shareName ? 1 : 0,
        impersonationId: input.impersonationId,
        expiresAt: input.expiresAt,
        consumedAt: null,
      })
      .run();
  }

  /** The code, consumed or not, expired or not: the caller tells the client which. */
  async getAuthCode(codeHash: string): Promise<AuthCodeRecord | null> {
    const row = this.db
      .select()
      .from(schema.authCodes)
      .where(eq(schema.authCodes.codeHash, codeHash))
      .limit(1)
      .get();
    return row ? toAuthCodeRecord(row) : null;
  }

  /** Uses up the code; false when it is unknown, expired or already used. */
  async consumeAuthCode(codeHash: string): Promise<boolean> {
    const now = Date.now();
    const row = this.db
      .select({ consumedAt: schema.authCodes.consumedAt, expiresAt: schema.authCodes.expiresAt })
      .from(schema.authCodes)
      .where(eq(schema.authCodes.codeHash, codeHash))
      .limit(1)
      .get();
    if (!row || row.consumedAt !== null || row.expiresAt <= now) return false;
    this.db
      .update(schema.authCodes)
      .set({ consumedAt: now })
      .where(eq(schema.authCodes.codeHash, codeHash))
      .run();
    return true;
  }

  // --- Cross-App Web Session Handoff Codes ---

  /** Stores a short-lived handoff code, pruning this user's expired ones. */
  async createHandoffCode(input: Omit<HandoffCodeRecord, "consumedAt">): Promise<void> {
    this.db.delete(schema.handoffCodes).where(lte(schema.handoffCodes.expiresAt, Date.now())).run();
    this.db
      .insert(schema.handoffCodes)
      .values({
        codeHash: input.codeHash,
        primaryClientId: input.primaryClientId,
        targetClientId: input.targetClientId,
        targetAppId: input.targetAppId,
        orgId: input.orgId,
        scope: input.scope,
        authTime: input.authTime,
        shareName: input.shareName ? 1 : 0,
        expiresAt: input.expiresAt,
        consumedAt: null,
      })
      .run();
  }

  /** The handoff code, consumed or not, expired or not. */
  async getHandoffCode(codeHash: string): Promise<HandoffCodeRecord | null> {
    const row = this.db
      .select()
      .from(schema.handoffCodes)
      .where(eq(schema.handoffCodes.codeHash, codeHash))
      .limit(1)
      .get();
    return row ? toHandoffCodeRecord(row) : null;
  }

  /** Atomically consumes a handoff code; false if unknown, expired, or already used. */
  async consumeHandoffCode(codeHash: string): Promise<boolean> {
    const now = Date.now();
    const row = this.db
      .select({
        consumedAt: schema.handoffCodes.consumedAt,
        expiresAt: schema.handoffCodes.expiresAt,
      })
      .from(schema.handoffCodes)
      .where(eq(schema.handoffCodes.codeHash, codeHash))
      .limit(1)
      .get();
    if (!row || row.consumedAt !== null || row.expiresAt <= now) return false;
    this.db
      .update(schema.handoffCodes)
      .set({ consumedAt: now })
      .where(eq(schema.handoffCodes.codeHash, codeHash))
      .run();
    return true;
  }

  // --- Refresh Tokens ---

  /**
   * Stores a refresh token unless its family was revoked (by sign-out, `/oauth/revoke` or reuse
   * detection), checked in this same call so a revocation racing a rotation always wins: either
   * it lands first and the successor is refused, or it lands after and covers the successor.
   * Returns false when refused.
   */
  async createRefreshToken(
    input: Omit<RefreshTokenRecord, "rotatedAt" | "temporaryAccountId"> & {
      temporaryAccountId?: string | null;
    },
    options: {
      /**
       * A new keyed family: when its device code was created. Refused if the user removed the
       * device since (the approval was for a device they no longer trust).
       */
      deviceEnrolledAt?: number;
    } = {},
  ): Promise<boolean> {
    const revoked = this.db
      .select({ tokenHash: schema.refreshTokens.tokenHash })
      .from(schema.refreshTokens)
      .where(and(this.inRefreshFamily(input.familyId), isNotNull(schema.refreshTokens.revokedAt)))
      .limit(1)
      .get();
    if (revoked) return false;
    const now = Date.now();
    this.pruneDeadDevices(now);
    // A family's device is written once, by its first token; a rotation finds it or is refused
    // (its family was pruned or revoked meanwhile, and a removed device must not come back).
    const newFamily = input.familyId === input.tokenHash;
    if (input.device) {
      if (newFamily) {
        if (
          options.deviceEnrolledAt !== undefined &&
          this.removedSince(input.appId, input.device.deviceId, options.deviceEnrolledAt)
        ) {
          return false;
        }
      } else if (!this.familyDevice(input.familyId)) {
        return false;
      }
    }
    this.db
      .insert(schema.refreshTokens)
      .values({
        tokenHash: input.tokenHash,
        clientId: input.clientId,
        appId: input.appId,
        orgId: input.orgId ?? null,
        resource: input.resource ?? null,
        additionalResourcesJson:
          input.additionalResources && input.additionalResources.length > 0
            ? JSON.stringify(input.additionalResources)
            : null,
        publicClient: input.publicClient ? 1 : 0,
        nameConsent: input.nameConsent ? 1 : 0,
        authTime: input.authTime,
        familyId: input.familyId,
        rotatedAt: null,
        scope: input.scope,
        expiresAt: input.expiresAt,
        revokedAt: null,
        impersonationId: input.impersonationId,
        temporaryAccountId: input.temporaryAccountId ?? null,
        createdAt: input.createdAt,
      })
      .run();
    if (input.device && newFamily) {
      this.db
        .insert(schema.refreshDevices)
        .values({
          familyId: input.familyId,
          deviceId: input.device.deviceId,
          clientId: input.clientId,
          appId: input.appId,
          deviceName: input.device.deviceName,
          deviceKeys: input.device.deviceKeys,
          createdAt: now,
          lastRefreshedAt: now,
        })
        .run();
    } else if (input.device) {
      this.db
        .update(schema.refreshDevices)
        .set({ lastRefreshedAt: now })
        .where(eq(schema.refreshDevices.familyId, input.familyId))
        .run();
    }
    return true;
  }

  /**
   * The refresh token if it is not revoked or expired, without consuming it. A rotated token is
   * returned too: {@link consumeRefreshToken} decides between overlap and reuse, after the
   * caller has authenticated the client.
   */
  async getRefreshToken(tokenHash: string): Promise<RefreshTokenRecord | null> {
    const row = this.db
      .select()
      .from(schema.refreshTokens)
      .where(eq(schema.refreshTokens.tokenHash, tokenHash))
      .limit(1)
      .get();
    if (!row || row.revokedAt !== null || row.expiresAt <= Date.now()) return null;
    return toRefreshTokenRecord(row, this.familyDevice(row.familyId ?? row.tokenHash));
  }

  private familyDevice(familyId: string): DeviceBinding | null {
    const device = this.db
      .select()
      .from(schema.refreshDevices)
      .where(eq(schema.refreshDevices.familyId, familyId))
      .limit(1)
      .get();
    return device
      ? { deviceId: device.deviceId, deviceName: device.deviceName ?? null, deviceKeys: device.deviceKeys }
      : null;
  }

  /**
   * The certified devices with a live refresh family (one entry per app and `device_id`, however
   * many times the same keys signed in), for the user's "Your devices" list.
   */
  async listDevices(): Promise<UserDeviceRecord[]> {
    const now = Date.now();
    const rows = this.db
      .select()
      .from(schema.refreshDevices)
      .where(this.hasLiveFamilyToken(now))
      .orderBy(desc(schema.refreshDevices.lastRefreshedAt))
      .all();
    const devices = new Map<string, UserDeviceRecord>();
    for (const row of rows) {
      const key = `${row.appId} ${row.deviceId}`;
      const seen = devices.get(key);
      if (seen) {
        seen.createdAt = Math.min(seen.createdAt, row.createdAt);
        continue;
      }
      devices.set(key, {
        deviceId: row.deviceId,
        deviceName: row.deviceName ?? null,
        deviceKeys: row.deviceKeys,
        clientId: row.clientId,
        appId: row.appId,
        createdAt: row.createdAt,
        lastRefreshedAt: row.lastRefreshedAt,
      });
    }
    return [...devices.values()];
  }

  /**
   * Removes a certified device: revokes every refresh family of `deviceId` in `appId` (the same
   * keys may have signed in more than once). Returns how many families were revoked.
   */
  async revokeDevice(appId: string, deviceId: string): Promise<number> {
    const families = this.db
      .select({ familyId: schema.refreshDevices.familyId })
      .from(schema.refreshDevices)
      .where(and(eq(schema.refreshDevices.appId, appId), eq(schema.refreshDevices.deviceId, deviceId)))
      .all();
    const now = Date.now();
    for (const { familyId } of families) this.revokeRefreshFamily(familyId, now);
    this.db
      .delete(schema.deviceRemovals)
      .where(lte(schema.deviceRemovals.removedAt, now - DEVICE_REMOVAL_RETENTION_MS))
      .run();
    this.db
      .insert(schema.deviceRemovals)
      .values({ appId, deviceId, removedAt: now })
      .onConflictDoUpdate({
        target: [schema.deviceRemovals.appId, schema.deviceRemovals.deviceId],
        set: { removedAt: now },
      })
      .run();
    return families.length;
  }

  /** Whether the user removed this device at or after `since`. */
  private removedSince(appId: string, deviceId: string, since: number): boolean {
    const removal = this.db
      .select({ removedAt: schema.deviceRemovals.removedAt })
      .from(schema.deviceRemovals)
      .where(and(eq(schema.deviceRemovals.appId, appId), eq(schema.deviceRemovals.deviceId, deviceId)))
      .limit(1)
      .get();
    return removal !== undefined && removal.removedAt >= since;
  }

  async consumeRefreshToken(
    tokenHash: string,
    clientId: string,
  ): Promise<
    | { ok: true; record: RefreshTokenRecord }
    | {
        ok: false;
        error: "invalid_grant";
        description: string;
        /** Reuse revoked this impersonation's family: the caller ends the impersonation. */
        revokedImpersonationId?: string;
      }
  > {
    const record = await this.getRefreshToken(tokenHash);
    if (!record) {
      return {
        ok: false,
        error: "invalid_grant",
        description: "Refresh token is invalid or expired",
      };
    }
    if (clientId !== record.clientId) {
      return {
        ok: false,
        error: "invalid_grant",
        description: "client_id does not match refresh token",
      };
    }

    const now = Date.now();
    switch (decideRefreshRotation(record.rotatedAt, now)) {
      case "rotate":
        this.db
          .update(schema.refreshTokens)
          .set({ rotatedAt: now })
          .where(eq(schema.refreshTokens.tokenHash, tokenHash))
          .run();
        return { ok: true, record };
      case "overlap":
        return { ok: true, record };
      case "reused":
        this.revokeRefreshFamily(record.familyId, now);
        return {
          ok: false,
          error: "invalid_grant",
          description: "Refresh token was already used; the session was revoked — sign in again",
          ...(record.impersonationId ? { revokedImpersonationId: record.impersonationId } : {}),
        };
    }
  }

  /**
   * Revokes the token and every token in its family (siblings minted during an overlap too).
   * Returns the family's app and impersonation, also when it was revoked already (so a retry
   * still ends the impersonation), or null for an unknown token.
   */
  async revokeRefreshToken(
    tokenHash: string,
  ): Promise<{ appId: string; impersonationId: string | null } | null> {
    const row = this.db
      .select({
        tokenHash: schema.refreshTokens.tokenHash,
        familyId: schema.refreshTokens.familyId,
        appId: schema.refreshTokens.appId,
        impersonationId: schema.refreshTokens.impersonationId,
      })
      .from(schema.refreshTokens)
      .where(eq(schema.refreshTokens.tokenHash, tokenHash))
      .limit(1)
      .get();
    if (!row) return null;
    this.revokeRefreshFamily(row.familyId ?? row.tokenHash, Date.now());
    return { appId: row.appId, impersonationId: row.impersonationId ?? null };
  }

  /**
   * The app and impersonation of a refresh token, whatever its state (revoked or expired too), so a
   * refused refresh can still finish what ending its impersonation owes. Null for an unknown token.
   */
  async refreshTokenImpersonation(
    tokenHash: string,
  ): Promise<{ appId: string; impersonationId: string } | null> {
    const row = this.db
      .select({ appId: schema.refreshTokens.appId, impersonationId: schema.refreshTokens.impersonationId })
      .from(schema.refreshTokens)
      .where(eq(schema.refreshTokens.tokenHash, tokenHash))
      .limit(1)
      .get();
    return row?.impersonationId ? { appId: row.appId, impersonationId: row.impersonationId } : null;
  }

  /** Revokes a whole refresh family by its id (ending an impersonation). */
  async revokeRefreshFamilyById(familyId: string): Promise<void> {
    this.revokeRefreshFamily(familyId, Date.now());
  }

  /** Whether the family still has a live (unrevoked, unexpired) token, so it can still refresh. */
  async isRefreshFamilyLive(familyId: string): Promise<boolean> {
    const row = this.db
      .select({ tokenHash: schema.refreshTokens.tokenHash })
      .from(schema.refreshTokens)
      .where(
        and(
          this.inRefreshFamily(familyId),
          isNull(schema.refreshTokens.revokedAt),
          gt(schema.refreshTokens.expiresAt, Date.now()),
        ),
      )
      .limit(1)
      .get();
    return row !== undefined;
  }

  private revokeRefreshFamily(familyId: string, now: number): void {
    this.db
      .update(schema.refreshTokens)
      .set({ revokedAt: now })
      .where(and(this.inRefreshFamily(familyId), isNull(schema.refreshTokens.revokedAt)))
      .run();
    // A revoked family never mints again (createRefreshToken refuses it), so its device goes.
    this.db.delete(schema.refreshDevices).where(eq(schema.refreshDevices.familyId, familyId)).run();
  }

  /** Whether the device row's family still has a live (unrevoked, unexpired) token. */
  private hasLiveFamilyToken(now: number) {
    // Raw SQL: the correlation to the outer `refresh_devices` row must stay qualified.
    return sql`exists (select 1 from refresh_tokens t
      where (t.family_id = refresh_devices.family_id or t.token_hash = refresh_devices.family_id)
        and t.revoked_at is null and t.expires_at > ${now})`;
  }

  /** Deletes the devices of families whose every token has expired or been revoked. */
  private pruneDeadDevices(now: number): void {
    this.db
      .delete(schema.refreshDevices)
      .where(sql`not ${this.hasLiveFamilyToken(now)}`)
      .run();
  }

  /** Every token of a family: its descendants, and its first token (whose own hash is the id). */
  private inRefreshFamily(familyId: string) {
    return or(
      eq(schema.refreshTokens.familyId, familyId),
      eq(schema.refreshTokens.tokenHash, familyId),
    );
  }

  /**
   * Wipes all local data of an expired/abandoned temporary principal (`tmp_...`). Refuses if this
   * UserDO belongs to a real human account.
   */
  async destroyTemporaryUser(): Promise<boolean> {
    const prof = this.db.select({ id: schema.profile.id }).from(schema.profile).limit(1).get();
    if (prof && !isTemporaryUserId(prof.id)) {
      throw new Error("Refusing to destroy non-temporary user");
    }
    this.db.delete(schema.refreshTokens).run();
    this.db.delete(schema.refreshDevices).run();
    this.db.delete(schema.deviceRemovals).run();
    this.db.delete(schema.authCodes).run();
    this.db.delete(schema.handoffCodes).run();
    this.db.delete(schema.sessions).run();
    this.db.delete(schema.orgRefs).run();
    this.db.delete(schema.appRefs).run();
    this.db.delete(schema.profile).run();
    return true;
  }
}
