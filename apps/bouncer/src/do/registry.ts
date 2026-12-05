import { DurableObject } from "cloudflare:workers";
import { type SQL, and, desc, eq, gt, inArray, isNull, lte, ne, notInArray, sql } from "drizzle-orm";
import { type DrizzleSqliteDODatabase, drizzle } from "drizzle-orm/durable-sqlite";
import { migrate } from "drizzle-orm/durable-sqlite/migrator";
import {
  BOUNCER_SIGNING_ALG,
  type PrivateJwk,
  type PublicJwk,
  generateSigningKeyPair,
  randomId,
} from "@/lib/crypto";
import {
  type ClaimOutcome,
  LOGIN_TRANSFER_MAX_LIVE_TOKENS,
  type LoginTransferStatus,
  decideClaim,
} from "@/lib/login-transfer-core";
import type { PolicyRoleConfig } from "@/lib/policy";
import migrations from "./migrations/registry/migrations.js";
import * as schema from "./schema/registry";
import {
  type AccessTokenClaims,
  type AccessTokenRecord,
  type AppConfigRecord,
  type AppRecord,
  type AuthCodeRecord,
  type DevOutboxRecord,
  type DeviceCodeRecord,
  type LoginTransferRecord,
  type MagicChallengeRecord,
  type MetadataMap,
  type OAuthClientRecord,
  type OAuthClientRegistrationType,
  type OAuthClientType,
  type OriginVerificationRecord,
  type PqOriginPublicKeyRecord,
  type SigningKeyRecord,
  type StoredAppConfigPayload,
  type TokenEndpointAuthMethod,
  type UserProfileRecord,
} from "./types";

const DEFAULT_POLICY_CONFIG: PolicyRoleConfig = {
  allowedDomainHashes: [],
  waitlistMode: "bouncer",
  orgs: false,
  defaultRole: "member",
  multipleRoles: false,
  roles: {},
};

function parsePolicyConfig(raw: string | null | undefined): PolicyRoleConfig {
  if (!raw) return DEFAULT_POLICY_CONFIG;
  try {
    const parsed = JSON.parse(raw) as Partial<PolicyRoleConfig>;
    return {
      allowedDomainHashes: Array.isArray(parsed.allowedDomainHashes)
        ? parsed.allowedDomainHashes.filter((h): h is string => typeof h === "string")
        : [],
      waitlistMode: parsed.waitlistMode === "app" ? "app" : "bouncer",
      orgs: Boolean(parsed.orgs),
      defaultRole: parsed.defaultRole || "member",
      multipleRoles: Boolean(parsed.multipleRoles),
      roles: parsed.roles && typeof parsed.roles === "object" ? parsed.roles : {},
    };
  } catch {
    return DEFAULT_POLICY_CONFIG;
  }
}

function toAppRecord(row: typeof schema.appsIndex.$inferSelect): AppRecord {
  return {
    id: row.id,
    origin: row.origin,
    policyHash: row.policyHash,
    activeConfigId: row.activeConfigId ?? null,
    adminHashes: JSON.parse(row.adminHashes || "[]") as string[],
    policyConfig: parsePolicyConfig(row.policyJson),
    name: row.name,
    accessMode: row.accessMode === "waitlist" ? "waitlist" : "open",
    allowRememberMe: row.allowRememberMe === 1,
    ownerUserId: row.ownerUserId,
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
  };
}

function toAppConfigRecord(row: typeof schema.appConfigs.$inferSelect): AppConfigRecord {
  const parsed = JSON.parse(row.configJson) as Partial<StoredAppConfigPayload>;
  return {
    id: row.id,
    origin: row.origin,
    contentHash: row.contentHash,
    config: {
      waitlist: Boolean(parsed.waitlist),
      waitlistMode: parsed.waitlistMode === "app" ? "app" : "bouncer",
      admins: Array.isArray(parsed.admins) ? parsed.admins : [],
      allowedDomains: Array.isArray(parsed.allowedDomains) ? parsed.allowedDomains : [],
      orgs: Boolean(parsed.orgs),
      defaultRole: parsed.defaultRole || "member",
      multipleRoles: Boolean(parsed.multipleRoles),
      roles: parsed.roles && typeof parsed.roles === "object" ? parsed.roles : {},
      requestName: Boolean(parsed.requestName),
      requestUsername: Boolean(parsed.requestUsername),
      minAge: typeof parsed.minAge === "number" ? parsed.minAge : null,
    },
    createdAt: row.createdAt,
  };
}

function parseStringArray(raw: string | null | undefined, fallback: string[] = []): string[] {
  if (!raw) return [...fallback];
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed)
      ? parsed.filter((v): v is string => typeof v === "string")
      : [...fallback];
  } catch {
    return [...fallback];
  }
}

function parseMetadataMap(raw: string | null | undefined): MetadataMap {
  if (!raw) return {};
  try {
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return {};
    const out: MetadataMap = {};
    for (const [k, v] of Object.entries(parsed as Record<string, unknown>)) {
      if (v === null || typeof v === "string" || typeof v === "number" || typeof v === "boolean") {
        out[k] = v;
      }
    }
    return out;
  } catch {
    return {};
  }
}

function toOAuthClientRecord(row: typeof schema.oauthClients.$inferSelect): OAuthClientRecord {
  return {
    clientId: row.clientId,
    registrationType:
      row.registrationType === "static"
        ? ("static" as OAuthClientRegistrationType)
        : ("dynamic" as OAuthClientRegistrationType),
    appId: row.appId ?? null,
    orgId: row.orgId ?? null,
    clientName: row.clientName,
    clientType:
      row.clientType === "confidential"
        ? ("confidential" as OAuthClientType)
        : ("public" as OAuthClientType),
    tokenEndpointAuthMethod:
      row.tokenEndpointAuthMethod === "client_secret_basic" ||
      row.tokenEndpointAuthMethod === "client_secret_post"
        ? (row.tokenEndpointAuthMethod as TokenEndpointAuthMethod)
        : ("none" as TokenEndpointAuthMethod),
    clientSecretHash: row.clientSecretHash ?? null,
    clientSecretPrefix: row.clientSecretPrefix ?? null,
    redirectUris: parseStringArray(row.redirectUrisJson, []),
    grantTypes: parseStringArray(row.grantTypesJson, ["authorization_code", "refresh_token"]),
    responseTypes: parseStringArray(row.responseTypesJson, ["code"]),
    scopes: parseStringArray(row.scopesJson, []),
    allowedResources: parseStringArray(row.allowedResourcesJson, []),
    role: row.role || "member",
    roles: parseStringArray(row.rolesJson, [row.role || "member"]),
    permissions: parseStringArray(row.permissionsJson, []),
    agentName: row.agentName ?? null,
    agentKind: row.agentKind ?? null,
    metadata: parseMetadataMap(row.metadataJson),
    createdByUserId: row.createdByUserId ?? null,
    revokedAt: row.revokedAt ?? null,
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
  };
}

/**
 * Global RegistryDO (singleton keyed by "global").
 * Holds signing keys, global app & user directories, pending invite links,
 * token-to-UserDO routing indexes, and short-lived OAuth/magic-link records.
 */
const EXPIRED_ACCESS_TOKEN_PRUNE_BATCH = 100;

export class RegistryDO extends DurableObject<Env> {
  private readonly db: DrizzleSqliteDODatabase<typeof schema>;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.db = drizzle(ctx.storage, { schema });
    ctx.blockConcurrencyWhile(async () => {
      await migrate(this.db, migrations);
    });
  }

  // --- Signing Keys ---

  async ensureSigningKey(): Promise<SigningKeyRecord> {
    const existing = this.db
      .select()
      .from(schema.signingKeys)
      .where(
        and(
          eq(schema.signingKeys.active, 1),
          eq(schema.signingKeys.algorithm, BOUNCER_SIGNING_ALG),
        ),
      )
      .orderBy(desc(schema.signingKeys.createdAt))
      .limit(1)
      .get();

    if (existing) {
      return {
        kid: existing.kid,
        publicJwk: JSON.parse(existing.publicJwk) as PublicJwk,
        privateJwk: JSON.parse(existing.privateJwk) as PrivateJwk,
        pairwiseSecret: existing.pairwiseSecret,
      };
    }

    // Preserve any existing pairwiseSecret across classical -> ML-DSA-65 upgrade so
    // existing users keep their exact same pairwise `sub` IDs across every app.
    const priorKey = this.db
      .select({ pairwiseSecret: schema.signingKeys.pairwiseSecret })
      .from(schema.signingKeys)
      .orderBy(desc(schema.signingKeys.createdAt))
      .limit(1)
      .get();

    const generated = await generateSigningKeyPair();
    // Re-check after async keygen in case another call raced
    const raced = this.db
      .select()
      .from(schema.signingKeys)
      .where(
        and(
          eq(schema.signingKeys.active, 1),
          eq(schema.signingKeys.algorithm, BOUNCER_SIGNING_ALG),
        ),
      )
      .orderBy(desc(schema.signingKeys.createdAt))
      .limit(1)
      .get();
    if (raced) {
      return {
        kid: raced.kid,
        publicJwk: JSON.parse(raced.publicJwk) as PublicJwk,
        privateJwk: JSON.parse(raced.privateJwk) as PrivateJwk,
        pairwiseSecret: raced.pairwiseSecret,
      };
    }

    const pairwiseSecret = priorKey?.pairwiseSecret || generated.pairwiseSecret;

    // Deactivate any legacy non-ML-DSA-65 keys
    this.db
      .update(schema.signingKeys)
      .set({ active: 0 })
      .where(ne(schema.signingKeys.algorithm, BOUNCER_SIGNING_ALG))
      .run();

    this.db
      .insert(schema.signingKeys)
      .values({
        kid: generated.kid,
        algorithm: BOUNCER_SIGNING_ALG,
        publicJwk: JSON.stringify(generated.publicJwk),
        privateJwk: JSON.stringify(generated.privateJwk),
        pairwiseSecret,
        active: 1,
        createdAt: Date.now(),
      })
      .run();

    return {
      kid: generated.kid,
      publicJwk: generated.publicJwk,
      privateJwk: generated.privateJwk,
      pairwiseSecret,
    };
  }

  async getPublicJwks(): Promise<{ keys: PublicJwk[] }> {
    await this.ensureSigningKey();
    const rows = this.db
      .select({ publicJwk: schema.signingKeys.publicJwk })
      .from(schema.signingKeys)
      .where(eq(schema.signingKeys.algorithm, BOUNCER_SIGNING_ALG))
      .orderBy(desc(schema.signingKeys.createdAt))
      .limit(5)
      .all();

    return {
      keys: rows.map((row) => JSON.parse(row.publicJwk) as PublicJwk),
    };
  }

  // --- Rate Limits ---

  async checkRateLimit(
    key: string,
    maxCount: number,
    windowMs: number,
  ): Promise<{ allowed: boolean; retryAfterSec: number }> {
    const now = Date.now();
    const row = this.db
      .select()
      .from(schema.rateLimits)
      .where(eq(schema.rateLimits.key, key))
      .limit(1)
      .get();

    if (!row || row.resetAt <= now) {
      this.db
        .insert(schema.rateLimits)
        .values({ key, count: 1, resetAt: now + windowMs })
        .onConflictDoUpdate({
          target: schema.rateLimits.key,
          set: { count: 1, resetAt: now + windowMs },
        })
        .run();
      return { allowed: true, retryAfterSec: 0 };
    }

    if (row.count >= maxCount) {
      return {
        allowed: false,
        retryAfterSec: Math.max(1, Math.ceil((row.resetAt - now) / 1000)),
      };
    }

    this.db
      .update(schema.rateLimits)
      .set({ count: row.count + 1 })
      .where(eq(schema.rateLimits.key, key))
      .run();
    return { allowed: true, retryAfterSec: 0 };
  }

  // --- Users Directory (routes to per-user UserDO via Workers RPC) ---

  async findUserByEmail(email: string): Promise<UserProfileRecord | null> {
    const row = this.db
      .select()
      .from(schema.usersIndex)
      .where(eq(schema.usersIndex.email, email.trim().toLowerCase()))
      .limit(1)
      .get();
    if (!row) return null;
    return {
      id: row.id,
      email: row.email,
      name: row.name,
      createdAt: row.createdAt,
      lastLoginAt: row.lastLoginAt,
    };
  }

  async findUserById(userId: string): Promise<UserProfileRecord | null> {
    const row = this.db
      .select()
      .from(schema.usersIndex)
      .where(eq(schema.usersIndex.id, userId))
      .limit(1)
      .get();
    if (!row) return null;
    return {
      id: row.id,
      email: row.email,
      name: row.name,
      createdAt: row.createdAt,
      lastLoginAt: row.lastLoginAt,
    };
  }

  async upsertUserByEmail(
    email: string,
    opts?: { defaultName?: string | null; touchLogin?: boolean },
  ): Promise<UserProfileRecord> {
    const normalized = email.trim().toLowerCase();
    const now = Date.now();
    const touchLogin = opts?.touchLogin ?? true;

    const existing = this.db
      .select()
      .from(schema.usersIndex)
      .where(eq(schema.usersIndex.email, normalized))
      .limit(1)
      .get();

    let userId: string;
    let createdAt: number;
    let defaultName: string | null = opts?.defaultName ?? null;

    if (existing) {
      userId = existing.id;
      createdAt = existing.createdAt;
      defaultName = existing.name;
      if (touchLogin) {
        this.db
          .update(schema.usersIndex)
          .set({ lastLoginAt: now })
          .where(eq(schema.usersIndex.id, existing.id))
          .run();
      }
    } else {
      userId = randomId("u_", 12);
      createdAt = now;
      this.db
        .insert(schema.usersIndex)
        .values({
          id: userId,
          email: normalized,
          name: defaultName,
          createdAt: now,
          lastLoginAt: now,
        })
        .run();
    }

    // Ensure UserDO has the authoritative profile
    const profile = await this.env.USER_DO.getByName(userId).upsertProfile({
      id: userId,
      email: normalized,
      name: defaultName,
      createdAt,
      touchLogin,
    });

    // Backfill any pre-invited app & org memberships into MembershipDO + UserDO refs
    const pending = this.db
      .select()
      .from(schema.pendingInvites)
      .where(eq(schema.pendingInvites.email, normalized))
      .all();

    const pendingOrgs = this.db
      .select()
      .from(schema.pendingOrgMemberships)
      .where(eq(schema.pendingOrgMemberships.email, normalized))
      .all();

    if (pending.length > 0 || pendingOrgs.length > 0) {
      await Promise.all([
        ...pending.map((inv) =>
          this.env.MEMBERSHIP_DO.getByName(inv.membershipKey).linkUserId(userId),
        ),
        ...pendingOrgs.map((inv) =>
          this.env.MEMBERSHIP_DO.getByName(inv.membershipKey).linkOrgUserId(userId),
        ),
      ]);
    }

    return profile;
  }

  async updateUserNameIndex(userId: string, name: string | null): Promise<void> {
    this.db
      .update(schema.usersIndex)
      .set({ name })
      .where(eq(schema.usersIndex.id, userId))
      .run();
  }

  async listUsers(limit = 100): Promise<UserProfileRecord[]> {
    const rows = this.db
      .select()
      .from(schema.usersIndex)
      .orderBy(desc(schema.usersIndex.lastLoginAt))
      .limit(limit)
      .all();
    return rows.map((row) => ({
      id: row.id,
      email: row.email,
      name: row.name,
      createdAt: row.createdAt,
      lastLoginAt: row.lastLoginAt,
    }));
  }

  // --- Pending Invites (for pre-invited emails before first sign-in) ---

  async recordPendingInvite(input: {
    email: string;
    appId: string;
    membershipKey: string;
  }): Promise<void> {
    const email = input.email.trim().toLowerCase();
    this.db
      .insert(schema.pendingInvites)
      .values({
        email,
        appId: input.appId,
        membershipKey: input.membershipKey,
        createdAt: Date.now(),
      })
      .onConflictDoNothing()
      .run();
  }

  async clearPendingInvite(email: string, appId: string): Promise<void> {
    this.db
      .delete(schema.pendingInvites)
      .where(
        and(
          eq(schema.pendingInvites.email, email.trim().toLowerCase()),
          eq(schema.pendingInvites.appId, appId),
        ),
      )
      .run();
  }

  // --- Apps Directory (routes to per-app AppDO via Workers RPC) ---

  async ensureApp(input: {
    id?: string;
    origin: string;
    policyHash: string;
    activeConfigId?: string | null;
    adminHashes: string[];
    policyConfig?: PolicyRoleConfig;
    name: string;
    accessMode: "open" | "waitlist";
    allowRememberMe: boolean;
    ownerUserId: string;
  }): Promise<AppRecord> {
    const policyConfig = input.policyConfig ?? DEFAULT_POLICY_CONFIG;
    const existing = input.id
      ? this.db
          .select()
          .from(schema.appsIndex)
          .where(eq(schema.appsIndex.id, input.id))
          .limit(1)
          .get()
      : this.db
          .select()
          .from(schema.appsIndex)
          .where(
            and(
              eq(schema.appsIndex.origin, input.origin),
              eq(schema.appsIndex.policyHash, input.policyHash),
            ),
          )
          .limit(1)
          .get();

    if (existing) {
      const rec = toAppRecord(existing);
      // Ensure AppDO is hydrated even after any partial init
      await this.env.APP_DO.getByName(rec.id).init({
        id: rec.id,
        origin: rec.origin,
        policyHash: rec.policyHash,
        activeConfigId: rec.activeConfigId,
        adminHashes: rec.adminHashes,
        policyConfig: rec.policyConfig,
        name: rec.name,
        accessMode: rec.accessMode,
        allowRememberMe: rec.allowRememberMe,
        ownerUserId: rec.ownerUserId,
        createdAt: rec.createdAt,
      });
      return rec;
    }

    const now = Date.now();
    const id = input.id ?? randomId("app_", 10);

    this.db
      .insert(schema.appsIndex)
      .values({
        id,
        origin: input.origin,
        policyHash: input.policyHash,
        activeConfigId: input.activeConfigId ?? null,
        adminHashes: JSON.stringify(input.adminHashes),
        policyJson: JSON.stringify(policyConfig),
        name: input.name,
        accessMode: input.accessMode,
        allowRememberMe: input.allowRememberMe ? 1 : 0,
        ownerUserId: input.ownerUserId,
        createdAt: now,
        updatedAt: now,
      })
      .run();

    return this.env.APP_DO.getByName(id).init({
      id,
      origin: input.origin,
      policyHash: input.policyHash,
      activeConfigId: input.activeConfigId ?? null,
      adminHashes: input.adminHashes,
      policyConfig,
      name: input.name,
      accessMode: input.accessMode,
      allowRememberMe: input.allowRememberMe,
      ownerUserId: input.ownerUserId,
      createdAt: now,
    });
  }

  async getAppById(appId: string): Promise<AppRecord | null> {
    const row = this.db
      .select()
      .from(schema.appsIndex)
      .where(eq(schema.appsIndex.id, appId))
      .limit(1)
      .get();
    return row ? toAppRecord(row) : null;
  }

  async findPreferredAppByOrigin(origin: string): Promise<AppRecord | null> {
    const canonical = this.db
      .select()
      .from(schema.appsIndex)
      .where(and(eq(schema.appsIndex.origin, origin), eq(schema.appsIndex.policyHash, "")))
      .limit(1)
      .get();
    if (canonical) return toAppRecord(canonical);

    const latest = this.db
      .select()
      .from(schema.appsIndex)
      .where(eq(schema.appsIndex.origin, origin))
      .orderBy(desc(schema.appsIndex.updatedAt))
      .limit(1)
      .get();
    return latest ? toAppRecord(latest) : null;
  }

  async listApps(): Promise<AppRecord[]> {
    const rows = this.db
      .select()
      .from(schema.appsIndex)
      .orderBy(desc(schema.appsIndex.createdAt))
      .all();
    return rows.map(toAppRecord);
  }

  async updateAppIndex(input: {
    appId: string;
    name: string;
    allowRememberMe: boolean;
    updatedAt: number;
  }): Promise<void> {
    this.db
      .update(schema.appsIndex)
      .set({
        name: input.name,
        allowRememberMe: input.allowRememberMe ? 1 : 0,
        updatedAt: input.updatedAt,
      })
      .where(eq(schema.appsIndex.id, input.appId))
      .run();
  }

  async updateAppAdminHashes(input: {
    appId: string;
    adminHashes: string[];
    updatedAt: number;
  }): Promise<void> {
    this.db
      .update(schema.appsIndex)
      .set({
        adminHashes: JSON.stringify(input.adminHashes),
        updatedAt: input.updatedAt,
      })
      .where(eq(schema.appsIndex.id, input.appId))
      .run();
  }

  async updateAppActiveConfigIndex(input: {
    appId: string;
    activeConfigId: string;
    adminHashes: string[];
    policyConfig: PolicyRoleConfig;
    accessMode: "open" | "waitlist";
    updatedAt: number;
  }): Promise<void> {
    this.db
      .update(schema.appsIndex)
      .set({
        activeConfigId: input.activeConfigId,
        adminHashes: JSON.stringify(input.adminHashes),
        policyJson: JSON.stringify(input.policyConfig),
        accessMode: input.accessMode,
        updatedAt: input.updatedAt,
      })
      .where(eq(schema.appsIndex.id, input.appId))
      .run();
  }

  // --- Server-Stored App Configurations (`POST /oauth/config`) ---

  async findAppConfigByHash(contentHash: string): Promise<AppConfigRecord | null> {
    const row = this.db
      .select()
      .from(schema.appConfigs)
      .where(eq(schema.appConfigs.contentHash, contentHash))
      .limit(1)
      .get();
    return row ? toAppConfigRecord(row) : null;
  }

  async getAppConfigById(configId: string): Promise<AppConfigRecord | null> {
    const row = this.db
      .select()
      .from(schema.appConfigs)
      .where(eq(schema.appConfigs.id, configId))
      .limit(1)
      .get();
    return row ? toAppConfigRecord(row) : null;
  }

  async createAppConfig(input: {
    origin: string;
    contentHash: string;
    config: StoredAppConfigPayload;
  }): Promise<{ record: AppConfigRecord; created: boolean }> {
    const existing = await this.findAppConfigByHash(input.contentHash);
    if (existing) {
      return { record: existing, created: false };
    }
    const id = randomId("cfg_", 12);
    const createdAt = Date.now();
    this.db
      .insert(schema.appConfigs)
      .values({
        id,
        origin: input.origin,
        contentHash: input.contentHash,
        configJson: JSON.stringify(input.config),
        createdAt,
      })
      .run();
    return {
      record: {
        id,
        origin: input.origin,
        contentHash: input.contentHash,
        config: input.config,
        createdAt,
      },
      created: true,
    };
  }

  async deleteApp(appId: string): Promise<void> {
    await this.env.APP_DO.getByName(appId).destroy();
    this.db.delete(schema.appsIndex).where(eq(schema.appsIndex.id, appId)).run();
    this.db.delete(schema.pendingInvites).where(eq(schema.pendingInvites.appId, appId)).run();
    this.db.delete(schema.oauthClients).where(eq(schema.oauthClients.appId, appId)).run();
    this.db.delete(schema.originVerifications).where(eq(schema.originVerifications.appId, appId)).run();
  }

  // --- Session Index (routes tokenHash -> UserDO) ---

  async registerSessionIndex(input: {
    tokenHash: string;
    sessionId: string;
    userId: string;
    userEmail: string;
    rememberMe: boolean;
    userAgent: string | null;
    ipCountry: string | null;
    createdAt: number;
    expiresAt: number;
  }): Promise<void> {
    this.db
      .insert(schema.sessionIndex)
      .values({
        tokenHash: input.tokenHash,
        sessionId: input.sessionId,
        userId: input.userId,
        userEmail: input.userEmail,
        rememberMe: input.rememberMe ? 1 : 0,
        userAgent: input.userAgent,
        ipCountry: input.ipCountry,
        createdAt: input.createdAt,
        lastSeenAt: input.createdAt,
        expiresAt: input.expiresAt,
        revokedAt: null,
      })
      .run();
  }

  async lookupSessionByTokenHash(
    tokenHash: string,
  ): Promise<{ sessionId: string; userId: string } | null> {
    const now = Date.now();
    const row = this.db
      .select({
        sessionId: schema.sessionIndex.sessionId,
        userId: schema.sessionIndex.userId,
        lastSeenAt: schema.sessionIndex.lastSeenAt,
      })
      .from(schema.sessionIndex)
      .where(
        and(
          eq(schema.sessionIndex.tokenHash, tokenHash),
          isNull(schema.sessionIndex.revokedAt),
          gt(schema.sessionIndex.expiresAt, now),
        ),
      )
      .limit(1)
      .get();

    if (!row) return null;

    if (now - row.lastSeenAt > 5 * 60 * 1000) {
      this.db
        .update(schema.sessionIndex)
        .set({ lastSeenAt: now })
        .where(eq(schema.sessionIndex.sessionId, row.sessionId))
        .run();
    }

    return { sessionId: row.sessionId, userId: row.userId };
  }

  async lookupSessionById(
    sessionId: string,
  ): Promise<{ sessionId: string; userId: string } | null> {
    const row = this.db
      .select({
        sessionId: schema.sessionIndex.sessionId,
        userId: schema.sessionIndex.userId,
      })
      .from(schema.sessionIndex)
      .where(eq(schema.sessionIndex.sessionId, sessionId))
      .limit(1)
      .get();
    return row ?? null;
  }

  async markSessionRevoked(sessionId: string): Promise<void> {
    this.db
      .update(schema.sessionIndex)
      .set({ revokedAt: Date.now() })
      .where(
        and(
          eq(schema.sessionIndex.sessionId, sessionId),
          isNull(schema.sessionIndex.revokedAt),
        ),
      )
      .run();
  }

  async listAllActiveSessions(limit = 100): Promise<
    Array<{
      id: string;
      userEmail: string;
      rememberMe: boolean;
      userAgent: string | null;
      ipCountry: string | null;
      createdAt: number;
      lastSeenAt: number;
      expiresAt: number;
    }>
  > {
    const now = Date.now();
    const rows = this.db
      .select()
      .from(schema.sessionIndex)
      .where(and(isNull(schema.sessionIndex.revokedAt), gt(schema.sessionIndex.expiresAt, now)))
      .orderBy(desc(schema.sessionIndex.lastSeenAt))
      .limit(limit)
      .all();

    return rows.map((row) => ({
      id: row.sessionId,
      userEmail: row.userEmail,
      rememberMe: row.rememberMe === 1,
      userAgent: row.userAgent,
      ipCountry: row.ipCountry,
      createdAt: row.createdAt,
      lastSeenAt: row.lastSeenAt,
      expiresAt: row.expiresAt,
    }));
  }

  // --- Refresh Token Routing Index (routes tokenHash -> UserDO) ---

  async registerRefreshTokenIndex(input: {
    tokenHash: string;
    userId: string;
    clientId: string;
    appId: string;
    expiresAt: number;
  }): Promise<void> {
    this.db
      .insert(schema.refreshTokenIndex)
      .values({
        tokenHash: input.tokenHash,
        userId: input.userId,
        clientId: input.clientId,
        appId: input.appId,
        expiresAt: input.expiresAt,
        revokedAt: null,
      })
      .run();
  }

  async lookupRefreshTokenUser(tokenHash: string): Promise<string | null> {
    const row = this.db
      .select({ userId: schema.refreshTokenIndex.userId })
      .from(schema.refreshTokenIndex)
      .where(eq(schema.refreshTokenIndex.tokenHash, tokenHash))
      .limit(1)
      .get();
    return row?.userId ?? null;
  }

  async markRefreshTokenRevoked(tokenHash: string): Promise<void> {
    this.db
      .update(schema.refreshTokenIndex)
      .set({ revokedAt: Date.now() })
      .where(
        and(
          eq(schema.refreshTokenIndex.tokenHash, tokenHash),
          isNull(schema.refreshTokenIndex.revokedAt),
        ),
      )
      .run();
  }

  // --- Magic Challenges ---

  async createMagicChallenge(input: MagicChallengeRecord): Promise<void> {
    this.db
      .insert(schema.magicChallenges)
      .values({
        id: input.id,
        email: input.email,
        tokenHash: input.tokenHash,
        codeHash: input.codeHash,
        pollTokenHash: input.pollTokenHash,
        rememberMe: input.rememberMe ? 1 : 0,
        returnTo: input.returnTo,
        status: input.status,
        verifiedUserId: input.verifiedUserId,
        attempts: input.attempts,
        createdAt: input.createdAt,
        expiresAt: input.expiresAt,
      })
      .run();
  }

  async getMagicChallengeByTokenHash(tokenHash: string): Promise<MagicChallengeRecord | null> {
    const row = this.db
      .select()
      .from(schema.magicChallenges)
      .where(eq(schema.magicChallenges.tokenHash, tokenHash))
      .limit(1)
      .get();
    if (!row) return null;
    return {
      ...row,
      rememberMe: row.rememberMe === 1,
    };
  }

  async getMagicChallengeById(id: string): Promise<MagicChallengeRecord | null> {
    const row = this.db
      .select()
      .from(schema.magicChallenges)
      .where(eq(schema.magicChallenges.id, id))
      .limit(1)
      .get();
    if (!row) return null;
    return {
      ...row,
      rememberMe: row.rememberMe === 1,
    };
  }

  async incrementMagicAttempts(id: string): Promise<void> {
    const row = this.db
      .select({ attempts: schema.magicChallenges.attempts })
      .from(schema.magicChallenges)
      .where(eq(schema.magicChallenges.id, id))
      .limit(1)
      .get();
    if (!row) return;
    this.db
      .update(schema.magicChallenges)
      .set({ attempts: row.attempts + 1 })
      .where(eq(schema.magicChallenges.id, id))
      .run();
  }

  async transitionMagicChallenge(input: {
    id: string;
    fromStatus: string;
    toStatus: string;
    verifiedUserId?: string;
  }): Promise<boolean> {
    const existing = this.db
      .select({ status: schema.magicChallenges.status })
      .from(schema.magicChallenges)
      .where(eq(schema.magicChallenges.id, input.id))
      .limit(1)
      .get();
    if (!existing || existing.status !== input.fromStatus) {
      return false;
    }

    this.db
      .update(schema.magicChallenges)
      .set({
        status: input.toStatus,
        ...(input.verifiedUserId ? { verifiedUserId: input.verifiedUserId } : {}),
      })
      .where(eq(schema.magicChallenges.id, input.id))
      .run();
    return true;
  }

  // --- Authorization Codes ---

  async createAuthCode(input: AuthCodeRecord): Promise<void> {
    this.db
      .insert(schema.authCodes)
      .values({
        codeHash: input.codeHash,
        clientId: input.clientId,
        appId: input.appId,
        orgId: input.orgId ?? null,
        policyHash: input.policyHash,
        configId: input.configId ?? null,
        adminHash: input.adminHash ?? null,
        resource: input.resource ?? null,
        userId: input.userId,
        redirectUri: input.redirectUri,
        scope: input.scope,
        nonce: input.nonce,
        codeChallenge: input.codeChallenge,
        codeChallengeMethod: input.codeChallengeMethod,
        authTime: input.authTime,
        rememberMe: input.rememberMe ? 1 : 0,
        expiresAt: input.expiresAt,
        consumedAt: null,
      })
      .run();
  }

  async getAuthCode(codeHash: string): Promise<AuthCodeRecord | null> {
    const row = this.db
      .select()
      .from(schema.authCodes)
      .where(eq(schema.authCodes.codeHash, codeHash))
      .limit(1)
      .get();
    if (!row) return null;
    return {
      ...row,
      orgId: row.orgId ?? null,
      configId: row.configId ?? null,
      adminHash: row.adminHash ?? null,
      resource: row.resource ?? null,
      rememberMe: row.rememberMe === 1,
    };
  }

  async consumeAuthCode(codeHash: string): Promise<boolean> {
    const existing = this.db
      .select({ consumedAt: schema.authCodes.consumedAt })
      .from(schema.authCodes)
      .where(eq(schema.authCodes.codeHash, codeHash))
      .limit(1)
      .get();
    if (!existing || existing.consumedAt !== null) return false;

    this.db
      .update(schema.authCodes)
      .set({ consumedAt: Date.now() })
      .where(eq(schema.authCodes.codeHash, codeHash))
      .run();
    return true;
  }

  // --- Access Tokens ---

  async createAccessToken(input: AccessTokenRecord): Promise<void> {
    // Expired rows are dead weight (reads filter them out and their KV copies have expired).
    // Each insert prunes a bounded batch, which outpaces the insert rate.
    this.db
      .delete(schema.accessTokens)
      .where(
        inArray(
          schema.accessTokens.tokenHash,
          this.db
            .select({ tokenHash: schema.accessTokens.tokenHash })
            .from(schema.accessTokens)
            .where(lte(schema.accessTokens.expiresAt, Date.now()))
            .limit(EXPIRED_ACCESS_TOKEN_PRUNE_BATCH),
        ),
      )
      .run();

    this.db
      .insert(schema.accessTokens)
      .values({
        tokenHash: input.tokenHash,
        clientId: input.clientId,
        appId: input.appId,
        orgId: input.orgId ?? null,
        policyHash: input.policyHash,
        configId: input.configId ?? null,
        adminHash: input.adminHash ?? null,
        resource: input.resource ?? null,
        grantType: input.grantType ?? null,
        userId: input.userId,
        scope: input.scope,
        claimsJson: input.claims ? JSON.stringify(input.claims) : null,
        expiresAt: input.expiresAt,
        revokedAt: null,
        createdAt: input.createdAt,
      })
      .run();
  }

  async getValidAccessToken(tokenHash: string): Promise<AccessTokenRecord | null> {
    const now = Date.now();
    const row = this.db
      .select()
      .from(schema.accessTokens)
      .where(
        and(
          eq(schema.accessTokens.tokenHash, tokenHash),
          isNull(schema.accessTokens.revokedAt),
          gt(schema.accessTokens.expiresAt, now),
        ),
      )
      .limit(1)
      .get();
    if (!row) return null;
    const { claimsJson, ...rest } = row;
    return {
      ...rest,
      orgId: row.orgId ?? null,
      configId: row.configId ?? null,
      adminHash: row.adminHash ?? null,
      resource: row.resource ?? null,
      grantType: row.grantType ?? null,
      claims: claimsJson ? (JSON.parse(claimsJson) as AccessTokenClaims) : null,
    };
  }

  /**
   * Revokes an access token, keeping the first revocation time if it already was. Returns its
   * expiry, or null when no access token has this hash.
   */
  async revokeAccessToken(tokenHash: string): Promise<{ expiresAt: number } | null> {
    const row = this.db
      .update(schema.accessTokens)
      .set({ revokedAt: sql`coalesce(${schema.accessTokens.revokedAt}, ${Date.now()})` })
      .where(eq(schema.accessTokens.tokenHash, tokenHash))
      .returning({ expiresAt: schema.accessTokens.expiresAt })
      .get();
    return row ?? null;
  }

  // --- Device Authorization Codes (RFC 8628) ---

  async createDeviceCode(input: DeviceCodeRecord): Promise<void> {
    this.db
      .insert(schema.deviceCodes)
      .values({
        deviceCodeHash: input.deviceCodeHash,
        userCode: input.userCode,
        clientId: input.clientId,
        appId: input.appId,
        orgId: input.orgId ?? null,
        policyHash: input.policyHash,
        configId: input.configId ?? null,
        adminHash: input.adminHash ?? null,
        resource: input.resource ?? null,
        requestAdminHashesJson: JSON.stringify(input.requestAdminHashes ?? []),
        scope: input.scope,
        status: input.status,
        userId: input.userId,
        authTime: input.authTime,
        expiresAt: input.expiresAt,
        createdAt: input.createdAt,
      })
      .run();
  }

  async getDeviceCodeByUserCode(userCode: string): Promise<DeviceCodeRecord | null> {
    const row = this.db
      .select()
      .from(schema.deviceCodes)
      .where(eq(schema.deviceCodes.userCode, userCode))
      .limit(1)
      .get();
    return row
      ? {
          ...row,
          orgId: row.orgId ?? null,
          configId: row.configId ?? null,
          adminHash: row.adminHash ?? null,
          resource: row.resource ?? null,
          requestAdminHashes: JSON.parse(row.requestAdminHashesJson || "[]") as string[],
        }
      : null;
  }

  async getDeviceCodeByHash(deviceCodeHash: string): Promise<DeviceCodeRecord | null> {
    const row = this.db
      .select()
      .from(schema.deviceCodes)
      .where(eq(schema.deviceCodes.deviceCodeHash, deviceCodeHash))
      .limit(1)
      .get();
    return row
      ? {
          ...row,
          orgId: row.orgId ?? null,
          configId: row.configId ?? null,
          adminHash: row.adminHash ?? null,
          resource: row.resource ?? null,
          requestAdminHashes: JSON.parse(row.requestAdminHashesJson || "[]") as string[],
        }
      : null;
  }

  async updateDeviceCodeStatus(input: {
    deviceCodeHash: string;
    fromStatus: string;
    toStatus: string;
    userId?: string;
    authTime?: number;
    adminHash?: string | null;
  }): Promise<boolean> {
    const existing = this.db
      .select({ status: schema.deviceCodes.status })
      .from(schema.deviceCodes)
      .where(eq(schema.deviceCodes.deviceCodeHash, input.deviceCodeHash))
      .limit(1)
      .get();
    if (!existing || existing.status !== input.fromStatus) return false;

    this.db
      .update(schema.deviceCodes)
      .set({
        status: input.toStatus,
        ...(input.userId !== undefined ? { userId: input.userId } : {}),
        ...(input.authTime !== undefined ? { authTime: input.authTime } : {}),
        ...(input.adminHash !== undefined ? { adminHash: input.adminHash } : {}),
      })
      .where(eq(schema.deviceCodes.deviceCodeHash, input.deviceCodeHash))
      .run();
    return true;
  }

  // --- Dev Outbox (DEV_MODE only) ---

  async insertDevOutbox(input: {
    id: string;
    toEmail: string;
    fromEmail: string;
    subject: string;
    textBody: string;
    htmlBody: string;
    metaJson: string | null;
    createdAt: number;
  }): Promise<void> {
    this.db.insert(schema.devOutbox).values(input).run();
  }

  async listDevOutbox(email?: string): Promise<DevOutboxRecord[]> {
    const rows = email
      ? this.db
          .select()
          .from(schema.devOutbox)
          .where(eq(schema.devOutbox.toEmail, email.trim().toLowerCase()))
          .orderBy(desc(schema.devOutbox.createdAt))
          .limit(20)
          .all()
      : this.db
          .select()
          .from(schema.devOutbox)
          .orderBy(desc(schema.devOutbox.createdAt))
          .limit(50)
          .all();

    return rows.map((m) => ({
      id: m.id,
      to: m.toEmail,
      from: m.fromEmail,
      subject: m.subject,
      text: m.textBody,
      html: m.htmlBody,
      meta: m.metaJson ? (JSON.parse(m.metaJson) as Record<string, unknown>) : null,
      createdAt: m.createdAt,
    }));
  }

  async clearDevOutbox(): Promise<void> {
    this.db.delete(schema.devOutbox).run();
  }

  // --- Scan-to-Sign-In Login Transfers (QR code on the new device, approved on a signed-in phone) ---

  async createLoginTransfer(
    input: LoginTransferRecord,
    firstToken: { tokenHash: string; expiresAt: number },
  ): Promise<void> {
    this.deleteExpiredLoginTransferTokens(input.createdAt);
    this.db
      .insert(schema.loginTransfers)
      .values({
        id: input.id,
        pollTokenHash: input.pollTokenHash,
        claimedTokenHash: input.claimedTokenHash,
        rememberMe: input.rememberMe ? 1 : 0,
        returnTo: input.returnTo,
        appName: input.appName,
        targetUserAgent: input.targetUserAgent,
        targetCountry: input.targetCountry,
        status: input.status,
        approvedUserId: input.approvedUserId,
        approvedEmail: input.approvedEmail,
        createdAt: input.createdAt,
        expiresAt: input.expiresAt,
      })
      .run();
    this.db
      .insert(schema.loginTransferTokens)
      .values({
        tokenHash: firstToken.tokenHash,
        transferId: input.id,
        expiresAt: firstToken.expiresAt,
      })
      .run();
  }

  /**
   * Adds a fresh QR token to a still-pending transfer. Keeps at most
   * LOGIN_TRANSFER_MAX_LIVE_TOKENS per transfer however often the poller asks.
   */
  async rotateLoginTransferToken(input: {
    id: string;
    tokenHash: string;
    tokenExpiresAt: number;
    now: number;
  }): Promise<boolean> {
    const transfer = this.loadLoginTransfer(eq(schema.loginTransfers.id, input.id));
    if (!transfer || transfer.status !== "pending" || transfer.expiresAt <= input.now) {
      return false;
    }
    this.deleteExpiredLoginTransferTokens(input.now);
    this.db
      .insert(schema.loginTransferTokens)
      .values({
        tokenHash: input.tokenHash,
        transferId: input.id,
        expiresAt: input.tokenExpiresAt,
      })
      .run();
    const keep = this.db
      .select({ tokenHash: schema.loginTransferTokens.tokenHash })
      .from(schema.loginTransferTokens)
      .where(eq(schema.loginTransferTokens.transferId, input.id))
      .orderBy(desc(schema.loginTransferTokens.expiresAt))
      .limit(LOGIN_TRANSFER_MAX_LIVE_TOKENS);
    this.db
      .delete(schema.loginTransferTokens)
      .where(
        and(
          eq(schema.loginTransferTokens.transferId, input.id),
          notInArray(schema.loginTransferTokens.tokenHash, keep),
        ),
      )
      .run();
    return true;
  }

  /** Tokens are worthless once expired, including those of transfers nobody finished. */
  private deleteExpiredLoginTransferTokens(now: number): void {
    this.db
      .delete(schema.loginTransferTokens)
      .where(lte(schema.loginTransferTokens.expiresAt, now))
      .run();
  }

  /**
   * A phone scanned the QR code: binds the transfer to that token and retires its other tokens.
   * Claiming again with the same token (a page reload) succeeds while the transfer is still scanned.
   */
  async claimLoginTransfer(input: { tokenHash: string; now: number }): Promise<ClaimOutcome> {
    const claimedBySameToken = this.loadLoginTransfer(
      eq(schema.loginTransfers.claimedTokenHash, input.tokenHash),
    );
    const token = claimedBySameToken
      ? null
      : (this.db
          .select()
          .from(schema.loginTransferTokens)
          .where(eq(schema.loginTransferTokens.tokenHash, input.tokenHash))
          .get() ?? null);
    const transfer = token
      ? this.loadLoginTransfer(eq(schema.loginTransfers.id, token.transferId))
      : null;

    const outcome = decideClaim({ now: input.now, claimedBySameToken, token, transfer });
    if (outcome === "claimed" && transfer) {
      this.db
        .update(schema.loginTransfers)
        .set({ status: "scanned", claimedTokenHash: input.tokenHash })
        .where(eq(schema.loginTransfers.id, transfer.id))
        .run();
      this.db
        .delete(schema.loginTransferTokens)
        .where(eq(schema.loginTransferTokens.transferId, transfer.id))
        .run();
    }
    return outcome;
  }

  async getLoginTransferById(id: string): Promise<LoginTransferRecord | null> {
    return this.loadLoginTransfer(eq(schema.loginTransfers.id, id));
  }

  async getLoginTransferByClaimedTokenHash(tokenHash: string): Promise<LoginTransferRecord | null> {
    return this.loadLoginTransfer(eq(schema.loginTransfers.claimedTokenHash, tokenHash));
  }

  private loadLoginTransfer(where: SQL): LoginTransferRecord | null {
    const row = this.db.select().from(schema.loginTransfers).where(where).limit(1).get();
    if (!row) return null;
    return {
      ...row,
      rememberMe: row.rememberMe === 1,
      status: row.status as LoginTransferStatus,
    };
  }

  async transitionLoginTransfer(input: {
    id: string;
    fromStatus: LoginTransferRecord["status"];
    toStatus: LoginTransferRecord["status"];
    approvedUserId?: string;
    approvedEmail?: string;
  }): Promise<boolean> {
    const existing = this.db
      .select({ status: schema.loginTransfers.status })
      .from(schema.loginTransfers)
      .where(eq(schema.loginTransfers.id, input.id))
      .limit(1)
      .get();
    if (!existing || existing.status !== input.fromStatus) {
      return false;
    }

    this.db
      .update(schema.loginTransfers)
      .set({
        status: input.toStatus,
        ...(input.approvedUserId !== undefined ? { approvedUserId: input.approvedUserId } : {}),
        ...(input.approvedEmail !== undefined ? { approvedEmail: input.approvedEmail } : {}),
      })
      .where(eq(schema.loginTransfers.id, input.id))
      .run();
    return true;
  }

  async updateLoginTransferRememberMe(id: string, rememberMe: boolean): Promise<void> {
    this.db
      .update(schema.loginTransfers)
      .set({ rememberMe: rememberMe ? 1 : 0 })
      .where(
        and(eq(schema.loginTransfers.id, id), eq(schema.loginTransfers.status, "pending")),
      )
      .run();
  }

  // --- Organizations, Invitations & Pending Org Memberships Indexes ---

  async registerOrgIndex(input: {
    orgId: string;
    appId: string;
    name: string;
    slug: string;
    createdAt: number;
  }): Promise<void> {
    this.db
      .insert(schema.orgIndex)
      .values(input)
      .onConflictDoUpdate({
        target: schema.orgIndex.orgId,
        set: { name: input.name, slug: input.slug },
      })
      .run();
  }

  async lookupOrgApp(orgId: string): Promise<{ orgId: string; appId: string } | null> {
    const row = this.db
      .select({ orgId: schema.orgIndex.orgId, appId: schema.orgIndex.appId })
      .from(schema.orgIndex)
      .where(eq(schema.orgIndex.orgId, orgId))
      .limit(1)
      .get();
    return row ?? null;
  }

  async deleteOrgIndex(orgId: string): Promise<void> {
    this.db.delete(schema.orgIndex).where(eq(schema.orgIndex.orgId, orgId)).run();
    this.db.delete(schema.invitationIndex).where(eq(schema.invitationIndex.orgId, orgId)).run();
    this.db
      .delete(schema.pendingOrgMemberships)
      .where(eq(schema.pendingOrgMemberships.orgId, orgId))
      .run();
    this.db.delete(schema.oauthClients).where(eq(schema.oauthClients.orgId, orgId)).run();
  }

  async registerInvitationIndex(input: {
    tokenHash: string;
    invitationId: string;
    orgId: string;
    appId: string;
    email: string;
    expiresAt: number;
  }): Promise<void> {
    this.db.insert(schema.invitationIndex).values(input).run();
  }

  async lookupInvitationByTokenHash(tokenHash: string): Promise<{
    invitationId: string;
    orgId: string;
    appId: string;
    email: string;
    expiresAt: number;
  } | null> {
    const row = this.db
      .select()
      .from(schema.invitationIndex)
      .where(eq(schema.invitationIndex.tokenHash, tokenHash))
      .limit(1)
      .get();
    return row ?? null;
  }

  async recordPendingOrgMembership(input: {
    email: string;
    orgId: string;
    appId: string;
    membershipKey: string;
  }): Promise<void> {
    this.db
      .insert(schema.pendingOrgMemberships)
      .values({
        email: input.email.trim().toLowerCase(),
        orgId: input.orgId,
        appId: input.appId,
        membershipKey: input.membershipKey,
        createdAt: Date.now(),
      })
      .onConflictDoNothing()
      .run();
  }

  async clearPendingOrgMembership(email: string, orgId: string): Promise<void> {
    this.db
      .delete(schema.pendingOrgMemberships)
      .where(
        and(
          eq(schema.pendingOrgMemberships.email, email.trim().toLowerCase()),
          eq(schema.pendingOrgMemberships.orgId, orgId),
        ),
      )
      .run();
  }

  // --- OAuth 2.1 Clients (Dynamic RFC 7591 & Pre-Registered Static Clients) ---

  async createOAuthClient(input: OAuthClientRecord): Promise<{ ok: true; record: OAuthClientRecord } | { ok: false; conflict: true }> {
    const existing = this.db
      .select({ clientId: schema.oauthClients.clientId })
      .from(schema.oauthClients)
      .where(eq(schema.oauthClients.clientId, input.clientId))
      .limit(1)
      .get();
    if (existing) {
      return { ok: false, conflict: true };
    }

    this.db
      .insert(schema.oauthClients)
      .values({
        clientId: input.clientId,
        registrationType: input.registrationType,
        appId: input.appId,
        orgId: input.orgId,
        clientName: input.clientName,
        clientType: input.clientType,
        tokenEndpointAuthMethod: input.tokenEndpointAuthMethod,
        clientSecretHash: input.clientSecretHash,
        clientSecretPrefix: input.clientSecretPrefix,
        redirectUrisJson: JSON.stringify(input.redirectUris),
        grantTypesJson: JSON.stringify(input.grantTypes),
        responseTypesJson: JSON.stringify(input.responseTypes),
        scopesJson: JSON.stringify(input.scopes),
        allowedResourcesJson: JSON.stringify(input.allowedResources),
        role: input.role,
        rolesJson: JSON.stringify(input.roles),
        permissionsJson: JSON.stringify(input.permissions),
        agentName: input.agentName,
        agentKind: input.agentKind,
        metadataJson: JSON.stringify(input.metadata),
        createdByUserId: input.createdByUserId,
        revokedAt: input.revokedAt,
        createdAt: input.createdAt,
        updatedAt: input.updatedAt,
      })
      .run();

    return { ok: true, record: input };
  }

  async getOAuthClient(clientId: string): Promise<OAuthClientRecord | null> {
    const row = this.db
      .select()
      .from(schema.oauthClients)
      .where(eq(schema.oauthClients.clientId, clientId))
      .limit(1)
      .get();
    return row ? toOAuthClientRecord(row) : null;
  }

  async listOAuthClients(filter: {
    appId?: string;
    orgId?: string;
    registrationType?: OAuthClientRegistrationType;
  }): Promise<OAuthClientRecord[]> {
    const conditions = [isNull(schema.oauthClients.revokedAt)];
    if (filter.appId) conditions.push(eq(schema.oauthClients.appId, filter.appId));
    if (filter.orgId) conditions.push(eq(schema.oauthClients.orgId, filter.orgId));
    if (filter.registrationType) {
      conditions.push(eq(schema.oauthClients.registrationType, filter.registrationType));
    }

    const rows = this.db
      .select()
      .from(schema.oauthClients)
      .where(and(...conditions))
      .orderBy(desc(schema.oauthClients.createdAt))
      .limit(200)
      .all();

    return rows.map(toOAuthClientRecord);
  }

  async updateOAuthClient(
    clientId: string,
    patch: Partial<{
      clientName: string;
      orgId: string | null;
      clientType: OAuthClientType;
      tokenEndpointAuthMethod: TokenEndpointAuthMethod;
      clientSecretHash: string | null;
      clientSecretPrefix: string | null;
      redirectUris: string[];
      grantTypes: string[];
      responseTypes: string[];
      scopes: string[];
      allowedResources: string[];
      role: string;
      roles: string[];
      permissions: string[];
      agentName: string | null;
      agentKind: string | null;
      metadata: MetadataMap;
    }>,
  ): Promise<OAuthClientRecord | null> {
    const existing = this.db
      .select()
      .from(schema.oauthClients)
      .where(and(eq(schema.oauthClients.clientId, clientId), isNull(schema.oauthClients.revokedAt)))
      .limit(1)
      .get();
    if (!existing) return null;

    const now = Date.now();
    this.db
      .update(schema.oauthClients)
      .set({
        ...(patch.clientName !== undefined ? { clientName: patch.clientName } : {}),
        ...(patch.orgId !== undefined ? { orgId: patch.orgId } : {}),
        ...(patch.clientType !== undefined ? { clientType: patch.clientType } : {}),
        ...(patch.tokenEndpointAuthMethod !== undefined
          ? { tokenEndpointAuthMethod: patch.tokenEndpointAuthMethod }
          : {}),
        ...(patch.clientSecretHash !== undefined
          ? { clientSecretHash: patch.clientSecretHash }
          : {}),
        ...(patch.clientSecretPrefix !== undefined
          ? { clientSecretPrefix: patch.clientSecretPrefix }
          : {}),
        ...(patch.redirectUris !== undefined
          ? { redirectUrisJson: JSON.stringify(patch.redirectUris) }
          : {}),
        ...(patch.grantTypes !== undefined
          ? { grantTypesJson: JSON.stringify(patch.grantTypes) }
          : {}),
        ...(patch.responseTypes !== undefined
          ? { responseTypesJson: JSON.stringify(patch.responseTypes) }
          : {}),
        ...(patch.scopes !== undefined ? { scopesJson: JSON.stringify(patch.scopes) } : {}),
        ...(patch.allowedResources !== undefined
          ? { allowedResourcesJson: JSON.stringify(patch.allowedResources) }
          : {}),
        ...(patch.role !== undefined ? { role: patch.role } : {}),
        ...(patch.roles !== undefined ? { rolesJson: JSON.stringify(patch.roles) } : {}),
        ...(patch.permissions !== undefined
          ? { permissionsJson: JSON.stringify(patch.permissions) }
          : {}),
        ...(patch.agentName !== undefined ? { agentName: patch.agentName } : {}),
        ...(patch.agentKind !== undefined ? { agentKind: patch.agentKind } : {}),
        ...(patch.metadata !== undefined ? { metadataJson: JSON.stringify(patch.metadata) } : {}),
        updatedAt: now,
      })
      .where(eq(schema.oauthClients.clientId, clientId))
      .run();

    const updated = this.db
      .select()
      .from(schema.oauthClients)
      .where(eq(schema.oauthClients.clientId, clientId))
      .limit(1)
      .get();
    return updated ? toOAuthClientRecord(updated) : null;
  }

  async deleteOAuthClient(clientId: string): Promise<boolean> {
    const existing = this.db
      .select({ clientId: schema.oauthClients.clientId })
      .from(schema.oauthClients)
      .where(eq(schema.oauthClients.clientId, clientId))
      .limit(1)
      .get();
    if (!existing) return false;

    this.db.delete(schema.oauthClients).where(eq(schema.oauthClients.clientId, clientId)).run();
    return true;
  }

  // --- Post-Quantum (ML-DSA-65) Origin Verifications & Replay Protection ---

  async upsertOriginVerification(input: OriginVerificationRecord): Promise<OriginVerificationRecord> {
    this.db
      .insert(schema.originVerifications)
      .values({
        origin: input.origin,
        appId: input.appId,
        verificationMethod: input.verificationMethod,
        sourceUrl: input.sourceUrl,
        keysJson: JSON.stringify(input.keys),
        requirePqAppAuth: input.requirePqAppAuth ? 1 : 0,
        verifiedAt: input.verifiedAt,
        updatedAt: input.updatedAt,
      })
      .onConflictDoUpdate({
        target: schema.originVerifications.origin,
        set: {
          appId: input.appId,
          verificationMethod: input.verificationMethod,
          sourceUrl: input.sourceUrl,
          keysJson: JSON.stringify(input.keys),
          requirePqAppAuth: input.requirePqAppAuth ? 1 : 0,
          verifiedAt: input.verifiedAt,
          updatedAt: input.updatedAt,
        },
      })
      .run();
    return input;
  }

  async getOriginVerification(origin: string): Promise<OriginVerificationRecord | null> {
    const row = this.db
      .select()
      .from(schema.originVerifications)
      .where(eq(schema.originVerifications.origin, origin))
      .limit(1)
      .get();
    if (!row) return null;
    let keys: PqOriginPublicKeyRecord[] = [];
    try {
      const parsed = JSON.parse(row.keysJson);
      if (Array.isArray(parsed)) {
        keys = parsed as PqOriginPublicKeyRecord[];
      }
    } catch {
      keys = [];
    }
    return {
      origin: row.origin,
      appId: row.appId,
      verificationMethod: row.verificationMethod === "dns_txt" ? "dns_txt" : "well_known",
      sourceUrl: row.sourceUrl,
      keys,
      requirePqAppAuth: row.requirePqAppAuth === 1,
      verifiedAt: row.verifiedAt,
      updatedAt: row.updatedAt,
    };
  }

  async consumePqAuthNonce(input: {
    jtiHash: string;
    origin: string;
    expiresAt: number;
  }): Promise<boolean> {
    const now = Date.now();
    // Clean up expired nonces opportunistically
    this.db.delete(schema.pqAuthNonces).where(lte(schema.pqAuthNonces.expiresAt, now)).run();

    const existing = this.db
      .select({ jtiHash: schema.pqAuthNonces.jtiHash })
      .from(schema.pqAuthNonces)
      .where(eq(schema.pqAuthNonces.jtiHash, input.jtiHash))
      .limit(1)
      .get();
    if (existing) {
      return false;
    }

    this.db
      .insert(schema.pqAuthNonces)
      .values({
        jtiHash: input.jtiHash,
        origin: input.origin,
        expiresAt: input.expiresAt,
        createdAt: now,
      })
      .run();
    return true;
  }
}
