import { DurableObject } from "cloudflare:workers";
import {
  type SQL,
  and,
  asc,
  desc,
  eq,
  gt,
  inArray,
  isNotNull,
  isNull,
  lt,
  lte,
  ne,
  notInArray,
  sql,
} from "drizzle-orm";
import { type DrizzleSqliteDODatabase, drizzle } from "drizzle-orm/durable-sqlite";
import { migrate } from "drizzle-orm/durable-sqlite/migrator";
import { destroyAppAuditLogs, persistAuditLogEntry } from "@/lib/audit";
import {
  BOUNCER_SIGNING_ALG,
  type PrivateJwk,
  type PublicJwk,
  base64UrlEncode,
  generateSigningKeyPair,
  randomBytes,
  randomId,
} from "@/lib/crypto";
import {
  type ClaimOutcome,
  LOGIN_TRANSFER_MAX_LIVE_TOKENS,
  type LoginTransferDirection,
  type LoginTransferStatus,
  decideClaim,
} from "@/lib/login-transfer-core";
import { ML_KEM_768_SEED_BYTES, mlKem768KeyPairFromSeed } from "@/lib/policy-seal";
import migrations from "./migrations/registry/migrations.js";
import * as schema from "./schema/registry";
import {
  type AccessTokenClaims,
  type AccessTokenRecord,
  type AppRecord,
  type AuditLogRecord,
  type DevOutboxRecord,
  type DeviceCodeRecord,
  type EncryptionKeyRecord,
  type LoginTransferRecord,
  type MagicChallengeRecord,
  type MetadataMap,
  type OAuthClientRecord,
  type OAuthClientRegistrationType,
  type OAuthClientType,
  type SigningKeyRecord,
  type TemporaryClaimIndexRecord,
  type TokenEndpointAuthMethod,
  type UserProfileRecord,
  type WaitlistBypassRecord,
} from "./types";

type OrgSignupRule = typeof schema.orgSignupRules.$inferSelect;

function toAppRecord(row: typeof schema.appsIndex.$inferSelect): AppRecord {
  return {
    id: row.id,
    clientId: row.clientId ?? row.origin,
    origin: row.origin,
    name: row.name,
    allowRememberMe: row.allowRememberMe === 1,
    ownerUserId: row.ownerUserId,
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
  };
}

function toEncryptionKeyRecord(row: typeof schema.encryptionKeys.$inferSelect): EncryptionKeyRecord {
  return {
    kid: row.kid,
    seed: row.seed,
    publicKey: row.publicKey,
    active: row.active === 1,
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

function toDeviceCodeRecord(row: typeof schema.deviceCodes.$inferSelect): DeviceCodeRecord {
  return {
    ...row,
    orgId: row.orgId ?? null,
    resource: row.resource ?? null,
    additionalResources: parseStringArray(row.additionalResourcesJson, []),
    shareName: row.shareName === 1,
    deviceName: row.deviceName ?? null,
    deviceKeys: row.deviceKeys ?? null,
    deviceProofJti: row.deviceProofJti ?? null,
    returnUri: row.returnUri ?? null,
  };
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

/** Expired access token rows pruned per insert. */
const EXPIRED_ACCESS_TOKEN_PRUNE_BATCH = 100;
/**
 * How long an expired device code is kept: long enough that a device still polling is told
 * `expired_token` rather than an unknown code, and far longer than a device proof lives (so its
 * `jti` stays used up for as long as the proof could verify).
 */
const DEVICE_CODE_RETENTION_MS = 60 * 60 * 1000;

/**
 * Global RegistryDO (singleton keyed by "global").
 * Holds signing keys, global app & user directories, OAuth clients, access tokens, pending
 * invite links, the session routing index, and short-lived records looked up before a user is
 * known (magic links, device codes, login transfers). Refresh tokens and authorization codes
 * live in their user's UserDO and name it themselves.
 */
const AUDIT_CLEANUP_RETRY_BASE_MS = 5_000;
const AUDIT_CLEANUP_RETRY_MAX_MS = 60 * 60 * 1000;

export class RegistryDO extends DurableObject<Env> {
  private readonly db: DrizzleSqliteDODatabase<typeof schema>;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.db = drizzle(ctx.storage, { schema });
    ctx.blockConcurrencyWhile(async () => {
      await migrate(this.db, migrations);
      await this.armAuditCleanupAlarm();
    });
  }

  private async armAuditCleanupAlarm(): Promise<void> {
    const next = this.db
      .select({ runAfter: schema.pendingAuditCleanups.runAfter })
      .from(schema.pendingAuditCleanups)
      .orderBy(asc(schema.pendingAuditCleanups.runAfter))
      .limit(1)
      .get();
    const current = await this.ctx.storage.getAlarm();
    if (!next) {
      if (current !== null) await this.ctx.storage.deleteAlarm();
      return;
    }
    if (current !== next.runAfter) {
      await this.ctx.storage.setAlarm(next.runAfter);
    }
  }

  private async drainPendingAuditCleanups(): Promise<void> {
    const due = this.db
      .select()
      .from(schema.pendingAuditCleanups)
      .where(lte(schema.pendingAuditCleanups.runAfter, Date.now()))
      .orderBy(asc(schema.pendingAuditCleanups.runAfter))
      .all();

    for (const job of due) {
      const handedOff = await destroyAppAuditLogs(this.env, job.appId);
      if (handedOff) {
        this.db
          .delete(schema.pendingAuditCleanups)
          .where(eq(schema.pendingAuditCleanups.appId, job.appId))
          .run();
      } else {
        const failures = job.failures + 1;
        const delay = Math.min(
          AUDIT_CLEANUP_RETRY_BASE_MS * 2 ** Math.min(failures - 1, 10),
          AUDIT_CLEANUP_RETRY_MAX_MS,
        );
        this.db
          .update(schema.pendingAuditCleanups)
          .set({ failures, runAfter: Date.now() + delay })
          .where(eq(schema.pendingAuditCleanups.appId, job.appId))
          .run();
      }
    }

    await this.armAuditCleanupAlarm();
  }

  /** Retries deferred per-app audit log deletion handoffs after any `AUDIT_LOG_DO` outage. */
  async alarm(): Promise<void> {
    await this.drainPendingAuditCleanups();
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

  // --- Policy Encryption Keys (ML-KEM-768) ---

  async ensureEncryptionKey(): Promise<EncryptionKeyRecord> {
    const existing = this.db
      .select()
      .from(schema.encryptionKeys)
      .where(eq(schema.encryptionKeys.active, 1))
      .orderBy(desc(schema.encryptionKeys.createdAt))
      .limit(1)
      .get();
    if (existing) return toEncryptionKeyRecord(existing);

    const seed = randomBytes(ML_KEM_768_SEED_BYTES);
    const { publicKey } = mlKem768KeyPairFromSeed(seed);
    const row = {
      kid: randomId("kem_", 8),
      seed: base64UrlEncode(seed),
      publicKey: base64UrlEncode(publicKey),
      active: 1,
      createdAt: Date.now(),
    };
    this.db.insert(schema.encryptionKeys).values(row).run();
    return toEncryptionKeyRecord(row);
  }

  async getEncryptionKey(kid: string): Promise<EncryptionKeyRecord | null> {
    const row = this.db
      .select()
      .from(schema.encryptionKeys)
      .where(eq(schema.encryptionKeys.kid, kid))
      .limit(1)
      .get();
    return row ? toEncryptionKeyRecord(row) : null;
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

  // --- Global Waitlist Bypass ---

  async listWaitlistBypass(): Promise<WaitlistBypassRecord[]> {
    return this.db
      .select()
      .from(schema.waitlistBypass)
      .orderBy(schema.waitlistBypass.entry)
      .all();
  }

  /** Adds (or re-notes) a normalized entry; returns the whole list. */
  async addWaitlistBypass(input: WaitlistBypassRecord): Promise<WaitlistBypassRecord[]> {
    this.db
      .insert(schema.waitlistBypass)
      .values(input)
      .onConflictDoUpdate({ target: schema.waitlistBypass.entry, set: { note: input.note } })
      .run();
    return this.listWaitlistBypass();
  }

  /** Removes an entry; returns the whole list. */
  async removeWaitlistBypass(entry: string): Promise<WaitlistBypassRecord[]> {
    this.db.delete(schema.waitlistBypass).where(eq(schema.waitlistBypass.entry, entry)).run();
    return this.listWaitlistBypass();
  }

  // --- Apps Directory (routes to per-app AppDO via Workers RPC) ---

  /**
   * The app whose `client_id` is `clientId`, created when missing (owned by the superadmin).
   * Idempotent under concurrent first requests, and repairs an app whose AppDO was never
   * initialized (a create that failed half-way). Callers must have validated the app first: a
   * public origin's manifest, or a private app's signed registration.
   */
  async ensureApp(input: {
    clientId: string;
    origin: string;
    name: string;
    ownerEmail: string;
  }): Promise<AppRecord> {
    const existing = this.findCanonicalApp(input.clientId);
    if (existing) return this.initAppDo(existing);

    // Awaiting another Durable Object lets other requests run: re-check afterwards.
    const owner = await this.upsertUserByEmail(input.ownerEmail, {
      defaultName: "Superadmin",
      touchLogin: false,
    });
    const now = Date.now();
    const newId = randomId("app_", 10);
    this.db
      .insert(schema.appsIndex)
      .values({
        id: newId,
        clientId: input.clientId,
        origin: input.origin,
        policyHash: "",
        name: input.name,
        allowRememberMe: 1,
        ownerUserId: owner.id,
        createdAt: now,
        updatedAt: now,
      })
      .onConflictDoNothing()
      .run();
    const created = this.findCanonicalApp(input.clientId);
    if (!created) {
      throw new Error(`Failed to create the app for ${input.clientId}`);
    }
    const app = await this.initAppDo(created);
    if (created.id === newId) {
      const entry: AuditLogRecord = {
        id: randomId("aud_", 12),
        appId: app.id,
        appName: app.name,
        appOrigin: app.origin,
        action: "app.created",
        category: "app",
        actorType: "system",
        actorId: null,
        actorEmail: null,
        actorLabel: app.origin,
        targetType: "app",
        targetId: app.id,
        targetLabel: app.name,
        orgId: null,
        ipCountry: null,
        userAgent: null,
        metadata: { origin: app.origin },
        createdAt: now,
      };
      await persistAuditLogEntry(this.env, entry, {
        waitUntil: (promise) => this.ctx.waitUntil(promise),
      });
    }
    return app;
  }

  /** Creates the app with a fixed id (Bouncer's own app) unless it already exists. */
  async ensureAppWithId(input: {
    id: string;
    origin: string;
    name: string;
    ownerUserId: string;
  }): Promise<AppRecord> {
    const existing = await this.getAppById(input.id);
    if (existing) return this.initAppDo(existing);
    const now = Date.now();
    this.db
      .insert(schema.appsIndex)
      .values({
        id: input.id,
        clientId: input.origin,
        origin: input.origin,
        policyHash: "",
        name: input.name,
        allowRememberMe: 1,
        ownerUserId: input.ownerUserId,
        createdAt: now,
        updatedAt: now,
      })
      .onConflictDoNothing()
      .run();
    const created = await this.getAppById(input.id);
    if (!created) {
      throw new Error(`Failed to create app ${input.id} for ${input.origin}`);
    }
    return this.initAppDo(created);
  }

  /** Initializes the app's AppDO (idempotent: a no-op when it already holds the app). */
  private async initAppDo(app: AppRecord): Promise<AppRecord> {
    await this.env.APP_DO.getByName(app.id).init(app);
    return app;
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

  /**
   * The one app whose `client_id` is `clientId`. Rows from before policies moved to bouncer.json
   * (one per inline policy) have no `client_id` and are never adopted: nothing proves which of them
   * the app really used, so an origin without a canonical row gets a fresh app, and grants bound
   * to the old rows are refused at redemption (`requireCanonicalApp` in lib/oidc.ts).
   */
  private findCanonicalApp(clientId: string): AppRecord | null {
    const row = this.db
      .select()
      .from(schema.appsIndex)
      .where(eq(schema.appsIndex.clientId, clientId))
      .limit(1)
      .get();
    return row ? toAppRecord(row) : null;
  }

  /** The canonical app id for `clientId`, if that app exists (never creates one). */
  async getCanonicalAppId(clientId: string): Promise<string | null> {
    return this.findCanonicalApp(clientId)?.id ?? null;
  }

  /** The canonical app for `clientId`, if it exists (never creates one). */
  async getCanonicalApp(clientId: string): Promise<AppRecord | null> {
    return this.findCanonicalApp(clientId);
  }

  /**
   * Every app, without the rows from before policies moved to bouncer.json (one per inline
   * policy, `client_id` NULL): nothing uses them, and listed they look like a second app for the
   * same origin.
   */
  async listApps(): Promise<AppRecord[]> {
    const rows = this.db
      .select()
      .from(schema.appsIndex)
      .where(isNotNull(schema.appsIndex.clientId))
      .orderBy(desc(schema.appsIndex.createdAt))
      .all();
    return rows.map(toAppRecord);
  }

  async updateAppIndex(input: {
    appId: string;
    allowRememberMe: boolean;
    updatedAt: number;
  }): Promise<void> {
    this.db
      .update(schema.appsIndex)
      .set({
        allowRememberMe: input.allowRememberMe ? 1 : 0,
        updatedAt: input.updatedAt,
      })
      .where(eq(schema.appsIndex.id, input.appId))
      .run();
  }

  async deleteApp(appId: string): Promise<void> {
    // Destroy AppDO first: disabled private apps refuse deletion, so registry state and per-app
    // audit shards are untouched until AppDO destruction succeeds.
    await this.env.APP_DO.getByName(appId).destroy();
    // Atomically remove registry rows and enqueue durable audit cleanup in RegistryDO itself,
    // so even a complete AUDIT_LOG_DO namespace outage or crash resumes cleanup via RegistryDO.alarm().
    const now = Date.now();
    this.ctx.storage.transactionSync(() => {
      this.db.delete(schema.orgSignupRules).where(eq(schema.orgSignupRules.appId, appId)).run();
      this.db.delete(schema.appsIndex).where(eq(schema.appsIndex.id, appId)).run();
      this.db.delete(schema.pendingInvites).where(eq(schema.pendingInvites.appId, appId)).run();
      this.db.delete(schema.oauthClients).where(eq(schema.oauthClients.appId, appId)).run();
      this.db
        .insert(schema.pendingAuditCleanups)
        .values({ appId, failures: 0, runAfter: now, createdAt: now })
        .onConflictDoUpdate({
          target: schema.pendingAuditCleanups.appId,
          set: { runAfter: now },
        })
        .run();
    });
    await this.armAuditCleanupAlarm();
    await this.drainPendingAuditCleanups();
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

  // --- Refresh Token Routing Index (LEGACY) ---

  /**
   * The owner of a refresh token minted before tokens named their UserDO themselves
   * (lib/routed-token-core.ts). Nothing writes this index any more: delete it, and its table,
   * once the last such token has expired, 30 days (REFRESH_TOKEN_TTL_MS) after routed refresh
   * tokens shipped.
   */
  async lookupRefreshTokenUser(tokenHash: string): Promise<string | null> {
    const row = this.db
      .select({ userId: schema.refreshTokenIndex.userId })
      .from(schema.refreshTokenIndex)
      .where(eq(schema.refreshTokenIndex.tokenHash, tokenHash))
      .limit(1)
      .get();
    return row?.userId ?? null;
  }

  // --- Magic Challenges ---

  async createMagicChallenge(input: MagicChallengeRecord): Promise<void> {
    this.db
      .delete(schema.magicChallenges)
      .where(lte(schema.magicChallenges.expiresAt, input.createdAt))
      .run();

    this.db
      .insert(schema.magicChallenges)
      .values({
        id: input.id,
        email: input.email,
        tokenHash: input.tokenHash,
        codeHash: input.codeHash,
        pollTokenHash: input.pollTokenHash,
        createdIpHash: input.createdIpHash ?? null,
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

  /** Marks any older pending magic challenges for `email` as superseded so only the latest is live. */
  async supersedePendingMagicChallenges(email: string): Promise<void> {
    this.db
      .update(schema.magicChallenges)
      .set({ status: "superseded" })
      .where(
        and(
          eq(schema.magicChallenges.email, email.trim().toLowerCase()),
          eq(schema.magicChallenges.status, "pending"),
        ),
      )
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
      createdIpHash: row.createdIpHash ?? null,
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
      createdIpHash: row.createdIpHash ?? null,
      rememberMe: row.rememberMe === 1,
    };
  }

  async incrementMagicAttempts(id: string, maxAttempts = 5): Promise<number> {
    const row = this.db
      .select({ attempts: schema.magicChallenges.attempts, status: schema.magicChallenges.status })
      .from(schema.magicChallenges)
      .where(eq(schema.magicChallenges.id, id))
      .limit(1)
      .get();
    if (!row) return 0;
    const nextAttempts = row.attempts + 1;
    const nextStatus =
      row.status === "pending" && nextAttempts >= maxAttempts ? "locked" : row.status;
    this.db
      .update(schema.magicChallenges)
      .set({ attempts: nextAttempts, status: nextStatus })
      .where(eq(schema.magicChallenges.id, id))
      .run();
    return nextAttempts;
  }

  /**
   * Atomically marks a login or temporary-account bot-challenge nonce as spent so a solved PoW
   * challenge cannot be replayed. Rejects an already-expired challenge synchronously before
   * pruning (with a 5 s grace) so boundary races cannot clear a spent nonce and accept a replay.
   */
  async consumeBotNonce(nonceHash: string, expiresAt: number): Promise<boolean> {
    const now = Date.now();
    if (expiresAt <= now) {
      return false;
    }
    this.db
      .delete(schema.spentBotNonces)
      .where(lte(schema.spentBotNonces.expiresAt, now - 5_000))
      .run();

    const existing = this.db
      .select({ nonceHash: schema.spentBotNonces.nonceHash })
      .from(schema.spentBotNonces)
      .where(eq(schema.spentBotNonces.nonceHash, nonceHash))
      .limit(1)
      .get();
    if (existing) {
      return false;
    }

    this.db
      .insert(schema.spentBotNonces)
      .values({ nonceHash, expiresAt })
      .onConflictDoNothing()
      .run();
    return true;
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

  // --- Access Tokens ---

  private pruneExpiredAccessTokens(): void {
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
  }

  async createAccessToken(input: AccessTokenRecord): Promise<void> {
    this.pruneExpiredAccessTokens();
    this.db
      .insert(schema.accessTokens)
      .values({
        tokenHash: input.tokenHash,
        clientId: input.clientId,
        appId: input.appId,
        orgId: input.orgId ?? null,
        resource: input.resource ?? null,
        grantType: input.grantType ?? null,
        shareName: input.shareName ? 1 : 0,
        userId: input.userId,
        scope: input.scope,
        claimsJson: input.claims ? JSON.stringify(input.claims) : null,
        impersonationId: input.impersonationId ?? null,
        temporaryAccountId: input.temporaryAccountId ?? null,
        expiresAt: input.expiresAt,
        revokedAt: null,
        createdAt: input.createdAt,
      })
      .run();
  }

  /**
   * Inserts an access token row only if `tokenHash` is unused, returning `true` if inserted or
   * `false` on a primary-key collision (used by short 60-bit tokens to retry cleanly).
   */
  async tryCreateAccessToken(input: AccessTokenRecord): Promise<boolean> {
    this.pruneExpiredAccessTokens();
    const inserted = this.db
      .insert(schema.accessTokens)
      .values({
        tokenHash: input.tokenHash,
        clientId: input.clientId,
        appId: input.appId,
        orgId: input.orgId ?? null,
        resource: input.resource ?? null,
        grantType: input.grantType ?? null,
        shareName: input.shareName ? 1 : 0,
        userId: input.userId,
        scope: input.scope,
        claimsJson: input.claims ? JSON.stringify(input.claims) : null,
        impersonationId: input.impersonationId ?? null,
        temporaryAccountId: input.temporaryAccountId ?? null,
        expiresAt: input.expiresAt,
        revokedAt: null,
        createdAt: input.createdAt,
      })
      .onConflictDoNothing({ target: schema.accessTokens.tokenHash })
      .returning({ tokenHash: schema.accessTokens.tokenHash })
      .get();
    return Boolean(inserted);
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
      resource: row.resource ?? null,
      grantType: row.grantType ?? null,
      shareName: row.shareName === 1,
      claims: claimsJson ? (JSON.parse(claimsJson) as AccessTokenClaims) : null,
      impersonationId: row.impersonationId ?? null,
      temporaryAccountId: row.temporaryAccountId ?? null,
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

  /**
   * Stores a new device code, first pruning codes that expired more than an hour ago. Returns
   * false (storing nothing) when the device proof's `jti` was already used.
   */
  async createDeviceCode(input: DeviceCodeRecord): Promise<boolean> {
    this.db
      .delete(schema.deviceCodes)
      .where(lt(schema.deviceCodes.expiresAt, input.createdAt - DEVICE_CODE_RETENTION_MS))
      .run();
    if (input.deviceProofJti !== null) {
      const used = this.db
        .select({ hash: schema.deviceCodes.deviceCodeHash })
        .from(schema.deviceCodes)
        .where(eq(schema.deviceCodes.deviceProofJti, input.deviceProofJti))
        .limit(1)
        .get();
      if (used) return false;
    }
    this.db
      .insert(schema.deviceCodes)
      .values({
        deviceCodeHash: input.deviceCodeHash,
        userCode: input.userCode,
        clientId: input.clientId,
        appId: input.appId,
        orgId: input.orgId ?? null,
        resource: input.resource ?? null,
        additionalResourcesJson:
          input.additionalResources && input.additionalResources.length > 0
            ? JSON.stringify(input.additionalResources)
            : null,
        scope: input.scope,
        status: input.status,
        userId: input.userId,
        authTime: input.authTime,
        shareName: input.shareName ? 1 : 0,
        deviceName: input.deviceName,
        deviceKeys: input.deviceKeys,
        deviceProofJti: input.deviceProofJti,
        returnUri: input.returnUri,
        expiresAt: input.expiresAt,
        createdAt: input.createdAt,
      })
      .run();
    return true;
  }

  async getDeviceCodeByUserCode(userCode: string): Promise<DeviceCodeRecord | null> {
    const row = this.db
      .select()
      .from(schema.deviceCodes)
      .where(eq(schema.deviceCodes.userCode, userCode))
      .limit(1)
      .get();
    return row ? toDeviceCodeRecord(row) : null;
  }

  async getDeviceCodeByHash(deviceCodeHash: string): Promise<DeviceCodeRecord | null> {
    const row = this.db
      .select()
      .from(schema.deviceCodes)
      .where(eq(schema.deviceCodes.deviceCodeHash, deviceCodeHash))
      .limit(1)
      .get();
    return row ? toDeviceCodeRecord(row) : null;
  }

  async updateDeviceCodeStatus(input: {
    deviceCodeHash: string;
    fromStatus: string;
    toStatus: string;
    userId?: string;
    authTime?: number;
    shareName?: boolean;
    /** The org the approval chose (null: none). */
    orgId?: string | null;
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
        ...(input.shareName !== undefined ? { shareName: input.shareName ? 1 : 0 } : {}),
        ...(input.orgId !== undefined ? { orgId: input.orgId } : {}),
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

  // --- Scan-to-Sign-In Login Transfers (pull: new device -> signed-in phone; push: signed-in device -> phone) ---

  async createLoginTransfer(
    input: LoginTransferRecord,
    firstToken: { tokenHash: string; expiresAt: number },
  ): Promise<void> {
    this.deleteExpiredLoginTransferTokens(input.createdAt);
    this.db
      .delete(schema.loginTransfers)
      .where(lte(schema.loginTransfers.expiresAt, input.createdAt))
      .run();
    this.db
      .insert(schema.loginTransfers)
      .values({
        id: input.id,
        direction: input.direction,
        pollTokenHash: input.pollTokenHash,
        claimedTokenHash: input.claimedTokenHash,
        claimerPollTokenHash: input.claimerPollTokenHash ?? null,
        claimerIpHash: input.claimerIpHash ?? null,
        initiatorSessionId: input.initiatorSessionId ?? null,
        confirmCode: input.confirmCode ?? null,
        createdIpHash: input.createdIpHash ?? null,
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
   * A scanner opened the QR code: binds the transfer to that token and retires its other tokens.
   * For `pull`, claiming again with the same token (a page reload) succeeds while still scanned.
   * For `push`, the QR token is single-claim and attaches the claimer's private poll secret, IP
   * binding, device metadata, and confirmation code so only this browser can receive the session.
   */
  async claimLoginTransfer(input: {
    tokenHash: string;
    now: number;
    expectedDirection?: LoginTransferDirection;
    pushClaim?: {
      claimerPollTokenHash: string;
      claimerIpHash: string | null;
      confirmCode: string;
      targetUserAgent: string | null;
      targetCountry: string | null;
      rememberMe: boolean;
      returnTo: string;
      appName: string | null;
    };
  }): Promise<
    | { outcome: "claimed"; direction: "pull" }
    | { outcome: "claimed"; direction: "push"; transferId: string; confirmCode: string }
    | { outcome: "wrong_direction"; actualDirection: LoginTransferDirection }
    | { outcome: Exclude<ClaimOutcome, "claimed"> }
  > {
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
    if (outcome !== "claimed") {
      return { outcome };
    }
    const matched = claimedBySameToken ?? transfer;
    if (!matched) {
      return { outcome: "not_found" };
    }
    if (input.expectedDirection && matched.direction !== input.expectedDirection) {
      return { outcome: "wrong_direction", actualDirection: matched.direction };
    }
    if (claimedBySameToken) {
      return { outcome: "claimed", direction: "pull" };
    }

    if (matched.direction === "push") {
      if (!input.pushClaim) {
        return { outcome: "not_found" };
      }
      this.db
        .update(schema.loginTransfers)
        .set({
          status: "scanned",
          claimedTokenHash: input.tokenHash,
          claimerPollTokenHash: input.pushClaim.claimerPollTokenHash,
          claimerIpHash: input.pushClaim.claimerIpHash,
          confirmCode: input.pushClaim.confirmCode,
          targetUserAgent: input.pushClaim.targetUserAgent,
          targetCountry: input.pushClaim.targetCountry,
          rememberMe: input.pushClaim.rememberMe ? 1 : 0,
          returnTo: input.pushClaim.returnTo,
          appName: input.pushClaim.appName,
        })
        .where(eq(schema.loginTransfers.id, matched.id))
        .run();
      this.db
        .delete(schema.loginTransferTokens)
        .where(eq(schema.loginTransferTokens.transferId, matched.id))
        .run();
      return {
        outcome: "claimed",
        direction: "push",
        transferId: matched.id,
        confirmCode: input.pushClaim.confirmCode,
      };
    }

    this.db
      .update(schema.loginTransfers)
      .set({ status: "scanned", claimedTokenHash: input.tokenHash })
      .where(eq(schema.loginTransfers.id, matched.id))
      .run();
    this.db
      .delete(schema.loginTransferTokens)
      .where(eq(schema.loginTransferTokens.transferId, matched.id))
      .run();
    return { outcome: "claimed", direction: "pull" };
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
      direction: (row.direction as LoginTransferDirection) || "pull",
      claimerPollTokenHash: row.claimerPollTokenHash ?? null,
      claimerIpHash: row.claimerIpHash ?? null,
      initiatorSessionId: row.initiatorSessionId ?? null,
      confirmCode: row.confirmCode ?? null,
      createdIpHash: row.createdIpHash ?? null,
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

  async updateLoginTransferRememberMe(
    id: string,
    rememberMe: boolean,
    expectedStatus: LoginTransferStatus = "pending",
  ): Promise<void> {
    this.db
      .update(schema.loginTransfers)
      .set({ rememberMe: rememberMe ? 1 : 0 })
      .where(
        and(eq(schema.loginTransfers.id, id), eq(schema.loginTransfers.status, expectedStatus)),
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
    this.db.delete(schema.orgSignupRules).where(eq(schema.orgSignupRules.orgId, orgId)).run();
    this.db.delete(schema.orgIndex).where(eq(schema.orgIndex.orgId, orgId)).run();
    this.db.delete(schema.invitationIndex).where(eq(schema.invitationIndex.orgId, orgId)).run();
    this.db
      .delete(schema.pendingOrgMemberships)
      .where(eq(schema.pendingOrgMemberships.orgId, orgId))
      .run();
    this.db.delete(schema.oauthClients).where(eq(schema.oauthClients.orgId, orgId)).run();
  }

  async listOrgSignupRules() {
    const rules = schema.orgSignupRules;
    return this.db
      .select({ rule: rules, orgName: schema.orgIndex.name })
      .from(rules)
      .innerJoin(schema.orgIndex, eq(schema.orgIndex.orgId, rules.orgId))
      .orderBy(rules.domain, rules.appId, schema.orgIndex.name)
      .all();
  }

  async matchingOrgSignupRules(appId: string, domain: string): Promise<OrgSignupRule[]> {
    const rules = schema.orgSignupRules;
    return this.db.select().from(rules)
      .where(and(eq(rules.appId, appId), eq(rules.domain, domain), eq(rules.enabled, true)))
      .all();
  }

  async saveOrgSignupRule(input: Omit<OrgSignupRule, "id"> & { id?: string }): Promise<void> {
    const { id, ...values } = input;
    const rules = schema.orgSignupRules;
    // Check the indexes in the same synchronous turn as the write, in case the target was
    // deleted while the console checked its live policy and roles.
    const org = this.db.select().from(schema.orgIndex).where(eq(schema.orgIndex.orgId, input.orgId)).get();
    if (org?.appId !== input.appId ||
        !this.db.select().from(schema.appsIndex).where(eq(schema.appsIndex.id, input.appId)).get()) {
      throw new Error("Organization not found in this app");
    }
    const duplicate = this.db.select().from(rules).where(and(
      eq(rules.appId, input.appId), eq(rules.domain, input.domain), eq(rules.orgId, input.orgId),
    )).get();
    if (duplicate && duplicate.id !== id) throw new Error("Edit the existing rule for this domain and organization");
    if (id) {
      if (!this.db.update(rules).set(values).where(eq(rules.id, id)).returning().get()) {
        throw new Error("Rule not found");
      }
    } else {
      this.db.insert(rules).values({ id: randomId("rule_", 12), ...values }).run();
    }
  }

  async disableOrgSignupRule(id: string): Promise<void> {
    const rules = schema.orgSignupRules;
    this.db.update(rules).set({ enabled: false }).where(eq(rules.id, id)).run();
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

  // --- Temporary Account Claim Index ---

  async registerTemporaryClaimIndex(input: TemporaryClaimIndexRecord): Promise<boolean> {
    const inserted = this.db
      .insert(schema.temporaryClaims)
      .values({
        claimTokenHash: input.claimTokenHash,
        tempAccountId: input.tempAccountId,
        appId: input.appId,
        expiresAt: input.expiresAt,
        createdAt: input.createdAt,
      })
      .onConflictDoNothing({ target: schema.temporaryClaims.claimTokenHash })
      .returning({ claimTokenHash: schema.temporaryClaims.claimTokenHash })
      .get();
    return Boolean(inserted);
  }

  async getTemporaryClaimIndex(claimTokenHash: string): Promise<TemporaryClaimIndexRecord | null> {
    const row = this.db
      .select()
      .from(schema.temporaryClaims)
      .where(eq(schema.temporaryClaims.claimTokenHash, claimTokenHash))
      .limit(1)
      .get();
    return row ?? null;
  }

  async deleteTemporaryClaimIndex(claimTokenHash: string): Promise<void> {
    this.db
      .delete(schema.temporaryClaims)
      .where(eq(schema.temporaryClaims.claimTokenHash, claimTokenHash))
      .run();
  }
}
