import { DurableObject } from "cloudflare:workers";
import { and, count, desc, eq, gt, lte, ne, or } from "drizzle-orm";
import { type DrizzleSqliteDODatabase, drizzle } from "drizzle-orm/durable-sqlite";
import { migrate } from "drizzle-orm/durable-sqlite/migrator";
import migrations from "./migrations/org/migrations.js";
import * as schema from "./schema/org";
import {
  type AuditActorType,
  type MetadataMap,
  type OrgCustomRoleRecord,
  type OrgInvitationRecord,
  type OrgInvitationState,
  type OrgMembershipRecord,
  type OrgRecord,
  REGISTRY_DO_NAME,
} from "./types";

export interface OrgDeletionAuditContext {
  actorType: AuditActorType;
  actorId: string | null;
  actorEmail: string | null;
  actorLabel: string | null;
  ipCountry: string | null;
  userAgent: string | null;
}

export interface OrgDeletionTombstone {
  org: { id: string; appId: string; name?: string; slug?: string } | null;
  at: number;
  audit?: OrgDeletionAuditContext | null;
}

function toOrgRecord(row: typeof schema.orgConfig.$inferSelect): OrgRecord {
  return {
    id: row.id,
    appId: row.appId,
    name: row.name,
    slug: row.slug,
    domains: JSON.parse(row.domainsJson || "[]") as string[],
    autoJoinDomains: row.autoJoinDomains === 1,
    autoDomain: row.autoDomain ?? null,
    temporaryAccountId: row.temporaryAccountId ?? null,
    temporaryExpiresAt: row.temporaryExpiresAt ?? null,
    metadata: JSON.parse(row.metadataJson || "{}") as MetadataMap,
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
  };
}

function toCustomRole(row: typeof schema.orgCustomRoles.$inferSelect): OrgCustomRoleRecord {
  return {
    slug: row.slug,
    name: row.name,
    description: row.description,
    permissions: JSON.parse(row.permissionsJson || "[]") as string[],
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
  };
}

function toInvitation(
  orgId: string,
  appId: string,
  row: typeof schema.orgInvitations.$inferSelect,
): OrgInvitationRecord {
  let state = row.state as OrgInvitationState;
  if (state === "pending" && row.expiresAt <= Date.now()) {
    state = "expired";
  }
  return {
    id: row.id,
    orgId,
    appId,
    email: row.email,
    roleSlugs: JSON.parse(row.roleSlugsJson || '["member"]') as string[],
    state,
    invitedByUserId: row.invitedByUserId,
    expiresAt: row.expiresAt,
    createdAt: row.createdAt,
    acceptedAt: row.acceptedAt,
  };
}

const DELETED_KEY = "deleted_at";

/**
 * Per-organization Durable Object keyed by `orgId` (`org_...`).
 * Scoped to an app/origin bucket. Holds org config, org-scoped custom roles,
 * invitations, and `orgMemberRefs` pointing to shared MembershipDO instances.
 */
export class OrgDO extends DurableObject<Env> {
  private readonly db: DrizzleSqliteDODatabase<typeof schema>;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.db = drizzle(ctx.storage, { schema });
    ctx.blockConcurrencyWhile(async () => {
      await migrate(this.db, migrations);
    });
  }

  /**
   * Creates the org, or returns it as it stands when it exists, re-registering its indexes (the
   * app's org ref, the registry's org index) on the way so a retry repairs an interrupted earlier
   * call. Null when the org was deleted: a deleted org never comes back.
   */
  async init(input: {
    id: string;
    appId: string;
    name: string;
    slug: string;
    domains: string[];
    autoJoinDomains: boolean;
    autoDomain?: string | null;
    temporaryAccountId?: string | null;
    temporaryExpiresAt?: number | null;
    metadata: MetadataMap;
    createdAt: number;
  }): Promise<OrgRecord | null> {
    if (this.isDeleted()) return null;
    const existing = this.db.select().from(schema.orgConfig).limit(1).get();
    if (existing) {
      const current = toOrgRecord(existing);
      return (await this.syncIndexes(current)) ? current : null;
    }

    this.db
      .insert(schema.orgConfig)
      .values({
        id: input.id,
        appId: input.appId,
        name: input.name,
        slug: input.slug,
        domainsJson: JSON.stringify(input.domains),
        autoJoinDomains: input.autoJoinDomains ? 1 : 0,
        autoDomain: input.autoDomain ?? null,
        temporaryAccountId: input.temporaryAccountId ?? null,
        temporaryExpiresAt: input.temporaryExpiresAt ?? null,
        metadataJson: JSON.stringify(input.metadata),
        createdAt: input.createdAt,
        updatedAt: input.createdAt,
      })
      .run();
    const record: OrgRecord = {
      ...input,
      autoDomain: input.autoDomain ?? null,
      temporaryAccountId: input.temporaryAccountId ?? null,
      temporaryExpiresAt: input.temporaryExpiresAt ?? null,
      updatedAt: input.createdAt,
    };
    return (await this.syncIndexes(record)) ? record : null;
  }

  /**
   * Points the app (org refs, for auto-join) and the registry (org index) at this org. False when
   * the org was deleted meanwhile: the indexes just written are removed again (destroy may already
   * have removed them), whether or not both writes succeeded.
   */
  private async syncIndexes(org: OrgRecord): Promise<boolean> {
    const writes = await Promise.allSettled([
      this.env.APP_DO.getByName(org.appId).registerOrgRef({
        orgId: org.id,
        name: org.name,
        slug: org.slug,
        domains: org.domains,
        autoJoinDomains: org.autoJoinDomains,
        createdAt: org.createdAt,
      }),
      this.env.REGISTRY.getByName(REGISTRY_DO_NAME).registerOrgIndex({
        orgId: org.id,
        appId: org.appId,
        name: org.name,
        slug: org.slug,
        createdAt: org.createdAt,
      }),
    ]);
    if (this.isDeleted()) {
      await this.removeIndexes(org);
      return false;
    }
    for (const write of writes) if (write.status === "rejected") throw write.reason;
    return true;
  }

  private async removeIndexes(org: Pick<OrgRecord, "id" | "appId">): Promise<void> {
    await Promise.all([
      this.env.APP_DO.getByName(org.appId).removeOrgRef(org.id),
      this.env.REGISTRY.getByName(REGISTRY_DO_NAME).deleteOrgIndex(org.id),
    ]);
  }

  /**
   * The org this object held, if it was deleted: its cleanup may not have finished (an RPC failed),
   * and {@link destroy} resumes it.
   */
  async deletedOrg(): Promise<{ id: string; appId: string } | null> {
    const row = this.db.select().from(schema.orgMeta).where(eq(schema.orgMeta.key, DELETED_KEY)).get();
    return row ? (JSON.parse(row.value) as { org: { id: string; appId: string } | null }).org : null;
  }

  private isDeleted(): boolean {
    return Boolean(
      this.db.select().from(schema.orgMeta).where(eq(schema.orgMeta.key, DELETED_KEY)).get(),
    );
  }

  async getConfig(): Promise<OrgRecord | null> {
    const row = this.db.select().from(schema.orgConfig).limit(1).get();
    return row ? toOrgRecord(row) : null;
  }

  async updateConfig(input: {
    name?: string;
    slug?: string;
    domains?: string[];
    autoJoinDomains?: boolean;
    metadata?: MetadataMap;
  }): Promise<OrgRecord | null> {
    const existing = this.db.select().from(schema.orgConfig).limit(1).get();
    if (!existing) return null;

    const current = toOrgRecord(existing);
    const nextName = input.name ?? current.name;
    const nextSlug = input.slug ?? current.slug;
    const nextDomains = input.domains ?? current.domains;
    const nextAutoJoin = input.autoJoinDomains ?? current.autoJoinDomains;
    const nextMetadata = input.metadata ?? current.metadata;
    const now = Date.now();

    this.db
      .update(schema.orgConfig)
      .set({
        name: nextName,
        slug: nextSlug,
        domainsJson: JSON.stringify(nextDomains),
        autoJoinDomains: nextAutoJoin ? 1 : 0,
        metadataJson: JSON.stringify(nextMetadata),
        updatedAt: now,
      })
      .where(eq(schema.orgConfig.id, existing.id))
      .run();

    const updated: OrgRecord = {
      ...current,
      name: nextName,
      slug: nextSlug,
      domains: nextDomains,
      autoJoinDomains: nextAutoJoin,
      metadata: nextMetadata,
      updatedAt: now,
    };
    return (await this.syncIndexes(updated)) ? updated : null;
  }

  /**
   * Promotes a temporary organization to permanent when claimed, clearing `temporaryAccountId`
   * and `temporaryExpiresAt` and optionally applying the claimant's chosen `name`/`slug`.
   * Conditional on `expectedTempAccountId` so retries never overwrite subsequent renames, while
   * still reconciling app/registry indexes from current canonical config if an earlier sync failed.
   */
  async promoteFromTemporary(input: {
    expectedTempAccountId: string;
    name?: string | null;
    slug?: string | null;
  }): Promise<"promoted" | "already_promoted" | "deleted"> {
    if (this.isDeleted()) return "deleted";
    const existing = this.db.select().from(schema.orgConfig).limit(1).get();
    if (!existing) return "deleted";

    if (existing.temporaryAccountId === input.expectedTempAccountId) {
      const current = toOrgRecord(existing);
      const nextName = input.name?.trim() || current.name;
      const nextSlug = input.slug?.trim() || current.slug;
      const now = Date.now();
      this.db
        .update(schema.orgConfig)
        .set({
          name: nextName,
          slug: nextSlug,
          temporaryAccountId: null,
          temporaryExpiresAt: null,
          updatedAt: now,
        })
        .where(eq(schema.orgConfig.id, existing.id))
        .run();
      const updated: OrgRecord = {
        ...current,
        name: nextName,
        slug: nextSlug,
        temporaryAccountId: null,
        temporaryExpiresAt: null,
        updatedAt: now,
      };
      return (await this.syncIndexes(updated)) ? "promoted" : "deleted";
    }

    const current = toOrgRecord(existing);
    return (await this.syncIndexes(current)) ? "already_promoted" : "deleted";
  }

  // --- Member Pointer Refs ---

  async registerMemberRef(input: {
    email: string;
    membershipKey: string;
    userId: string | null;
  }): Promise<boolean> {
    // A membership written while the org was being deleted stays unreferenced (and inert: every
    // reader needs the org's config). Returning false lets callers detect concurrent deletion.
    if (this.isDeleted()) return false;
    const email = input.email.trim().toLowerCase();
    this.db
      .insert(schema.orgMemberRefs)
      .values({
        email,
        membershipKey: input.membershipKey,
        userId: input.userId,
        addedAt: Date.now(),
      })
      .onConflictDoUpdate({
        target: schema.orgMemberRefs.email,
        set: {
          membershipKey: input.membershipKey,
          userId: input.userId,
        },
      })
      .run();
    return true;
  }

  async removeMemberRef(email: string): Promise<void> {
    this.db
      .delete(schema.orgMemberRefs)
      .where(eq(schema.orgMemberRefs.email, email.trim().toLowerCase()))
      .run();
  }

  /** How many memberships the org references, read locally (no membership is loaded). */
  async memberCount(): Promise<number> {
    return this.db.select({ n: count() }).from(schema.orgMemberRefs).get()?.n ?? 0;
  }

  async listMembers(): Promise<OrgMembershipRecord[]> {
    const refs = this.db.select().from(schema.orgMemberRefs).all();
    if (refs.length === 0) return [];
    const results = await Promise.all(
      refs.map((ref) => this.env.MEMBERSHIP_DO.getByName(ref.membershipKey).getOrgMembership()),
    );
    const active: OrgMembershipRecord[] = [];
    for (const r of results) {
      if (r !== null) {
        active.push({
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
    active.sort((a, b) => a.createdAt - b.createdAt);
    return active;
  }

  async findMemberById(memberId: string): Promise<OrgMembershipRecord | null> {
    const members = await this.listMembers();
    return members.find((m) => m.id === memberId) ?? null;
  }

  async findMemberByUserId(userId: string): Promise<OrgMembershipRecord | null> {
    const ref = this.db
      .select()
      .from(schema.orgMemberRefs)
      .where(eq(schema.orgMemberRefs.userId, userId))
      .limit(1)
      .get();
    if (!ref) return null;
    const rec = await this.env.MEMBERSHIP_DO.getByName(ref.membershipKey).getOrgMembership();
    if (!rec) return null;
    return {
      id: rec.id,
      appId: rec.appId,
      orgId: rec.orgId,
      email: rec.email,
      userId: rec.userId,
      status: rec.status,
      role: rec.role,
      roles: [...rec.roles],
      customAttributes: { ...rec.customAttributes },
      createdAt: rec.createdAt,
      updatedAt: rec.updatedAt,
    };
  }

  // --- Org-Scoped Custom Roles ---

  async listCustomRoles(): Promise<OrgCustomRoleRecord[]> {
    const rows = this.db
      .select()
      .from(schema.orgCustomRoles)
      .orderBy(schema.orgCustomRoles.slug)
      .all();
    return rows.map(toCustomRole);
  }

  async getCustomRolesMap(): Promise<Record<string, string[]>> {
    const rows = this.db.select().from(schema.orgCustomRoles).all();
    const map: Record<string, string[]> = {};
    for (const r of rows) {
      map[r.slug] = JSON.parse(r.permissionsJson || "[]") as string[];
    }
    return map;
  }

  async upsertCustomRole(input: {
    slug: string;
    name: string;
    description: string | null;
    permissions: string[];
  }): Promise<OrgCustomRoleRecord> {
    const now = Date.now();
    const existing = this.db
      .select()
      .from(schema.orgCustomRoles)
      .where(eq(schema.orgCustomRoles.slug, input.slug))
      .limit(1)
      .get();

    if (existing) {
      this.db
        .update(schema.orgCustomRoles)
        .set({
          name: input.name,
          description: input.description,
          permissionsJson: JSON.stringify(input.permissions),
          updatedAt: now,
        })
        .where(eq(schema.orgCustomRoles.slug, input.slug))
        .run();
      return {
        slug: input.slug,
        name: input.name,
        description: input.description,
        permissions: input.permissions,
        createdAt: existing.createdAt,
        updatedAt: now,
      };
    }

    this.db
      .insert(schema.orgCustomRoles)
      .values({
        slug: input.slug,
        name: input.name,
        description: input.description,
        permissionsJson: JSON.stringify(input.permissions),
        createdAt: now,
        updatedAt: now,
      })
      .run();

    return {
      slug: input.slug,
      name: input.name,
      description: input.description,
      permissions: input.permissions,
      createdAt: now,
      updatedAt: now,
    };
  }

  async deleteCustomRole(slug: string, fallbackRole: string): Promise<boolean> {
    const existing = this.db
      .select()
      .from(schema.orgCustomRoles)
      .where(eq(schema.orgCustomRoles.slug, slug))
      .limit(1)
      .get();
    if (!existing) return false;

    this.db.delete(schema.orgCustomRoles).where(eq(schema.orgCustomRoles.slug, slug)).run();

    // Exact WorkOS behavior: strip deleted role from memberships; fall back to defaultRole only if 0 roles remain
    const refs = this.db.select().from(schema.orgMemberRefs).all();
    await Promise.all(
      refs.map((ref) =>
        this.env.MEMBERSHIP_DO.getByName(ref.membershipKey).stripRoleSlug(slug, fallbackRole),
      ),
    );
    return true;
  }

  // --- Invitations ---

  async createInvitation(input: {
    id: string;
    tokenHash: string;
    email: string;
    roleSlugs: string[];
    invitedByUserId: string | null;
    expiresAt: number;
  }): Promise<OrgInvitationRecord> {
    const cfg = await this.getConfig();
    if (!cfg) throw new Error("Organization not initialized");

    const now = Date.now();
    const email = input.email.trim().toLowerCase();
    this.db
      .insert(schema.orgInvitations)
      .values({
        id: input.id,
        tokenHash: input.tokenHash,
        email,
        roleSlugsJson: JSON.stringify(input.roleSlugs),
        state: "pending",
        invitedByUserId: input.invitedByUserId,
        expiresAt: input.expiresAt,
        createdAt: now,
        acceptedAt: null,
      })
      .run();

    await this.env.REGISTRY.getByName(REGISTRY_DO_NAME).registerInvitationIndex({
      tokenHash: input.tokenHash,
      invitationId: input.id,
      orgId: cfg.id,
      appId: cfg.appId,
      email,
      expiresAt: input.expiresAt,
    });

    return {
      id: input.id,
      orgId: cfg.id,
      appId: cfg.appId,
      email,
      roleSlugs: input.roleSlugs,
      state: "pending",
      invitedByUserId: input.invitedByUserId,
      expiresAt: input.expiresAt,
      createdAt: now,
      acceptedAt: null,
    };
  }

  /**
   * What the app console shows, newest first: every invitation that can still be accepted (each
   * keeps its Revoke button), and the latest `recent` of the rest. `more`: older ones exist.
   */
  async listConsoleInvitations(
    recent: number,
  ): Promise<{ invitations: OrgInvitationRecord[]; more: boolean }> {
    const cfg = await this.getConfig();
    if (!cfg) return { invitations: [], more: false };
    const now = Date.now();
    const pending = this.db
      .select()
      .from(schema.orgInvitations)
      .where(
        and(eq(schema.orgInvitations.state, "pending"), gt(schema.orgInvitations.expiresAt, now)),
      )
      .all();
    const others = this.db
      .select()
      .from(schema.orgInvitations)
      .where(
        or(ne(schema.orgInvitations.state, "pending"), lte(schema.orgInvitations.expiresAt, now)),
      )
      .orderBy(desc(schema.orgInvitations.createdAt))
      .limit(recent + 1)
      .all();
    const rows = [...pending, ...others.slice(0, recent)].sort((a, b) => b.createdAt - a.createdAt);
    return {
      invitations: rows.map((r) => toInvitation(cfg.id, cfg.appId, r)),
      more: others.length > recent,
    };
  }

  /** The org's invitations, newest first. */
  async listInvitations(): Promise<OrgInvitationRecord[]> {
    const cfg = await this.getConfig();
    if (!cfg) return [];
    const rows = this.db
      .select()
      .from(schema.orgInvitations)
      .orderBy(desc(schema.orgInvitations.createdAt))
      .all();
    return rows.map((r) => toInvitation(cfg.id, cfg.appId, r));
  }

  async getInvitationByTokenHash(tokenHash: string): Promise<OrgInvitationRecord | null> {
    const cfg = await this.getConfig();
    if (!cfg) return null;
    const row = this.db
      .select()
      .from(schema.orgInvitations)
      .where(eq(schema.orgInvitations.tokenHash, tokenHash))
      .limit(1)
      .get();
    return row ? toInvitation(cfg.id, cfg.appId, row) : null;
  }

  async acceptInvitation(invitationId: string): Promise<OrgInvitationRecord | null> {
    const cfg = await this.getConfig();
    if (!cfg) return null;
    const row = this.db
      .select()
      .from(schema.orgInvitations)
      .where(eq(schema.orgInvitations.id, invitationId))
      .limit(1)
      .get();
    if (!row || row.state !== "pending" || row.expiresAt <= Date.now()) {
      return null;
    }
    const now = Date.now();
    this.db
      .update(schema.orgInvitations)
      .set({ state: "accepted", acceptedAt: now })
      .where(eq(schema.orgInvitations.id, invitationId))
      .run();

    return toInvitation(cfg.id, cfg.appId, { ...row, state: "accepted", acceptedAt: now });
  }

  async revokeInvitation(invitationId: string): Promise<boolean> {
    const row = this.db
      .select()
      .from(schema.orgInvitations)
      .where(eq(schema.orgInvitations.id, invitationId))
      .limit(1)
      .get();
    if (!row || row.state !== "pending") return false;
    this.db
      .update(schema.orgInvitations)
      .set({ state: "revoked" })
      .where(eq(schema.orgInvitations.id, invitationId))
      .run();
    return true;
  }

  /**
   * Deletes the org. Its config goes first, before any await, together with a tombstone that is
   * kept for good: from that instant nothing authorizes against the org (every reader needs its
   * config), and nothing initializes it or adds a member to it again. The cleanup that follows
   * (memberships, the app's and registry's indexes) can run again: the tombstone remembers the app.
   */
  async destroy(audit?: OrgDeletionAuditContext): Promise<OrgDeletionTombstone> {
    const cfg = this.db.select().from(schema.orgConfig).limit(1).get();
    const tombstoneRow = this.db
      .select()
      .from(schema.orgMeta)
      .where(eq(schema.orgMeta.key, DELETED_KEY))
      .get();
    const existingTombstone = tombstoneRow
      ? (JSON.parse(tombstoneRow.value) as OrgDeletionTombstone)
      : null;
    const tombstone: OrgDeletionTombstone = existingTombstone ?? {
      org: cfg ? { id: cfg.id, appId: cfg.appId, name: cfg.name, slug: cfg.slug } : null,
      at: Date.now(),
      audit: audit ?? null,
    };
    if (!existingTombstone) {
      this.db
        .insert(schema.orgMeta)
        .values({ key: DELETED_KEY, value: JSON.stringify(tombstone) })
        .run();
    }
    this.db.delete(schema.orgConfig).run();
    this.db.delete(schema.orgInvitations).run();
    this.db.delete(schema.orgCustomRoles).run();

    const refs = this.db.select().from(schema.orgMemberRefs).all();
    await Promise.all(
      refs.map((ref) => this.env.MEMBERSHIP_DO.getByName(ref.membershipKey).removeOrgMembership()),
    );
    if (tombstone.org) await this.removeIndexes(tombstone.org);
    this.db.delete(schema.orgMemberRefs).run();
    return tombstone;
  }
}
