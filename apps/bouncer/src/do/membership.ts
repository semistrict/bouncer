import { DurableObject } from "cloudflare:workers";
import { eq } from "drizzle-orm";
import { type DrizzleSqliteDODatabase, drizzle } from "drizzle-orm/durable-sqlite";
import { migrate } from "drizzle-orm/durable-sqlite/migrator";
import { randomId } from "@/lib/crypto";
import migrations from "./migrations/membership/migrations.js";
import * as schema from "./schema/membership";
import {
  type AccessDecision,
  type MembershipRecord,
  type MembershipStatus,
  type MetadataMap,
  type OrgMembershipRecord,
  type OrgMembershipStatus,
  REGISTRY_DO_NAME,
  membershipDoKey,
  orgMembershipDoKey,
  usernameClaimDoKey,
} from "./types";

function toRecord(row: typeof schema.membership.$inferSelect): MembershipRecord {
  return {
    id: row.id,
    appId: row.appId,
    orgId: row.orgId ?? null,
    email: row.email,
    userId: row.userId,
    status: (row.status as MembershipStatus) || "waitlisted",
    note: row.note,
    username: row.username ?? null,
    avatarStyle: row.avatarStyle ?? null,
    avatarVariant: row.avatarVariant ?? null,
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
  };
}

function toOrgRecord(row: typeof schema.membership.$inferSelect): OrgMembershipRecord | null {
  if (!row.orgId) return null;
  let roles = JSON.parse(row.rolesJson || "[]") as string[];
  if (!Array.isArray(roles) || roles.length === 0) {
    roles = [row.role || "member"];
  }
  const status: OrgMembershipStatus =
    row.status === "active" || row.status === "pending" || row.status === "inactive"
      ? row.status
      : "active";
  return {
    id: row.id,
    appId: row.appId,
    orgId: row.orgId,
    email: row.email,
    userId: row.userId,
    status,
    role: roles[0],
    roles,
    customAttributes: JSON.parse(row.customAttributesJson || "{}") as MetadataMap,
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
  };
}

/**
 * Common MembershipDO keyed by:
 *  - `${appId}:${email}` for app-level waitlist membership (pointed to by AppDO & UserDO)
 *  - `${appId}:${orgId}:${email}` for org membership (pointed to by OrgDO & UserDO)
 */
export class MembershipDO extends DurableObject<Env> {
  private readonly db: DrizzleSqliteDODatabase<typeof schema>;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.db = drizzle(ctx.storage, { schema });
    ctx.blockConcurrencyWhile(async () => {
      await migrate(this.db, migrations);
    });
  }

  async get(): Promise<MembershipRecord | null> {
    const row = this.db.select().from(schema.membership).limit(1).get();
    return row ? toRecord(row) : null;
  }

  /**
   * Mirrors this membership into the objects that point to it, from its current row: a caller's
   * snapshot may have been superseded by a write that ran while the caller awaited another object.
   */
  private async syncPointers(): Promise<void> {
    const row = this.db.select().from(schema.membership).limit(1).get();
    if (!row) return;
    const record = toRecord(row);
    const key = membershipDoKey(record.appId, record.email);
    const ops: Promise<unknown>[] = [
      // `email` and `userId` too, for AppDOs still on code from before the mirror (during a deploy).
      this.env.APP_DO.getByName(record.appId).registerMemberRef({
        email: record.email,
        membershipKey: key,
        userId: record.userId,
        membership: record,
      }),
    ];
    if (record.userId) {
      ops.push(
        this.env.USER_DO.getByName(record.userId).registerAppRef({
          appId: record.appId,
          membershipKey: key,
        }),
      );
      ops.push(
        this.env.REGISTRY.getByName(REGISTRY_DO_NAME).clearPendingInvite(
          record.email,
          record.appId,
        ),
      );
    } else {
      ops.push(
        this.env.REGISTRY.getByName(REGISTRY_DO_NAME).recordPendingInvite({
          email: record.email,
          appId: record.appId,
          membershipKey: key,
        }),
      );
    }
    await Promise.all(ops);
  }

  async evaluateAccess(input: {
    appId: string;
    email: string;
    userId: string;
    accessMode: "open" | "waitlist";
    /** App admins (`isAppAdmin` in lib/apps.ts) are always let in. */
    isAppAdmin: boolean;
    /** Skips the waitlist unless denied (`bypassesWaitlist` in lib/apps.ts). */
    bypassesWaitlist?: boolean;
  }): Promise<AccessDecision> {
    const email = input.email.trim().toLowerCase();
    const now = Date.now();
    const existing = this.db.select().from(schema.membership).limit(1).get();

    let record: MembershipRecord;
    let allowed: boolean;

    if (input.isAppAdmin) {
      if (existing) {
        this.db
          .update(schema.membership)
          .set({
            userId: input.userId,
            status: "approved",
            updatedAt: now,
          })
          .where(eq(schema.membership.id, existing.id))
          .run();
        record = {
          ...toRecord(existing),
          userId: input.userId,
          status: "approved",
          updatedAt: now,
        };
      } else {
        const id = randomId("mem_", 10);
        this.db
          .insert(schema.membership)
          .values({
            id,
            appId: input.appId,
            orgId: null,
            email,
            userId: input.userId,
            status: "approved",
            note: null,
            createdAt: now,
            updatedAt: now,
          })
          .run();
        record = {
          id,
          appId: input.appId,
          orgId: null,
          email,
          userId: input.userId,
          status: "approved",
          note: null,
          createdAt: now,
          updatedAt: now,
        };
      }
      allowed = true;
    } else if (existing) {
      let nextStatus = existing.status as MembershipStatus;

      if (nextStatus === "denied") {
        allowed = false;
      } else if (nextStatus === "approved") {
        allowed = true;
      } else if (input.accessMode === "open" || input.bypassesWaitlist) {
        nextStatus = "approved";
        allowed = true;
      } else {
        nextStatus = "waitlisted";
        allowed = false;
      }

      this.db
        .update(schema.membership)
        .set({
          userId: input.userId,
          status: nextStatus,
          updatedAt: now,
        })
        .where(eq(schema.membership.id, existing.id))
        .run();

      record = {
        ...toRecord(existing),
        userId: input.userId,
        status: nextStatus,
        updatedAt: now,
      };
    } else {
      const id = randomId("mem_", 10);
      const status: MembershipStatus =
        input.accessMode === "waitlist" && !input.bypassesWaitlist ? "waitlisted" : "approved";
      allowed = status === "approved";

      this.db
        .insert(schema.membership)
        .values({
          id,
          appId: input.appId,
          orgId: null,
          email,
          userId: input.userId,
          status,
          note: null,
          createdAt: now,
          updatedAt: now,
        })
        .run();

      record = {
        id,
        appId: input.appId,
        orgId: null,
        email,
        userId: input.userId,
        status,
        note: null,
        createdAt: now,
        updatedAt: now,
      };
    }

    await this.syncPointers();
    return {
      allowed,
      status: record.status,
      membership: record,
    };
  }

  /** Approves `email` for the app (creating the membership for a not-yet-registered invitee). */
  async inviteOrApprove(input: {
    appId: string;
    email: string;
    userId: string | null;
    note?: string | null;
  }): Promise<MembershipRecord> {
    const email = input.email.trim().toLowerCase();
    const now = Date.now();
    const existing = this.db.select().from(schema.membership).limit(1).get();

    let record: MembershipRecord;
    if (existing) {
      const nextUserId = input.userId ?? existing.userId;
      const nextNote = input.note !== undefined ? input.note : existing.note;
      this.db
        .update(schema.membership)
        .set({
          status: "approved",
          note: nextNote,
          userId: nextUserId,
          updatedAt: now,
        })
        .where(eq(schema.membership.id, existing.id))
        .run();
      record = {
        ...toRecord(existing),
        status: "approved",
        note: nextNote,
        userId: nextUserId,
        updatedAt: now,
      };
    } else {
      const id = randomId("mem_", 10);
      this.db
        .insert(schema.membership)
        .values({
          id,
          appId: input.appId,
          orgId: null,
          email,
          userId: input.userId,
          status: "approved",
          note: input.note ?? null,
          createdAt: now,
          updatedAt: now,
        })
        .run();
      record = {
        id,
        appId: input.appId,
        orgId: null,
        email,
        userId: input.userId,
        status: "approved",
        note: input.note ?? null,
        createdAt: now,
        updatedAt: now,
      };
    }

    await this.syncPointers();
    return record;
  }

  /**
   * Lets a user into the app because they accepted an organization invitation (org roles live on
   * the org membership only). An app admin's denial stands: returns null when the user is denied.
   */
  async approveForOrgInvitation(input: {
    appId: string;
    email: string;
    userId: string;
    note: string;
  }): Promise<MembershipRecord | null> {
    const existing = this.db.select().from(schema.membership).limit(1).get();
    if (existing?.status === "denied") return null;
    if (existing?.status === "approved") {
      if (existing.userId === input.userId) return toRecord(existing);
      const now = Date.now();
      this.db
        .update(schema.membership)
        .set({ userId: input.userId, updatedAt: now })
        .where(eq(schema.membership.id, existing.id))
        .run();
      const record: MembershipRecord = { ...toRecord(existing), userId: input.userId, updatedAt: now };
      await this.syncPointers();
      return record;
    }
    return this.inviteOrApprove(input);
  }

  async setStatus(status: MembershipStatus): Promise<{
    previousStatus: MembershipStatus;
    record: MembershipRecord;
  } | null> {
    const existing = this.db.select().from(schema.membership).limit(1).get();
    if (!existing) return null;

    const previousStatus = existing.status as MembershipStatus;
    const now = Date.now();
    this.db
      .update(schema.membership)
      .set({ status, updatedAt: now })
      .where(eq(schema.membership.id, existing.id))
      .run();

    const record: MembershipRecord = {
      ...toRecord(existing),
      status,
      updatedAt: now,
    };
    await this.syncPointers();
    return { previousStatus, record };
  }

  /**
   * Records the avatar this user picked in the app (lib/avatar.ts; validated by the caller). Only
   * on their own app-level membership: false when there is none, or it belongs to another account.
   */
  async setAvatarChoice(input: { userId: string; style: string; variant: number }): Promise<boolean> {
    const existing = this.db.select().from(schema.membership).limit(1).get();
    if (!existing || existing.orgId || existing.userId !== input.userId) return false;
    this.db
      .update(schema.membership)
      .set({ avatarStyle: input.style, avatarVariant: input.variant, updatedAt: Date.now() })
      .where(eq(schema.membership.id, existing.id))
      .run();
    return true;
  }

  async linkUserId(userId: string): Promise<MembershipRecord | null> {
    const existing = this.db.select().from(schema.membership).limit(1).get();
    if (!existing) return null;

    const now = Date.now();
    this.db
      .update(schema.membership)
      .set({ userId, updatedAt: now })
      .where(eq(schema.membership.id, existing.id))
      .run();

    const record: MembershipRecord = {
      ...toRecord(existing),
      userId,
      updatedAt: now,
    };
    await this.syncPointers();
    return record;
  }

  async remove(): Promise<{ removed: boolean; appId?: string; email?: string; userId?: string | null }> {
    const existing = this.db.select().from(schema.membership).limit(1).get();
    if (!existing) {
      return { removed: false };
    }

    this.db.delete(schema.membership).where(eq(schema.membership.id, existing.id)).run();

    const ops: Promise<unknown>[] = [
      this.env.APP_DO.getByName(existing.appId).removeMemberRef(existing.email),
      this.env.REGISTRY.getByName(REGISTRY_DO_NAME).clearPendingInvite(
        existing.email,
        existing.appId,
      ),
    ];
    if (existing.username && existing.userId) {
      ops.push(
        this.env.MEMBERSHIP_DO.getByName(
          usernameClaimDoKey(existing.appId, existing.username),
        ).releaseUsernameClaim(existing.userId),
      );
      ops.push(this.env.CONFIG_KV.delete(`uname:${existing.appId}:${existing.username}`));
    }
    if (existing.userId) {
      ops.push(this.env.USER_DO.getByName(existing.userId).removeAppRef(existing.appId));
    }
    await Promise.all(ops);

    return {
      removed: true,
      appId: existing.appId,
      email: existing.email,
      userId: existing.userId,
    };
  }

  // --- Organization Membership (WorkOS-style atomic membership DO) ---

  async getOrgMembership(): Promise<OrgMembershipRecord | null> {
    const row = this.db.select().from(schema.membership).limit(1).get();
    return row ? toOrgRecord(row) : null;
  }

  private async syncOrgPointers(record: OrgMembershipRecord): Promise<boolean> {
    const key = orgMembershipDoKey(record.appId, record.orgId, record.email);
    const orgOp = this.env.ORG_DO.getByName(record.orgId).registerMemberRef({
      email: record.email,
      membershipKey: key,
      userId: record.userId,
    });
    const ops: Promise<unknown>[] = [];
    if (record.userId) {
      ops.push(
        this.env.USER_DO.getByName(record.userId).registerOrgRef({
          orgId: record.orgId,
          appId: record.appId,
          membershipKey: key,
        }),
      );
      ops.push(
        this.env.REGISTRY.getByName(REGISTRY_DO_NAME).clearPendingOrgMembership(
          record.email,
          record.orgId,
        ),
      );
    } else {
      ops.push(
        this.env.REGISTRY.getByName(REGISTRY_DO_NAME).recordPendingOrgMembership({
          email: record.email,
          orgId: record.orgId,
          appId: record.appId,
          membershipKey: key,
        }),
      );
    }
    const [registered] = await Promise.all([orgOp, ...ops]);
    return registered !== false;
  }

  async upsertOrgMembership(input: {
    appId: string;
    orgId: string;
    email: string;
    userId: string | null;
    status: OrgMembershipStatus;
    roles: string[];
    customAttributes?: MetadataMap;
  }): Promise<OrgMembershipRecord> {
    const email = input.email.trim().toLowerCase();
    const roles = input.roles.length > 0 ? Array.from(new Set(input.roles)) : ["member"];
    const primaryRole = roles[0];
    const now = Date.now();
    const existing = this.db.select().from(schema.membership).limit(1).get();

    let record: OrgMembershipRecord;
    if (existing) {
      const nextUserId = input.userId ?? existing.userId;
      const nextAttrs =
        input.customAttributes ??
        (JSON.parse(existing.customAttributesJson || "{}") as MetadataMap);
      this.db
        .update(schema.membership)
        .set({
          orgId: input.orgId,
          userId: nextUserId,
          status: input.status,
          role: primaryRole,
          rolesJson: JSON.stringify(roles),
          customAttributesJson: JSON.stringify(nextAttrs),
          updatedAt: now,
        })
        .where(eq(schema.membership.id, existing.id))
        .run();
      record = {
        id: existing.id,
        appId: input.appId,
        orgId: input.orgId,
        email,
        userId: nextUserId,
        status: input.status,
        role: primaryRole,
        roles,
        customAttributes: nextAttrs,
        createdAt: existing.createdAt,
        updatedAt: now,
      };
    } else {
      record = this.insertOrgMembership({ ...input, email, roles });
    }

    await this.syncOrgPointers(record);
    return record;
  }

  /**
   * Creates the membership only when there is none: an existing one (`inactive` included, or one
   * an admin changed since the caller looked) is kept as it is, and its pointers (org member ref,
   * user org ref) are registered again, repairing an earlier call interrupted after its write.
   * Atomic, unlike reading {@link getOrgMembership} and then upserting.
   *
   * `once` names a one-time grant (e.g. `"founder"`): made at most once ever, so after the
   * membership is removed a retry returns `record: null` instead of granting it again.
   */
  async ensureOrgMembership(input: {
    appId: string;
    orgId: string;
    email: string;
    userId: string | null;
    status: OrgMembershipStatus;
    roles: string[];
    once?: string;
  }): Promise<{ record: OrgMembershipRecord | null; created: boolean }> {
    const existing = this.db.select().from(schema.membership).limit(1).get();
    if (existing) {
      const current = toOrgRecord(existing);
      if (!current) throw new Error("This membership object holds no organization membership");
      // A one-time grant meeting an existing membership (say an admin added the founder first)
      // counts as made: once that membership is removed, a retry must not grant it.
      if (input.once) this.recordGrant(input.once);
      await this.syncOrgPointers(current);
      return { record: current, created: false };
    }
    if (input.once && this.grantMade(input.once)) return { record: null, created: false };

    const email = input.email.trim().toLowerCase();
    const roles = input.roles.length > 0 ? Array.from(new Set(input.roles)) : ["member"];
    const record = this.insertOrgMembership({
      appId: input.appId,
      orgId: input.orgId,
      email,
      userId: input.userId,
      status: input.status,
      roles,
    });
    if (input.once) this.recordGrant(input.once);
    await this.syncOrgPointers(record);
    return { record, created: true };
  }

  /**
   * Atomically applies a one-time membership grant (e.g. claiming a temporary organization):
   * - On the first execution of `once`, upserts `status` and `roles` (upgrading any pre-existing
   *   `inactive` or non-admin row so the claimant always receives active admin access) and records
   *   `once` in the same synchronous step.
   * - On subsequent retries of `once`, leaves the current row untouched (preserving any later
   *   demotion or removal), while still reconciling OrgDO and UserDO pointers if a row survives.
   * - If `OrgDO.registerMemberRef` reports that the org was deleted concurrently, cleans up the
   *   local membership and UserDO pointer and returns `{ status: "org_deleted", record: null }`.
   */
  async grantOnceOrgMembership(input: {
    appId: string;
    orgId: string;
    email: string;
    userId: string;
    status: OrgMembershipStatus;
    roles: string[];
    once: string;
  }): Promise<{
    status: "granted" | "already_granted" | "already_removed" | "org_deleted";
    record: OrgMembershipRecord | null;
  }> {
    const email = input.email.trim().toLowerCase();
    const roles = input.roles.length > 0 ? Array.from(new Set(input.roles)) : ["member"];
    const primaryRole = roles[0];

    let record: OrgMembershipRecord;
    let firstGrant = false;

    if (this.grantMade(input.once)) {
      const existing = this.db.select().from(schema.membership).limit(1).get();
      if (!existing) {
        return { status: "already_removed", record: null };
      }
      const current = toOrgRecord(existing);
      if (!current) {
        return { status: "already_removed", record: null };
      }
      record = current;
    } else {
      firstGrant = true;
      const now = Date.now();
      const existing = this.db.select().from(schema.membership).limit(1).get();
      if (existing) {
        const nextAttrs = JSON.parse(existing.customAttributesJson || "{}") as MetadataMap;
        this.db
          .update(schema.membership)
          .set({
            orgId: input.orgId,
            userId: input.userId,
            status: input.status,
            role: primaryRole,
            rolesJson: JSON.stringify(roles),
            updatedAt: now,
          })
          .where(eq(schema.membership.id, existing.id))
          .run();
        record = {
          id: existing.id,
          appId: input.appId,
          orgId: input.orgId,
          email,
          userId: input.userId,
          status: input.status,
          role: primaryRole,
          roles,
          customAttributes: nextAttrs,
          createdAt: existing.createdAt,
          updatedAt: now,
        };
      } else {
        record = this.insertOrgMembership({
          appId: input.appId,
          orgId: input.orgId,
          email,
          userId: input.userId,
          status: input.status,
          roles,
        });
      }
      this.recordGrant(input.once);
    }

    const registered = await this.syncOrgPointers(record);
    if (!registered) {
      await this.removeOrgMembership();
      return { status: "org_deleted", record: null };
    }
    return { status: firstGrant ? "granted" : "already_granted", record };
  }

  private recordGrant(key: string): void {
    this.db
      .insert(schema.membershipGrants)
      .values({ key, grantedAt: Date.now() })
      .onConflictDoNothing()
      .run();
  }

  /** Would ensureOrgMembership with this one-time grant leave this user an active member? */
  async canReceiveOrgGrant(userId: string, key: string): Promise<boolean> {
    const row = this.db.select().from(schema.membership).limit(1).get();
    return row ? row.userId === userId && row.status === "active" : !this.grantMade(key);
  }

  private grantMade(key: string): boolean {
    return Boolean(
      this.db.select().from(schema.membershipGrants).where(eq(schema.membershipGrants.key, key)).get(),
    );
  }

  private insertOrgMembership(input: {
    appId: string;
    orgId: string;
    email: string;
    userId: string | null;
    status: OrgMembershipStatus;
    roles: string[];
    customAttributes?: MetadataMap;
  }): OrgMembershipRecord {
    const id = randomId("om_", 12);
    const attrs = input.customAttributes ?? {};
    const now = Date.now();
    this.db
      .insert(schema.membership)
      .values({
        id,
        appId: input.appId,
        orgId: input.orgId,
        email: input.email,
        userId: input.userId,
        status: input.status,
        role: input.roles[0],
        rolesJson: JSON.stringify(input.roles),
        customAttributesJson: JSON.stringify(attrs),
        note: null,
        createdAt: now,
        updatedAt: now,
      })
      .run();
    return {
      id,
      appId: input.appId,
      orgId: input.orgId,
      email: input.email,
      userId: input.userId,
      status: input.status,
      role: input.roles[0],
      roles: input.roles,
      customAttributes: attrs,
      createdAt: now,
      updatedAt: now,
    };
  }

  async updateOrgMembership(input: {
    status?: OrgMembershipStatus;
    roles?: string[];
    customAttributes?: MetadataMap;
  }): Promise<OrgMembershipRecord | null> {
    const existing = this.db.select().from(schema.membership).limit(1).get();
    if (!existing) return null;
    const current = toOrgRecord(existing);
    if (!current) return null;

    const nextStatus = input.status ?? current.status;
    const nextRoles =
      input.roles && input.roles.length > 0 ? Array.from(new Set(input.roles)) : current.roles;
    const nextPrimary = nextRoles[0];
    const nextAttrs = input.customAttributes ?? current.customAttributes;
    const now = Date.now();

    this.db
      .update(schema.membership)
      .set({
        status: nextStatus,
        role: nextPrimary,
        rolesJson: JSON.stringify(nextRoles),
        customAttributesJson: JSON.stringify(nextAttrs),
        updatedAt: now,
      })
      .where(eq(schema.membership.id, existing.id))
      .run();

    return {
      ...current,
      status: nextStatus,
      role: nextPrimary,
      roles: nextRoles,
      customAttributes: nextAttrs,
      updatedAt: now,
    };
  }

  async stripRoleSlug(slug: string, fallbackRole: string): Promise<void> {
    const existing = this.db.select().from(schema.membership).limit(1).get();
    if (!existing || !existing.orgId) return;
    const current = toOrgRecord(existing);
    if (!current || !current.roles.includes(slug)) return;

    const remaining = current.roles.filter((r) => r !== slug);
    const nextRoles = remaining.length > 0 ? remaining : [fallbackRole];
    this.db
      .update(schema.membership)
      .set({
        role: nextRoles[0],
        rolesJson: JSON.stringify(nextRoles),
        updatedAt: Date.now(),
      })
      .where(eq(schema.membership.id, existing.id))
      .run();
  }

  async linkOrgUserId(userId: string): Promise<OrgMembershipRecord | null> {
    const existing = this.db.select().from(schema.membership).limit(1).get();
    if (!existing || !existing.orgId) return null;
    const current = toOrgRecord(existing);
    if (!current) return null;

    const now = Date.now();
    this.db
      .update(schema.membership)
      .set({ userId, updatedAt: now })
      .where(eq(schema.membership.id, existing.id))
      .run();

    const updated: OrgMembershipRecord = { ...current, userId, updatedAt: now };
    await this.syncOrgPointers(updated);
    return updated;
  }

  async removeOrgMembership(): Promise<{ removed: boolean }> {
    const existing = this.db.select().from(schema.membership).limit(1).get();
    if (!existing || !existing.orgId) return { removed: false };

    this.db.delete(schema.membership).where(eq(schema.membership.id, existing.id)).run();

    const ops: Promise<unknown>[] = [
      this.env.ORG_DO.getByName(existing.orgId).removeMemberRef(existing.email),
      this.env.REGISTRY.getByName(REGISTRY_DO_NAME).clearPendingOrgMembership(
        existing.email,
        existing.orgId,
      ),
    ];
    if (existing.userId) {
      ops.push(this.env.USER_DO.getByName(existing.userId).removeOrgRef(existing.orgId));
    }
    await Promise.all(ops);
    return { removed: true };
  }

  // --- Per-App Unique Usernames (strongly-consistent claim DO + user+app MembershipDO) ---

  async getUsernameClaim(): Promise<{
    username: string;
    appId: string;
    userId: string;
    claimedAt: number;
  } | null> {
    const row = this.db.select().from(schema.usernameClaims).limit(1).get();
    if (!row) return null;
    return {
      username: row.username,
      appId: row.appId,
      userId: row.userId,
      claimedAt: row.claimedAt,
    };
  }

  /**
   * Atomically claims `(appId, username)` inside the claim DO (`${appId}:uname:${username}`).
   * Succeeds if unclaimed or already owned by the same `userId`; returns `{ claimed: false }`
   * if owned by any other user.
   */
  async claimUsername(input: {
    appId: string;
    username: string;
    userId: string;
    email: string;
  }): Promise<{ claimed: boolean; ownerUserId: string }> {
    const normalized = input.username.trim().toLowerCase();
    const existing = this.db
      .select()
      .from(schema.usernameClaims)
      .where(eq(schema.usernameClaims.username, normalized))
      .limit(1)
      .get();
    if (existing) {
      return {
        claimed: existing.userId === input.userId,
        ownerUserId: existing.userId,
      };
    }

    const now = Date.now();
    this.db
      .insert(schema.usernameClaims)
      .values({
        username: normalized,
        appId: input.appId,
        userId: input.userId,
        email: input.email.trim().toLowerCase(),
        claimedAt: now,
      })
      .run();

    return { claimed: true, ownerUserId: input.userId };
  }

  async releaseUsernameClaim(userId: string): Promise<void> {
    const existing = this.db.select().from(schema.usernameClaims).limit(1).get();
    if (!existing || existing.userId !== userId) return;
    this.db
      .delete(schema.usernameClaims)
      .where(eq(schema.usernameClaims.username, existing.username))
      .run();
  }

  /**
   * Claims and sets a user's per-app username inside their user+app MembershipDO (`${appId}:${email}`),
   * coordinating atomically with the username claim DO (`${appId}:uname:${username}`) so no two
   * users can ever hold the same username on the same app. Once claimed, a username is immutable.
   */
  async setUsername(input: {
    appId: string;
    email: string;
    userId: string;
    username: string;
  }): Promise<
    | { ok: true; username: string }
    | { ok: false; error: "username_taken" }
    | { ok: false; error: "username_immutable"; existingUsername: string }
  > {
    const normalized = input.username.trim().toLowerCase();
    const email = input.email.trim().toLowerCase();
    const existing = this.db.select().from(schema.membership).limit(1).get();
    const previousUsername = existing?.username ?? null;

    if (previousUsername) {
      if (previousUsername !== normalized) {
        return { ok: false, error: "username_immutable", existingUsername: previousUsername };
      }
      if (existing?.userId === input.userId) {
        // Ensure claim DO is synced even on idempotent repeat
        const claimRes = await this.env.MEMBERSHIP_DO.getByName(
          usernameClaimDoKey(input.appId, normalized),
        ).claimUsername({
          appId: input.appId,
          username: normalized,
          userId: input.userId,
          email,
        });
        if (!claimRes.claimed) {
          return { ok: false, error: "username_taken" };
        }
        return { ok: true, username: normalized };
      }
    }

    // Strongly-consistent uniqueness lock on (appId, normalizedUsername)
    const claimRes = await this.env.MEMBERSHIP_DO.getByName(
      usernameClaimDoKey(input.appId, normalized),
    ).claimUsername({
      appId: input.appId,
      username: normalized,
      userId: input.userId,
      email,
    });
    if (!claimRes.claimed) {
      return { ok: false, error: "username_taken" };
    }

    const now = Date.now();
    let record: MembershipRecord;
    if (existing) {
      this.db
        .update(schema.membership)
        .set({
          userId: input.userId,
          username: normalized,
          updatedAt: now,
        })
        .where(eq(schema.membership.id, existing.id))
        .run();
      record = {
        ...toRecord(existing),
        userId: input.userId,
        username: normalized,
        updatedAt: now,
      };
    } else {
      const id = randomId("mem_", 10);
      this.db
        .insert(schema.membership)
        .values({
          id,
          appId: input.appId,
          orgId: null,
          email,
          userId: input.userId,
          status: "approved",
          note: null,
          username: normalized,
          createdAt: now,
          updatedAt: now,
        })
        .run();
      record = {
        id,
        appId: input.appId,
        orgId: null,
        email,
        userId: input.userId,
        status: "approved",
        note: null,
        username: normalized,
        createdAt: now,
        updatedAt: now,
      };
    }

    await this.syncPointers();

    return { ok: true, username: normalized };
  }
}
