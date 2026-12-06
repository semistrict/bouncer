import { DurableObject } from "cloudflare:workers";
import { eq, lte } from "drizzle-orm";
import { type DrizzleSqliteDODatabase, drizzle } from "drizzle-orm/durable-sqlite";
import { migrate } from "drizzle-orm/durable-sqlite/migrator";
import { isWithinAcceptance } from "@/lib/client-assertion-core";
import migrations from "./migrations/app/migrations.js";
import * as schema from "./schema/app";
import {
  type AppRecord,
  type MembershipRecord,
  type MembershipStatus,
  REGISTRY_DO_NAME,
} from "./types";

function toAppRecord(row: typeof schema.appConfig.$inferSelect): AppRecord {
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

const SUBJECT_BACKFILL_KEY = "subjects_backfilled_at";
const PRIVATE_APP_DISABLED_KEY = "private_app_disabled_at";

const STATUS_ORDER: Record<MembershipStatus, number> = {
  waitlisted: 0,
  approved: 1,
  denied: 2,
};

export interface AppOrgRefRecord {
  orgId: string;
  name: string;
  slug: string;
  domains: string[];
  autoJoinDomains: boolean;
  createdAt: number;
}

/**
 * Per-app Durable Object keyed by `appId`.
 * Stores the app record, `memberRefs` pointers to MembershipDO,
 * and `orgRefs` pointers to every OrgDO belonging to this app.
 */
export class AppDO extends DurableObject<Env> {
  private readonly db: DrizzleSqliteDODatabase<typeof schema>;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.db = drizzle(ctx.storage, { schema });
    ctx.blockConcurrencyWhile(async () => {
      await migrate(this.db, migrations);
    });
  }

  async init(input: AppRecord): Promise<AppRecord> {
    const existing = this.db.select().from(schema.appConfig).limit(1).get();
    if (existing) {
      return toAppRecord(existing);
    }
    this.db
      .insert(schema.appConfig)
      .values({
        id: input.id,
        clientId: input.clientId,
        origin: input.origin,
        name: input.name,
        allowRememberMe: input.allowRememberMe ? 1 : 0,
        ownerUserId: input.ownerUserId,
        createdAt: input.createdAt,
        updatedAt: input.updatedAt,
      })
      .run();
    return input;
  }

  async getConfig(): Promise<AppRecord | null> {
    const row = this.db.select().from(schema.appConfig).limit(1).get();
    return row ? toAppRecord(row) : null;
  }

  async updateConfig(input: { allowRememberMe: boolean }): Promise<AppRecord | null> {
    const existing = this.db.select().from(schema.appConfig).limit(1).get();
    if (!existing) return null;
    const now = Date.now();
    this.db
      .update(schema.appConfig)
      .set({ allowRememberMe: input.allowRememberMe ? 1 : 0, updatedAt: now })
      .where(eq(schema.appConfig.id, existing.id))
      .run();

    await this.env.REGISTRY.getByName(REGISTRY_DO_NAME).updateAppIndex({
      appId: existing.id,
      allowRememberMe: input.allowRememberMe,
      updatedAt: now,
    });

    return { ...toAppRecord(existing), allowRememberMe: input.allowRememberMe, updatedAt: now };
  }

  async registerMemberRef(input: {
    email: string;
    membershipKey: string;
    userId: string | null;
  }): Promise<void> {
    const email = input.email.trim().toLowerCase();
    const now = Date.now();
    this.db
      .insert(schema.memberRefs)
      .values({
        email,
        membershipKey: input.membershipKey,
        userId: input.userId,
        addedAt: now,
      })
      .onConflictDoUpdate({
        target: schema.memberRefs.email,
        set: {
          membershipKey: input.membershipKey,
          userId: input.userId,
        },
      })
      .run();
  }

  async removeMemberRef(email: string): Promise<void> {
    this.db
      .delete(schema.memberRefs)
      .where(eq(schema.memberRefs.email, email.trim().toLowerCase()))
      .run();
  }

  async listMembers(): Promise<MembershipRecord[]> {
    const refs = this.db.select().from(schema.memberRefs).all();
    if (refs.length === 0) return [];

    const records = await Promise.all(
      refs.map((ref) => this.env.MEMBERSHIP_DO.getByName(ref.membershipKey).get()),
    );

    const active: MembershipRecord[] = [];
    for (const r of records) {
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
    active.sort((a, b) => {
      const orderDiff = STATUS_ORDER[a.status] - STATUS_ORDER[b.status];
      if (orderDiff !== 0) return orderDiff;
      return b.createdAt - a.createdAt;
    });
    return active;
  }

  async getCounts(): Promise<{ waitlistCount: number; approvedCount: number }> {
    const members = await this.listMembers();
    let waitlistCount = 0;
    let approvedCount = 0;
    for (const m of members) {
      if (m.status === "waitlisted") waitlistCount++;
      else if (m.status === "approved") approvedCount++;
    }
    return { waitlistCount, approvedCount };
  }

  async findMemberById(memberId: string): Promise<MembershipRecord | null> {
    const members = await this.listMembers();
    return members.find((m) => m.id === memberId) ?? null;
  }

  // --- Pairwise subject index ---

  /** Remembers which user each issued pairwise `sub` belongs to (idempotent). */
  async recordSubjects(entries: Array<{ sub: string; userId: string }>): Promise<void> {
    if (entries.length === 0) return;
    const now = Date.now();
    for (const entry of entries) {
      this.db
        .insert(schema.subjects)
        .values({ sub: entry.sub, userId: entry.userId, createdAt: now })
        .onConflictDoNothing()
        .run();
    }
  }

  async resolveSubject(sub: string): Promise<string | null> {
    const row = this.db
      .select({ userId: schema.subjects.userId })
      .from(schema.subjects)
      .where(eq(schema.subjects.sub, sub))
      .limit(1)
      .get();
    return row?.userId ?? null;
  }

  /**
   * The users this app's existing members signed in as, for a one-time backfill of the subject
   * index (subjects issued before the index existed). Null once the backfill has run.
   */
  async subjectBackfillCandidates(): Promise<string[] | null> {
    const done = this.db
      .select()
      .from(schema.appMeta)
      .where(eq(schema.appMeta.key, SUBJECT_BACKFILL_KEY))
      .get();
    if (done) return null;
    const rows = this.db.select({ userId: schema.memberRefs.userId }).from(schema.memberRefs).all();
    return Array.from(new Set(rows.map((r) => r.userId).filter((id): id is string => Boolean(id))));
  }

  /** Records the backfilled subjects and marks the backfill done. */
  async completeSubjectBackfill(entries: Array<{ sub: string; userId: string }>): Promise<void> {
    await this.recordSubjects(entries);
    this.db
      .insert(schema.appMeta)
      .values({ key: SUBJECT_BACKFILL_KEY, value: String(Date.now()) })
      .onConflictDoNothing()
      .run();
  }

  // --- Single-use client assertions ---

  /**
   * Uses up a client assertion: records its `jti` (hashed) until `acceptanceEndMs` (see
   * `assertionAcceptanceEndMs`), refusing one already used or, judged by this object's clock in
   * this same call, one past its acceptance window. Records whose window has ended are purged on
   * the way: their assertions are refused as expired from that instant on.
   */
  async consumeAssertionJti(
    jtiHash: string,
    acceptanceEndMs: number,
  ): Promise<"fresh" | "replayed" | "expired"> {
    const now = Date.now();
    if (!isWithinAcceptance(acceptanceEndMs, now)) return "expired";
    this.db.delete(schema.assertionJtis).where(lte(schema.assertionJtis.expiresAt, now)).run();
    const seen = this.db
      .select({ jtiHash: schema.assertionJtis.jtiHash })
      .from(schema.assertionJtis)
      .where(eq(schema.assertionJtis.jtiHash, jtiHash))
      .get();
    if (seen) return "replayed";
    this.db.insert(schema.assertionJtis).values({ jtiHash, expiresAt: acceptanceEndMs }).run();
    return "fresh";
  }

  // --- A private app's registered document ---

  /**
   * Registers a private app's document under a single-use assertion: uses up the assertion's
   * `jti` exactly as {@link consumeAssertionJti} does and, only when it was fresh, stores
   * `documentJson` (already validated by the caller) in place of the previous one. A disabled app
   * takes no registration at all.
   */
  async registerPrivateDocument(input: {
    jtiHash: string;
    acceptanceEndMs: number;
    documentJson: string;
    /**
     * Recovery (the app was told it is not registered): store only when no document is stored, so
     * a recovering instance never replaces a newer document another instance registered since.
     */
    onlyIfAbsent: boolean;
  }): Promise<
    | { use: "fresh"; documentJson: string }
    | { use: "replayed" | "expired" | "disabled" }
  > {
    if (this.privateAppDisabledAt() !== null) return { use: "disabled" };
    const use = await this.consumeAssertionJti(input.jtiHash, input.acceptanceEndMs);
    if (use !== "fresh") return { use };
    const stored = this.db.select().from(schema.privateDocument).limit(1).get();
    if (stored && input.onlyIfAbsent) return { use, documentJson: stored.documentJson };
    this.db
      .insert(schema.privateDocument)
      .values({ id: 1, documentJson: input.documentJson, updatedAt: Date.now() })
      .onConflictDoUpdate({
        target: schema.privateDocument.id,
        set: { documentJson: input.documentJson, updatedAt: Date.now() },
      })
      .run();
    return { use, documentJson: input.documentJson };
  }

  /** The private app's registered document (JSON), whether it is disabled, or null when none was registered. */
  async getPrivateDocument(): Promise<{ documentJson: string; disabled: boolean } | null> {
    const row = this.db.select().from(schema.privateDocument).limit(1).get();
    return row ? { documentJson: row.documentJson, disabled: this.privateAppDisabledAt() !== null } : null;
  }

  /**
   * Disables a private app for good (a superadmin retiring a leaked key): its document no longer
   * resolves and no registration is taken again, whoever holds the key. Idempotent.
   */
  /** Whether this (private) app has been disabled. */
  async isPrivateAppDisabled(): Promise<boolean> {
    return this.privateAppDisabledAt() !== null;
  }

  async disablePrivateApp(): Promise<void> {
    this.db
      .insert(schema.appMeta)
      .values({ key: PRIVATE_APP_DISABLED_KEY, value: String(Date.now()) })
      .onConflictDoNothing()
      .run();
  }

  private refuseIfDisabled(): void {
    if (this.privateAppDisabledAt() !== null) {
      throw new Error(
        "A disabled private app cannot be deleted: it is what keeps its retired key from registering again",
      );
    }
  }

  private privateAppDisabledAt(): number | null {
    const row = this.db
      .select()
      .from(schema.appMeta)
      .where(eq(schema.appMeta.key, PRIVATE_APP_DISABLED_KEY))
      .get();
    return row ? Number(row.value) : null;
  }

  // --- Organization Pointer Refs ---

  async registerOrgRef(input: AppOrgRefRecord): Promise<void> {
    this.db
      .insert(schema.orgRefs)
      .values({
        orgId: input.orgId,
        name: input.name,
        slug: input.slug,
        domainsJson: JSON.stringify(input.domains),
        autoJoinDomains: input.autoJoinDomains ? 1 : 0,
        createdAt: input.createdAt,
      })
      .onConflictDoUpdate({
        target: schema.orgRefs.orgId,
        set: {
          name: input.name,
          slug: input.slug,
          domainsJson: JSON.stringify(input.domains),
          autoJoinDomains: input.autoJoinDomains ? 1 : 0,
        },
      })
      .run();
  }

  async removeOrgRef(orgId: string): Promise<void> {
    this.db.delete(schema.orgRefs).where(eq(schema.orgRefs.orgId, orgId)).run();
  }

  async listOrgRefs(): Promise<AppOrgRefRecord[]> {
    const rows = this.db.select().from(schema.orgRefs).all();
    return rows.map((r) => ({
      orgId: r.orgId,
      name: r.name,
      slug: r.slug,
      domains: JSON.parse(r.domainsJson || "[]") as string[],
      autoJoinDomains: r.autoJoinDomains === 1,
      createdAt: r.createdAt,
    }));
  }

  /**
   * Finds all organizations in this app configured with autoJoinDomains matching
   * the user's email domain (WorkOS-style JIT provisioning).
   */
  async findAutoJoinOrgsForEmail(email: string): Promise<AppOrgRefRecord[]> {
    const at = email.lastIndexOf("@");
    if (at <= 0) return [];
    const domain = email.slice(at + 1).trim().toLowerCase();
    if (!domain) return [];
    const orgs = await this.listOrgRefs();
    return orgs.filter((o) => o.autoJoinDomains && o.domains.includes(domain));
  }

  /**
   * Deletes everything the app holds. A disabled private app refuses: it is the tombstone that
   * keeps its retired key from registering again, so it outlives any clean-up.
   */
  async destroy(): Promise<void> {
    this.refuseIfDisabled();
    const orgRows = this.db.select().from(schema.orgRefs).all();
    await Promise.all(orgRows.map((o) => this.env.ORG_DO.getByName(o.orgId).destroy()));

    const refs = this.db.select().from(schema.memberRefs).all();
    await Promise.all(
      refs.map((ref) => this.env.MEMBERSHIP_DO.getByName(ref.membershipKey).remove()),
    );
    // A disable may have run while the awaits above let other calls in: check again, with no
    // await between this check and the deletes, so the marker is never erased.
    this.refuseIfDisabled();
    this.db.delete(schema.orgRefs).run();
    this.db.delete(schema.memberRefs).run();
    this.db.delete(schema.subjects).run();
    this.db.delete(schema.assertionJtis).run();
    this.db.delete(schema.appMeta).run();
    this.db.delete(schema.privateDocument).run();
    this.db.delete(schema.appConfig).run();
  }
}
