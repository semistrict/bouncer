import { DurableObject } from "cloudflare:workers";
import { and, eq, inArray, lte } from "drizzle-orm";
import { type DrizzleSqliteDODatabase, drizzle } from "drizzle-orm/durable-sqlite";
import { migrate } from "drizzle-orm/durable-sqlite/migrator";
import { isWithinAcceptance } from "@/lib/client-assertion-core";
import { randomId } from "@/lib/crypto";
import migrations from "./migrations/app/migrations.js";
import * as schema from "./schema/app";
import {
  type AppRecord,
  type MemberDisclosure,
  type MembershipRecord,
  type MembershipStatus,
  REGISTRY_DO_NAME,
  orgMembershipDoKey,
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
/** Set when {@link AppDO.destroy} starts: no new auto domain org is claimed after it. */
const DESTROYING_KEY = "destroying_at";

const STATUS_ORDER: Record<MembershipStatus, number> = {
  waitlisted: 0,
  approved: 1,
  denied: 2,
};

/** A pairwise `sub` issued to the app (see `AppDO.recordSubjects`). */
export interface SubjectEntry {
  sub: string;
  userId: string;
  /** The name a token minted for this subject shares, and the membership it was minted on. */
  sharedName?: { email: string; membershipId: string; name: string };
}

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

  /** Mirrors an app membership (`MembershipDO.syncPointers`, on every write of it). */
  async registerMemberRef(input: {
    email: string;
    membershipKey: string;
    userId: string | null;
    /**
     * Absent from objects still running code from before the mirror (while a deploy rolls out):
     * the ref then waits to be mirrored from its membership (`memberDisclosures`).
     */
    membership?: Pick<
      MembershipRecord,
      "id" | "email" | "userId" | "status" | "username" | "updatedAt"
    >;
  }): Promise<void> {
    const email = input.email.trim().toLowerCase();
    const { membership } = input;
    const existing = this.db
      .select()
      .from(schema.memberRefs)
      .where(eq(schema.memberRefs.email, email))
      .get();
    if (!membership) {
      const legacy = {
        membershipKey: input.membershipKey,
        userId: input.userId,
        synced: 0,
        // Unverifiable without the membership: kept only for the same account.
        sharedName: existing?.userId === input.userId ? existing.sharedName : null,
      };
      this.db
        .insert(schema.memberRefs)
        .values({ email, ...legacy, addedAt: Date.now() })
        .onConflictDoUpdate({ target: schema.memberRefs.email, set: legacy })
        .run();
      return;
    }
    // Mirrors can arrive out of order: keep the newest.
    if (existing?.membershipUpdatedAt != null && membership.updatedAt < existing.membershipUpdatedAt) {
      return;
    }
    // A shared name belongs to one membership of one account: a re-created membership, or another
    // account signing in under this email, starts without it.
    const keepsName =
      existing?.membershipId === membership.id && existing.userId === membership.userId;
    const mirrored = {
      membershipKey: input.membershipKey,
      userId: membership.userId,
      membershipId: membership.id,
      membershipUpdatedAt: membership.updatedAt,
      status: membership.status,
      username: membership.username ?? null,
      synced: 1,
      sharedName: keepsName ? existing.sharedName : null,
    };
    this.db
      .insert(schema.memberRefs)
      .values({ email, ...mirrored, addedAt: Date.now() })
      .onConflictDoUpdate({ target: schema.memberRefs.email, set: mirrored })
      .run();
  }

  /**
   * What the app's tokens disclose about the members with these emails, as mirrored from their
   * memberships, and the name they last shared. `serializeOrgMembers` decides what the app sees.
   */
  async memberDisclosures(emails: string[]): Promise<MemberDisclosure[]> {
    const wanted = Array.from(new Set(emails.map((e) => e.trim().toLowerCase())));
    let rows = this.selectMemberRefs(wanted);
    const unsynced = rows.filter((r) => r.synced === 0);
    if (unsynced.length > 0) {
      await this.syncLegacyRefs(unsynced);
      rows = this.selectMemberRefs(wanted);
    }
    return rows.map((r) => ({
      email: r.email,
      userId: r.userId,
      status: r.synced ? ((r.status as MembershipStatus | null) ?? null) : null,
      username: r.username,
      sharedName: r.sharedName,
    }));
  }

  private selectMemberRefs(emails: string[]) {
    const rows: Array<typeof schema.memberRefs.$inferSelect> = [];
    // Durable Object SQLite binds at most 100 parameters per statement.
    for (let i = 0; i < emails.length; i += 100) {
      rows.push(
        ...this.db
          .select()
          .from(schema.memberRefs)
          .where(inArray(schema.memberRefs.email, emails.slice(i, i + 100)))
          .all(),
      );
    }
    return rows;
  }

  /**
   * Mirrors the memberships of rows written before they were mirrored here, once each. A row the
   * membership rewrote meanwhile keeps that write; every row read is saved before a failed read
   * is rethrown, so a retry picks up where this left off.
   */
  private async syncLegacyRefs(rows: Array<typeof schema.memberRefs.$inferSelect>): Promise<void> {
    const reads = await Promise.allSettled(
      rows.map((r) => this.env.MEMBERSHIP_DO.getByName(r.membershipKey).get()),
    );
    rows.forEach((row, i) => {
      const read = reads[i];
      if (read.status === "rejected") return;
      const record = read.value;
      // As in registerMemberRef: the name stays only with the membership and account it was shared by.
      const keepsName =
        record !== null && row.membershipId === record.id && row.userId === record.userId;
      this.db
        .update(schema.memberRefs)
        .set({
          sharedName: keepsName ? row.sharedName : null,
          // A ref without its membership mirrors nothing (and is not disclosed).
          userId: record?.userId ?? null,
          membershipId: record?.id ?? null,
          membershipUpdatedAt: record?.updatedAt ?? null,
          status: record?.status ?? null,
          username: record?.username ?? null,
          synced: 1,
        })
        .where(
          and(
            eq(schema.memberRefs.email, row.email),
            eq(schema.memberRefs.membershipKey, row.membershipKey),
            eq(schema.memberRefs.synced, 0),
          ),
        )
        .run();
    });
    const failed = reads.find((r) => r.status === "rejected");
    if (failed) throw failed.reason;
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

  /**
   * Remembers which user each issued pairwise `sub` belongs to (idempotent), so the management API
   * can resolve it for `Bouncer-Act-Sub`. A token mint also passes the name the token shares, if
   * any, which org member listings then show: it is kept only on the membership the mint checked
   * access against. A token without a name leaves the last shared one in place.
   */
  async recordSubjects(entries: SubjectEntry[]): Promise<void> {
    if (entries.length === 0) return;
    const now = Date.now();
    for (const entry of entries) {
      this.db
        .insert(schema.subjects)
        .values({ sub: entry.sub, userId: entry.userId, createdAt: now })
        .onConflictDoNothing()
        .run();
      const shared = entry.sharedName;
      if (!shared) continue;
      this.db
        .update(schema.memberRefs)
        .set({ sharedName: shared.name })
        .where(
          and(
            eq(schema.memberRefs.email, shared.email.trim().toLowerCase()),
            eq(schema.memberRefs.userId, entry.userId),
            eq(schema.memberRefs.membershipId, shared.membershipId),
          ),
        )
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
    const value = this.metaValue(PRIVATE_APP_DISABLED_KEY);
    return value === null ? null : Number(value);
  }

  private metaValue(key: string): string | null {
    return this.db.select().from(schema.appMeta).where(eq(schema.appMeta.key, key)).get()?.value ?? null;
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

  /** Removes an org's ref, and releases the work email domain it was created for, if any. */
  async removeOrgRef(orgId: string): Promise<void> {
    this.db.delete(schema.orgRefs).where(eq(schema.orgRefs.orgId, orgId)).run();
    this.db.delete(schema.domainOrgs).where(eq(schema.domainOrgs.orgId, orgId)).run();
  }

  async listOrgRefs(): Promise<AppOrgRefRecord[]> {
    return this.orgRefRecords();
  }

  private orgRefRecords(): AppOrgRefRecord[] {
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
   * The organizations a user with an address at `domain` joins automatically (WorkOS-style JIT):
   * every org of this app with `autoJoinDomains` that lists `domain`, plus, when `domain` is
   * eligible for an auto domain org (`includeDomainOrg`, decided by the caller from the policy and
   * the consumer list at each sign-in), the org created for it.
   */
  async findAutoJoinOrgs(domain: string, includeDomainOrg: boolean): Promise<AppOrgRefRecord[]> {
    const domainOrgId = includeDomainOrg ? this.domainOrgClaim(domain)?.orgId : undefined;
    return this.orgRefRecords().filter(
      (o) => o.autoJoinDomains && (o.domains.includes(domain) || o.orgId === domainOrgId),
    );
  }

  /**
   * Where `domain` stands, read only: its auto domain org's claim (`orgId` and creator, complete or
   * not), or whether an org the app configured lists it (then no auto domain org is ever created
   * for it), or neither.
   */
  async describeDomain(domain: string): Promise<{
    claim: { orgId: string; creatorUserId: string; completed: boolean } | null;
    listedByAppOrg: boolean;
  }> {
    const claim = this.domainOrgClaim(domain);
    return {
      claim: claim
        ? { orgId: claim.orgId, creatorUserId: claim.creatorUserId, completed: claim.completedAt !== null }
        : null,
      listedByAppOrg: !claim && this.orgRefRecords().some((o) => o.domains.includes(domain)),
    };
  }

  /**
   * The app's organization for the work email domain `domain`, created on the first call with
   * `creator` as its admin. Atomic per domain: the claim is read and written with no await in
   * between, so concurrent calls (and calls that interleave while another awaits) agree on one org.
   * A claim not yet completed is completed by whichever call reaches it, repairing anything an
   * interrupted call left out. Null when an org the app configured lists `domain` (it claims the
   * domain; nothing is created), or when the org was deleted while being completed (the claim is
   * released, and the next call creates a new one).
   */
  async ensureDomainOrg(input: {
    domain: string;
    creator: { userId: string; email: string };
    org: { name: string; slug: string };
  }): Promise<{ orgId: string } | null> {
    const app = this.db.select().from(schema.appConfig).limit(1).get();
    if (!app) throw new Error("App not initialized");
    if (this.metaValue(DESTROYING_KEY) !== null) return null;

    let claim = this.domainOrgClaim(input.domain);
    if (!claim) {
      if (this.orgRefRecords().some((o) => o.domains.includes(input.domain))) return null;
      claim = {
        domain: input.domain,
        orgId: randomId("org_", 12),
        creatorUserId: input.creator.userId,
        creatorEmail: input.creator.email.trim().toLowerCase(),
        createdAt: Date.now(),
        completedAt: null,
      };
      this.db.insert(schema.domainOrgs).values(claim).run();
    }
    if (claim.completedAt !== null) return { orgId: claim.orgId };

    const org = await this.env.ORG_DO.getByName(claim.orgId).init({
      id: claim.orgId,
      appId: app.id,
      name: input.org.name,
      slug: input.org.slug,
      domains: [],
      autoJoinDomains: true,
      autoDomain: claim.domain,
      metadata: {},
      createdAt: claim.createdAt,
    });
    const sameClaim = and(
      eq(schema.domainOrgs.domain, claim.domain),
      eq(schema.domainOrgs.orgId, claim.orgId),
    );
    if (!org) {
      this.db.delete(schema.domainOrgs).where(sameClaim).run();
      return null;
    }
    await this.env.MEMBERSHIP_DO.getByName(
      orgMembershipDoKey(app.id, claim.orgId, claim.creatorEmail),
    ).ensureOrgMembership({
      appId: app.id,
      orgId: claim.orgId,
      email: claim.creatorEmail,
      userId: claim.creatorUserId,
      status: "active",
      roles: ["admin"],
      // Never again once granted: an admin may have removed the founder since.
      once: "founder",
    });
    this.db.update(schema.domainOrgs).set({ completedAt: Date.now() }).where(sameClaim).run();
    return { orgId: claim.orgId };
  }

  private domainOrgClaim(domain: string): typeof schema.domainOrgs.$inferSelect | undefined {
    return this.db
      .select()
      .from(schema.domainOrgs)
      .where(eq(schema.domainOrgs.domain, domain))
      .get();
  }

  /**
   * Deletes everything the app holds. A disabled private app refuses: it is the tombstone that
   * keeps its retired key from registering again, so it outlives any clean-up.
   */
  async destroy(): Promise<void> {
    this.refuseIfDisabled();
    // Before the snapshot below, with no await in between: every claim is either in it or refused.
    this.db
      .insert(schema.appMeta)
      .values({ key: DESTROYING_KEY, value: String(Date.now()) })
      .onConflictDoNothing()
      .run();
    const orgIds = new Set([
      ...this.db.select({ orgId: schema.orgRefs.orgId }).from(schema.orgRefs).all(),
      // An auto domain org whose completion was interrupted may have no ref yet.
      ...this.db.select({ orgId: schema.domainOrgs.orgId }).from(schema.domainOrgs).all(),
    ].map((r) => r.orgId));
    await Promise.all([...orgIds].map((id) => this.env.ORG_DO.getByName(id).destroy()));

    const refs = this.db.select().from(schema.memberRefs).all();
    await Promise.all(
      refs.map((ref) => this.env.MEMBERSHIP_DO.getByName(ref.membershipKey).remove()),
    );
    // A disable may have run while the awaits above let other calls in: check again, with no
    // await between this check and the deletes, so the marker is never erased.
    this.refuseIfDisabled();
    this.db.delete(schema.orgRefs).run();
    this.db.delete(schema.domainOrgs).run();
    this.db.delete(schema.memberRefs).run();
    this.db.delete(schema.subjects).run();
    this.db.delete(schema.assertionJtis).run();
    this.db.delete(schema.appMeta).run();
    this.db.delete(schema.privateDocument).run();
    this.db.delete(schema.appConfig).run();
  }
}
