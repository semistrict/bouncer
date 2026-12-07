import { DurableObject } from "cloudflare:workers";
import { and, asc, desc, eq, gt, inArray, isNotNull, isNull, lte, ne, or, sql } from "drizzle-orm";
import { type DrizzleSqliteDODatabase, drizzle } from "drizzle-orm/durable-sqlite";
import { migrate } from "drizzle-orm/durable-sqlite/migrator";
import { isWithinAcceptance } from "@/lib/client-assertion-core";
import { randomId } from "@/lib/crypto";
import { emailDomain } from "@/lib/email-address";
import migrations from "./migrations/app/migrations.js";
import * as schema from "./schema/app";
import {
  type AppRecord,
  type ImpersonationRecord,
  type MemberDisclosure,
  type MembershipRecord,
  type MembershipStatus,
  REGISTRY_DO_NAME,
  type SharedName,
  type SubjectRecord,
  orgMembershipDoKey,
} from "./types";

function toImpersonation(row: typeof schema.impersonations.$inferSelect): ImpersonationRecord {
  return {
    id: row.id,
    kind: row.kind === "org" ? "org" : "user",
    actorUserId: row.actorUserId,
    actorEmail: row.actorEmail,
    actorSessionId: row.actorSessionId,
    subjectUserId: row.subjectUserId,
    subjectEmail: row.subjectEmail,
    orgId: row.orgId ?? null,
    startedAt: row.startedAt,
    expiresAt: row.expiresAt,
    familyId: row.familyId ?? null,
    endedAt: row.endedAt ?? null,
    endReason: row.endReason ?? null,
    endedByUserId: row.endedByUserId ?? null,
    endAuditedAt: row.endAuditedAt ?? null,
  };
}

/** How many impersonations the console lists (newest first). */
const IMPERSONATION_LIST_LIMIT = 100;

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
  /**
   * Bouncer minted the user a grant of their own (never an impersonated one, never the management
   * API listing them): they signed in to the app themselves.
   */
  signedIn?: true;
}


/** An app member an org's auto-join backfill considers (lib/org-backfill.ts). */
export interface BackfillCandidate {
  email: string;
  userId: string | null;
}

/**
 * A pending auto-join backfill, as the console shows it. Never its progress: a cursor past the first
 * page would tell app admins that many addresses matched an auto domain org's private domain.
 */
export interface OrgBackfillStatus {
  orgId: string;
  failures: number;
  requestedAt: number;
}

/** A failing backfill is retried after 30 s, doubling, then hourly; never dropped. */
const BACKFILL_RETRY_BASE_MS = 30_000;
const BACKFILL_RETRY_MAX_MS = 3_600_000;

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
      // Jobs with no alarm (seeded by a migration, or an alarm lost): run them.
      await this.armBackfillAlarm();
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
        emailDomain: emailDomain(email),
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
      emailDomain: emailDomain(email),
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
      if (entry.signedIn) {
        this.db.update(schema.subjects).set({ signedInAt: now }).where(eq(schema.subjects.sub, entry.sub)).run();
      }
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
   * Records the user's decision, at an approval (`/authorize`, `/device`), to share a name with this
   * app or not: the names as approved (null: none). It is what an impersonation of them may carry,
   * never their current profile. A decision older than the one recorded is ignored.
   */
  async recordNameDecision(input: {
    sub: string;
    userId: string;
    sharedName: SharedName | null;
    /** When they approved (ms). */
    decidedAt: number;
  }): Promise<void> {
    this.db
      .insert(schema.subjects)
      .values({ sub: input.sub, userId: input.userId, createdAt: input.decidedAt })
      .onConflictDoNothing()
      .run();
    const shared = input.sharedName;
    this.db
      .update(schema.subjects)
      .set({
        nameConsent: shared ? 1 : 0,
        sharedGivenName: shared?.givenName ?? null,
        sharedFamilyName: shared?.familyName ?? null,
        nameConsentAt: input.decidedAt,
      })
      .where(
        and(
          eq(schema.subjects.sub, input.sub),
          or(isNull(schema.subjects.nameConsentAt), lte(schema.subjects.nameConsentAt, input.decidedAt)),
        ),
      )
      .run();
  }

  /** What this app knows of the user behind `sub`, or null for a sub it never issued. */
  async getSubject(sub: string): Promise<SubjectRecord | null> {
    const row = this.db.select().from(schema.subjects).where(eq(schema.subjects.sub, sub)).limit(1).get();
    return row
      ? {
          sub: row.sub,
          userId: row.userId,
          signedInAt: row.signedInAt ?? null,
          sharedName:
            row.nameConsent === 1 && row.sharedGivenName && row.sharedFamilyName
              ? { givenName: row.sharedGivenName, familyName: row.sharedFamilyName }
              : null,
        }
      : null;
  }

  /**
   * The app's members who signed in to it themselves (impersonation targets, for the picker on
   * Bouncer's page), with their emails.
   */
  async listSignedInMembers(): Promise<Array<{ sub: string; userId: string; email: string }>> {
    return this.db
      .select({ sub: schema.subjects.sub, userId: schema.subjects.userId, email: schema.memberRefs.email })
      .from(schema.subjects)
      .innerJoin(schema.memberRefs, eq(schema.memberRefs.userId, schema.subjects.userId))
      .where(isNotNull(schema.subjects.signedInAt))
      .orderBy(schema.memberRefs.email)
      .all();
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

  // --- Admin impersonations (docs/impersonation-design.md) ---

  async createImpersonation(
    input: Omit<ImpersonationRecord, "familyId" | "endedAt" | "endReason" | "endedByUserId" | "endAuditedAt">,
  ): Promise<ImpersonationRecord> {
    this.db.insert(schema.impersonations).values({ ...input }).run();
    return { ...input, familyId: null, endedAt: null, endReason: null, endedByUserId: null, endAuditedAt: null };
  }

  async getImpersonation(id: string): Promise<ImpersonationRecord | null> {
    const row = this.db.select().from(schema.impersonations).where(eq(schema.impersonations.id, id)).get();
    return row ? toImpersonation(row) : null;
  }

  /**
   * Binds a live impersonation to the refresh family its code exchange started, once, and ends every
   * other live impersonation of the same actor in this app (`replaced`): at most one is ever live
   * per actor and app. Returns the impersonations it ended (their families are the caller's to
   * revoke), or null when this one can no longer be activated (ended, expired, or bound already).
   */
  async activateImpersonation(id: string, familyId: string): Promise<ImpersonationRecord[] | null> {
    const now = Date.now();
    const activated = this.db
      .update(schema.impersonations)
      .set({ familyId })
      .where(
        and(
          eq(schema.impersonations.id, id),
          isNull(schema.impersonations.familyId),
          isNull(schema.impersonations.endedAt),
          gt(schema.impersonations.expiresAt, now),
        ),
      )
      .returning({ actorUserId: schema.impersonations.actorUserId })
      .get();
    if (!activated) return null;
    return this.db
      .update(schema.impersonations)
      .set({ endedAt: now, endReason: "replaced", endedByUserId: activated.actorUserId })
      .where(
        and(
          eq(schema.impersonations.actorUserId, activated.actorUserId),
          ne(schema.impersonations.id, id),
          isNull(schema.impersonations.endedAt),
          gt(schema.impersonations.expiresAt, now),
        ),
      )
      .returning()
      .all()
      .map(toImpersonation);
  }

  /**
   * Ends a live impersonation. Returns it as ended when this call ended it, or when an earlier end
   * still owes its audit event (so the caller finishes that end); null when there is nothing left
   * to do.
   */
  async endImpersonation(
    id: string,
    reason: string,
    endedByUserId: string | null,
  ): Promise<ImpersonationRecord | null> {
    this.db
      .update(schema.impersonations)
      .set({ endedAt: Date.now(), endReason: reason, endedByUserId })
      .where(and(eq(schema.impersonations.id, id), isNull(schema.impersonations.endedAt)))
      .run();
    const row = await this.getImpersonation(id);
    return row && row.endAuditedAt === null ? row : null;
  }

  /** Records that an ended impersonation's audit event was written. */
  async markImpersonationEndAudited(id: string): Promise<void> {
    this.db
      .update(schema.impersonations)
      .set({ endAuditedAt: Date.now() })
      .where(and(eq(schema.impersonations.id, id), isNotNull(schema.impersonations.endedAt)))
      .run();
  }

  /** Ended impersonations whose audit event is still owed. */
  async listUnauditedEndedImpersonations(): Promise<ImpersonationRecord[]> {
    return this.db
      .select()
      .from(schema.impersonations)
      .where(and(isNotNull(schema.impersonations.endedAt), isNull(schema.impersonations.endAuditedAt)))
      .all()
      .map(toImpersonation);
  }

  /** The app's impersonations, newest first: live ones and recent ended ones, for the console. */
  async listImpersonations(): Promise<ImpersonationRecord[]> {
    return this.db
      .select()
      .from(schema.impersonations)
      .orderBy(desc(schema.impersonations.startedAt))
      .limit(IMPERSONATION_LIST_LIMIT)
      .all()
      .map(toImpersonation);
  }

  /** The app's live impersonations (not ended, not expired). */
  async listLiveImpersonations(): Promise<ImpersonationRecord[]> {
    return this.db
      .select()
      .from(schema.impersonations)
      .where(and(isNull(schema.impersonations.endedAt), gt(schema.impersonations.expiresAt, Date.now())))
      .all()
      .map(toImpersonation);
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
    // Its document never resolves again, so no backfill could ever load its policy.
    this.db.delete(schema.orgBackfills).run();
    await this.armBackfillAlarm();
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

  /**
   * Records an org's config as the app's index of it. Every config change reaches the app here
   * (`OrgDO.init` and `updateConfig`), so this is where an org that newly auto-joins a domain (new,
   * auto-join turned on, or a domain added) gets its earlier members backfilled.
   */
  async registerOrgRef(input: AppOrgRefRecord): Promise<void> {
    const previous = this.db
      .select()
      .from(schema.orgRefs)
      .where(eq(schema.orgRefs.orgId, input.orgId))
      .get();
    const previousDomains = previous?.autoJoinDomains === 1
      ? (JSON.parse(previous.domainsJson || "[]") as string[])
      : null;
    const newlyAutoJoins =
      input.autoJoinDomains &&
      (previousDomains === null || input.domains.some((d) => !previousDomains.includes(d)));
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
    if (newlyAutoJoins) {
      this.scheduleOrgBackfill(input.orgId);
      await this.armBackfillAlarm();
    }
  }

  /**
   * Removes an org's ref, releases the work email domain it was created for, if any, and drops its
   * pending backfill.
   */
  async removeOrgRef(orgId: string): Promise<void> {
    this.db.delete(schema.orgRefs).where(eq(schema.orgRefs.orgId, orgId)).run();
    this.db.delete(schema.domainOrgs).where(eq(schema.domainOrgs.orgId, orgId)).run();
    this.db.delete(schema.orgBackfills).where(eq(schema.orgBackfills.orgId, orgId)).run();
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
    const completed = this.db
      .update(schema.domainOrgs)
      .set({ completedAt: Date.now() })
      .where(sameClaim)
      .returning({ orgId: schema.domainOrgs.orgId })
      .all();
    // The domain's earlier members join now; never before the founder grant above.
    if (completed.length > 0) {
      this.scheduleOrgBackfill(claim.orgId);
      await this.armBackfillAlarm();
    }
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
    this.db.delete(schema.orgBackfills).run();
    this.db.delete(schema.memberRefs).run();
    this.db.delete(schema.subjects).run();
    this.db.delete(schema.assertionJtis).run();
    this.db.delete(schema.appMeta).run();
    this.db.delete(schema.privateDocument).run();
    this.db.delete(schema.appConfig).run();
    await this.ctx.storage.deleteAlarm();
  }

  // --- Auto-join backfill (docs/auto-join-backfill-design.md) ---

  /**
   * Asks for `orgId`'s earlier members to be backfilled (an operator's repair action; config
   * changes and claim completion request it themselves). Restarts a pending job from its first page.
   */
  async requestOrgBackfill(orgId: string): Promise<boolean> {
    if (!this.db.select().from(schema.orgRefs).where(eq(schema.orgRefs.orgId, orgId)).get()) {
      return false;
    }
    this.scheduleOrgBackfill(orgId);
    await this.armBackfillAlarm();
    return true;
  }

  async listOrgBackfills(): Promise<OrgBackfillStatus[]> {
    return this.db
      .select()
      .from(schema.orgBackfills)
      .all()
      .map((job) => ({
        orgId: job.orgId,
        failures: job.failures,
        requestedAt: job.requestedAt,
      }));
  }

  /** A page of the app's members at any of `domains` (see {@link memberRefsAtDomains}). */
  async listMembersAtDomains(
    domains: string[],
    after: string | null,
    limit: number,
  ): Promise<BackfillCandidate[]> {
    return this.memberRefsAtDomains(domains, after, limit);
  }

  /**
   * The app's members at any of `domains`, in email order after `after`: an indexed read, whatever
   * the app's size.
   */
  private memberRefsAtDomains(
    domains: string[],
    after: string | null,
    limit: number,
  ): BackfillCandidate[] {
    if (domains.length === 0) return [];
    return this.db
      .select({ email: schema.memberRefs.email, userId: schema.memberRefs.userId })
      .from(schema.memberRefs)
      .where(
        and(
          inArray(schema.memberRefs.emailDomain, domains),
          after === null ? undefined : gt(schema.memberRefs.email, after),
        ),
      )
      .orderBy(asc(schema.memberRefs.email))
      .limit(limit)
      .all();
  }

  /** Starts (or restarts, from the first page) `orgId`'s job. Synchronous: callers arm the alarm. */
  private scheduleOrgBackfill(orgId: string): void {
    if (this.privateAppDisabledAt() !== null) return;
    const now = Date.now();
    this.db
      .insert(schema.orgBackfills)
      .values({ orgId, generation: 1, afterEmail: null, runAfter: now, failures: 0, requestedAt: now })
      .onConflictDoUpdate({
        target: schema.orgBackfills.orgId,
        set: {
          generation: sql`${schema.orgBackfills.generation} + 1`,
          afterEmail: null,
          runAfter: now,
          failures: 0,
          requestedAt: now,
        },
      })
      .run();
  }

  /** Sets the alarm for the earliest due job, or clears it when there is none. */
  private async armBackfillAlarm(): Promise<void> {
    const next = this.db
      .select({ runAfter: schema.orgBackfills.runAfter })
      .from(schema.orgBackfills)
      .orderBy(asc(schema.orgBackfills.runAfter))
      .limit(1)
      .get();
    const current = await this.ctx.storage.getAlarm();
    if (!next) {
      if (current !== null) await this.ctx.storage.deleteAlarm();
      return;
    }
    if (current === null || current > next.runAfter) await this.ctx.storage.setAlarm(next.runAfter);
  }

  /** Runs one page of the earliest due backfill, then arms the alarm for the next. */
  async alarm(): Promise<void> {
    const job = this.db
      .select()
      .from(schema.orgBackfills)
      .where(lte(schema.orgBackfills.runAfter, Date.now()))
      .orderBy(asc(schema.orgBackfills.runAfter))
      .limit(1)
      .get();
    if (job) await this.runBackfillPage(job);
    await this.armBackfillAlarm();
  }

  private async runBackfillPage(job: typeof schema.orgBackfills.$inferSelect): Promise<void> {
    // Every outcome is stored only for this exact generation: a request that arrived while the
    // page ran restarted the job, and wins.
    const sameJob = and(
      eq(schema.orgBackfills.orgId, job.orgId),
      eq(schema.orgBackfills.generation, job.generation),
    );
    const app = this.db.select().from(schema.appConfig).limit(1).get();
    const claim = this.db
      .select({ completedAt: schema.domainOrgs.completedAt })
      .from(schema.domainOrgs)
      .where(eq(schema.domainOrgs.orgId, job.orgId))
      .get();
    // An auto domain org is backfilled only once its founder grant is made: completing the claim
    // requests the job again.
    const gone =
      !app || this.metaValue(DESTROYING_KEY) !== null || this.privateAppDisabledAt() !== null;
    if (gone || (claim && claim.completedAt === null)) {
      this.db.delete(schema.orgBackfills).where(sameJob).run();
      return;
    }
    try {
      // Loaded at run time: the request layer imports this module, not the other way round.
      const { runOrgBackfillPage } = await import("@/lib/org-backfill");
      const { next } = await runOrgBackfillPage({
        app: toAppRecord(app),
        orgId: job.orgId,
        after: job.afterEmail,
        candidates: (domains, after, limit) => this.memberRefsAtDomains(domains, after, limit),
      });
      if (next === null) {
        this.db.delete(schema.orgBackfills).where(sameJob).run();
      } else {
        this.db
          .update(schema.orgBackfills)
          .set({ afterEmail: next, failures: 0, runAfter: Date.now() })
          .where(sameJob)
          .run();
      }
    } catch (err) {
      console.error(`auto-join backfill of ${job.orgId} failed`, err);
      const failures = job.failures + 1;
      const delay = Math.min(
        BACKFILL_RETRY_BASE_MS * 2 ** Math.min(failures - 1, 16),
        BACKFILL_RETRY_MAX_MS,
      );
      this.db
        .update(schema.orgBackfills)
        .set({ failures, runAfter: Date.now() + delay })
        .where(sameJob)
        .run();
    }
  }
}
