import { DurableObject } from "cloudflare:workers";
import { and, asc, desc, eq, gt, inArray, isNotNull, isNull, lte, ne, or, sql } from "drizzle-orm";
import { type DrizzleSqliteDODatabase, drizzle } from "drizzle-orm/durable-sqlite";
import { migrate } from "drizzle-orm/durable-sqlite/migrator";
import { isWithinAcceptance } from "@/lib/client-assertion-core";
import { randomId } from "@/lib/crypto";
import { emailDomain } from "@/lib/email-address";
import { TEMP_CLAIM_RETENTION_MS, isTemporaryUserId } from "@/lib/temporary-account-core";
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
  type TemporaryAccountMode,
  type TemporaryAccountRecord,
  type TemporaryAccountState,
  orgMembershipDoKey,
} from "./types";

function toTemporaryAccount(
  row: typeof schema.temporaryAccounts.$inferSelect,
): TemporaryAccountRecord {
  return {
    id: row.id,
    mode: row.mode === "org" ? "org" : "personal",
    tempUserId: row.tempUserId,
    tempEmail: row.tempEmail,
    clientId: row.clientId,
    orgId: row.orgId ?? null,
    resource: row.resource ?? null,
    scope: row.scope,
    agentName: row.agentName ?? null,
    workspaceName: row.workspaceName ?? null,
    claimedWorkspaceName: row.claimedWorkspaceName ?? null,
    returnUri: row.returnUri ?? null,
    claimTokenHash: row.claimTokenHash,
    state: (row.state as TemporaryAccountState) || "unclaimed",
    expiresAt: row.expiresAt,
    createdAt: row.createdAt,
    claimedAt: row.claimedAt ?? null,
    claimedByUserId: row.claimedByUserId ?? null,
    claimedByEmail: row.claimedByEmail ?? null,
    agentTokensRevoked: row.agentTokensRevoked === 1,
    familyId: row.familyId ?? null,
    claimFinalizedAt: row.claimFinalizedAt ?? null,
    cleanedAt: row.cleanedAt ?? null,
    claimIndexPrunedAt: row.claimIndexPrunedAt ?? null,
  };
}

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
const USER_SUBJECTS_CUTOFF_KEY = "user_subjects_enabled_at";
const UNISSUED_APPROVED_PREFIX = "unissued_approved:";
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
      // Record once when `user_subjects` tracking became active on this AppDO so legacy backfill
      // never falsely reserves subjects for members who first appeared after this point.
      this.db
        .insert(schema.appMeta)
        .values({ key: USER_SUBJECTS_CUTOFF_KEY, value: String(Date.now()) })
        .onConflictDoNothing()
        .run();
      // Jobs with no alarm (seeded by a migration, or an alarm lost): run them.
      await this.armAlarm();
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
    // Newly created apps record every issued subject from day one and never need legacy backfill.
    this.db
      .insert(schema.appMeta)
      .values({ key: SUBJECT_BACKFILL_KEY, value: String(input.createdAt) })
      .onConflictDoNothing()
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

    // On a pre-existing legacy app whose one-time subject backfill hasn't run yet, transitioning
    // a user from `waitlisted` to `approved` does not mean they ever received a token: mark them
    // so a subsequent legacy backfill doesn't reserve a subject they never had.
    if (
      membership.userId &&
      !isTemporaryUserId(membership.userId) &&
      existing?.synced === 1 &&
      existing.status === "waitlisted" &&
      membership.status === "approved" &&
      this.metaValue(SUBJECT_BACKFILL_KEY) === null
    ) {
      const hasSubject =
        this.db
          .select({ userId: schema.userSubjects.userId })
          .from(schema.userSubjects)
          .where(eq(schema.userSubjects.userId, membership.userId))
          .limit(1)
          .get() !== undefined ||
        this.db
          .select({ sub: schema.subjects.sub })
          .from(schema.subjects)
          .where(eq(schema.subjects.userId, membership.userId))
          .limit(1)
          .get() !== undefined;
      if (!hasSubject) {
        this.db
          .insert(schema.appMeta)
          .values({ key: `${UNISSUED_APPROVED_PREFIX}${membership.userId}`, value: String(Date.now()) })
          .onConflictDoNothing()
          .run();
      }
    }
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
      // Temporary principals never enter `subjects`, so they can never be impersonated or named
      // via `Bouncer-Act-Sub` (even when `serializeOrgMembers` lists a temporary org member).
      if (isTemporaryUserId(entry.userId)) continue;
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
      this.db
        .delete(schema.appMeta)
        .where(eq(schema.appMeta.key, `${UNISSUED_APPROVED_PREFIX}${entry.userId}`))
        .run();
    }
  }

  /**
   * Atomically reserves and returns the per-app pairwise subject seed for `userId` (`user_id` PK
   * in `user_subjects`). Serializes first sign-in against any simultaneous personal-mode temporary
   * account claim so a user can never be assigned two subjects in one app.
   */
  async ensureUserSubjectSeed(userId: string): Promise<string> {
    if (isTemporaryUserId(userId)) return userId;
    this.db
      .insert(schema.userSubjects)
      .values({ userId, seedUserId: userId, createdAt: Date.now() })
      .onConflictDoNothing()
      .run();
    this.db
      .delete(schema.appMeta)
      .where(eq(schema.appMeta.key, `${UNISSUED_APPROVED_PREFIX}${userId}`))
      .run();
    const row = this.db
      .select({ seedUserId: schema.userSubjects.seedUserId })
      .from(schema.userSubjects)
      .where(eq(schema.userSubjects.userId, userId))
      .limit(1)
      .get();
    return row?.seedUserId ?? userId;
  }

  /** Batch version of {@link ensureUserSubjectSeed} for org member listings. */
  async ensureUserSubjectSeeds(userIds: string[]): Promise<Record<string, string>> {
    const out: Record<string, string> = {};
    const now = Date.now();
    const unique = Array.from(new Set(userIds));
    for (const userId of unique) {
      if (isTemporaryUserId(userId)) {
        out[userId] = userId;
        continue;
      }
      this.db
        .insert(schema.userSubjects)
        .values({ userId, seedUserId: userId, createdAt: now })
        .onConflictDoNothing()
        .run();
      this.db
        .delete(schema.appMeta)
        .where(eq(schema.appMeta.key, `${UNISSUED_APPROVED_PREFIX}${userId}`))
        .run();
      const row = this.db
        .select({ seedUserId: schema.userSubjects.seedUserId })
        .from(schema.userSubjects)
        .where(eq(schema.userSubjects.userId, userId))
        .limit(1)
        .get();
      out[userId] = row?.seedUserId ?? userId;
    }
    return out;
  }

  /** Read-only lookup of a user's pairwise subject seed (for audit rendering, etc.). */
  async getUserSubjectSeed(userId: string): Promise<string> {
    if (isTemporaryUserId(userId)) return userId;
    const row = this.db
      .select({ seedUserId: schema.userSubjects.seedUserId })
      .from(schema.userSubjects)
      .where(eq(schema.userSubjects.userId, userId))
      .limit(1)
      .get();
    return row?.seedUserId ?? userId;
  }

  private hasPersonalIdentitySync(userId: string, waitlistMode: "bouncer" | "app"): boolean {
    const reserved = this.db
      .select({ userId: schema.userSubjects.userId })
      .from(schema.userSubjects)
      .where(eq(schema.userSubjects.userId, userId))
      .limit(1)
      .get();
    if (reserved) return true;

    const subjectRows = this.db
      .select({ signedInAt: schema.subjects.signedInAt })
      .from(schema.subjects)
      .where(eq(schema.subjects.userId, userId))
      .all();
    if (subjectRows.some((r) => r.signedInAt !== null)) return true;
    if (subjectRows.length > 0) {
      // A backfilled subject without `signedInAt` only represents a prior issued subject when the
      // user wasn't strictly waitlisted under `waitlist_mode: "bouncer"`.
      if (waitlistMode === "app") return true;
      const refs = this.db
        .select({ status: schema.memberRefs.status, synced: schema.memberRefs.synced })
        .from(schema.memberRefs)
        .where(eq(schema.memberRefs.userId, userId))
        .all();
      const onlyWaitlisted = refs.length > 0 && refs.every((r) => r.synced === 1 && r.status === "waitlisted");
      if (!onlyWaitlisted) return true;
    }
    return false;
  }

  /** Whether `userId` already has an issued/reserved pairwise identity in this app (read-only). */
  async hasPersonalAppIdentity(userId: string, waitlistMode: "bouncer" | "app"): Promise<boolean> {
    return this.hasPersonalIdentitySync(userId, waitlistMode);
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
  async completeSubjectBackfill(
    entries: Array<{ sub: string; userId: string }>,
    options: { reserveWaitlisted?: boolean } = {},
  ): Promise<void> {
    const eligible: Array<{ sub: string; userId: string }> = [];
    const cutoffRaw = this.metaValue(USER_SUBJECTS_CUTOFF_KEY);
    const cutoff = cutoffRaw !== null ? Number(cutoffRaw) : null;
    if (!options.reserveWaitlisted) {
      const unsynced = this.db
        .select()
        .from(schema.memberRefs)
        .where(eq(schema.memberRefs.synced, 0))
        .all();
      if (unsynced.length > 0) {
        await this.syncLegacyRefs(unsynced);
      }
    }
    for (const entry of entries) {
      if (isTemporaryUserId(entry.userId)) continue;
      if (!options.reserveWaitlisted) {
        if (this.metaValue(`${UNISSUED_APPROVED_PREFIX}${entry.userId}`) !== null) continue;
        const refs = this.db
          .select({
            status: schema.memberRefs.status,
            synced: schema.memberRefs.synced,
            addedAt: schema.memberRefs.addedAt,
          })
          .from(schema.memberRefs)
          .where(eq(schema.memberRefs.userId, entry.userId))
          .all();
        const onlyWaitlisted =
          refs.length > 0 && refs.every((r) => r.synced === 1 && r.status === "waitlisted");
        if (onlyWaitlisted) continue;
        // Members whose refs were all created after `user_subjects` tracking was live already
        // wrote `user_subjects` if they ever minted a token; skipping them avoids reserving a
        // subject for someone who was only waitlisted and later approved without signing in.
        const allPostCutoff =
          cutoff !== null &&
          Number.isFinite(cutoff) &&
          refs.length > 0 &&
          refs.every((r) => r.addedAt >= cutoff);
        if (allPostCutoff) continue;
      }
      eligible.push(entry);
    }

    await this.recordSubjects(eligible);
    const now = Date.now();
    for (const entry of eligible) {
      this.db
        .insert(schema.userSubjects)
        .values({ userId: entry.userId, seedUserId: entry.userId, createdAt: now })
        .onConflictDoNothing()
        .run();
    }
    this.db
      .insert(schema.appMeta)
      .values({ key: SUBJECT_BACKFILL_KEY, value: String(now) })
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
    await this.armAlarm();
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
      await this.armAlarm();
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
    /** An explicit signup rule already routes this domain. Finish existing claims only. */
    existingOnly?: boolean;
    org: { name: string; slug: string };
  }): Promise<{ orgId: string } | null> {
    const app = this.db.select().from(schema.appConfig).limit(1).get();
    if (!app) throw new Error("App not initialized");
    if (this.metaValue(DESTROYING_KEY) !== null) return null;

    let claim = this.domainOrgClaim(input.domain);
    if (!claim) {
      if (input.existingOnly) return null;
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
      await this.armAlarm();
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

  // --- Temporary ("burner") accounts (docs/temporary-accounts-design.md) ---

  /**
   * Write-ahead creation of a temporary account BEFORE any external DO state (`UserDO`, `OrgDO`,
   * `MembershipDO`, `RegistryDO`) is created, so `AppDO.alarm()` can always garbage-collect it.
   */
  async createTemporaryAccount(input: {
    id: string;
    mode: TemporaryAccountMode;
    tempUserId: string;
    tempEmail: string;
    clientId: string;
    orgId: string | null;
    resource: string | null;
    scope: string;
    agentName: string | null;
    workspaceName: string | null;
    returnUri: string | null;
    claimTokenHash: string;
    expiresAt: number;
    createdAt: number;
  }): Promise<TemporaryAccountRecord> {
    this.refuseIfDisabled();
    if (this.metaValue(DESTROYING_KEY) !== null) {
      throw new Error("App is being deleted");
    }
    this.db
      .insert(schema.temporaryAccounts)
      .values({
        id: input.id,
        mode: input.mode,
        tempUserId: input.tempUserId,
        tempEmail: input.tempEmail,
        clientId: input.clientId,
        orgId: input.orgId,
        resource: input.resource,
        scope: input.scope,
        agentName: input.agentName,
        workspaceName: input.workspaceName,
        claimedWorkspaceName: null,
        returnUri: input.returnUri,
        claimTokenHash: input.claimTokenHash,
        state: "unclaimed",
        expiresAt: input.expiresAt,
        createdAt: input.createdAt,
        claimedAt: null,
        claimedByUserId: null,
        claimedByEmail: null,
        agentTokensRevoked: 0,
        familyId: null,
        claimFinalizedAt: null,
        cleanedAt: null,
        claimIndexPrunedAt: null,
      })
      .run();
    await this.armAlarm();
    return {
      ...input,
      claimedWorkspaceName: null,
      state: "unclaimed",
      claimedAt: null,
      claimedByUserId: null,
      claimedByEmail: null,
      agentTokensRevoked: false,
      familyId: null,
      claimFinalizedAt: null,
      cleanedAt: null,
      claimIndexPrunedAt: null,
    };
  }

  async getTemporaryAccount(id: string): Promise<TemporaryAccountRecord | null> {
    const row = this.db
      .select()
      .from(schema.temporaryAccounts)
      .where(eq(schema.temporaryAccounts.id, id))
      .limit(1)
      .get();
    return row ? toTemporaryAccount(row) : null;
  }

  async setTemporaryAccountFamilyId(id: string, familyId: string): Promise<boolean> {
    const updated = this.db
      .update(schema.temporaryAccounts)
      .set({ familyId })
      .where(and(eq(schema.temporaryAccounts.id, id), eq(schema.temporaryAccounts.state, "unclaimed")))
      .returning({ id: schema.temporaryAccounts.id })
      .all();
    return updated.length > 0;
  }

  async markTemporaryAccountExpired(id: string): Promise<TemporaryAccountRecord | null> {
    const row = this.db
      .select()
      .from(schema.temporaryAccounts)
      .where(eq(schema.temporaryAccounts.id, id))
      .limit(1)
      .get();
    if (!row) return null;
    if (row.state === "unclaimed") {
      this.db
        .update(schema.temporaryAccounts)
        .set({ state: "expired" })
        .where(and(eq(schema.temporaryAccounts.id, id), eq(schema.temporaryAccounts.state, "unclaimed")))
        .run();
      await this.armAlarm();
      return toTemporaryAccount({ ...row, state: "expired" });
    }
    return toTemporaryAccount(row);
  }

  /**
   * Atomically transitions an org-mode temporary account from `unclaimed` to `claimed`, committing
   * the claimant, chosen workspace name, and revocation decision in one SQLite write.
   */
  async commitOrgTemporaryAccountClaim(input: {
    id: string;
    claimTokenHash: string;
    userId: string;
    email: string;
    workspaceName: string | null;
    revokeAgentTokens: boolean;
  }): Promise<
    | { ok: true; account: TemporaryAccountRecord }
    | { ok: false; reason: "invalid" | "already_claimed" | "expired" }
  > {
    const now = Date.now();
    const row = this.db
      .select()
      .from(schema.temporaryAccounts)
      .where(eq(schema.temporaryAccounts.id, input.id))
      .limit(1)
      .get();
    if (!row || row.claimTokenHash !== input.claimTokenHash || row.mode !== "org") {
      return { ok: false, reason: "invalid" };
    }
    if (row.state === "claimed") return { ok: false, reason: "already_claimed" };
    if (row.state === "expired" || row.expiresAt <= now) {
      if (row.state === "unclaimed") {
        this.db
          .update(schema.temporaryAccounts)
          .set({ state: "expired" })
          .where(eq(schema.temporaryAccounts.id, row.id))
          .run();
        await this.armAlarm();
      }
      return { ok: false, reason: "expired" };
    }

    const email = input.email.trim().toLowerCase();
    const revoke = input.revokeAgentTokens ? 1 : 0;
    this.db
      .update(schema.temporaryAccounts)
      .set({
        state: "claimed",
        claimedAt: now,
        claimedByUserId: input.userId,
        claimedByEmail: email,
        claimedWorkspaceName: input.workspaceName,
        agentTokensRevoked: revoke,
      })
      .where(eq(schema.temporaryAccounts.id, row.id))
      .run();

    await this.armAlarm();
    return {
      ok: true,
      account: toTemporaryAccount({
        ...row,
        state: "claimed",
        claimedAt: now,
        claimedByUserId: input.userId,
        claimedByEmail: email,
        claimedWorkspaceName: input.workspaceName,
        agentTokensRevoked: revoke,
      }),
    };
  }

  /**
   * Atomically claims a personal-mode (`orgs: false`) temporary account: verifies the claimant has
   * no prior durable subject reservation in this app, commits `state = 'claimed'` + `claimed_at` +
   * `agent_tokens_revoked = 1`, inserts `user_subjects(userId -> tempUserId)`, and records
   * `subjects(tempSub -> userId)` in one SQLite transaction.
   */
  async commitPersonalTemporaryAccountClaim(input: {
    id: string;
    claimTokenHash: string;
    userId: string;
    email: string;
    tempSub: string;
    waitlistMode: "bouncer" | "app";
  }): Promise<
    | { ok: true; account: TemporaryAccountRecord }
    | { ok: false; reason: "invalid" | "already_claimed" | "expired" | "already_has_account" }
  > {
    const email = input.email.trim().toLowerCase();
    const outcome = this.ctx.storage.transactionSync(
      ():
        | { ok: true; account: TemporaryAccountRecord }
        | { ok: false; reason: "invalid" | "already_claimed" | "expired" | "already_has_account"; shouldArm?: boolean } => {
        const now = Date.now();
        const row = this.db
          .select()
          .from(schema.temporaryAccounts)
          .where(eq(schema.temporaryAccounts.id, input.id))
          .limit(1)
          .get();
        if (!row || row.claimTokenHash !== input.claimTokenHash || row.mode !== "personal") {
          return { ok: false, reason: "invalid" };
        }
        if (row.state === "claimed") return { ok: false, reason: "already_claimed" };
        if (row.state === "expired" || row.expiresAt <= now) {
          if (row.state === "unclaimed") {
            this.db
              .update(schema.temporaryAccounts)
              .set({ state: "expired" })
              .where(eq(schema.temporaryAccounts.id, row.id))
              .run();
          }
          return { ok: false, reason: "expired", shouldArm: row.state === "unclaimed" };
        }
        if (this.hasPersonalIdentitySync(input.userId, input.waitlistMode)) {
          return { ok: false, reason: "already_has_account" };
        }

        this.db
          .update(schema.temporaryAccounts)
          .set({
            state: "claimed",
            claimedAt: now,
            claimedByUserId: input.userId,
            claimedByEmail: email,
            agentTokensRevoked: 1,
          })
          .where(eq(schema.temporaryAccounts.id, row.id))
          .run();

        this.db
          .insert(schema.userSubjects)
          .values({
            userId: input.userId,
            seedUserId: row.tempUserId,
            createdAt: now,
          })
          .run();

        this.db
          .delete(schema.appMeta)
          .where(eq(schema.appMeta.key, `${UNISSUED_APPROVED_PREFIX}${input.userId}`))
          .run();

        this.db
          .insert(schema.subjects)
          .values({
            sub: input.tempSub,
            userId: input.userId,
            createdAt: now,
            signedInAt: now,
          })
          .onConflictDoUpdate({
            target: schema.subjects.sub,
            set: { userId: input.userId, signedInAt: now },
          })
          .run();

        return {
          ok: true,
          account: toTemporaryAccount({
            ...row,
            state: "claimed",
            claimedAt: now,
            claimedByUserId: input.userId,
            claimedByEmail: email,
            agentTokensRevoked: 1,
          }),
        };
      },
    );

    if (outcome.ok || outcome.shouldArm) {
      await this.armAlarm();
    }
    return outcome.ok ? outcome : { ok: false, reason: outcome.reason };
  }

  async markTemporaryAccountClaimFinalized(id: string, finalizedAt = Date.now()): Promise<void> {
    this.db
      .update(schema.temporaryAccounts)
      .set({ claimFinalizedAt: finalizedAt })
      .where(and(eq(schema.temporaryAccounts.id, id), eq(schema.temporaryAccounts.state, "claimed")))
      .run();
    await this.armAlarm();
  }

  /**
   * Transitions a claimed org-mode temporary account to `expired` when `OrgDO.promoteFromTemporary`
   * or `MembershipDO.grantOnceOrgMembership` reports that the org was deleted concurrently.
   */
  async markTemporaryAccountOrgDeleted(id: string, now = Date.now()): Promise<void> {
    this.db
      .update(schema.temporaryAccounts)
      .set({
        state: "expired",
        agentTokensRevoked: 1,
        claimFinalizedAt: now,
      })
      .where(eq(schema.temporaryAccounts.id, id))
      .run();
    await this.armAlarm();
  }

  async markTemporaryAccountCleaned(id: string, now = Date.now()): Promise<void> {
    this.db
      .update(schema.temporaryAccounts)
      .set({ cleanedAt: now })
      .where(and(eq(schema.temporaryAccounts.id, id), eq(schema.temporaryAccounts.state, "expired")))
      .run();
    await this.armAlarm();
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
    const tempRows = this.db.select().from(schema.temporaryAccounts).all();
    const orgIds = new Set([
      ...this.db.select({ orgId: schema.orgRefs.orgId }).from(schema.orgRefs).all().map((r) => r.orgId),
      // An auto domain org whose completion was interrupted may have no ref yet.
      ...this.db.select({ orgId: schema.domainOrgs.orgId }).from(schema.domainOrgs).all().map((r) => r.orgId),
      ...tempRows.map((r) => r.orgId).filter((id): id is string => Boolean(id)),
    ]);
    const appId = this.appIdFromConfig();
    await Promise.all([
      ...[...orgIds].map((id) => this.env.ORG_DO.getByName(id).destroy()),
      ...tempRows.map(async (ta) => {
        if (appId && ta.orgId) {
          await this.env.MEMBERSHIP_DO.getByName(
            orgMembershipDoKey(appId, ta.orgId, ta.tempEmail),
          ).removeOrgMembership();
        }
        await this.env.USER_DO.getByName(ta.tempUserId).destroyTemporaryUser();
        await this.env.REGISTRY.getByName(REGISTRY_DO_NAME).deleteTemporaryClaimIndex(
          ta.claimTokenHash,
        );
      }),
    ]);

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
    this.db.delete(schema.userSubjects).run();
    this.db.delete(schema.temporaryAccounts).run();
    this.db.delete(schema.assertionJtis).run();
    this.db.delete(schema.appMeta).run();
    this.db.delete(schema.privateDocument).run();
    this.db.delete(schema.appConfig).run();
    await this.ctx.storage.deleteAlarm();
  }

  private appIdFromConfig(): string | null {
    return this.db.select({ id: schema.appConfig.id }).from(schema.appConfig).limit(1).get()?.id ?? null;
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
    await this.armAlarm();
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

  /**
   * Sets the alarm for the earliest due work across org backfills, temporary account expirations,
   * pending cleanups, pending claim finalizations, and 24-hour retention pruning; clears it when
   * none remains.
   */
  private async armAlarm(retryDelayMs?: number): Promise<void> {
    const now = Date.now();
    const candidates: number[] = [];

    const nextBackfill = this.db
      .select({ runAfter: schema.orgBackfills.runAfter })
      .from(schema.orgBackfills)
      .orderBy(asc(schema.orgBackfills.runAfter))
      .limit(1)
      .get();
    if (nextBackfill) candidates.push(nextBackfill.runAfter);

    const nextUnclaimed = this.db
      .select({ expiresAt: schema.temporaryAccounts.expiresAt })
      .from(schema.temporaryAccounts)
      .where(eq(schema.temporaryAccounts.state, "unclaimed"))
      .orderBy(asc(schema.temporaryAccounts.expiresAt))
      .limit(1)
      .get();
    if (nextUnclaimed) candidates.push(nextUnclaimed.expiresAt);

    const pendingCleanup = this.db
      .select({ id: schema.temporaryAccounts.id })
      .from(schema.temporaryAccounts)
      .where(
        and(
          eq(schema.temporaryAccounts.state, "expired"),
          isNull(schema.temporaryAccounts.cleanedAt),
        ),
      )
      .limit(1)
      .get();
    if (pendingCleanup) candidates.push(retryDelayMs ? now + retryDelayMs : now);

    const pendingFinalize = this.db
      .select({ id: schema.temporaryAccounts.id })
      .from(schema.temporaryAccounts)
      .where(
        and(
          eq(schema.temporaryAccounts.state, "claimed"),
          isNull(schema.temporaryAccounts.claimFinalizedAt),
        ),
      )
      .limit(1)
      .get();
    if (pendingFinalize) candidates.push(retryDelayMs ? now + retryDelayMs : now);

    const nextExpiredPrune = this.db
      .select({ cleanedAt: schema.temporaryAccounts.cleanedAt })
      .from(schema.temporaryAccounts)
      .where(
        and(
          eq(schema.temporaryAccounts.state, "expired"),
          isNotNull(schema.temporaryAccounts.cleanedAt),
        ),
      )
      .orderBy(asc(schema.temporaryAccounts.cleanedAt))
      .limit(1)
      .get();
    if (nextExpiredPrune?.cleanedAt !== null && nextExpiredPrune?.cleanedAt !== undefined) {
      candidates.push(nextExpiredPrune.cleanedAt + TEMP_CLAIM_RETENTION_MS);
    }

    const nextClaimedIndexPrune = this.db
      .select({ claimedAt: schema.temporaryAccounts.claimedAt })
      .from(schema.temporaryAccounts)
      .where(
        and(
          eq(schema.temporaryAccounts.state, "claimed"),
          isNotNull(schema.temporaryAccounts.claimedAt),
          isNull(schema.temporaryAccounts.claimIndexPrunedAt),
        ),
      )
      .orderBy(asc(schema.temporaryAccounts.claimedAt))
      .limit(1)
      .get();
    if (nextClaimedIndexPrune?.claimedAt !== null && nextClaimedIndexPrune?.claimedAt !== undefined) {
      candidates.push(nextClaimedIndexPrune.claimedAt + TEMP_CLAIM_RETENTION_MS);
    }

    const current = await this.ctx.storage.getAlarm();
    if (candidates.length === 0) {
      if (current !== null) await this.ctx.storage.deleteAlarm();
      return;
    }
    const earliest = Math.min(...candidates);
    if (current === null || current !== earliest) {
      await this.ctx.storage.setAlarm(earliest);
    }
  }

  /** Runs due org backfill pages and temporary account lifecycle tasks, then arms the next alarm. */
  async alarm(): Promise<void> {
    const now = Date.now();
    const job = this.db
      .select()
      .from(schema.orgBackfills)
      .where(lte(schema.orgBackfills.runAfter, now))
      .orderBy(asc(schema.orgBackfills.runAfter))
      .limit(1)
      .get();
    if (job) await this.runBackfillPage(job);

    let hadTempError = false;
    try {
      hadTempError = await this.runTemporaryAccountMaintenance(now);
    } catch (err) {
      console.error("temporary account maintenance failed", err);
      hadTempError = true;
    }

    await this.armAlarm(hadTempError ? BACKFILL_RETRY_BASE_MS : undefined);
  }

  private async runTemporaryAccountMaintenance(now: number): Promise<boolean> {
    let hadError = false;
    const appRow = this.db.select().from(schema.appConfig).limit(1).get();
    const app = appRow ? toAppRecord(appRow) : null;

    // 1. Transition expired unclaimed temporary accounts atomically.
    this.db
      .update(schema.temporaryAccounts)
      .set({ state: "expired" })
      .where(
        and(
          eq(schema.temporaryAccounts.state, "unclaimed"),
          lte(schema.temporaryAccounts.expiresAt, now),
        ),
      )
      .run();

    // 2. Clean up expired temporary accounts (remove membership, destroy org, wipe temp user, audit).
    const toClean = this.db
      .select()
      .from(schema.temporaryAccounts)
      .where(
        and(
          eq(schema.temporaryAccounts.state, "expired"),
          isNull(schema.temporaryAccounts.cleanedAt),
        ),
      )
      .limit(20)
      .all();

    if (toClean.length > 0 && app) {
      const { cleanupExpiredTemporaryAccount } = await import("@/lib/temporary-accounts");
      for (const row of toClean) {
        try {
          await cleanupExpiredTemporaryAccount(app, toTemporaryAccount(row));
          this.db
            .update(schema.temporaryAccounts)
            .set({ cleanedAt: Date.now() })
            .where(
              and(
                eq(schema.temporaryAccounts.id, row.id),
                eq(schema.temporaryAccounts.state, "expired"),
              ),
            )
            .run();
        } catch (err) {
          console.error(`temporary account cleanup failed for ${row.id}`, err);
          hadError = true;
        }
      }
    }

    // 3. Retry any interrupted post-claim finalization (org promotion, once-only admin grant, revocation).
    const toFinalize = this.db
      .select()
      .from(schema.temporaryAccounts)
      .where(
        and(
          eq(schema.temporaryAccounts.state, "claimed"),
          isNull(schema.temporaryAccounts.claimFinalizedAt),
        ),
      )
      .limit(20)
      .all();

    if (toFinalize.length > 0 && app) {
      const { finalizeTemporaryAccountClaim } = await import("@/lib/temporary-accounts");
      for (const row of toFinalize) {
        try {
          await finalizeTemporaryAccountClaim(app, toTemporaryAccount(row));
        } catch (err) {
          console.error(`temporary account finalization failed for ${row.id}`, err);
          hadError = true;
        }
      }
    }

    // 4. Prune expired rows and their RegistryDO lookup index once 24h retention has elapsed.
    const pruneCutoff = Date.now() - TEMP_CLAIM_RETENTION_MS;
    const expiredToPrune = this.db
      .select()
      .from(schema.temporaryAccounts)
      .where(
        and(
          eq(schema.temporaryAccounts.state, "expired"),
          isNotNull(schema.temporaryAccounts.cleanedAt),
          lte(schema.temporaryAccounts.cleanedAt, pruneCutoff),
        ),
      )
      .limit(50)
      .all();
    for (const row of expiredToPrune) {
      try {
        await this.env.REGISTRY.getByName(REGISTRY_DO_NAME).deleteTemporaryClaimIndex(
          row.claimTokenHash,
        );
        this.db
          .delete(schema.temporaryAccounts)
          .where(
            and(
              eq(schema.temporaryAccounts.id, row.id),
              eq(schema.temporaryAccounts.state, "expired"),
              isNotNull(schema.temporaryAccounts.cleanedAt),
            ),
          )
          .run();
      } catch (err) {
        console.error(`temporary account retention prune failed for ${row.id}`, err);
        hadError = true;
      }
    }

    // 5. Prune RegistryDO lookup index for claimed accounts 24h after `claimedAt`, independent of
    //    finalization (keeping the AppDO row for retries and continuing org-mode grants).
    const claimedIndexesToPrune = this.db
      .select()
      .from(schema.temporaryAccounts)
      .where(
        and(
          eq(schema.temporaryAccounts.state, "claimed"),
          isNotNull(schema.temporaryAccounts.claimedAt),
          lte(schema.temporaryAccounts.claimedAt, pruneCutoff),
          isNull(schema.temporaryAccounts.claimIndexPrunedAt),
        ),
      )
      .limit(50)
      .all();
    for (const row of claimedIndexesToPrune) {
      try {
        await this.env.REGISTRY.getByName(REGISTRY_DO_NAME).deleteTemporaryClaimIndex(
          row.claimTokenHash,
        );
        this.db
          .update(schema.temporaryAccounts)
          .set({ claimIndexPrunedAt: Date.now() })
          .where(eq(schema.temporaryAccounts.id, row.id))
          .run();
      } catch (err) {
        console.error(`temporary claim index prune failed for ${row.id}`, err);
        hadError = true;
      }
    }

    return hadError;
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
