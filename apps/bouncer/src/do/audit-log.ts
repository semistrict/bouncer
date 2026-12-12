import { DurableObject } from "cloudflare:workers";
import { and, asc, desc, eq, gte, lt, notInArray } from "drizzle-orm";
import { type DrizzleSqliteDODatabase, drizzle } from "drizzle-orm/durable-sqlite";
import { migrate } from "drizzle-orm/durable-sqlite/migrator";
import { MAX_SHARD_AUDIT_LOGS } from "@/lib/audit-core";
import {
  AUDIT_PRUNE_INTERVAL,
  auditMonthKey,
  buildAuditLogPage,
  buildAuditLogWhere,
  normalizeAuditLimit,
} from "./audit-sql";
import migrations from "./migrations/audit-log/migrations.js";
import * as schema from "./schema/audit-log";
import type { AuditLogPage, AuditLogQuery, AuditLogRecord } from "./types";

const DELETED_META_KEY = "deleted";
const SHARD_PREFIX_META_KEY = "shard_prefix";
const CLEANUP_FAILURES_META_KEY = "cleanup_failures";
const CLEANUP_RETRY_BASE_MS = 5_000;
const CLEANUP_RETRY_MAX_MS = 60 * 60 * 1000;

export interface AppendAuditLogResult {
  written: boolean;
  inserted: boolean;
  fenced: boolean;
}

export interface RegisterMonthResult {
  fenced: boolean;
  pendingDeleteMonths: string[];
}

export interface ListMonthsResult {
  activeMonths: string[];
  pendingDeleteMonths: string[];
  fenced: boolean;
}

/**
 * Dedicated, monthly time-sharded Durable Object for audit logs.
 *
 * Instance naming:
 * - `global:YYYY-MM` — global audit stream (platform events + cross-app mirror)
 * - `app:<appId>:YYYY-MM` — per-app audit stream
 * - `index:global` / `index:app:<appId>` — lightweight month directory, durable app-deletion
 *   tombstone, alarm-backed pending shard-deletion queue, and (on `index:global`) canonical
 *   payload registry for caller-supplied idempotent event IDs.
 */
export class AuditLogDO extends DurableObject<Env> {
  private readonly db: DrizzleSqliteDODatabase<typeof schema>;
  private insertsSincePrune = 0;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.db = drizzle(ctx.storage, { schema });
    ctx.blockConcurrencyWhile(async () => {
      await migrate(this.db, migrations);
      await this.syncCleanupAlarm();
    });
  }

  private getMeta(key: string): string | null {
    return (
      this.db
        .select({ value: schema.shardMeta.value })
        .from(schema.shardMeta)
        .where(eq(schema.shardMeta.key, key))
        .limit(1)
        .get()?.value ?? null
    );
  }

  private setMeta(key: string, value: string): void {
    this.db
      .insert(schema.shardMeta)
      .values({ key, value })
      .onConflictDoUpdate({
        target: schema.shardMeta.key,
        set: { value },
      })
      .run();
  }

  private deleteMeta(key: string): void {
    this.db.delete(schema.shardMeta).where(eq(schema.shardMeta.key, key)).run();
  }

  private isTombstoned(): boolean {
    return this.getMeta(DELETED_META_KEY) !== null;
  }

  private getBasinStream():
    | { send(records: Record<string, unknown>[]): Promise<void> }
    | undefined {
    return (
      this.env as Env & {
        AUDIT_LOG_STREAM?: { send(records: Record<string, unknown>[]): Promise<void> };
      }
    ).AUDIT_LOG_STREAM;
  }

  private hasPendingCleanup(): boolean {
    const pendingMonth = this.db
      .select({ month: schema.shardMonths.month })
      .from(schema.shardMonths)
      .where(eq(schema.shardMonths.state, "deleting"))
      .limit(1)
      .get();
    if (pendingMonth && this.getMeta(SHARD_PREFIX_META_KEY)) return true;

    const pendingBasin = this.db
      .select({ id: schema.pendingBasinEvents.id })
      .from(schema.pendingBasinEvents)
      .limit(1)
      .get();
    return Boolean(pendingBasin && this.getBasinStream());
  }

  private async syncCleanupAlarm(delayMs = CLEANUP_RETRY_BASE_MS): Promise<void> {
    const current = await this.ctx.storage.getAlarm();
    if (!this.hasPendingCleanup()) {
      this.deleteMeta(CLEANUP_FAILURES_META_KEY);
      if (current !== null) await this.ctx.storage.deleteAlarm();
      return;
    }
    const target = Date.now() + delayMs;
    if (current === null || current > target) {
      await this.ctx.storage.setAlarm(target);
    }
  }

  async appendAuditLog(
    entry: AuditLogRecord,
    maxRows = MAX_SHARD_AUDIT_LOGS,
  ): Promise<AppendAuditLogResult> {
    if (this.isTombstoned()) {
      return { written: false, inserted: false, fenced: true };
    }

    const existing = this.db
      .select({ id: schema.auditLogs.id })
      .from(schema.auditLogs)
      .where(eq(schema.auditLogs.id, entry.id))
      .limit(1)
      .get();
    if (existing) {
      return { written: true, inserted: false, fenced: false };
    }

    this.db
      .insert(schema.auditLogs)
      .values({
        id: entry.id,
        appId: entry.appId,
        appName: entry.appName,
        appOrigin: entry.appOrigin,
        action: entry.action,
        category: entry.category,
        actorType: entry.actorType,
        actorId: entry.actorId,
        actorEmail: entry.actorEmail,
        actorLabel: entry.actorLabel,
        targetType: entry.targetType,
        targetId: entry.targetId,
        targetLabel: entry.targetLabel,
        orgId: entry.orgId,
        ipCountry: entry.ipCountry,
        userAgent: entry.userAgent,
        metadataJson: JSON.stringify(entry.metadata ?? {}),
        createdAt: entry.createdAt,
      })
      .onConflictDoNothing()
      .run();

    this.insertsSincePrune += 1;
    if (this.insertsSincePrune >= AUDIT_PRUNE_INTERVAL || maxRows < MAX_SHARD_AUDIT_LOGS) {
      this.insertsSincePrune = 0;
      const keep = this.db
        .select({ id: schema.auditLogs.id })
        .from(schema.auditLogs)
        .orderBy(desc(schema.auditLogs.createdAt), desc(schema.auditLogs.id))
        .limit(maxRows);
      this.db.delete(schema.auditLogs).where(notInArray(schema.auditLogs.id, keep)).run();
    }

    return { written: true, inserted: true, fenced: false };
  }

  async listAuditLogs(
    query: AuditLogQuery = {},
    allowAppFilter = true,
  ): Promise<AuditLogPage> {
    if (this.isTombstoned()) {
      return { items: [], nextCursor: null };
    }
    const limit = normalizeAuditLimit(query.limit);
    const where = buildAuditLogWhere(schema.auditLogs, query, { allowAppFilter });
    const rows = this.db
      .select()
      .from(schema.auditLogs)
      .where(where)
      .orderBy(desc(schema.auditLogs.createdAt), desc(schema.auditLogs.id))
      .limit(limit + 1)
      .all();
    return buildAuditLogPage(rows, limit);
  }

  /**
   * Pins an immutable canonical event payload and `(createdAt, month)` for a caller-supplied
   * idempotent event ID on `index:global`, so retries across UTC month-end or after partial shard
   * failures always write the exact same event to both mirrors and return the same record.
   */
  async reserveIdempotentEvent(
    entry: AuditLogRecord,
  ): Promise<{ entry: AuditLogRecord; month: string; archived: boolean }> {
    const existing = this.db
      .select({
        month: schema.idempotentEvents.month,
        payloadJson: schema.idempotentEvents.payloadJson,
        archived: schema.idempotentEvents.archived,
      })
      .from(schema.idempotentEvents)
      .where(eq(schema.idempotentEvents.id, entry.id))
      .limit(1)
      .get();
    if (existing) {
      return {
        entry: JSON.parse(existing.payloadJson) as AuditLogRecord,
        month: existing.month,
        archived: existing.archived === 1,
      };
    }

    const month = auditMonthKey(entry.createdAt);
    this.db
      .insert(schema.idempotentEvents)
      .values({
        id: entry.id,
        createdAt: entry.createdAt,
        month,
        payloadJson: JSON.stringify(entry),
        archived: 0,
      })
      .onConflictDoNothing()
      .run();

    const stored = this.db
      .select({
        month: schema.idempotentEvents.month,
        payloadJson: schema.idempotentEvents.payloadJson,
        archived: schema.idempotentEvents.archived,
      })
      .from(schema.idempotentEvents)
      .where(eq(schema.idempotentEvents.id, entry.id))
      .limit(1)
      .get();
    if (stored) {
      return {
        entry: JSON.parse(stored.payloadJson) as AuditLogRecord,
        month: stored.month,
        archived: stored.archived === 1,
      };
    }
    return { entry, month, archived: false };
  }

  /**
   * Marks an idempotent event archived ONLY after Basin Pipelines acknowledges delivery, and
   * removes any matching row from the Basin retry queue.
   */
  async markIdempotentArchived(id: string): Promise<void> {
    this.db
      .update(schema.idempotentEvents)
      .set({ archived: 1 })
      .where(eq(schema.idempotentEvents.id, id))
      .run();
    this.db.delete(schema.pendingBasinEvents).where(eq(schema.pendingBasinEvents.id, id)).run();
    await this.syncCleanupAlarm();
  }

  /**
   * Persists an event whose async Basin cold-archive send failed transiently and arms
   * `AuditLogDO.alarm()` so delivery retries until acknowledged.
   */
  async enqueuePendingBasinEvent(entry: AuditLogRecord): Promise<void> {
    this.db
      .insert(schema.pendingBasinEvents)
      .values({
        id: entry.id,
        payloadJson: JSON.stringify(entry),
        createdAt: entry.createdAt,
      })
      .onConflictDoNothing()
      .run();
    await this.syncCleanupAlarm();
  }

  /**
   * Registers an active `YYYY-MM` month on an index instance (`index:global` or `index:app:<id>`)
   * and marks any months strictly older than `cutoffMonth` as `deleting` without removing their
   * directory rows until destruction is confirmed via {@link confirmMonthDeleted}.
   */
  async registerMonth(
    month: string,
    cutoffMonth: string,
    shardPrefix?: string,
  ): Promise<RegisterMonthResult> {
    if (this.isTombstoned()) {
      return { fenced: true, pendingDeleteMonths: [] };
    }

    if (shardPrefix) {
      this.setMeta(SHARD_PREFIX_META_KEY, shardPrefix);
    }

    const now = Date.now();
    if (month >= cutoffMonth) {
      this.db
        .insert(schema.shardMonths)
        .values({ month, state: "active", updatedAt: now })
        .onConflictDoUpdate({
          target: schema.shardMonths.month,
          set: { state: "active", updatedAt: now },
        })
        .run();
    }

    this.db
      .update(schema.shardMonths)
      .set({ state: "deleting", updatedAt: now })
      .where(and(eq(schema.shardMonths.state, "active"), lt(schema.shardMonths.month, cutoffMonth)))
      .run();

    this.db
      .delete(schema.idempotentEvents)
      .where(lt(schema.idempotentEvents.month, cutoffMonth))
      .run();

    const pendingDeleteMonths = this.db
      .select({ month: schema.shardMonths.month })
      .from(schema.shardMonths)
      .where(eq(schema.shardMonths.state, "deleting"))
      .orderBy(desc(schema.shardMonths.month))
      .all()
      .map((r) => r.month);

    if (pendingDeleteMonths.length > 0) {
      await this.syncCleanupAlarm();
    }

    return { fenced: false, pendingDeleteMonths };
  }

  /**
   * Lists active months at or after `cutoffMonth` (newest first) and marks any expired active
   * months as `deleting` so inactive indexes expire by UTC calendar age on read too.
   */
  async listMonths(cutoffMonth: string, shardPrefix?: string): Promise<ListMonthsResult> {
    if (this.isTombstoned()) {
      return { activeMonths: [], pendingDeleteMonths: [], fenced: true };
    }

    if (shardPrefix) {
      this.setMeta(SHARD_PREFIX_META_KEY, shardPrefix);
    }

    const now = Date.now();
    this.db
      .update(schema.shardMonths)
      .set({ state: "deleting", updatedAt: now })
      .where(and(eq(schema.shardMonths.state, "active"), lt(schema.shardMonths.month, cutoffMonth)))
      .run();

    const activeMonths = this.db
      .select({ month: schema.shardMonths.month })
      .from(schema.shardMonths)
      .where(and(eq(schema.shardMonths.state, "active"), gte(schema.shardMonths.month, cutoffMonth)))
      .orderBy(desc(schema.shardMonths.month))
      .all()
      .map((r) => r.month);

    const pendingDeleteMonths = this.db
      .select({ month: schema.shardMonths.month })
      .from(schema.shardMonths)
      .where(eq(schema.shardMonths.state, "deleting"))
      .orderBy(desc(schema.shardMonths.month))
      .all()
      .map((r) => r.month);

    if (pendingDeleteMonths.length > 0) {
      await this.syncCleanupAlarm();
    }

    return { activeMonths, pendingDeleteMonths, fenced: false };
  }

  /** Removes a `deleting` month entry only after its shard destruction succeeded. */
  async confirmMonthDeleted(month: string): Promise<void> {
    this.db
      .delete(schema.shardMonths)
      .where(and(eq(schema.shardMonths.month, month), eq(schema.shardMonths.state, "deleting")))
      .run();
    await this.syncCleanupAlarm();
  }

  /**
   * Durably tombstones an app's index (`index:app:<appId>`), marks every known month plus
   * `currentMonth` as `deleting`, and arms the DO alarm so any transient shard-drain failure
   * retries automatically until every per-app shard is destroyed and tombstoned.
   */
  async markAppDeleted(currentMonth: string, shardPrefix: string): Promise<string[]> {
    const now = Date.now();
    this.db
      .insert(schema.shardMeta)
      .values({ key: DELETED_META_KEY, value: String(now) })
      .onConflictDoNothing()
      .run();
    this.setMeta(SHARD_PREFIX_META_KEY, shardPrefix);

    this.db
      .insert(schema.shardMonths)
      .values({ month: currentMonth, state: "deleting", updatedAt: now })
      .onConflictDoUpdate({
        target: schema.shardMonths.month,
        set: { state: "deleting", updatedAt: now },
      })
      .run();

    this.db
      .update(schema.shardMonths)
      .set({ state: "deleting", updatedAt: now })
      .run();

    const months = this.db
      .select({ month: schema.shardMonths.month })
      .from(schema.shardMonths)
      .orderBy(desc(schema.shardMonths.month))
      .all()
      .map((r) => r.month);

    await this.syncCleanupAlarm();
    return months;
  }

  /**
   * Self-healing background alarm: drains pending expired/deleted monthly shards and retries
   * failed Basin cold-archive deliveries with exponential backoff until acknowledged.
   */
  async alarm(): Promise<void> {
    let anyFailed = false;
    const prefix = this.getMeta(SHARD_PREFIX_META_KEY);
    const tombstone = this.isTombstoned();

    if (prefix) {
      const deleting = this.db
        .select({ month: schema.shardMonths.month })
        .from(schema.shardMonths)
        .where(eq(schema.shardMonths.state, "deleting"))
        .orderBy(desc(schema.shardMonths.month))
        .all();

      for (const { month } of deleting) {
        try {
          await this.env.AUDIT_LOG_DO.getByName(`${prefix}${month}`).destroyShard(
            tombstone ? { tombstone: true } : undefined,
          );
          this.db
            .delete(schema.shardMonths)
            .where(and(eq(schema.shardMonths.month, month), eq(schema.shardMonths.state, "deleting")))
            .run();
        } catch (err) {
          anyFailed = true;
          console.error(`Audit shard cleanup failed for ${prefix}${month}:`, err);
        }
      }
    }

    const stream = this.getBasinStream();
    if (stream) {
      const pendingBasin = this.db
        .select()
        .from(schema.pendingBasinEvents)
        .orderBy(asc(schema.pendingBasinEvents.createdAt))
        .limit(100)
        .all();

      for (const row of pendingBasin) {
        try {
          const entry = JSON.parse(row.payloadJson) as AuditLogRecord;
          await stream.send([
            {
              id: entry.id,
              app_id: entry.appId,
              app_name: entry.appName,
              app_origin: entry.appOrigin,
              action: entry.action,
              category: entry.category,
              actor_type: entry.actorType,
              actor_id: entry.actorId,
              actor_email: entry.actorEmail,
              actor_label: entry.actorLabel,
              target_type: entry.targetType,
              target_id: entry.targetId,
              target_label: entry.targetLabel,
              org_id: entry.orgId,
              ip_country: entry.ipCountry,
              user_agent: entry.userAgent,
              metadata_json: JSON.stringify(entry.metadata ?? {}),
              created_at: entry.createdAt,
            },
          ]);
          this.db
            .delete(schema.pendingBasinEvents)
            .where(eq(schema.pendingBasinEvents.id, row.id))
            .run();
          this.db
            .update(schema.idempotentEvents)
            .set({ archived: 1 })
            .where(eq(schema.idempotentEvents.id, row.id))
            .run();
        } catch (err) {
          anyFailed = true;
          console.error(`Deferred Basin audit delivery failed for ${row.id}:`, err);
        }
      }
    }

    if (anyFailed || this.hasPendingCleanup()) {
      const prevFailures = Number(this.getMeta(CLEANUP_FAILURES_META_KEY) ?? "0") || 0;
      const failures = anyFailed ? prevFailures + 1 : 1;
      this.setMeta(CLEANUP_FAILURES_META_KEY, String(failures));
      const delay = Math.min(
        CLEANUP_RETRY_BASE_MS * 2 ** Math.min(failures - 1, 10),
        CLEANUP_RETRY_MAX_MS,
      );
      await this.ctx.storage.setAlarm(Date.now() + delay);
    } else {
      this.deleteMeta(CLEANUP_FAILURES_META_KEY);
      const current = await this.ctx.storage.getAlarm();
      if (current !== null) await this.ctx.storage.deleteAlarm();
    }
  }

  async destroyShard(options?: { tombstone?: boolean }): Promise<void> {
    this.db.delete(schema.auditLogs).run();
    this.db.delete(schema.shardMonths).run();
    this.db.delete(schema.idempotentEvents).run();
    this.db.delete(schema.pendingBasinEvents).run();
    if (options?.tombstone) {
      this.db
        .insert(schema.shardMeta)
        .values({ key: DELETED_META_KEY, value: String(Date.now()) })
        .onConflictDoNothing()
        .run();
    }
    const current = await this.ctx.storage.getAlarm();
    if (current !== null) await this.ctx.storage.deleteAlarm();
  }
}
