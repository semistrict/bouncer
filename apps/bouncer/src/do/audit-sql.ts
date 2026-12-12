import { type SQL, and, eq, inArray, isNull, lt, ne, notInArray, or, sql } from "drizzle-orm";
import {
  GLOBAL_ONLY_APP_FILTER,
  HOT_AUDIT_RETENTION_MONTHS,
  appSignInMethods,
  browserSignInMethods,
} from "@/lib/audit-core";
import type * as auditSchema from "./schema/audit-log";
import type {
  AuditActorType,
  AuditLogCategory,
  AuditLogPage,
  AuditLogQuery,
  AuditLogRecord,
  MetadataMap,
} from "./types";

export const DEFAULT_AUDIT_LIMIT = 50;
export const MAX_AUDIT_LIMIT = 200;
export const AUDIT_PRUNE_INTERVAL = 50;

/** Target types whose `targetLabel` or `targetId` may carry user emails or platform user IDs. */
const PRIVATE_TARGET_TYPES = ["user", "member", "org_member", "org_invitation"] as const;

export function auditMonthKey(ms: number): string {
  const d = new Date(ms);
  const year = d.getUTCFullYear();
  const month = String(d.getUTCMonth() + 1).padStart(2, "0");
  return `${year}-${month}`;
}

/**
 * Earliest UTC `YYYY-MM` month kept in hot DO storage for `nowMs` under a `retainMonths`
 * calendar window (inclusive). For example, `2026-12` with 12 months returns `2026-01`, so
 * `2025-12` and earlier are expired.
 */
export function auditRetentionCutoffMonth(
  nowMs: number,
  retainMonths = HOT_AUDIT_RETENTION_MONTHS,
): string {
  const safeRetain = Math.max(1, Math.floor(retainMonths));
  const d = new Date(nowMs);
  const totalMonths = d.getUTCFullYear() * 12 + d.getUTCMonth() - (safeRetain - 1);
  const year = Math.floor(totalMonths / 12);
  const month = ((totalMonths % 12) + 12) % 12;
  return `${year}-${String(month + 1).padStart(2, "0")}`;
}

export function globalAuditIndexName(): string {
  return "index:global";
}

export function appAuditIndexName(appId: string): string {
  return `index:app:${appId}`;
}

export function globalAuditShardName(month: string): string {
  return `global:${month}`;
}

export function appAuditShardName(appId: string, month: string): string {
  return `app:${appId}:${month}`;
}

type AuditLogTable = typeof auditSchema.auditLogs;

export interface AuditLogRow {
  id: string;
  appId: string | null;
  appName: string | null;
  appOrigin: string | null;
  action: string;
  category: string;
  actorType: string;
  actorId: string | null;
  actorEmail: string | null;
  actorLabel: string | null;
  targetType: string | null;
  targetId: string | null;
  targetLabel: string | null;
  orgId: string | null;
  ipCountry: string | null;
  userAgent: string | null;
  metadataJson: string;
  createdAt: number;
}

export function parseAuditMetadata(raw: string | null | undefined): MetadataMap {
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

export function toAuditLogRecord(row: AuditLogRow): AuditLogRecord {
  return {
    id: row.id,
    appId: row.appId ?? null,
    appName: row.appName ?? null,
    appOrigin: row.appOrigin ?? null,
    action: row.action,
    category: row.category as AuditLogCategory,
    actorType: row.actorType as AuditActorType,
    actorId: row.actorId ?? null,
    actorEmail: row.actorEmail ?? null,
    actorLabel: row.actorLabel ?? null,
    targetType: row.targetType ?? null,
    targetId: row.targetId ?? null,
    targetLabel: row.targetLabel ?? null,
    orgId: row.orgId ?? null,
    ipCountry: row.ipCountry ?? null,
    userAgent: row.userAgent ?? null,
    metadata: parseAuditMetadata(row.metadataJson),
    createdAt: row.createdAt,
  };
}

export function normalizeAuditLimit(limit?: number): number {
  if (!limit || !Number.isFinite(limit)) return DEFAULT_AUDIT_LIMIT;
  return Math.max(1, Math.min(MAX_AUDIT_LIMIT, Math.floor(limit)));
}

function escapeLikePattern(term: string): string {
  return term.replace(/[\\%_]/g, "\\$&");
}

export function buildAuditLogWhere(
  table: AuditLogTable,
  query: AuditLogQuery,
  opts: { allowAppFilter: boolean },
): SQL | undefined {
  const conditions: SQL[] = [];

  if (query.category) {
    conditions.push(eq(table.category, query.category));
  }
  if (query.action?.trim()) {
    conditions.push(eq(table.action, query.action.trim()));
  }
  if (query.signInsOnly) {
    const grantType = sql<string>`json_extract(${table.metadataJson}, '$.grantType')`;
    conditions.push(
      eq(table.actorType, "user"),
      or(
        inArray(table.action, Object.keys(browserSignInMethods)),
        and(
          eq(table.action, "oauth.token_issued"),
          inArray(grantType, Object.keys(appSignInMethods)),
        ),
      )!,
    );
  }
  if (opts.allowAppFilter && query.appId) {
    if (query.appId === GLOBAL_ONLY_APP_FILTER) {
      conditions.push(isNull(table.appId));
    } else {
      conditions.push(eq(table.appId, query.appId));
    }
  }
  if (query.targetType?.trim()) {
    conditions.push(eq(table.targetType, query.targetType.trim()));
  }
  if (query.targetId?.trim()) {
    conditions.push(eq(table.targetId, query.targetId.trim()));
  }
  if (query.before) {
    const { createdAt, id } = query.before;
    const cursorCond = or(
      lt(table.createdAt, createdAt),
      and(eq(table.createdAt, createdAt), lt(table.id, id)),
    );
    if (cursorCond) conditions.push(cursorCond);
  }
  const searchTerm = query.search?.trim().toLowerCase();
  if (searchTerm) {
    const pattern = `%${escapeLikePattern(searchTerm)}%`;
    const searchCond = query.publicSearchOnly
      ? or(
          sql`lower(${table.action}) LIKE ${pattern} ESCAPE '\\'`,
          sql`lower(coalesce(${table.appName}, '')) LIKE ${pattern} ESCAPE '\\'`,
          sql`lower(coalesce(${table.appOrigin}, '')) LIKE ${pattern} ESCAPE '\\'`,
          sql`lower(coalesce(${table.orgId}, '')) LIKE ${pattern} ESCAPE '\\'`,
          and(
            ne(table.actorType, "user"),
            or(
              sql`lower(coalesce(${table.actorLabel}, '')) LIKE ${pattern} ESCAPE '\\'`,
              sql`lower(coalesce(${table.actorId}, '')) LIKE ${pattern} ESCAPE '\\'`,
            ),
          ),
          and(
            or(isNull(table.targetType), notInArray(table.targetType, [...PRIVATE_TARGET_TYPES])),
            or(
              sql`lower(coalesce(${table.targetLabel}, '')) LIKE ${pattern} ESCAPE '\\'`,
              sql`lower(coalesce(${table.targetId}, '')) LIKE ${pattern} ESCAPE '\\'`,
            ),
          ),
        )
      : or(
          sql`lower(${table.action}) LIKE ${pattern} ESCAPE '\\'`,
          sql`lower(coalesce(${table.actorEmail}, '')) LIKE ${pattern} ESCAPE '\\'`,
          sql`lower(coalesce(${table.actorLabel}, '')) LIKE ${pattern} ESCAPE '\\'`,
          sql`lower(coalesce(${table.actorId}, '')) LIKE ${pattern} ESCAPE '\\'`,
          sql`lower(coalesce(${table.targetLabel}, '')) LIKE ${pattern} ESCAPE '\\'`,
          sql`lower(coalesce(${table.targetId}, '')) LIKE ${pattern} ESCAPE '\\'`,
          sql`lower(coalesce(${table.appName}, '')) LIKE ${pattern} ESCAPE '\\'`,
          sql`lower(coalesce(${table.appOrigin}, '')) LIKE ${pattern} ESCAPE '\\'`,
          sql`lower(coalesce(${table.orgId}, '')) LIKE ${pattern} ESCAPE '\\'`,
        );
    if (searchCond) conditions.push(searchCond);
  }

  return conditions.length > 0 ? and(...conditions) : undefined;
}

export function buildAuditLogPage(rows: AuditLogRow[], limit: number): AuditLogPage {
  const hasMore = rows.length > limit;
  const slice = hasMore ? rows.slice(0, limit) : rows;
  const items = slice.map(toAuditLogRecord);
  const last = items[items.length - 1];
  return {
    items,
    nextCursor: hasMore && last ? { createdAt: last.createdAt, id: last.id } : null,
  };
}
