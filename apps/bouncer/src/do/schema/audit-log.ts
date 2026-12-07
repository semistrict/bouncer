import { index, integer, sqliteTable, text } from "drizzle-orm/sqlite-core";

/**
 * Audit log rows inside a time-sharded `AuditLogDO` (`global:YYYY-MM` or `app:<appId>:YYYY-MM`).
 */
export const auditLogs = sqliteTable(
  "audit_logs",
  {
    id: text("id").primaryKey(),
    appId: text("app_id"),
    appName: text("app_name"),
    appOrigin: text("app_origin"),
    action: text("action").notNull(),
    category: text("category").notNull(),
    actorType: text("actor_type").notNull(),
    actorId: text("actor_id"),
    actorEmail: text("actor_email"),
    actorLabel: text("actor_label"),
    targetType: text("target_type"),
    targetId: text("target_id"),
    targetLabel: text("target_label"),
    orgId: text("org_id"),
    ipCountry: text("ip_country"),
    userAgent: text("user_agent"),
    metadataJson: text("metadata_json").notNull().default("{}"),
    createdAt: integer("created_at").notNull(),
  },
  (table) => [
    index("idx_audit_logs_created").on(table.createdAt, table.id),
    index("idx_audit_logs_app_created").on(table.appId, table.createdAt),
    index("idx_audit_logs_category_created").on(table.category, table.createdAt),
    index("idx_audit_logs_action_created").on(table.action, table.createdAt),
    index("idx_audit_logs_target_created").on(table.targetType, table.targetId, table.createdAt),
  ],
);

/**
 * Active and pending-deletion `YYYY-MM` shard registry stored on index instances
 * (`index:global`, `index:app:<appId>`). Rows remain in `state = 'deleting'` until
 * their shard's `destroyShard()` succeeds so failed cleanups always retry.
 */
export const shardMonths = sqliteTable("shard_months", {
  month: text("month").primaryKey(),
  state: text("state").notNull().default("active"), // 'active' | 'deleting'
  updatedAt: integer("updated_at").notNull(),
});

/** Small per-shard / per-index metadata (e.g. durable app deletion tombstones). */
export const shardMeta = sqliteTable("shard_meta", {
  key: text("key").primaryKey(),
  value: text("value").notNull(),
});

/**
 * Canonical payload & timestamp pinning for caller-supplied idempotent event IDs on `index:global`,
 * so retries across UTC month-end or after partial writes reuse the exact same immutable event
 * payload across both shards and tee to Basin at most once.
 */
export const idempotentEvents = sqliteTable(
  "idempotent_events",
  {
    id: text("id").primaryKey(),
    createdAt: integer("created_at").notNull(),
    month: text("month").notNull(),
    payloadJson: text("payload_json").notNull(),
    archived: integer("archived").notNull().default(0),
  },
  (table) => [index("idx_idempotent_events_month").on(table.month)],
);

/**
 * Durable retry queue on `index:global` for events whose async Basin cold-archive send failed
 * transiently; retried automatically by `AuditLogDO.alarm()` until Basin acknowledges delivery.
 */
export const pendingBasinEvents = sqliteTable("pending_basin_events", {
  id: text("id").primaryKey(),
  payloadJson: text("payload_json").notNull(),
  createdAt: integer("created_at").notNull(),
});
