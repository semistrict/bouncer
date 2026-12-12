import { waitUntil as cfWaitUntil } from "cloudflare:workers";
import type {
  AuditActorType,
  AuditLogCategory,
  AuditLogPage,
  AuditLogQuery,
  AuditLogRecord,
  MetadataMap,
  MetadataValue,
} from "@/do";
import {
  appAuditIndexName,
  appAuditShardName,
  auditMonthKey,
  auditRetentionCutoffMonth,
  globalAuditIndexName,
  globalAuditShardName,
  normalizeAuditLimit,
} from "@/do/audit-sql";
import { getAppPairwiseSub } from "./apps";
import { HOT_AUDIT_RETENTION_MONTHS } from "./audit-core";
import { computePairwiseSub, randomId } from "./crypto";
import { type BouncerEnv, getEnv } from "./db";
import { isTemporaryUserId } from "./temporary-account-core";

export const AUDIT_LOG_CATEGORIES = [
  "auth",
  "session",
  "app",
  "member",
  "oauth",
  "client",
  "org",
  "impersonation",
] as const satisfies readonly AuditLogCategory[];

export interface AuditAppContext {
  id: string;
  name?: string | null;
  origin?: string | null;
}

export interface AuditActorInput {
  type: AuditActorType;
  id?: string | null;
  email?: string | null;
  label?: string | null;
}

export interface AuditTargetInput {
  type?: string | null;
  id?: string | null;
  label?: string | null;
}

export interface RecordAuditLogInput {
  /** Optional caller-supplied id for idempotent writes (`ON CONFLICT DO NOTHING` in both shards). */
  id?: string;
  /** Optional explicit timestamp (epoch ms); defaults to `Date.now()`. */
  createdAt?: number;
  action: string;
  category: AuditLogCategory;
  app?: AuditAppContext | null;
  /**
   * Whether to also persist into the app's own monthly `AuditLogDO` shard. Defaults to
   * `Boolean(app?.id)`. Set to `false` when the app itself has just been destroyed (`app.deleted`).
   */
  writeToApp?: boolean;
  actor: AuditActorInput;
  target?: AuditTargetInput | null;
  orgId?: string | null;
  request?: Request | null;
  /** Optional explicit request metadata overrides (e.g. replaying a persisted deletion tombstone). */
  ipCountry?: string | null;
  userAgent?: string | null;
  metadata?: Record<string, MetadataValue | undefined>;
}

/**
 * Flat event record streamed to the optional Cloudflare Basin Pipeline (`AUDIT_LOG_STREAM`)
 * for immutable long-term R2 Iceberg archival. Matches `apps/bouncer/basin/audit-logs.schema.json`.
 */
export interface BasinAuditLogEvent {
  id: string;
  app_id: string | null;
  app_name: string | null;
  app_origin: string | null;
  action: string;
  category: AuditLogCategory;
  actor_type: AuditActorType;
  actor_id: string | null;
  actor_email: string | null;
  actor_label: string | null;
  target_type: string | null;
  target_id: string | null;
  target_label: string | null;
  org_id: string | null;
  ip_country: string | null;
  user_agent: string | null;
  metadata_json: string;
  created_at: number;
}

/**
 * Per-namespace cache of already-registered monthly shards (`global:YYYY-MM`, `app:<id>:YYYY-MM`)
 * so normal writes pay zero extra RPCs to the month index DOs. Keyed on the `AUDIT_LOG_DO`
 * namespace object so fresh test environments start with an empty cache.
 */
const registeredShardsByNamespace = new WeakMap<object, Set<string>>();

function shardCacheFor(env: BouncerEnv): Set<string> {
  if (!env?.AUDIT_LOG_DO || typeof env.AUDIT_LOG_DO !== "object") {
    throw new Error("AUDIT_LOG_DO binding is unavailable");
  }
  let cache = registeredShardsByNamespace.get(env.AUDIT_LOG_DO);
  if (!cache) {
    cache = new Set<string>();
    registeredShardsByNamespace.set(env.AUDIT_LOG_DO, cache);
  }
  return cache;
}

function scheduleBackground(
  work: Promise<unknown>,
  waitUntilFn?: (promise: Promise<unknown>) => void,
): void {
  const safe = work.catch((err) => {
    console.error("Background audit task failed:", err);
  });
  if (waitUntilFn) {
    try {
      waitUntilFn(safe);
      return;
    } catch {
      // Fall through outside a request/DO context.
    }
  }
  try {
    cfWaitUntil(safe);
  } catch {
    void safe; // Outside a Workers request context (e.g. unit tests).
  }
}

export function extractRequestAuditMeta(request?: Request | null): {
  ipCountry: string | null;
  userAgent: string | null;
} {
  if (!request) {
    return { ipCountry: null, userAgent: null };
  }
  const userAgent = request.headers.get("user-agent")?.slice(0, 240) ?? null;
  const ipCountry =
    request.headers.get("cf-ipcountry") ??
    (request as { cf?: { country?: string } }).cf?.country ??
    null;
  return { ipCountry, userAgent };
}

export function sanitizeAuditMetadata(
  raw?: Record<string, MetadataValue | undefined>,
): MetadataMap {
  if (!raw) return {};
  const out: MetadataMap = {};
  for (const [key, value] of Object.entries(raw)) {
    if (value === undefined) continue;
    if (
      value === null ||
      typeof value === "string" ||
      typeof value === "number" ||
      typeof value === "boolean"
    ) {
      out[key] = typeof value === "string" ? value.slice(0, 500) : value;
    }
  }
  return out;
}

/** Builds an audit actor from a management API request context (`Bouncer-Act-Sub` user or app). */
export function auditActorFromApiContext(ctx: {
  app: { id: string; name: string; origin: string };
  user: { id: string; email: string } | null;
}): AuditActorInput {
  if (ctx.user) {
    return {
      type: "user",
      id: ctx.user.id,
      email: ctx.user.email,
      label: ctx.user.email,
    };
  }
  return {
    type: "app",
    id: ctx.app.id,
    email: null,
    label: ctx.app.origin,
  };
}

export function toBasinAuditEvent(entry: AuditLogRecord): BasinAuditLogEvent {
  return {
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
  };
}

async function drainPendingMonthDeletes(params: {
  env: BouncerEnv;
  indexShardName: string;
  shardNameForMonth: (month: string) => string;
  months: string[];
  tombstone?: boolean;
}): Promise<void> {
  if (params.months.length === 0) return;
  const cache = shardCacheFor(params.env);
  const indexStub = params.env.AUDIT_LOG_DO.getByName(params.indexShardName);
  const results = await Promise.allSettled(
    params.months.map(async (month) => {
      const shard = params.shardNameForMonth(month);
      cache.delete(shard);
      await params.env.AUDIT_LOG_DO.getByName(shard).destroyShard(
        params.tombstone ? { tombstone: true } : undefined,
      );
      await indexStub.confirmMonthDeleted(month);
    }),
  );
  const rejected = results.find((r) => r.status === "rejected");
  if (rejected && rejected.status === "rejected") {
    throw rejected.reason;
  }
}

export interface PersistAuditLogOptions {
  writeToApp?: boolean;
  /** Pin canonical `(createdAt, month)` on `index:global` so retries never duplicate across months. */
  idempotent?: boolean;
  retainMonths?: number;
  waitUntil?: (promise: Promise<unknown>) => void;
}

/**
 * Persists a prepared `AuditLogRecord` into the time-sharded `AuditLogDO` (global shard and,
 * when app-scoped, per-app shard) and tees newly inserted events asynchronously to the Basin
 * Pipeline stream (`AUDIT_LOG_STREAM`) when configured. Returns `null` if the hot DO write
 * fails so callers like impersonation can fail closed.
 */
export async function persistAuditLogEntry(
  env: BouncerEnv,
  entry: AuditLogRecord,
  options: PersistAuditLogOptions = {},
): Promise<AuditLogRecord | null> {
  try {
    const cache = shardCacheFor(env);
    const retainMonths = options.retainMonths ?? HOT_AUDIT_RETENTION_MONTHS;
    const cutoffMonth = auditRetentionCutoffMonth(Date.now(), retainMonths);

    let canonicalEntry = entry;
    let month = auditMonthKey(entry.createdAt);
    let alreadyArchived = false;
    if (options.idempotent) {
      const reserved = await env.AUDIT_LOG_DO.getByName(
        globalAuditIndexName(),
      ).reserveIdempotentEvent(entry);
      canonicalEntry = reserved.entry;
      month = reserved.month;
      alreadyArchived = reserved.archived;
    }

    // Refuse backdated writes older than the hot retention window so expired/unindexed shards
    // can never be resurrected outside cleanup tracking.
    if (month < cutoffMonth) {
      return null;
    }

    const globalShard = globalAuditShardName(month);
    const appId = canonicalEntry.appId;
    const shouldWriteApp = Boolean(appId) && options.writeToApp !== false;
    const appShard = shouldWriteApp && appId ? appAuditShardName(appId, month) : null;

    const needGlobalIndex = !cache.has(globalShard);
    const needAppIndex = Boolean(appShard && !cache.has(appShard));

    // Register unseen months BEFORE appending so an app deletion either includes the new shard
    // in its cleanup set or fences this write before any per-app row is stored.
    const [globalIndexResult, appIndexResult] = await Promise.all([
      needGlobalIndex
        ? env.AUDIT_LOG_DO.getByName(globalAuditIndexName()).registerMonth(
            month,
            cutoffMonth,
            "global:",
          )
        : null,
      appShard && appId && needAppIndex
        ? env.AUDIT_LOG_DO.getByName(appAuditIndexName(appId)).registerMonth(
            month,
            cutoffMonth,
            `app:${appId}:`,
          )
        : null,
    ]);

    const appFencedByIndex = Boolean(appIndexResult?.fenced);
    if (appShard && appFencedByIndex) {
      cache.delete(appShard);
    }

    const [globalResult, appResult] = await Promise.all([
      env.AUDIT_LOG_DO.getByName(globalShard).appendAuditLog(canonicalEntry),
      appShard && !appFencedByIndex
        ? env.AUDIT_LOG_DO.getByName(appShard).appendAuditLog(canonicalEntry)
        : null,
    ]);

    cache.add(globalShard);
    if (appShard) {
      if (appFencedByIndex || appResult?.fenced) {
        cache.delete(appShard);
      } else {
        cache.add(appShard);
      }
    }

    // Drain any shards marked `deleting` (old expired months or previously failed cleanups).
    const cleanupPromises: Promise<unknown>[] = [];
    if (globalIndexResult && globalIndexResult.pendingDeleteMonths.length > 0) {
      cleanupPromises.push(
        drainPendingMonthDeletes({
          env,
          indexShardName: globalAuditIndexName(),
          shardNameForMonth: globalAuditShardName,
          months: globalIndexResult.pendingDeleteMonths,
        }),
      );
    }
    if (appId && appIndexResult && appIndexResult.pendingDeleteMonths.length > 0) {
      cleanupPromises.push(
        drainPendingMonthDeletes({
          env,
          indexShardName: appAuditIndexName(appId),
          shardNameForMonth: (m) => appAuditShardName(appId, m),
          months: appIndexResult.pendingDeleteMonths,
        }),
      );
    }
    if (cleanupPromises.length > 0) {
      scheduleBackground(Promise.all(cleanupPromises), options.waitUntil);
    }

    // Persist Basin cold-archive delivery intent durably on `index:global` BEFORE returning and
    // before the first async Basin send, so worker termination or a Basin outage can never drop
    // an archive copy. `markIdempotentArchived` clears the queue row (and alarm) only after Basin
    // acknowledges delivery.
    if (env.AUDIT_LOG_STREAM) {
      const shouldArchive = options.idempotent
        ? !alreadyArchived
        : globalResult.inserted || Boolean(appResult?.inserted);
      if (shouldArchive) {
        const stream = env.AUDIT_LOG_STREAM;
        const globalIndex = env.AUDIT_LOG_DO.getByName(globalAuditIndexName());
        await globalIndex.enqueuePendingBasinEvent(canonicalEntry);
        scheduleBackground(
          (async () => {
            await stream.send([
              toBasinAuditEvent(canonicalEntry) as unknown as Record<string, unknown>,
            ]);
            await globalIndex.markIdempotentArchived(canonicalEntry.id);
          })(),
          options.waitUntil,
        );
      }
    }

    return canonicalEntry;
  } catch (err) {
    console.error("Failed to record audit log:", entry.action, err);
    return null;
  }
}

/**
 * Records an audit log entry in the dedicated time-sharded `AuditLogDO` (global shard and,
 * for app-scoped events, the app's own shard) and asynchronously tees it to Cloudflare Basin
 * (`AUDIT_LOG_STREAM`) if configured. Never throws; returns `null` if the hot DO write fails.
 */
export async function recordAuditLog(input: RecordAuditLogInput): Promise<AuditLogRecord | null> {
  try {
    const reqMeta = extractRequestAuditMeta(input.request);
    const ipCountry = input.ipCountry !== undefined ? input.ipCountry : reqMeta.ipCountry;
    const userAgent = input.userAgent !== undefined ? input.userAgent : reqMeta.userAgent;
    const appId = input.app?.id ?? null;
    const explicitId = input.id?.trim() || null;
    const entry: AuditLogRecord = {
      id: explicitId ?? randomId("aud_", 12),
      appId,
      appName: input.app?.name ?? null,
      appOrigin: input.app?.origin ?? null,
      action: input.action,
      category: input.category,
      actorType: input.actor.type,
      actorId: input.actor.id ?? null,
      actorEmail: input.actor.email ?? null,
      actorLabel: input.actor.label ?? input.actor.email ?? null,
      targetType: input.target?.type ?? null,
      targetId: input.target?.id ?? null,
      targetLabel: input.target?.label ?? null,
      orgId: input.orgId ?? null,
      ipCountry,
      userAgent,
      metadata: sanitizeAuditMetadata(input.metadata),
      createdAt: input.createdAt ?? Date.now(),
    };

    return await persistAuditLogEntry(getEnv(), entry, {
      writeToApp: input.writeToApp,
      idempotent: explicitId !== null,
    });
  } catch (err) {
    console.error("Failed to record audit log:", input.action, err);
    return null;
  }
}

async function queryShardedAuditLogs(params: {
  env: BouncerEnv;
  indexShardName: string;
  shardNameForMonth: (month: string) => string;
  query: AuditLogQuery;
  allowAppFilter: boolean;
  retainMonths?: number;
  waitUntil?: (promise: Promise<unknown>) => void;
}): Promise<AuditLogPage> {
  const limit = normalizeAuditLimit(params.query.limit);
  const cutoffMonth = auditRetentionCutoffMonth(
    Date.now(),
    params.retainMonths ?? HOT_AUDIT_RETENTION_MONTHS,
  );
  const shardPrefix = params.shardNameForMonth("");
  const { activeMonths, pendingDeleteMonths, fenced } = await params.env.AUDIT_LOG_DO.getByName(
    params.indexShardName,
  ).listMonths(cutoffMonth, shardPrefix);

  if (pendingDeleteMonths.length > 0) {
    scheduleBackground(
      drainPendingMonthDeletes({
        env: params.env,
        indexShardName: params.indexShardName,
        shardNameForMonth: params.shardNameForMonth,
        months: pendingDeleteMonths,
      }),
      params.waitUntil,
    );
  }

  if (fenced || activeMonths.length === 0) {
    return { items: [], nextCursor: null };
  }

  const cursorMonth = params.query.before ? auditMonthKey(params.query.before.createdAt) : null;
  const candidateMonths = cursorMonth
    ? activeMonths.filter((m) => m <= cursorMonth)
    : activeMonths;

  const targetCount = limit + 1;
  const collected: AuditLogRecord[] = [];
  let hasMore = false;

  for (const month of candidateMonths) {
    const needed = targetCount - collected.length;
    if (needed <= 0) {
      hasMore = true;
      break;
    }

    const page = await params.env.AUDIT_LOG_DO.getByName(
      params.shardNameForMonth(month),
    ).listAuditLogs(
      {
        ...params.query,
        limit: needed,
        before: cursorMonth && month === cursorMonth ? params.query.before : null,
      },
      params.allowAppFilter,
    );

    collected.push(...page.items);
    if (collected.length > limit || page.nextCursor !== null) {
      hasMore = true;
      break;
    }
  }

  const items = collected.slice(0, limit);
  const last = items[items.length - 1];
  return {
    items,
    nextCursor: hasMore && last ? { createdAt: last.createdAt, id: last.id } : null,
  };
}

/** Queries the global audit log across active monthly `AuditLogDO` shards, newest first. */
export async function queryGlobalAuditLogs(
  query: AuditLogQuery = {},
  options?: { retainMonths?: number; waitUntil?: (promise: Promise<unknown>) => void },
): Promise<AuditLogPage> {
  return queryShardedAuditLogs({
    env: getEnv(),
    indexShardName: globalAuditIndexName(),
    shardNameForMonth: globalAuditShardName,
    query,
    allowAppFilter: true,
    retainMonths: options?.retainMonths,
    waitUntil: options?.waitUntil,
  });
}

/** Queries a single app's audit log across its active monthly `AuditLogDO` shards, newest first. */
export async function queryAppAuditLogs(
  appId: string,
  query: AuditLogQuery = {},
  options?: { retainMonths?: number; waitUntil?: (promise: Promise<unknown>) => void },
): Promise<AuditLogPage> {
  return queryShardedAuditLogs({
    env: getEnv(),
    indexShardName: appAuditIndexName(appId),
    shardNameForMonth: (month) => appAuditShardName(appId, month),
    query,
    allowAppFilter: false,
    retainMonths: options?.retainMonths,
    waitUntil: options?.waitUntil,
  });
}

/**
 * Durably tombstones and deletes an app's own per-app monthly audit log shards after app
 * deletion succeeds. Pending shard deletions stay persisted until confirmed so retries finish
 * cleanup, and tombstones fence concurrent writes from other isolates. Global shards
 * (`global:YYYY-MM`) retain the historical audit trail for superadmins.
 */
/**
 * Durably hands off deletion of an app's per-app monthly audit shards to `index:app:<appId>`.
 * Returns `true` once `markAppDeleted` succeeds (persisting the tombstone, `deleting` rows, and
 * `AuditLogDO.alarm()` so any per-shard retry completes autonomously), or `false` if the handoff
 * failed transiently (so `RegistryDO` keeps the job queued for `RegistryDO.alarm()`).
 */
export async function destroyAppAuditLogs(env: BouncerEnv, appId: string): Promise<boolean> {
  const indexName = appAuditIndexName(appId);
  const currentMonth = auditMonthKey(Date.now());
  const appPrefix = `app:${appId}:`;

  let months: string[];
  try {
    months = await env.AUDIT_LOG_DO.getByName(indexName).markAppDeleted(currentMonth, appPrefix);
  } catch (err) {
    console.error(`AuditLogDO markAppDeleted failed for ${appId}; will retry via RegistryDO alarm:`, err);
    return false;
  }

  try {
    await drainPendingMonthDeletes({
      env,
      indexShardName: indexName,
      shardNameForMonth: (month) => appAuditShardName(appId, month),
      months,
      tombstone: true,
    });
  } catch (err) {
    // index:app:<appId> already persisted the tombstone, `deleting` rows, and armed its DO alarm
    // to finish destroying any remaining monthly shards automatically.
    console.error(`App audit shard drain deferred to AuditLogDO alarm for ${appId}:`, err);
  }
  return true;
}

const PRIVATE_TARGET_TYPES_SET = new Set(["user", "member", "org_member", "org_invitation"]);

/**
 * Explicit allowlist of non-PII metadata keys safe to expose to apps via `GET /api/v1/audit-logs`.
 * Free-form console fields like `note` (which may contain an invitee's email or contact details)
 * are excluded so apps can never learn user PII through metadata.
 */
const PUBLIC_APP_API_METADATA_KEYS = new Set([
  "grantType",
  "scope",
  "resource",
  "role",
  "appRole",
  "waitlisted",
  "clientType",
  "grantTypes",
  "rotatedSecret",
  "via",
  "slug",
  "autoJoinDomains",
  "domainsCount",
  "fields",
  "orgName",
  "roles",
  "status",
  "previousStatus",
  "permissions",
  "notifyEmail",
  "allowRememberMe",
  "previousAllowRememberMe",
  "origin",
  "reason",
  "minAge",
  "flow",
  "impersonation_id",
  "kind",
  "actor_role",
  "expires_at",
  "tokensSubmitted",
  "mode",
  "ttlSeconds",
  "agentName",
  "agentTokensRevoked",
  "workspaceName",
  "expiredAt",
]);

function projectPublicAppApiMetadata(metadata: MetadataMap): MetadataMap {
  const out: MetadataMap = {};
  for (const [key, value] of Object.entries(metadata)) {
    if (PUBLIC_APP_API_METADATA_KEYS.has(key)) {
      out[key] = value;
    }
  }
  return out;
}

/**
 * Privacy-preserving serializer for the app-facing Management API (`GET /api/v1/audit-logs`).
 * Never discloses raw user emails, free-form admin notes, or platform-wide user IDs (`u_...`):
 * user actors and targets are projected to their app-scoped pairwise `sub` (`usr_...`), and
 * email targets use masked hints.
 */
export async function serializeAppApiAuditLog(
  entry: AuditLogRecord,
  scope: { pairwiseSecret: string; appClientId: string; appId?: string },
) {
  const projectUserId = async (userId: string): Promise<string> =>
    scope.appId
      ? getAppPairwiseSub({ id: scope.appId, clientId: scope.appClientId }, userId, scope.pairwiseSecret)
      : computePairwiseSub(scope.pairwiseSecret, scope.appClientId, userId);

  let actorId: string | null = entry.actorId;
  let actorLabel: string | null = entry.actorLabel;
  if (entry.actorType === "user") {
    actorId =
      entry.actorId && (entry.actorId.startsWith("u_") || isTemporaryUserId(entry.actorId))
        ? await projectUserId(entry.actorId)
        : null;
    actorLabel = actorId;
  }

  let target: { type: string | null; id: string | null; label: string | null } | null = null;
  if (entry.targetType || entry.targetId || entry.targetLabel) {
    let targetId = entry.targetId;
    let targetLabel = entry.targetLabel;
    if (entry.targetType && PRIVATE_TARGET_TYPES_SET.has(entry.targetType)) {
      if (targetId && (targetId.startsWith("u_") || isTemporaryUserId(targetId))) {
        targetId = await projectUserId(targetId);
      }
      if (entry.targetType === "user") {
        targetLabel = targetId;
      } else {
        // Never expose email addresses or email domains (e.g. auto-domain org members) to apps.
        targetLabel = null;
      }
    }
    target = {
      type: entry.targetType,
      id: targetId,
      label: targetLabel,
    };
  }

  return {
    object: "audit_log" as const,
    id: entry.id,
    app_id: entry.appId,
    app_name: entry.appName,
    app_origin: entry.appOrigin,
    action: entry.action,
    category: entry.category,
    actor: {
      type: entry.actorType,
      id: actorId,
      label: actorLabel,
    },
    target,
    org_id: entry.orgId,
    ip_country: entry.ipCountry,
    user_agent: entry.userAgent,
    metadata: projectPublicAppApiMetadata(entry.metadata),
    created_at: entry.createdAt,
  };
}
