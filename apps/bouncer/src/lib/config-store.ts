import type { AppConfigRecord } from "@/do";
import { getEnv, getRegistryStub } from "./db";

const CONFIG_KV_HASH_PREFIX = "cfg:hash:";
const CONFIG_KV_ID_PREFIX = "cfg:id:";
const CONFIG_ID_PATTERN = /^cfg_[a-zA-Z0-9_-]{8,64}$/;
const MAX_ISOLATE_CACHE_ENTRIES = 500;
const KV_CACHE_TTL_SECONDS = 86_400; // 24h PoP cache — AppConfigRecord is immutable

const isolateCacheById = new Map<string, AppConfigRecord>();
const isolateCacheByHash = new Map<string, AppConfigRecord>();

function rememberInIsolate(record: AppConfigRecord): void {
  if (isolateCacheById.has(record.id)) {
    isolateCacheById.delete(record.id);
  } else if (isolateCacheById.size >= MAX_ISOLATE_CACHE_ENTRIES) {
    const oldestId = isolateCacheById.keys().next().value;
    if (oldestId !== undefined) {
      isolateCacheById.delete(oldestId);
    }
  }
  isolateCacheById.set(record.id, record);

  if (isolateCacheByHash.has(record.contentHash)) {
    isolateCacheByHash.delete(record.contentHash);
  } else if (isolateCacheByHash.size >= MAX_ISOLATE_CACHE_ENTRIES) {
    const oldestHash = isolateCacheByHash.keys().next().value;
    if (oldestHash !== undefined) {
      isolateCacheByHash.delete(oldestHash);
    }
  }
  isolateCacheByHash.set(record.contentHash, record);
}

function getFromIsolateById(configId: string): AppConfigRecord | null {
  const hit = isolateCacheById.get(configId);
  if (!hit) return null;
  // Refresh LRU order
  isolateCacheById.delete(configId);
  isolateCacheById.set(configId, hit);
  return hit;
}

function getFromIsolateByHash(contentHash: string): AppConfigRecord | null {
  const hit = isolateCacheByHash.get(contentHash);
  if (!hit) return null;
  // Refresh LRU order
  isolateCacheByHash.delete(contentHash);
  isolateCacheByHash.set(contentHash, hit);
  return hit;
}

function isValidAppConfigRecord(value: unknown): value is AppConfigRecord {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const rec = value as Record<string, unknown>;
  return (
    typeof rec.id === "string" &&
    CONFIG_ID_PATTERN.test(rec.id) &&
    typeof rec.origin === "string" &&
    typeof rec.contentHash === "string" &&
    typeof rec.createdAt === "number" &&
    Boolean(rec.config) &&
    typeof rec.config === "object" &&
    !Array.isArray(rec.config)
  );
}

function getConfigKv(): KVNamespace | null {
  const kv = getEnv().CONFIG_KV;
  return kv ?? null;
}

/**
 * Persists an immutable AppConfigRecord in both the Worker isolate memory cache
 * and Cloudflare KV (indexed by both contentHash and config id).
 */
export async function cacheAppConfig(record: AppConfigRecord): Promise<void> {
  rememberInIsolate(record);
  const kv = getConfigKv();
  if (!kv) return;

  const serialized = JSON.stringify(record);
  await Promise.all([
    kv.put(`${CONFIG_KV_HASH_PREFIX}${record.contentHash}`, serialized),
    kv.put(`${CONFIG_KV_ID_PREFIX}${record.id}`, serialized),
  ]);
}

/**
 * Looks up a normalized config by its contentHash in Worker memory -> KV
 * WITHOUT hitting any Durable Object. Returns null on cache miss.
 */
export async function findCachedAppConfigByHash(
  contentHash: string,
): Promise<AppConfigRecord | null> {
  const memHit = getFromIsolateByHash(contentHash);
  if (memHit) return memHit;

  const kv = getConfigKv();
  if (!kv) return null;

  const raw = await kv.get(`${CONFIG_KV_HASH_PREFIX}${contentHash}`, {
    type: "json",
    cacheTtl: KV_CACHE_TTL_SECONDS,
  });
  if (isValidAppConfigRecord(raw)) {
    rememberInIsolate(raw);
    return raw;
  }

  return null;
}

/**
 * Resolves a config_id via Worker memory -> Cloudflare KV, falling back to
 * RegistryDO only on cold KV misses (and backfilling KV on hit).
 */
export async function getAppConfigByIdCached(
  rawConfigId: string,
): Promise<AppConfigRecord | null> {
  const configId = rawConfigId.trim();
  if (!CONFIG_ID_PATTERN.test(configId)) {
    return null;
  }

  const memHit = getFromIsolateById(configId);
  if (memHit) return memHit;

  const kv = getConfigKv();
  if (kv) {
    const raw = await kv.get(`${CONFIG_KV_ID_PREFIX}${configId}`, {
      type: "json",
      cacheTtl: KV_CACHE_TTL_SECONDS,
    });
    if (isValidAppConfigRecord(raw)) {
      rememberInIsolate(raw);
      return raw;
    }
  }

  // Fallback to RegistryDO for pre-KV rows or eventual-consistency misses
  const fromDo = await getRegistryStub().getAppConfigById(configId);
  if (fromDo) {
    await cacheAppConfig(fromDo);
  }
  return fromDo;
}
