/** Most entries one cache map keeps; the least recently used go first. */
export const MAX_CACHE_ENTRIES = 256;

/** Stores `value` as `key`'s most recently used entry, evicting the least recently used beyond the limit. */
export function setBounded<K, V>(cache: Map<K, V>, key: K, value: V): void {
  cache.delete(key);
  cache.set(key, value);
  for (const oldest of cache.keys()) {
    if (cache.size <= MAX_CACHE_ENTRIES) break;
    cache.delete(oldest);
  }
}

/**
 * Freezes a parsed JSON document and everything in it. Cached documents are shared by every
 * client in the isolate, so one caller must not be able to change what another one trusts.
 */
export function deepFreeze<T>(value: T): T {
  if (value !== null && typeof value === "object" && !Object.isFrozen(value)) {
    Object.freeze(value);
    for (const child of Object.values(value)) deepFreeze(child);
  }
  return value;
}
