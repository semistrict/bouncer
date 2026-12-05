/**
 * A small per-isolate LRU cache whose entries expire. Every entry (including cached
 * negative results) carries its own expiry, so nothing is cached forever.
 */
export class IsolateCache<V> {
  private readonly entries = new Map<string, { value: V; expiresAt: number }>();

  constructor(private readonly maxEntries: number) {}

  get(key: string, now = Date.now()): { hit: true; value: V } | { hit: false } {
    const entry = this.entries.get(key);
    if (!entry) return { hit: false };
    this.entries.delete(key);
    if (entry.expiresAt <= now) return { hit: false };
    // Re-insert to mark as most recently used.
    this.entries.set(key, entry);
    return { hit: true, value: entry.value };
  }

  set(key: string, value: V, expiresAt: number): void {
    if (this.entries.has(key)) {
      this.entries.delete(key);
    } else if (this.entries.size >= this.maxEntries) {
      const oldest = this.entries.keys().next().value;
      if (oldest !== undefined) this.entries.delete(oldest);
    }
    this.entries.set(key, { value, expiresAt });
  }

  delete(key: string): void {
    this.entries.delete(key);
  }

  clear(): void {
    this.entries.clear();
  }

  get size(): number {
    return this.entries.size;
  }
}
