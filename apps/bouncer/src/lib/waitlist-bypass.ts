import type { WaitlistBypassRecord } from "@/do";
import { background } from "./background";
import { getEnv, getRegistryStub } from "./db";
import { IsolateCache } from "./isolate-cache";
import { matchesWaitlistBypass, normalizeWaitlistBypassEntry } from "./waitlist-bypass-core";

/**
 * The global waitlist bypass list (see `waitlist-bypass-core.ts`). RegistryDO holds it; sign-ins
 * read it from the isolate (for a minute) or KV (for five), so they never wait on RegistryDO
 * once it is cached. A change applies at once in the isolate that made it, and everywhere within
 * the isolate TTL once KV has the new list (written along with the change).
 */

const KV_KEY = "waitlist-bypass:v1";
const ISOLATE_TTL_MS = 60 * 1000;
const KV_TTL_SEC = 300;
const MAX_NOTE_LENGTH = 200;

const isolateCache = new IsolateCache<readonly string[]>(1);

/** Caches `records` (the whole list, as RegistryDO returned it) in the isolate and KV. */
async function cacheEntries(records: WaitlistBypassRecord[]): Promise<readonly string[]> {
  const entries = records.map((r) => r.entry);
  isolateCache.set(KV_KEY, entries, Date.now() + ISOLATE_TTL_MS);
  await getEnv()
    .CONFIG_KV.put(KV_KEY, JSON.stringify(entries), { expirationTtl: KV_TTL_SEC })
    .catch(() => {}); // KV unavailable: other isolates read RegistryDO when their copy expires.
  return entries;
}

async function loadEntries(): Promise<readonly string[]> {
  const cached = isolateCache.get(KV_KEY);
  if (cached.hit) return cached.value;
  try {
    const fromKv = (await getEnv().CONFIG_KV.get(KV_KEY, { type: "json" })) as string[] | null;
    if (Array.isArray(fromKv)) {
      isolateCache.set(KV_KEY, fromKv, Date.now() + ISOLATE_TTL_MS);
      return fromKv;
    }
  } catch {
    // KV unavailable: ask RegistryDO.
  }
  const records = await getRegistryStub().listWaitlistBypass();
  const entries = records.map((r) => r.entry);
  isolateCache.set(KV_KEY, entries, Date.now() + ISOLATE_TTL_MS);
  background(cacheEntries(records));
  return entries;
}

/** Whether `email` (or its domain) is on the global waitlist bypass list. */
export async function isOnWaitlistBypass(email: string): Promise<boolean> {
  return matchesWaitlistBypass(await loadEntries(), email);
}

/** Every entry, for the superadmin console (read from RegistryDO, never a cache). */
export function listWaitlistBypass(): Promise<WaitlistBypassRecord[]> {
  return getRegistryStub().listWaitlistBypass();
}

/** Adds an email or domain (re-noting it if listed already); throws for anything else. */
export async function addWaitlistBypass(input: {
  entry: string;
  note?: string | null;
  createdBy: string;
}): Promise<WaitlistBypassRecord[]> {
  const entry = normalizeWaitlistBypassEntry(input.entry);
  if (!entry) {
    throw new Error(
      'Enter an email address or an email domain such as "acme.com" (not a public suffix like "com")',
    );
  }
  const note = input.note?.trim().slice(0, MAX_NOTE_LENGTH) || null;
  const records = await getRegistryStub().addWaitlistBypass({
    entry,
    note,
    createdBy: input.createdBy,
    createdAt: Date.now(),
  });
  await cacheEntries(records);
  return records;
}

/**
 * Adds each of `entries` (already normalized) not listed yet, in one RegistryDO call so an entry
 * listed meanwhile keeps its note; returns how many it added.
 */
export async function addMissingWaitlistBypass(input: {
  entries: string[];
  note: string;
  createdBy: string;
}): Promise<number> {
  const note = input.note.trim().slice(0, MAX_NOTE_LENGTH);
  const createdAt = Date.now();
  const registry = getRegistryStub();
  const added = await registry.addMissingWaitlistBypass(
    input.entries.map((entry) => ({ entry, note, createdBy: input.createdBy, createdAt })),
  );
  await cacheEntries(await registry.listWaitlistBypass());
  return added;
}

/** Removes an entry. Users it already let in stay approved, as with an app's `allowed_domains`. */
export async function removeWaitlistBypass(entry: string): Promise<WaitlistBypassRecord[]> {
  const records = await getRegistryStub().removeWaitlistBypass(entry);
  await cacheEntries(records);
  return records;
}

/** Drops this isolate's copy (tests). */
export function clearWaitlistBypassIsolateCache(): void {
  isolateCache.clear();
}
