import type { AppPublicKeyRecord } from "@/do";
import {
  type AppManifestDocument,
  MANIFEST_FAILURE_TTL_SEC,
  type ManifestFetchResult,
} from "./app-manifest-core";
import type { AppPolicy } from "./app-policy";
import { IsolateCache } from "./isolate-cache";

/**
 * The caching core of the manifest loader, with its Worker bindings injected so it can be
 * unit-tested. `app-manifest.ts` wires it to `fetch`, KV and Bouncer's decryption keys.
 *
 * - Only validated outcomes are cached: a document is stored only once its policy has been
 *   decrypted and parsed; anything else is stored as a failure for 60 seconds.
 * - Concurrent cold misses in one isolate share a single load.
 * - Cache writes run in the background and their failures never fail a lookup.
 */

export interface AppManifest {
  origin: string;
  keys: AppPublicKeyRecord[];
  policy: AppPolicy;
}

/** `absent`: the origin publishes no bouncer.json at all (HTTP 404/410), rather than a broken one. */
export type ManifestOutcome =
  | { ok: true; manifest: AppManifest }
  | { ok: false; error: string; absent?: true };

export type ManifestKvEntry =
  | { ok: true; doc: AppManifestDocument; expiresAt: number }
  | { ok: false; error: string; absent?: true; expiresAt: number };

export interface ManifestStoreDeps {
  fetchDocument(origin: string): Promise<ManifestFetchResult>;
  /** Decrypts and parses the document's policy. */
  open(doc: AppManifestDocument): Promise<ManifestOutcome>;
  kvGet(origin: string): Promise<ManifestKvEntry | null>;
  kvPut(origin: string, entry: ManifestKvEntry, ttlSec: number): Promise<void>;
  /** Claims the cross-isolate right to force a live re-fetch (best effort). */
  kvClaimRefresh(origin: string, intervalSec: number): Promise<boolean>;
  /** Runs work after the response (Workers `waitUntil`). */
  background(work: Promise<unknown>): void;
  now(): number;
}

/** A live re-fetch for an unknown `kid` happens at most once per origin per minute. */
export const FORCED_REFRESH_INTERVAL_SEC = 60;

interface Loaded {
  outcome: ManifestOutcome;
  /** True when this load fetched the document live (so a re-fetch would learn nothing new). */
  fresh: boolean;
}

function failureOf(outcome: ManifestOutcome): { ok: false; error: string; absent?: true } {
  if (outcome.ok) throw new Error("not a failure");
  return outcome;
}

export class ManifestStore {
  private readonly cache = new IsolateCache<ManifestOutcome>(500);
  private readonly forcedRefresh = new IsolateCache<true>(500);
  private readonly inFlight = new Map<string, Promise<Loaded>>();

  constructor(private readonly deps: ManifestStoreDeps) {}

  /** The origin's manifest outcome, from cache when possible. */
  async load(origin: string): Promise<ManifestOutcome> {
    return (await this.loadTracked(origin)).outcome;
  }

  /**
   * Finds the published key `kid`. When a cached, valid manifest lacks it (the app may have just
   * rotated keys) the manifest is re-fetched live, at most once per origin per minute. A cached
   * failure, or a manifest fetched live during this lookup, is never fetched again here.
   */
  async findKey(
    origin: string,
    kid: string,
  ): Promise<{ key: AppPublicKeyRecord; manifest: AppManifest } | null> {
    const loaded = await this.loadTracked(origin);
    if (!loaded.outcome.ok) return null;
    const key = loaded.outcome.manifest.keys.find((k) => k.kid === kid);
    if (key) return { key, manifest: loaded.outcome.manifest };
    if (loaded.fresh || !(await this.claimForcedRefresh(origin))) return null;

    const refreshed = await this.dedupe(origin, () => this.fetchAndStore(origin));
    if (!refreshed.outcome.ok) return null;
    const refreshedKey = refreshed.outcome.manifest.keys.find((k) => k.kid === kid);
    return refreshedKey ? { key: refreshedKey, manifest: refreshed.outcome.manifest } : null;
  }

  private loadTracked(origin: string): Promise<Loaded> {
    const cached = this.cache.get(origin, this.deps.now());
    if (cached.hit) return Promise.resolve({ outcome: cached.value, fresh: false });
    return this.dedupe(origin, () => this.loadUncached(origin));
  }

  private dedupe(origin: string, load: () => Promise<Loaded>): Promise<Loaded> {
    const pending = this.inFlight.get(origin);
    if (pending) return pending;
    const started = load().finally(() => this.inFlight.delete(origin));
    this.inFlight.set(origin, started);
    return started;
  }

  private async loadUncached(origin: string): Promise<Loaded> {
    let entry: ManifestKvEntry | null = null;
    try {
      entry = await this.deps.kvGet(origin);
    } catch {
      entry = null; // KV unavailable: fall through to a live fetch.
    }
    if (entry && entry.expiresAt > this.deps.now()) {
      // KV only ever holds validated documents, so opening one again normally succeeds; if it
      // does not (Bouncer retired its key), remember that briefly like any other failure.
      const outcome: ManifestOutcome = entry.ok
        ? await this.deps.open(entry.doc)
        : { ok: false, error: entry.error, ...(entry.absent ? { absent: true as const } : {}) };
      const expiresAt = outcome.ok
        ? entry.expiresAt
        : Math.min(entry.expiresAt, this.deps.now() + MANIFEST_FAILURE_TTL_SEC * 1000);
      this.cache.set(origin, outcome, expiresAt);
      return { outcome, fresh: false };
    }
    return this.fetchAndStore(origin);
  }

  private async fetchAndStore(origin: string): Promise<Loaded> {
    const fetched = await this.deps.fetchDocument(origin);
    const outcome: ManifestOutcome = fetched.ok
      ? await this.deps.open(fetched.doc)
      : { ok: false, error: fetched.error, ...(fetched.absent ? { absent: true as const } : {}) };
    // Only a document whose policy opened is worth keeping for its full cache lifetime.
    const ttlSec = fetched.ok && outcome.ok ? fetched.ttlSec : MANIFEST_FAILURE_TTL_SEC;
    const expiresAt = this.deps.now() + ttlSec * 1000;
    this.cache.set(origin, outcome, expiresAt);

    const entry: ManifestKvEntry =
      fetched.ok && outcome.ok
        ? { ok: true, doc: fetched.doc, expiresAt }
        : { ...failureOf(outcome), expiresAt };
    this.deps.background(this.deps.kvPut(origin, entry, ttlSec).catch(() => {}));
    return { outcome, fresh: true };
  }

  private async claimForcedRefresh(origin: string): Promise<boolean> {
    const now = this.deps.now();
    if (this.forcedRefresh.get(origin, now).hit) return false;
    this.forcedRefresh.set(origin, true, now + FORCED_REFRESH_INTERVAL_SEC * 1000);
    try {
      return await this.deps.kvClaimRefresh(origin, FORCED_REFRESH_INTERVAL_SEC);
    } catch {
      return true; // KV unavailable: this isolate's own limit still applies.
    }
  }
}
