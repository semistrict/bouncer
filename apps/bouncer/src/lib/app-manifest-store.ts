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
  /** The app's identity: a public app's origin, or a private app's URN. */
  clientId: string;
  /** Where the app runs (verified only for a public app). */
  origin: string;
  keys: AppPublicKeyRecord[];
  policy: AppPolicy;
}

/**
 * `absent`: the app has no document at all (a public origin answered HTTP 404/410, or a private app
 * never registered), rather than a broken one.
 */
export type ManifestOutcome =
  | { ok: true; manifest: AppManifest }
  | { ok: false; error: string; absent?: true };

export type ManifestKvEntry =
  | { ok: true; doc: AppManifestDocument; expiresAt: number }
  | { ok: false; error: string; absent?: true; expiresAt: number };

/** Every method is keyed by the app's `client_id`. */
export interface ManifestStoreDeps {
  /** Fetches a public app's bouncer.json, or reads a private app's registered document. */
  fetchDocument(clientId: string): Promise<ManifestFetchResult>;
  /** Decrypts and parses the document's policy. */
  open(doc: AppManifestDocument): Promise<ManifestOutcome>;
  kvGet(clientId: string): Promise<ManifestKvEntry | null>;
  kvPut(clientId: string, entry: ManifestKvEntry, ttlSec: number): Promise<void>;
  /** Claims the cross-isolate right to force a live re-fetch (best effort). */
  kvClaimRefresh(clientId: string, intervalSec: number): Promise<boolean>;
  /** Runs work after the response (Workers `waitUntil`). */
  background(work: Promise<unknown>): void;
  now(): number;
}

/** A live re-fetch for an unknown `kid` happens at most once per app per minute. */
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

  /** The clientId's manifest outcome, from cache when possible. */
  async load(clientId: string): Promise<ManifestOutcome> {
    return (await this.loadTracked(clientId)).outcome;
  }

  /**
   * Finds the published key `kid`. When a cached, valid manifest lacks it (the app may have just
   * rotated keys) the manifest is re-fetched live, at most once per clientId per minute. A cached
   * failure, or a manifest fetched live during this lookup, is never fetched again here.
   */
  async findKey(
    clientId: string,
    kid: string,
  ): Promise<{ key: AppPublicKeyRecord; manifest: AppManifest } | null> {
    const loaded = await this.loadTracked(clientId);
    if (!loaded.outcome.ok) return null;
    const key = loaded.outcome.manifest.keys.find((k) => k.kid === kid);
    if (key) return { key, manifest: loaded.outcome.manifest };
    if (loaded.fresh || !(await this.claimForcedRefresh(clientId))) return null;

    const refreshed = await this.dedupe(clientId, () => this.fetchAndStore(clientId));
    if (!refreshed.outcome.ok) return null;
    const refreshedKey = refreshed.outcome.manifest.keys.find((k) => k.kid === kid);
    return refreshedKey ? { key: refreshedKey, manifest: refreshed.outcome.manifest } : null;
  }

  /**
   * Takes `doc` as the app's current document without fetching it (a private app has just
   * registered it): opens it and replaces the isolate and KV entries for `ttlSec`. A load of the
   * same app already in flight may still finish after this and cache what it read; that is at most
   * one cache lifetime of the previous document, the same staleness every cached reader accepts.
   */
  async prime(doc: AppManifestDocument, ttlSec: number): Promise<ManifestOutcome> {
    return (await this.store(doc.clientId, { ok: true, doc, ttlSec })).outcome;
  }

  /**
   * Reads the document from its source now (never a cached outcome, nor a load already in flight,
   * which may have started before a change), and caches what it read. For decisions that must see
   * the app's current policy: starting an admin impersonation.
   */
  async loadFresh(clientId: string): Promise<ManifestOutcome> {
    return (await this.fetchAndStore(clientId)).outcome;
  }

  /** Drops this isolate's cached outcome for `clientId`. */
  forget(clientId: string): void {
    this.cache.delete(clientId);
  }

  private loadTracked(clientId: string): Promise<Loaded> {
    const cached = this.cache.get(clientId, this.deps.now());
    if (cached.hit) return Promise.resolve({ outcome: cached.value, fresh: false });
    return this.dedupe(clientId, () => this.loadUncached(clientId));
  }

  private dedupe(clientId: string, load: () => Promise<Loaded>): Promise<Loaded> {
    const pending = this.inFlight.get(clientId);
    if (pending) return pending;
    const started = load().finally(() => this.inFlight.delete(clientId));
    this.inFlight.set(clientId, started);
    return started;
  }

  private async loadUncached(clientId: string): Promise<Loaded> {
    let entry: ManifestKvEntry | null = null;
    try {
      entry = await this.deps.kvGet(clientId);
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
      this.cache.set(clientId, outcome, expiresAt);
      return { outcome, fresh: false };
    }
    return this.fetchAndStore(clientId);
  }

  private async fetchAndStore(clientId: string): Promise<Loaded> {
    return this.store(clientId, await this.deps.fetchDocument(clientId));
  }

  private async store(clientId: string, fetched: ManifestFetchResult): Promise<Loaded> {
    const outcome: ManifestOutcome = fetched.ok
      ? await this.deps.open(fetched.doc)
      : { ok: false, error: fetched.error, ...(fetched.absent ? { absent: true as const } : {}) };
    // Only a document whose policy opened is worth keeping for its full cache lifetime.
    const ttlSec = fetched.ok && outcome.ok ? fetched.ttlSec : MANIFEST_FAILURE_TTL_SEC;
    const expiresAt = this.deps.now() + ttlSec * 1000;
    this.cache.set(clientId, outcome, expiresAt);

    const entry: ManifestKvEntry =
      fetched.ok && outcome.ok
        ? { ok: true, doc: fetched.doc, expiresAt }
        : { ...failureOf(outcome), expiresAt };
    this.deps.background(this.deps.kvPut(clientId, entry, ttlSec).catch(() => {}));
    return { outcome, fresh: true };
  }

  private async claimForcedRefresh(clientId: string): Promise<boolean> {
    const now = this.deps.now();
    if (this.forcedRefresh.get(clientId, now).hit) return false;
    this.forcedRefresh.set(clientId, true, now + FORCED_REFRESH_INTERVAL_SEC * 1000);
    try {
      return await this.deps.kvClaimRefresh(clientId, FORCED_REFRESH_INTERVAL_SEC);
    } catch {
      return true; // KV unavailable: this isolate's own limit still applies.
    }
  }
}
