import { describe, expect, it } from "vitest";
import type { AppManifestDocument, ManifestFetchResult } from "./app-manifest-core";
import {
  type ManifestKvEntry,
  type ManifestOutcome,
  ManifestStore,
  type ManifestStoreDeps,
} from "./app-manifest-store";
import { DEFAULT_APP_POLICY } from "./app-policy";

const ORIGIN = "https://app.example.com";

function doc(...kids: string[]): AppManifestDocument {
  return {
    clientId: ORIGIN,
    origin: ORIGIN,
    keys: kids.map((kid) => ({ kid, alg: "ML-DSA-65" as const, public_key: `pk-${kid}` })),
    sealedPolicy: null,
  };
}

/** A store over in-memory fakes, recording every fetch and KV write. */
function harness(options: {
  fetches: ManifestFetchResult[];
  open?: (d: AppManifestDocument) => Promise<ManifestOutcome>;
  kvPut?: (entry: ManifestKvEntry) => Promise<void>;
  kvGet?: () => Promise<ManifestKvEntry | null>;
}) {
  const fetched: string[] = [];
  const kvWrites: ManifestKvEntry[] = [];
  const pending: Promise<unknown>[] = [];
  let now = 1_000_000;
  const kv = new Map<string, ManifestKvEntry>();
  const deps: ManifestStoreDeps = {
    fetchDocument: async (origin) => {
      fetched.push(origin);
      const next = options.fetches.shift();
      if (!next) throw new Error("unexpected fetch");
      return next;
    },
    open:
      options.open ??
      (async (d) => ({
        ok: true,
        manifest: { clientId: d.clientId, origin: d.origin, keys: d.keys, policy: DEFAULT_APP_POLICY },
      })),
    kvGet: options.kvGet ?? (async () => kv.get(ORIGIN) ?? null),
    kvPut: async (_origin, entry) => {
      kvWrites.push(entry);
      if (options.kvPut) await options.kvPut(entry);
      kv.set(ORIGIN, entry);
    },
    kvClaimRefresh: async () => true,
    background: (work) => {
      pending.push(work);
    },
    now: () => now,
  };
  return {
    store: new ManifestStore(deps),
    fetched,
    kvWrites,
    settle: () => Promise.all(pending),
    advance: (ms: number) => {
      now += ms;
    },
  };
}

describe("ManifestStore", () => {
  it("fetches an unavailable origin once per key lookup and remembers the failure", async () => {
    const h = harness({ fetches: [{ ok: false, error: "returned HTTP 404", ttlSec: 60 }] });
    expect(await h.store.findKey(ORIGIN, "pq_1")).toBeNull();
    expect(await h.store.findKey(ORIGIN, "pq_1")).toBeNull();
    expect(h.fetched).toEqual([ORIGIN]);
  });

  it("re-fetches live for an unknown kid only when a cached, valid manifest lacks it", async () => {
    const h = harness({
      fetches: [
        { ok: true, doc: doc("pq_old"), ttlSec: 300 },
        { ok: true, doc: doc("pq_old", "pq_new"), ttlSec: 300 },
      ],
    });
    // First lookup fetches live: a kid missing from a fresh document is not re-fetched again.
    expect(await h.store.findKey(ORIGIN, "pq_new")).toBeNull();
    expect(h.fetched).toEqual([ORIGIN]);
    // From cache, the missing kid triggers one forced re-fetch that finds the rotated key.
    const found = await h.store.findKey(ORIGIN, "pq_new");
    expect(found?.key.kid).toBe("pq_new");
    expect(h.fetched).toEqual([ORIGIN, ORIGIN]);
    // The forced re-fetch is limited to once a minute.
    expect(await h.store.findKey(ORIGIN, "pq_unknown")).toBeNull();
    expect(h.fetched).toEqual([ORIGIN, ORIGIN]);
  });

  it("stores in KV only documents whose policy opened; others become 60 s failures", async () => {
    const h = harness({
      fetches: [{ ok: true, doc: doc("pq_1"), ttlSec: 300 }],
      open: async () => ({ ok: false, error: "policy cannot be decrypted for this origin" }),
    });
    expect(await h.store.load(ORIGIN)).toEqual({
      ok: false,
      error: "policy cannot be decrypted for this origin",
    });
    await h.settle();
    expect(h.kvWrites).toEqual([
      { ok: false, error: "policy cannot be decrypted for this origin", expiresAt: 1_000_000 + 60_000 },
    ]);
  });

  it("never shares in-flight promises across concurrent cold misses (a stalled request cannot block another)", async () => {
    let calls = 0;
    const h = harness({
      fetches: [{ ok: true, doc: doc("pq_1"), ttlSec: 300 }],
      kvGet: async () => {
        calls++;
        // First caller simulates a Worker request that ends before its I/O settles.
        if (calls === 1) return new Promise<ManifestKvEntry | null>(() => {});
        return null;
      },
    });
    void h.store.load(ORIGIN);
    const second = await h.store.load(ORIGIN);
    expect(second.ok).toBe(true);
    expect(h.fetched).toEqual([ORIGIN]);
    // Once settled, subsequent callers read from the isolate cache without fetching again.
    const third = await h.store.findKey(ORIGIN, "pq_1");
    expect(third?.key.kid).toBe("pq_1");
    expect(h.fetched).toEqual([ORIGIN]);
  });

  it("takes a primed document at once, over a remembered failure, and writes it to KV", async () => {
    const h = harness({ fetches: [{ ok: false, error: "is not registered", ttlSec: 60, absent: true }] });
    expect((await h.store.load(ORIGIN)).ok).toBe(false);
    const primed = await h.store.prime(doc("pq_1"), 60);
    expect(primed.ok).toBe(true);
    expect((await h.store.findKey(ORIGIN, "pq_1"))?.key.kid).toBe("pq_1");
    expect(h.fetched).toEqual([ORIGIN]);
    await h.settle();
    expect(h.kvWrites.at(-1)).toMatchObject({ ok: true, expiresAt: 1_000_000 + 60_000 });
  });

  it("forgets a cached outcome on request", async () => {
    const h = harness({
      fetches: [
        { ok: true, doc: doc("pq_1"), ttlSec: 300 },
        { ok: false, error: "has been disabled", ttlSec: 60 },
      ],
      kvGet: async () => null,
    });
    expect((await h.store.load(ORIGIN)).ok).toBe(true);
    h.store.forget(ORIGIN);
    expect((await h.store.load(ORIGIN)).ok).toBe(false);
    expect(h.fetched).toEqual([ORIGIN, ORIGIN]);
  });

  it("never fails a lookup because a KV write failed", async () => {
    const h = harness({
      fetches: [{ ok: true, doc: doc("pq_1"), ttlSec: 300 }],
      kvPut: async () => {
        throw new Error("KV PUT failed: 429 Too Many Requests");
      },
    });
    const outcome = await h.store.load(ORIGIN);
    expect(outcome.ok).toBe(true);
    await h.settle();
    expect(h.kvWrites.length).toBe(1);
  });
});
