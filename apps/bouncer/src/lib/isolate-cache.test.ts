import { describe, expect, it } from "vitest";
import { IsolateCache } from "./isolate-cache";

describe("IsolateCache", () => {
  it("expires every entry, including cached negative results", () => {
    const cache = new IsolateCache<string | null>(10);
    cache.set("missing", null, 1_000);
    expect(cache.get("missing", 999)).toEqual({ hit: true, value: null });
    expect(cache.get("missing", 1_000)).toEqual({ hit: false });
    expect(cache.size).toBe(0);
  });

  it("evicts the least recently used entry when full", () => {
    const cache = new IsolateCache<number>(2);
    cache.set("a", 1, Number.POSITIVE_INFINITY);
    cache.set("b", 2, Number.POSITIVE_INFINITY);
    expect(cache.get("a")).toEqual({ hit: true, value: 1 });
    cache.set("c", 3, Number.POSITIVE_INFINITY);
    expect(cache.get("b")).toEqual({ hit: false });
    expect(cache.get("a")).toEqual({ hit: true, value: 1 });
    expect(cache.get("c")).toEqual({ hit: true, value: 3 });
  });
});
