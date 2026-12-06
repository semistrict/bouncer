import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { assertionAcceptanceEndMs } from "@/lib/client-assertion-core";
import type { AppDO } from "./app";
import { createTestEnv } from "./testing/harness";

const EXP = 1_800_000_060;
const END = assertionAcceptanceEndMs(EXP);

let app: AppDO;

beforeEach(() => {
  vi.useFakeTimers({ now: END - 60_000, toFake: ["Date"] });
  app = createTestEnv().APP_DO.getByName("app_1");
});

afterEach(() => {
  vi.useRealTimers();
});

describe("AppDO single-use client assertions", () => {
  it("accepts a jti once, and refuses its replay up to the last accepted millisecond", async () => {
    expect(await app.consumeAssertionJti("jti_a", END)).toBe("fresh");
    expect(await app.consumeAssertionJti("jti_a", END)).toBe("replayed");
    vi.setSystemTime(END - 1);
    expect(await app.consumeAssertionJti("jti_a", END)).toBe("replayed");
  });

  it("refuses any assertion from the end of its window on, even after its record is purged", async () => {
    expect(await app.consumeAssertionJti("jti_a", END)).toBe("fresh");
    vi.setSystemTime(END);
    expect(await app.consumeAssertionJti("jti_a", END)).toBe("expired");
    expect(await app.consumeAssertionJti("jti_new", END)).toBe("expired");
    // A later assertion purges the ended record; the old one stays refused as expired.
    expect(await app.consumeAssertionJti("jti_b", END + 60_000)).toBe("fresh");
    expect(await app.consumeAssertionJti("jti_a", END)).toBe("expired");
  });
});
