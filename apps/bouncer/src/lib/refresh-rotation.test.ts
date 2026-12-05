import { describe, expect, it } from "vitest";
import { REFRESH_ROTATION_OVERLAP_MS, decideRefreshRotation } from "./refresh-rotation";

describe("decideRefreshRotation", () => {
  const now = 1_800_000_000_000;

  it("rotates a token that was never used", () => {
    expect(decideRefreshRotation(null, now)).toBe("rotate");
  });

  it("lets a just-rotated token mint again within the overlap, up to its last millisecond", () => {
    expect(decideRefreshRotation(now, now)).toBe("overlap");
    expect(decideRefreshRotation(now - REFRESH_ROTATION_OVERLAP_MS, now)).toBe("overlap");
  });

  it("treats a rotated token presented after the overlap as reuse", () => {
    expect(decideRefreshRotation(now - REFRESH_ROTATION_OVERLAP_MS - 1, now)).toBe("reused");
  });
});
