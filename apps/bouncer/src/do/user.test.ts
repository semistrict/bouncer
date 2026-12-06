import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { REFRESH_ROTATION_OVERLAP_MS } from "@/lib/refresh-rotation";
import { createTestEnv } from "./testing/harness";
import type { RefreshTokenRecord } from "./types";
import type { UserDO } from "./user";

const NOW = Date.parse("2026-12-05T12:00:00Z");

function token(tokenHash: string, familyId: string): Omit<RefreshTokenRecord, "rotatedAt"> {
  return {
    tokenHash,
    clientId: "https://app.example.com",
    appId: "app_1",
    orgId: null,
    resource: null,
    publicClient: false,
    nameConsent: false,
    authTime: NOW / 1000,
    familyId,
    scope: "openid offline_access",
    expiresAt: NOW + 3_600_000,
    createdAt: NOW,
  };
}

let user: UserDO;

beforeEach(() => {
  vi.useFakeTimers({ now: NOW, toFake: ["Date"] });
  user = createTestEnv().USER_DO.getByName("u_1");
});

afterEach(() => {
  vi.useRealTimers();
});

describe("UserDO refresh successors lose to family revocation", () => {
  it("stores a successor while the family is live, and a later revocation covers it", async () => {
    expect(await user.createRefreshToken(token("rt_1", "rt_1"))).toBe(true);
    expect(await user.consumeRefreshToken("rt_1", "https://app.example.com")).toMatchObject({ ok: true });
    expect(await user.createRefreshToken(token("rt_2", "rt_1"))).toBe(true);

    await user.revokeRefreshToken("rt_1");
    expect(await user.getRefreshToken("rt_1")).toBeNull();
    expect(await user.getRefreshToken("rt_2")).toBeNull();
  });

  it("refuses the successor of a rotation when sign-out revoked the family meanwhile", async () => {
    await user.createRefreshToken(token("rt_1", "rt_1"));
    expect(await user.consumeRefreshToken("rt_1", "https://app.example.com")).toMatchObject({ ok: true });
    await user.revokeRefreshToken("rt_1");

    expect(await user.createRefreshToken(token("rt_2", "rt_1"))).toBe(false);
    expect(await user.getRefreshToken("rt_2")).toBeNull();
  });

  it("refuses the successor when reuse detection revoked the family meanwhile", async () => {
    await user.createRefreshToken(token("rt_1", "rt_1"));
    expect(await user.consumeRefreshToken("rt_1", "https://app.example.com")).toMatchObject({ ok: true });
    vi.setSystemTime(NOW + REFRESH_ROTATION_OVERLAP_MS + 1);
    expect(await user.consumeRefreshToken("rt_1", "https://app.example.com")).toEqual({
      ok: false,
      error: "invalid_grant",
      description: "Refresh token was already used; the session was revoked — sign in again",
    });

    expect(await user.createRefreshToken(token("rt_2", "rt_1"))).toBe(false);
    expect(await user.getRefreshToken("rt_2")).toBeNull();
  });

  it("refuses a successor whose family is revoked through a sibling only", async () => {
    await user.createRefreshToken(token("rt_1", "rt_1"));
    await user.createRefreshToken(token("rt_2", "rt_1"));
    await user.revokeRefreshToken("rt_2");

    expect(await user.createRefreshToken(token("rt_3", "rt_1"))).toBe(false);
    // A new grant is its own family and unaffected.
    expect(await user.createRefreshToken(token("rt_9", "rt_9"))).toBe(true);
    expect(await user.getRefreshToken("rt_9")).toMatchObject({ tokenHash: "rt_9", familyId: "rt_9" });
  });
});
