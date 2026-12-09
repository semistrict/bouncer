import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { REFRESH_ROTATION_OVERLAP_MS } from "@/lib/refresh-rotation";
import { createTestEnv } from "./testing/harness";
import type { AuthCodeRecord, RefreshTokenRecord } from "./types";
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
    device: null,
    impersonationId: null,
    temporaryAccountId: null,
  };
}

const DEVICE = { deviceId: "dev_AAAAAAAAAAAAAAAAAAAAAAAAAAAA", deviceName: "laptop", deviceKeys: '{"k":1}' };

function keyed(tokenHash: string, familyId: string, expiresAt = NOW + 3_600_000) {
  return { ...token(tokenHash, familyId), device: DEVICE, expiresAt, createdAt: Date.now() };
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

function code(codeHash: string, expiresAt = NOW + 120_000): Omit<AuthCodeRecord, "consumedAt"> {
  return {
    codeHash,
    clientId: "https://app.example.com",
    appId: "app_1",
    orgId: "org_12345678",
    resource: null,
    additionalResources: [],
    redirectUri: "https://app.example.com/callback",
    scope: "openid offline_access",
    nonce: "n-1",
    codeChallenge: "challenge",
    authTime: NOW / 1000,
    shareName: true,
    impersonationId: null,
    expiresAt,
  };
}

describe("UserDO authorization codes", () => {
  it("are kept as issued and consumed exactly once", async () => {
    await user.createAuthCode(code("ac_1"));
    expect(await user.getAuthCode("ac_1")).toEqual({ ...code("ac_1"), consumedAt: null });

    expect(await user.consumeAuthCode("ac_1")).toBe(true);
    expect(await user.consumeAuthCode("ac_1")).toBe(false);
    expect(await user.getAuthCode("ac_1")).toEqual({ ...code("ac_1"), consumedAt: NOW });
    expect(await user.consumeAuthCode("ac_unknown")).toBe(false);
  });

  it("cannot be consumed once expired, and are pruned by the next issuance", async () => {
    await user.createAuthCode(code("ac_1"));
    vi.setSystemTime(NOW + 120_000);
    expect(await user.consumeAuthCode("ac_1")).toBe(false);

    await user.createAuthCode(code("ac_2", NOW + 240_000));
    expect(await user.getAuthCode("ac_1")).toBeNull();
    expect(await user.getAuthCode("ac_2")).toEqual({ ...code("ac_2", NOW + 240_000), consumedAt: null });
  });
});

describe("UserDO certified devices", () => {
  it("binds a device to its family and returns it on every token of the family", async () => {
    expect(await user.createRefreshToken(keyed("rt_1", "rt_1"))).toBe(true);
    expect((await user.getRefreshToken("rt_1"))?.device).toEqual(DEVICE);
    await user.consumeRefreshToken("rt_1", "https://app.example.com");
    vi.setSystemTime(NOW + 60_000);
    expect(await user.createRefreshToken(keyed("rt_2", "rt_1"))).toBe(true);
    expect((await user.getRefreshToken("rt_2"))?.device).toEqual(DEVICE);
    // Unkeyed families carry none.
    await user.createRefreshToken(token("rt_9", "rt_9"));
    expect((await user.getRefreshToken("rt_9"))?.device).toBeNull();

    expect(await user.listDevices()).toEqual([
      { ...DEVICE, clientId: "https://app.example.com", appId: "app_1", createdAt: NOW, lastRefreshedAt: NOW + 60_000 },
    ]);
  });

  it("lists a device once however many families certify it, and forgets revoked ones", async () => {
    await user.createRefreshToken(keyed("rt_1", "rt_1"));
    vi.setSystemTime(NOW + 1000);
    await user.createRefreshToken(keyed("rt_5", "rt_5"));
    expect(await user.listDevices()).toHaveLength(1);
    expect((await user.listDevices())[0]).toMatchObject({ createdAt: NOW, lastRefreshedAt: NOW + 1000 });

    await user.revokeRefreshToken("rt_1");
    await user.revokeRefreshToken("rt_5");
    expect(await user.listDevices()).toEqual([]);
  });

  it("prunes devices whose families have all expired", async () => {
    await user.createRefreshToken(keyed("rt_1", "rt_1", NOW + 1000));
    vi.setSystemTime(NOW + 2000);
    expect(await user.listDevices()).toEqual([]);
    await user.createRefreshToken(token("rt_2", "rt_2"));
    vi.setSystemTime(NOW);
    // The row is gone, not just hidden: its token would still look live at NOW.
    expect(await user.listDevices()).toEqual([]);
  });

  it("never lets a rotation write a device its family no longer has", async () => {
    await user.createRefreshToken(keyed("rt_1", "rt_1", NOW + 1000));
    const inFlight = await user.getRefreshToken("rt_1");
    expect(inFlight?.device).toEqual(DEVICE);
    // The family expires and another write prunes its device...
    vi.setSystemTime(NOW + 2000);
    await user.createRefreshToken(token("rt_9", "rt_9"));
    // ...so the in-flight rotation's successor, carrying the old binding, is refused.
    expect(await user.createRefreshToken({ ...keyed("rt_2", "rt_1"), expiresAt: NOW + 3_600_000 })).toBe(false);
    expect(await user.listDevices()).toEqual([]);
  });

  it("removes a device across all its families, and refuses approvals from before the removal", async () => {
    await user.createRefreshToken(keyed("rt_1", "rt_1"));
    await user.createRefreshToken(keyed("rt_5", "rt_5"));
    vi.setSystemTime(NOW + 5000);
    expect(await user.revokeDevice("app_1", DEVICE.deviceId)).toBe(2);
    expect(await user.getRefreshToken("rt_1")).toBeNull();
    expect(await user.getRefreshToken("rt_5")).toBeNull();
    expect(await user.listDevices()).toEqual([]);

    // A device code created before the removal (approved earlier) cannot start a new family...
    expect(await user.createRefreshToken(keyed("rt_7", "rt_7"), { deviceEnrolledAt: NOW + 4000 })).toBe(false);
    expect(await user.getRefreshToken("rt_7")).toBeNull();
    // ...one created after it can (a fresh approval).
    expect(await user.createRefreshToken(keyed("rt_8", "rt_8"), { deviceEnrolledAt: NOW + 6000 })).toBe(true);
    // Another app's device of the same id is unaffected.
    expect(
      await user.createRefreshToken({ ...keyed("rt_9", "rt_9"), appId: "app_2" }, { deviceEnrolledAt: NOW }),
    ).toBe(true);
  });
});
