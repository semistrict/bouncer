import { describe, expect, it } from "vitest";
import { membershipDoKey, usernameClaimDoKey } from "./types";
import { createTestEnv } from "./testing/harness";

describe("MembershipDO.setUsername immutability", () => {
  it("claims a username once, is idempotent on repeat, and refuses renames", async () => {
    const env = createTestEnv();
    const appId = "app_1";
    const aliceEmail = "alice@example.test";
    const bobEmail = "bob@example.test";

    const aliceMem = env.MEMBERSHIP_DO.getByName(membershipDoKey(appId, aliceEmail));
    const bobMem = env.MEMBERSHIP_DO.getByName(membershipDoKey(appId, bobEmail));

    expect(
      await aliceMem.setUsername({
        appId,
        email: aliceEmail,
        userId: "u_alice",
        username: "ada_01",
      }),
    ).toEqual({ ok: true, username: "ada_01" });

    // Idempotent repeat with same username succeeds
    expect(
      await aliceMem.setUsername({
        appId,
        email: aliceEmail,
        userId: "u_alice",
        username: "ADA_01",
      }),
    ).toEqual({ ok: true, username: "ada_01" });

    // Attempting to rename is rejected and neither releases the old claim nor takes the new one
    expect(
      await aliceMem.setUsername({
        appId,
        email: aliceEmail,
        userId: "u_alice",
        username: "ada_new",
      }),
    ).toEqual({ ok: false, error: "username_immutable", existingUsername: "ada_01" });

    expect((await aliceMem.get())?.username).toBe("ada_01");
    expect(
      await env.MEMBERSHIP_DO.getByName(usernameClaimDoKey(appId, "ada_01")).getUsernameClaim(),
    ).toMatchObject({ userId: "u_alice", username: "ada_01" });
    expect(
      await env.MEMBERSHIP_DO.getByName(usernameClaimDoKey(appId, "ada_new")).getUsernameClaim(),
    ).toBeNull();

    // Another user still cannot claim the original username
    expect(
      await bobMem.setUsername({
        appId,
        email: bobEmail,
        userId: "u_bob",
        username: "ada_01",
      }),
    ).toEqual({ ok: false, error: "username_taken" });
  });
});
