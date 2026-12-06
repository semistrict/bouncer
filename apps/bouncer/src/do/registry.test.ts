import { describe, expect, it } from "vitest";
import { createTestEnv } from "./testing/harness";
import { REGISTRY_DO_NAME } from "./types";

const ORIGIN = "https://app.example.com";

describe("RegistryDO: one app per origin", () => {
  it("serves an origin only by its canonical row, and never adopts a legacy per-policy bucket", async () => {
    const t = createTestEnv();
    t.REGISTRY.sql(
      REGISTRY_DO_NAME,
      "INSERT INTO apps_index (id, origin, policy_hash, name, allow_remember_me, owner_user_id, created_at, updated_at) VALUES (?, ?, ?, ?, 1, ?, 1, 1)",
      "app_legacy",
      ORIGIN,
      "hash_of_an_inline_policy",
      "app.example.com",
      "u_owner",
    );
    const registry = t.REGISTRY.getByName(REGISTRY_DO_NAME);
    expect(await registry.getCanonicalAppId(ORIGIN)).toBeNull();

    const app = await registry.ensureAppForOrigin({
      origin: ORIGIN,
      name: "app.example.com",
      ownerEmail: "owner@example.com",
    });
    expect(app.id).not.toBe("app_legacy");
    expect(app.origin).toBe(ORIGIN);
    expect(await registry.getCanonicalAppId(ORIGIN)).toBe(app.id);
    expect(await t.APP_DO.getByName(app.id).getConfig()).toEqual(app);
    expect(
      await registry.ensureAppForOrigin({ origin: ORIGIN, name: "app.example.com", ownerEmail: "owner@example.com" }),
    ).toEqual(app);
    // The legacy row stays as it was, unreferenced.
    expect(
      t.REGISTRY.sql(REGISTRY_DO_NAME, "SELECT id, policy_hash FROM apps_index WHERE origin = ? ORDER BY created_at", ORIGIN),
    ).toEqual([
      { id: "app_legacy", policy_hash: "hash_of_an_inline_policy" },
      { id: app.id, policy_hash: "" },
    ]);
  });
});
