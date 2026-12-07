import { beforeEach, describe, expect, it } from "vitest";
import { type TestEnv, installTestEnv } from "@/do/testing/harness";
import { REGISTRY_DO_NAME } from "@/do/types";
import { getAppForOrigin, isCanonicalApp } from "./apps";

const ORIGIN = "https://app.example.com";

let t: TestEnv;

beforeEach(() => {
  t = installTestEnv();
});

/** A per-policy app row from before bouncer.json (no client_id, never canonical). */
function legacyRow(id: string) {
  t.REGISTRY.sql(
    REGISTRY_DO_NAME,
    "INSERT INTO apps_index (id, origin, policy_hash, name, allow_remember_me, owner_user_id, created_at, updated_at) VALUES (?, ?, ?, ?, 1, ?, ?, ?)",
    id,
    ORIGIN,
    `hash_${id}`,
    "app.example.com",
    "u_owner",
    Date.now() + 1,
    Date.now() + 1,
  );
}

describe("app rows from before bouncer.json", () => {
  it("are not listed beside the origin's app, which alone is canonical", async () => {
    const canonical = await getAppForOrigin(ORIGIN);
    legacyRow("app_legacy");
    const registry = t.REGISTRY.getByName(REGISTRY_DO_NAME);

    expect((await registry.listApps()).map((a) => a.id)).toEqual([canonical.id]);
    expect(await isCanonicalApp(canonical)).toBe(true);
    expect(await isCanonicalApp({ id: "app_legacy", clientId: ORIGIN, origin: ORIGIN })).toBe(false);
    // Still reachable by id (the superadmin can open and delete it from the console).
    expect(await registry.getAppById("app_legacy")).toMatchObject({ id: "app_legacy", origin: ORIGIN });
  });
});
