import { beforeEach, describe, expect, it, vi } from "vitest";
import { type TestEnv, installTestEnv } from "@/do/testing/harness";
import { DEV_SUPERADMIN_EMAIL as SUPERADMIN } from "./dev-superadmin";
import { DEFAULT_APP_POLICY, type AppPolicy, parseAppPolicy } from "./app-policy";
import { evaluateAccess, getAppForOrigin } from "./apps";
import { getMembershipStub } from "./db";
import {
  addWaitlistBypass,
  clearWaitlistBypassIsolateCache,
  isOnWaitlistBypass,
  listWaitlistBypass,
  removeWaitlistBypass,
} from "./waitlist-bypass";
import {
  matchesWaitlistBypass,
  normalizeWaitlistBypassEntry,
  waitlistBypassKind,
} from "./waitlist-bypass-core";

const ORIGIN = "https://app.example.com";
const WAITLIST: AppPolicy = { ...DEFAULT_APP_POLICY, waitlist: true };

describe("waitlist bypass entries", () => {
  it("normalizes emails and registrable domains, and rejects anything else", () => {
    expect(normalizeWaitlistBypassEntry("  Alice@Example.COM ")).toBe("alice@example.com");
    expect(normalizeWaitlistBypassEntry("ACME.com")).toBe("acme.com");
    expect(normalizeWaitlistBypassEntry("@acme.com")).toBe("acme.com");
    expect(normalizeWaitlistBypassEntry("acme.co.uk")).toBe("acme.co.uk");
    for (const bad of ["", "com", "co.uk", "github.io", "not a domain", "alice@", "a@b@c.com"]) {
      expect(normalizeWaitlistBypassEntry(bad)).toBeNull();
    }
    expect(waitlistBypassKind("alice@example.com")).toBe("email");
    expect(waitlistBypassKind("acme.com")).toBe("domain");
  });

  it("matches an email by itself or by its exact domain, case-insensitively", () => {
    const entries = ["acme.com", "alice@example.com"];
    expect(matchesWaitlistBypass(entries, "Bob@ACME.com")).toBe(true);
    expect(matchesWaitlistBypass(entries, "alice@example.com")).toBe(true);
    expect(matchesWaitlistBypass(entries, "bob@example.com")).toBe(false);
    expect(matchesWaitlistBypass(entries, "bob@eu.acme.com")).toBe(false);
    expect(matchesWaitlistBypass(entries, "acme.com")).toBe(false);
  });
});

describe("global waitlist bypass", () => {
  let t: TestEnv;

  beforeEach(() => {
    t = installTestEnv();
    clearWaitlistBypassIsolateCache();
  });

  async function access(email: string, policy: AppPolicy = WAITLIST) {
    const app = await getAppForOrigin(ORIGIN);
    return evaluateAccess(app, policy, { id: `u_${email}`, email });
  }

  it("lets listed emails and domains skip any app's waitlist as members", async () => {
    await addWaitlistBypass({ entry: "acme.com", createdBy: SUPERADMIN });
    await addWaitlistBypass({ entry: "Vip@Example.com", note: "investor", createdBy: SUPERADMIN });

    expect(await access("dev@acme.com")).toMatchObject({ allowed: true, status: "approved", role: "member" });
    expect(await access("vip@example.com")).toMatchObject({ allowed: true, status: "approved" });
    expect(await access("other@example.com")).toMatchObject({ allowed: false, status: "waitlisted" });

    expect(await listWaitlistBypass()).toEqual([
      { entry: "acme.com", note: null, createdBy: SUPERADMIN, createdAt: expect.any(Number) },
      { entry: "vip@example.com", note: "investor", createdBy: SUPERADMIN, createdAt: expect.any(Number) },
    ]);
  });

  it("is the only allowlist: a policy's retired allowed_domains lets nobody in", async () => {
    const policy = parseAppPolicy({ v: 1, waitlist: true, allowed_domains: ["acme.com"] }, ORIGIN);
    expect(await access("dev@acme.com", policy)).toMatchObject({ allowed: false, status: "waitlisted" });

    await addWaitlistBypass({ entry: "acme.com", createdBy: SUPERADMIN });

    expect(await access("dev@acme.com", policy)).toMatchObject({ allowed: true, status: "approved" });
  });

  it("approves a user already waitlisted once their domain is listed, but never one an admin denied", async () => {
    expect(await access("early@acme.com")).toMatchObject({ status: "waitlisted" });
    expect(await access("denied@acme.com")).toMatchObject({ status: "waitlisted" });
    const app = await getAppForOrigin(ORIGIN);
    await getMembershipStub(app.id, "denied@acme.com").setStatus("denied");

    await addWaitlistBypass({ entry: "acme.com", createdBy: SUPERADMIN });

    expect(await access("early@acme.com")).toMatchObject({ allowed: true, status: "approved" });
    expect(await access("denied@acme.com")).toMatchObject({ allowed: false, status: "denied" });
  });

  it("applies removals to new users at once, and keeps users already let in", async () => {
    await addWaitlistBypass({ entry: "acme.com", createdBy: SUPERADMIN });
    expect(await access("first@acme.com")).toMatchObject({ status: "approved" });

    await removeWaitlistBypass("acme.com");

    expect(await access("second@acme.com")).toMatchObject({ allowed: false, status: "waitlisted" });
    expect(await access("first@acme.com")).toMatchObject({ allowed: true, status: "approved" });
  });

  it("serves sign-ins from the isolate and KV, never RegistryDO, once cached", async () => {
    await addWaitlistBypass({ entry: "acme.com", createdBy: SUPERADMIN });
    clearWaitlistBypassIsolateCache(); // as in another isolate
    const registry = vi.spyOn(t.REGISTRY, "getByName");

    expect(await isOnWaitlistBypass("dev@acme.com")).toBe(true);
    expect(registry).not.toHaveBeenCalled();
  });

  it("reads RegistryDO when KV has no copy, and caches what it read", async () => {
    await addWaitlistBypass({ entry: "acme.com", createdBy: SUPERADMIN });
    clearWaitlistBypassIsolateCache();
    await t.env.CONFIG_KV.delete("waitlist-bypass:v1");

    expect(await isOnWaitlistBypass("dev@acme.com")).toBe(true);
    clearWaitlistBypassIsolateCache();
    const registry = vi.spyOn(t.REGISTRY, "getByName");
    expect(await isOnWaitlistBypass("dev@acme.com")).toBe(true);
    expect(registry).not.toHaveBeenCalled();
  });

  it("never consults the list for open apps", async () => {
    const kvGet = vi.spyOn(t.env.CONFIG_KV, "get");

    expect(await access("anyone@example.com", DEFAULT_APP_POLICY)).toMatchObject({ status: "approved" });
    expect(kvGet).not.toHaveBeenCalledWith("waitlist-bypass:v1", expect.anything());
  });

  it("refuses entries that are neither an email nor a registrable domain", async () => {
    await expect(addWaitlistBypass({ entry: "com", createdBy: SUPERADMIN })).rejects.toThrow(
      /email address or an email domain/,
    );
    expect(await listWaitlistBypass()).toEqual([]);
  });
});
