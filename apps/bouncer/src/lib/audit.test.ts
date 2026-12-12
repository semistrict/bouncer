import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  appAuditIndexName,
  appAuditShardName,
  auditMonthKey,
  auditRetentionCutoffMonth,
  globalAuditIndexName,
  globalAuditShardName,
} from "@/do/audit-sql";
import { TEST_SUPERADMIN_EMAIL as SUPERADMIN, type TestEnv, installTestEnv } from "@/do/testing/harness";
import { REGISTRY_DO_NAME } from "@/do/types";
import {
  auditActorFromApiContext,
  destroyAppAuditLogs,
  extractRequestAuditMeta,
  persistAuditLogEntry,
  queryAppAuditLogs,
  queryGlobalAuditLogs,
  recordAuditLog,
  sanitizeAuditMetadata,
  serializeAppApiAuditLog,
  toBasinAuditEvent,
} from "./audit";
import { GLOBAL_ONLY_APP_FILTER } from "./audit-core";
import { computePairwiseSub } from "./crypto";
import { type AuditLogStream, type BouncerEnv, getEnv } from "./db";

let t: TestEnv;

beforeEach(() => {
  vi.useFakeTimers({ now: Date.UTC(2026, 11, 15, 12, 0, 0), toFake: ["Date"] }); // 2026-12-15
  t = installTestEnv();
});

afterEach(() => {
  vi.useRealTimers();
});

describe("audit logs (time-sharded AuditLogDO + Basin cold archive)", () => {
  it("writes global-only events to global shard only and app events to both global and per-app shards", async () => {
    const req = new Request("https://bouncer.example/login", {
      headers: {
        "cf-ipcountry": "US",
        "user-agent": "Mozilla/5.0 TestBrowser",
      },
    });

    const globalEntry = await recordAuditLog({
      action: "auth.login_magic_link",
      category: "auth",
      actor: { type: "user", id: "u_1", email: "alice@example.com" },
      target: { type: "session", id: "ses_1", label: "alice@example.com" },
      request: req,
      metadata: { rememberMe: true, omitted: undefined },
    });

    vi.advanceTimersByTime(1000);

    const appAEntry = await recordAuditLog({
      action: "member.invited",
      category: "member",
      app: { id: "app_a", name: "Alpha", origin: "https://alpha.example" },
      actor: { type: "user", id: "u_admin", email: "admin@alpha.example" },
      target: { type: "member", id: null, label: "bob@example.com" },
      request: req,
      metadata: { notifyEmail: true },
    });

    vi.advanceTimersByTime(1000);

    const appBEntry = await recordAuditLog({
      action: "client.created",
      category: "client",
      app: { id: "app_b", name: "Beta", origin: "https://beta.example" },
      actor: { type: "app", id: "app_b", label: "https://beta.example" },
      target: { type: "client", id: "cli_1", label: "Agent Bot" },
      metadata: { clientType: "confidential" },
    });

    expect(globalEntry).not.toBeNull();
    expect(appAEntry).not.toBeNull();
    expect(appBEntry).not.toBeNull();

    // Global log contains all 3 events in reverse chronological order
    const allGlobal = await queryGlobalAuditLogs();
    expect(allGlobal.items.map((e) => e.id)).toEqual([
      appBEntry!.id,
      appAEntry!.id,
      globalEntry!.id,
    ]);
    expect(allGlobal.nextCursor).toBeNull();

    // Verify they landed in the dedicated monthly AuditLogDO shards
    expect(
      (await t.AUDIT_LOG_DO.getByName(globalAuditShardName("2026-12")).listAuditLogs()).items,
    ).toHaveLength(3);
    expect(
      (await t.AUDIT_LOG_DO.getByName(appAuditShardName("app_a", "2026-12")).listAuditLogs()).items,
    ).toEqual([appAEntry]);

    // Global filter: global-only events
    const onlyGlobal = await queryGlobalAuditLogs({ appId: GLOBAL_ONLY_APP_FILTER });
    expect(onlyGlobal.items.map((e) => e.id)).toEqual([globalEntry!.id]);
    expect(onlyGlobal.items[0]).toMatchObject({
      appId: null,
      ipCountry: "US",
      userAgent: "Mozilla/5.0 TestBrowser",
      metadata: { rememberMe: true },
    });

    // Global filter: scoped to a specific app
    const globalAppA = await queryGlobalAuditLogs({ appId: "app_a" });
    expect(globalAppA.items.map((e) => e.id)).toEqual([appAEntry!.id]);

    // Per-app logs are strictly isolated to each app
    expect((await queryAppAuditLogs("app_a")).items).toEqual([appAEntry]);
    expect((await queryAppAuditLogs("app_b")).items).toEqual([appBEntry]);
  });

  it("pages through completed browser and app sign-ins, skipping approvals and background grants", async () => {
    const actor = { type: "user", email: "alice@example.com" } as const;
    const alpha = { id: "app_a", name: "Alpha" };
    const beta = { id: "app_b", name: "Beta" };
    const token = async (app: typeof alpha, grantType: string) => {
      vi.advanceTimersByTime(1);
      return recordAuditLog({
        action: "oauth.token_issued",
        category: "oauth",
        app,
        actor,
        metadata: { grantType },
      });
    };

    vi.setSystemTime(Date.UTC(2026, 10, 30));
    for (const action of [
      "auth.login_magic_link",
      "auth.login_magic_code",
      "auth.login_magic_poll",
      "auth.login_scan",
      "auth.login_code_failed",
      "auth.magic_link_requested",
      "auth.login_transfer_approved",
    ]) {
      vi.advanceTimersByTime(1);
      await recordAuditLog({ action, category: "auth", actor });
    }
    const web = await token(alpha, "authorization_code");
    vi.setSystemTime(Date.UTC(2026, 11, 1));
    const device = await token(beta, "device_code");
    await token(beta, "refresh_token");
    await token(beta, "token_exchange");
    await recordAuditLog({
      action: "oauth.token_issued",
      category: "oauth",
      app: alpha,
      actor: { type: "agent" },
      metadata: { grantType: "client_credentials" },
    });
    for (const action of ["oauth.authorize_approved", "oauth.device_approved", "oauth.device_denied"]) {
      await recordAuditLog({ action, category: "oauth", app: alpha, actor });
    }
    await recordAuditLog({ action: "session.revoked", category: "session", actor });

    const first = await queryGlobalAuditLogs({ signInsOnly: true, limit: 2 });
    expect(first.items).toEqual([device, web]);
    expect(first.nextCursor).not.toBeNull();
    const rest = await queryGlobalAuditLogs({ signInsOnly: true, before: first.nextCursor });
    expect(rest.items.map((item) => item.action)).toEqual([
      "auth.login_scan",
      "auth.login_magic_poll",
      "auth.login_magic_code",
      "auth.login_magic_link",
    ]);
    expect(rest.nextCursor).toBeNull();
    const filtered = await queryGlobalAuditLogs({
      signInsOnly: true,
      appId: alpha.id,
      search: "ALICE",
    });
    expect(filtered.items).toEqual([web]);
  });

  it("paginates seamlessly across monthly shards and prunes months beyond retention", async () => {
    const app = { id: "app_m", name: "MultiMonth", origin: "https://multi.example" };

    // Oct 2026: 2 events (1 member, 1 org)
    vi.setSystemTime(Date.UTC(2026, 9, 10, 10, 0, 0));
    const oct1 = await recordAuditLog({
      action: "org.created",
      category: "org",
      app,
      actor: { type: "user", id: "u_1", email: "a@multi.example" },
      target: { type: "org", id: "org_1", label: "Acme" },
    });
    vi.advanceTimersByTime(1000);
    const oct2 = await recordAuditLog({
      action: "member.invited",
      category: "member",
      app,
      actor: { type: "user", id: "u_1", email: "a@multi.example" },
      target: { type: "member", id: null, label: "oct@multi.example" },
    });

    // Nov 2026: 1 event (org)
    vi.setSystemTime(Date.UTC(2026, 10, 5, 10, 0, 0));
    const nov1 = await recordAuditLog({
      action: "org.updated",
      category: "org",
      app,
      actor: { type: "user", id: "u_1", email: "a@multi.example" },
      target: { type: "org", id: "org_1", label: "Acme" },
    });

    // Dec 2026: 2 events (both member)
    vi.setSystemTime(Date.UTC(2026, 11, 20, 10, 0, 0));
    const dec1 = await recordAuditLog({
      action: "member.invited",
      category: "member",
      app,
      actor: { type: "user", id: "u_1", email: "a@multi.example" },
      target: { type: "member", id: null, label: "dec1@multi.example" },
    });
    vi.advanceTimersByTime(1000);
    const dec2 = await recordAuditLog({
      action: "member.invited",
      category: "member",
      app,
      actor: { type: "user", id: "u_1", email: "a@multi.example" },
      target: { type: "member", id: null, label: "dec2@multi.example" },
    });

    // Cross-month pagination: page size 2 across 5 total rows (Dec -> Nov -> Oct)
    const p1 = await queryAppAuditLogs(app.id, { limit: 2 });
    expect(p1.items.map((e) => e.id)).toEqual([dec2!.id, dec1!.id]);
    expect(p1.nextCursor).not.toBeNull();

    const p2 = await queryAppAuditLogs(app.id, { limit: 2, before: p1.nextCursor });
    expect(p2.items.map((e) => e.id)).toEqual([nov1!.id, oct2!.id]);
    expect(p2.nextCursor).not.toBeNull();

    const p3 = await queryAppAuditLogs(app.id, { limit: 2, before: p2.nextCursor });
    expect(p3.items.map((e) => e.id)).toEqual([oct1!.id]);
    expect(p3.nextCursor).toBeNull();

    // Filtered cross-month query where exact limit matches Dec + 1 in Oct, then ends cleanly
    const memP1 = await queryAppAuditLogs(app.id, { category: "member", limit: 2 });
    expect(memP1.items.map((e) => e.id)).toEqual([dec2!.id, dec1!.id]);
    expect(memP1.nextCursor).not.toBeNull();
    const memP2 = await queryAppAuditLogs(app.id, {
      category: "member",
      limit: 2,
      before: memP1.nextCursor,
    });
    expect(memP2.items.map((e) => e.id)).toEqual([oct2!.id]);
    expect(memP2.nextCursor).toBeNull();

    // Filtered query where Dec has exact limit (2) and older months have 0 matching rows -> nextCursor MUST be null
    const decOnlySearch = await queryAppAuditLogs(app.id, { search: "dec", limit: 2 });
    expect(decOnlySearch.items.map((e) => e.id)).toEqual([dec2!.id, dec1!.id]);
    expect(decOnlySearch.nextCursor).toBeNull();

    // Rolling retention: writing a Jan 2027 entry with retainMonths=2 prunes Oct & Nov shards
    const bgTasks: Promise<unknown>[] = [];
    vi.setSystemTime(Date.UTC(2027, 0, 2, 10, 0, 0));
    const janEntry = {
      ...dec2!,
      id: "aud_jan_1",
      createdAt: Date.UTC(2027, 0, 2, 10, 0, 0),
    };
    await persistAuditLogEntry(getEnv(), janEntry, {
      retainMonths: 2,
      waitUntil: (p) => bgTasks.push(p),
    });
    await Promise.all(bgTasks);

    const remaining = await t.AUDIT_LOG_DO.getByName(globalAuditIndexName()).listMonths("2026-12");
    expect(remaining.activeMonths).toEqual(["2027-01", "2026-12"]);
    expect(remaining.pendingDeleteMonths).toEqual([]);
    expect(
      (await t.AUDIT_LOG_DO.getByName(globalAuditShardName("2026-10")).listAuditLogs()).items,
    ).toEqual([]);
  });

  it("supports writeToApp: false (e.g. app.deleted) and retains global history after RegistryDO.deleteApp()", async () => {
    const registry = t.REGISTRY.getByName(REGISTRY_DO_NAME);
    const app = await registry.ensureApp({
      clientId: "https://ephemeral.example",
      origin: "https://ephemeral.example",
      name: "Ephemeral",
      ownerEmail: SUPERADMIN,
    });

    // ensureApp is idempotent and logs app.created exactly once
    await registry.ensureApp({
      clientId: "https://ephemeral.example",
      origin: "https://ephemeral.example",
      name: "Ephemeral",
      ownerEmail: SUPERADMIN,
    });

    const appBeforeDelete = await queryAppAuditLogs(app.id);
    expect(appBeforeDelete.items.map((e) => e.action)).toEqual(["app.created"]);

    await registry.deleteApp(app.id);
    vi.advanceTimersByTime(100);

    // After deleteApp, per-app audit shards are cleared, and logging app.deleted with
    // writeToApp: false records it only in the global shard without recreating per-app shards.
    await recordAuditLog({
      action: "app.deleted",
      category: "app",
      app: { id: app.id, name: app.name, origin: app.origin },
      writeToApp: false,
      actor: { type: "user", id: "u_super", email: SUPERADMIN },
      target: { type: "app", id: app.id, label: app.name },
    });

    expect((await queryAppAuditLogs(app.id)).items).toEqual([]);

    const globalForDeleted = await queryGlobalAuditLogs({ appId: app.id });
    expect(globalForDeleted.items.map((e) => e.action)).toEqual(["app.deleted", "app.created"]);
  });

  it("supports category, action, search (escaping LIKE wildcards), and same-ms cursor pagination", async () => {
    const app = { id: "app_p", name: "Paginated", origin: "https://paginated.example" };

    // Record 3 events in the exact same millisecond to verify tie-breaking on (createdAt, id)
    const sameTsEntries = [];
    for (let i = 0; i < 3; i++) {
      const e = await recordAuditLog({
        action: i === 1 ? "impersonation.started" : "member.status_changed",
        category: i === 1 ? "impersonation" : "member",
        app,
        actor: { type: "user", id: "u_admin", email: "admin@paginated.example" },
        target: {
          type: "member",
          id: `mem_${i}`,
          label: i === 2 ? "100%_real@example.com" : `user${i}@example.com`,
        },
      });
      sameTsEntries.push(e!);
    }

    vi.advanceTimersByTime(500);
    const newer = await recordAuditLog({
      action: "org.created",
      category: "org",
      app,
      actor: { type: "user", id: "u_admin", email: "admin@paginated.example" },
      target: { type: "org", id: "org_1", label: "Acme Corp" },
      orgId: "org_1",
    });

    const page1 = await queryAppAuditLogs(app.id, { limit: 2 });
    expect(page1.items).toHaveLength(2);
    expect(page1.items[0].id).toBe(newer!.id);
    expect(page1.nextCursor).not.toBeNull();

    const page2 = await queryAppAuditLogs(app.id, { limit: 2, before: page1.nextCursor });
    expect(page2.items).toHaveLength(2);
    expect(page2.nextCursor).toBeNull();

    const allIds = [...page1.items, ...page2.items].map((e) => e.id);
    expect(new Set(allIds).size).toBe(4);
    expect(allIds).toContain(newer!.id);
    for (const e of sameTsEntries) expect(allIds).toContain(e.id);

    const imp = await queryAppAuditLogs(app.id, { category: "impersonation" });
    expect(imp.items.map((e) => e.action)).toEqual(["impersonation.started"]);

    const orgCreated = await queryAppAuditLogs(app.id, { action: "org.created" });
    expect(orgCreated.items).toHaveLength(1);
    expect(orgCreated.items[0].orgId).toBe("org_1");

    // Search with SQL LIKE special chars (% and _) must match literally
    const wildcardSearch = await queryAppAuditLogs(app.id, { search: "100%_real" });
    expect(wildcardSearch.items).toHaveLength(1);
    expect(wildcardSearch.items[0].targetLabel).toBe("100%_real@example.com");

    // Case-insensitive search
    const ciSearch = await queryAppAuditLogs(app.id, { search: "ACME CORP" });
    expect(ciSearch.items).toHaveLength(1);
    expect(ciSearch.items[0].id).toBe(newer!.id);
  });

  it("prunes oldest entries beyond maxRows inside an AuditLogDO shard", async () => {
    const shard = t.AUDIT_LOG_DO.getByName(globalAuditShardName("2026-12"));

    for (let i = 1; i <= 5; i++) {
      vi.advanceTimersByTime(100);
      await shard.appendAuditLog(
        {
          id: `aud_${i}`,
          appId: "app_prune",
          appName: "Prune",
          appOrigin: "https://prune.example",
          action: `event.${i}`,
          category: "app",
          actorType: "system",
          actorId: null,
          actorEmail: null,
          actorLabel: null,
          targetType: null,
          targetId: null,
          targetLabel: null,
          orgId: null,
          ipCountry: null,
          userAgent: null,
          metadata: {},
          createdAt: Date.now(),
        },
        3,
      );
    }

    expect((await shard.listAuditLogs()).items.map((e) => e.id)).toEqual([
      "aud_5",
      "aud_4",
      "aud_3",
    ]);
  });

  it("queries impersonation events by target user across apps, supports idempotent ids, and fails closed", async () => {
    const startA = await recordAuditLog({
      action: "impersonation.started",
      category: "impersonation",
      app: { id: "app_a", name: "Alpha", origin: "https://alpha.example" },
      actor: { type: "user", id: "u_admin", email: "admin@alpha.example" },
      target: { type: "user", id: "u_target", label: "victim@example.com" },
      metadata: {
        impersonation_id: "imp_1",
        kind: "user",
        actor_role: "app_admin",
        expires_at: 2_000_000_000_000,
      },
    });

    vi.advanceTimersByTime(1000);

    await recordAuditLog({
      action: "impersonation.started",
      category: "impersonation",
      app: { id: "app_b", name: "Beta", origin: "https://beta.example" },
      actor: { type: "user", id: "u_super", email: SUPERADMIN },
      target: { type: "user", id: "u_other", label: "other@example.com" },
      metadata: {
        impersonation_id: "imp_2",
        kind: "user",
        actor_role: "superadmin",
        expires_at: 2_000_000_000_000,
      },
    });

    vi.advanceTimersByTime(1000);

    const endB = await recordAuditLog({
      action: "impersonation.ended",
      category: "impersonation",
      app: { id: "app_b", name: "Beta", origin: "https://beta.example" },
      actor: { type: "system" },
      target: { type: "user", id: "u_target", label: "victim@example.com" },
      metadata: { impersonation_id: "imp_3", reason: "actor_not_admin" },
    });

    const forTarget = await queryGlobalAuditLogs({
      category: "impersonation",
      targetType: "user",
      targetId: "u_target",
    });
    expect(forTarget.items.map((e) => e.id)).toEqual([endB!.id, startA!.id]);
    expect(forTarget.items.map((e) => e.appId)).toEqual(["app_b", "app_a"]);

    // Fail-closed contract: returns null if DO write throws, and does not send to Basin
    const sentToBasin: unknown[] = [];
    (getEnv() as BouncerEnv).AUDIT_LOG_STREAM = {
      async send(records) {
        sentToBasin.push(...records);
      },
    };

    const currentShard = t.AUDIT_LOG_DO.getByName(
      globalAuditShardName(auditMonthKey(Date.now())),
    );
    const spy = vi
      .spyOn(currentShard, "appendAuditLog")
      .mockRejectedValueOnce(new Error("storage down"));
    const consoleSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    const failed = await recordAuditLog({
      action: "impersonation.started",
      category: "impersonation",
      app: { id: "app_a", name: "Alpha", origin: "https://alpha.example" },
      actor: { type: "user", id: "u_admin", email: "admin@alpha.example" },
      target: { type: "user", id: "u_target", label: "victim@example.com" },
    });
    expect(failed).toBeNull();
    expect(sentToBasin).toHaveLength(0);
    spy.mockRestore();
    consoleSpy.mockRestore();

    // Idempotent retry with caller-supplied id writes only one row in both shards
    const retryInput = {
      id: "aud_imp_end_imp_42",
      action: "impersonation.ended",
      category: "impersonation" as const,
      app: { id: "app_a", name: "Alpha", origin: "https://alpha.example" },
      actor: { type: "system" as const },
      target: { type: "user", id: "u_target", label: "victim@example.com" },
      metadata: { impersonation_id: "imp_42", reason: "stopped" },
    };
    const first = await recordAuditLog(retryInput);
    vi.advanceTimersByTime(500);
    const second = await recordAuditLog(retryInput);
    expect(first?.id).toBe("aud_imp_end_imp_42");
    expect(second?.id).toBe("aud_imp_end_imp_42");

    const regMatches = (await queryGlobalAuditLogs({ action: "impersonation.ended" })).items.filter(
      (e) => e.id === "aud_imp_end_imp_42",
    );
    const appMatches = (
      await queryAppAuditLogs("app_a", { action: "impersonation.ended" })
    ).items.filter((e) => e.id === "aud_imp_end_imp_42");
    expect(regMatches).toHaveLength(1);
    expect(appMatches).toHaveLength(1);
    expect(regMatches[0].createdAt).toBe(first!.createdAt);
  });

  it("tees events asynchronously to Basin AUDIT_LOG_STREAM matching audit-logs.schema.json and tolerates stream failures", async () => {
    const schemaJson = JSON.parse(
      readFileSync(resolve(process.cwd(), "basin/audit-logs.schema.json"), "utf8"),
    ) as { fields: Array<{ name: string; type: string; required: boolean }> };

    const received: Record<string, unknown>[] = [];
    const bgTasks: Promise<unknown>[] = [];
    const env = getEnv();
    env.AUDIT_LOG_STREAM = {
      async send(records) {
        received.push(...records);
      },
    } satisfies AuditLogStream;

    const entry = {
      id: "aud_basin_1",
      appId: "app_1",
      appName: "Demo",
      appOrigin: "https://demo.example",
      action: "member.invited",
      category: "member" as const,
      actorType: "user" as const,
      actorId: "u_1",
      actorEmail: "admin@demo.example",
      actorLabel: "admin@demo.example",
      targetType: "member",
      targetId: null,
      targetLabel: "user@demo.example",
      orgId: null,
      ipCountry: "US",
      userAgent: "TestUA",
      metadata: { notifyEmail: true },
      createdAt: Date.now(),
    };

    const persisted = await persistAuditLogEntry(env, entry, {
      waitUntil: (p) => bgTasks.push(p),
    });
    expect(persisted).toEqual(entry);
    await Promise.all(bgTasks);

    expect(received).toHaveLength(1);
    expect(received[0]).toEqual(toBasinAuditEvent(entry));

    // Verify exact 1:1 field match with basin/audit-logs.schema.json
    const schemaFieldNames = schemaJson.fields.map((f) => f.name).sort();
    expect(Object.keys(received[0]).sort()).toEqual(schemaFieldNames);
    for (const f of schemaJson.fields) {
      if (f.required) {
        expect(received[0][f.name]).not.toBeNull();
        expect(received[0][f.name]).not.toBeUndefined();
      }
    }

    // Basin stream error must never fail the hot DO write
    const consoleSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    const failBg: Promise<unknown>[] = [];
    env.AUDIT_LOG_STREAM = {
      async send() {
        throw new Error("basin offline");
      },
    };
    const okDespiteBasinError = await persistAuditLogEntry(
      env,
      { ...entry, id: "aud_basin_2" },
      { waitUntil: (p) => failBg.push(p) },
    );
    expect(okDespiteBasinError?.id).toBe("aud_basin_2");
    await Promise.all(failBg);
    expect(consoleSpy).toHaveBeenCalled();
    consoleSpy.mockRestore();
  });

  it("helpers sanitize metadata, extract request context, and project app API responses without PII", async () => {
    const req = new Request("https://bouncer.example/", {
      headers: {
        "cf-ipcountry": "DE",
        "user-agent": "X".repeat(300),
      },
    });
    const meta = extractRequestAuditMeta(req);
    expect(meta.ipCountry).toBe("DE");
    expect(meta.userAgent).toHaveLength(240);

    expect(
      sanitizeAuditMetadata({
        ok: true,
        count: 3,
        empty: null,
        dropped: undefined,
        long: "a".repeat(600),
      }),
    ).toEqual({
      ok: true,
      count: 3,
      empty: null,
      long: "a".repeat(500),
    });

    expect(
      auditActorFromApiContext({
        app: { id: "app_1", name: "App", origin: "https://app.example" },
        user: null,
      }),
    ).toEqual({ type: "app", id: "app_1", email: null, label: "https://app.example" });

    expect(
      auditActorFromApiContext({
        app: { id: "app_1", name: "App", origin: "https://app.example" },
        user: { id: "u_9", email: "alice@app.example" },
      }),
    ).toEqual({ type: "user", id: "u_9", email: "alice@app.example", label: "alice@app.example" });

    const scope = { pairwiseSecret: "test-secret-bytes", appClientId: "https://app.example" };
    const expectedActorSub = await computePairwiseSub(
      scope.pairwiseSecret,
      scope.appClientId,
      "u_1",
    );
    const expectedTargetSub = await computePairwiseSub(
      scope.pairwiseSecret,
      scope.appClientId,
      "u_2",
    );

    const orgSerialized = await serializeAppApiAuditLog(
      {
        id: "aud_1",
        appId: "app_1",
        appName: "App",
        appOrigin: "https://app.example",
        action: "org.created",
        category: "org",
        actorType: "user",
        actorId: "u_1",
        actorEmail: "a@b.com",
        actorLabel: "a@b.com",
        targetType: "org",
        targetId: "org_1",
        targetLabel: "Acme",
        orgId: "org_1",
        ipCountry: "US",
        userAgent: "UA",
        metadata: { slug: "acme" },
        createdAt: 1234,
      },
      scope,
    );
    expect(orgSerialized).toEqual({
      object: "audit_log",
      id: "aud_1",
      app_id: "app_1",
      app_name: "App",
      app_origin: "https://app.example",
      action: "org.created",
      category: "org",
      actor: { type: "user", id: expectedActorSub, label: expectedActorSub },
      target: { type: "org", id: "org_1", label: "Acme" },
      org_id: "org_1",
      ip_country: "US",
      user_agent: "UA",
      metadata: { slug: "acme" },
      created_at: 1234,
    });
    expect("email" in orgSerialized.actor).toBe(false);

    // Target user / member entries must never disclose raw emails, email domains, or platform-wide u_ IDs
    const memberSerialized = await serializeAppApiAuditLog(
      {
        id: "aud_2",
        appId: "app_1",
        appName: "App",
        appOrigin: "https://app.example",
        action: "member.invited",
        category: "member",
        actorType: "user",
        actorId: "u_1",
        actorEmail: "admin@app.example",
        actorLabel: "admin@app.example",
        targetType: "member",
        targetId: "u_2",
        targetLabel: "victim@acme-secret.example",
        orgId: null,
        ipCountry: null,
        userAgent: null,
        metadata: { notifyEmail: true, note: "Private note: call victim@acme-secret.example" },
        createdAt: 1235,
      },
      scope,
    );
    expect(memberSerialized.target).toEqual({
      type: "member",
      id: expectedTargetSub,
      label: null,
    });
    expect(JSON.stringify(memberSerialized)).not.toContain("acme-secret.example");
    // Free-form admin invitation notes must never be disclosed to apps via metadata
    expect(memberSerialized.metadata).toEqual({ notifyEmail: true });
    expect("note" in memberSerialized.metadata).toBe(false);

    // org_member updates/removals must also omit email/domain labels (auto-domain privacy contract)
    const orgMemberSerialized = await serializeAppApiAuditLog(
      {
        id: "aud_3",
        appId: "app_1",
        appName: "App",
        appOrigin: "https://app.example",
        action: "org.member_updated",
        category: "org",
        actorType: "app",
        actorId: "app_1",
        actorEmail: null,
        actorLabel: "https://app.example",
        targetType: "org_member",
        targetId: "omem_123",
        targetLabel: "coworker@private-work-domain.test",
        orgId: "org_1",
        ipCountry: null,
        userAgent: null,
        metadata: { orgName: "Work", status: "active", roles: "member" },
        createdAt: 1236,
      },
      scope,
    );
    expect(orgMemberSerialized.target).toEqual({
      type: "org_member",
      id: "omem_123",
      label: null,
    });
    expect(JSON.stringify(orgMemberSerialized)).not.toContain("private-work-domain.test");

    // publicSearchOnly must not allow probing hidden user emails or platform-wide u_ IDs
    await recordAuditLog({
      action: "member.invited",
      category: "member",
      app: { id: "app_priv", name: "Priv", origin: "https://priv.example" },
      actor: { type: "user", id: "u_secret_actor", email: "hidden-actor@secret.test" },
      target: { type: "member", id: "u_secret_target", label: "hidden-target@secret.test" },
      orgId: "org_visible",
    });
    expect(
      (await queryAppAuditLogs("app_priv", { search: "hidden-actor@secret.test", publicSearchOnly: true })).items,
    ).toHaveLength(0);
    expect(
      (await queryAppAuditLogs("app_priv", { search: "hidden-target@secret.test", publicSearchOnly: true })).items,
    ).toHaveLength(0);
    expect(
      (await queryAppAuditLogs("app_priv", { search: "u_secret_actor", publicSearchOnly: true })).items,
    ).toHaveLength(0);
    expect(
      (await queryAppAuditLogs("app_priv", { search: "u_secret_target", publicSearchOnly: true })).items,
    ).toHaveLength(0);
    expect(
      (await queryAppAuditLogs("app_priv", { search: "org_visible", publicSearchOnly: true })).items,
    ).toHaveLength(1);
    expect(
      (await queryAppAuditLogs("app_priv", { search: "member.invited", publicSearchOnly: true })).items,
    ).toHaveLength(1);
  });

  it("preserves per-app audit logs when RegistryDO.deleteApp is refused for a disabled private app", async () => {
    const registry = t.REGISTRY.getByName(REGISTRY_DO_NAME);
    const app = await registry.ensureApp({
      clientId: "urn:bouncer:private:test-disabled-app",
      origin: "https://private.example",
      name: "Private App",
      ownerEmail: SUPERADMIN,
    });
    await t.APP_DO.getByName(app.id).disablePrivateApp();

    await expect(registry.deleteApp(app.id)).rejects.toThrow(/disabled/i);

    // Per-app audit history must remain completely intact after a refused deletion
    expect((await queryAppAuditLogs(app.id)).items.map((e) => e.action)).toEqual(["app.created"]);
  });

  it("pins canonical immutable payloads for idempotent retries across UTC month-end and partial shard failures, and archives to Basin once", async () => {
    const env = getEnv();
    const sentToBasin: Array<{ id: string; actor_id: string | null; metadata_json: string }> = [];
    const bgTasks: Promise<unknown>[] = [];
    env.AUDIT_LOG_STREAM = {
      async send(records) {
        sentToBasin.push(
          ...(records as Array<{ id: string; actor_id: string | null; metadata_json: string }>),
        );
      },
    };

    // First attempt right before UTC year/month rollover: global succeeds, app shard fails
    const originalTs = Date.UTC(2026, 11, 31, 23, 59, 59, 900); // 2026-12
    vi.setSystemTime(originalTs);
    const appDecShard = t.AUDIT_LOG_DO.getByName(appAuditShardName("app_roll", "2026-12"));
    const failOnce = vi
      .spyOn(appDecShard, "appendAuditLog")
      .mockRejectedValueOnce(new Error("transient app shard failure"));
    const errSpy = vi.spyOn(console, "error").mockImplementation(() => {});

    const firstEntry = {
      id: "aud_org_del_rollover_1",
      appId: "app_roll",
      appName: "Rollover",
      appOrigin: "https://roll.example",
      action: "org.deleted",
      category: "org" as const,
      actorType: "user" as const,
      actorId: "u_admin_1",
      actorEmail: "admin1@roll.example",
      actorLabel: "admin1@roll.example",
      targetType: "org",
      targetId: "org_roll_1",
      targetLabel: "Acme Corp",
      orgId: "org_roll_1",
      ipCountry: "US",
      userAgent: "UA1",
      metadata: { slug: "acme-corp" },
      createdAt: originalTs,
    };

    const firstAttempt = await persistAuditLogEntry(env, firstEntry, {
      idempotent: true,
      waitUntil: (p) => bgTasks.push(p),
    });
    expect(firstAttempt).toBeNull();
    expect(sentToBasin).toHaveLength(0);
    failOnce.mockRestore();
    errSpy.mockRestore();

    // Retry arrives AFTER UTC month rollover into 2027-01 from a SECOND admin after org config is gone
    const retryTs = Date.UTC(2027, 0, 1, 0, 0, 2, 0); // 2027-01
    vi.setSystemTime(retryTs);
    const retryEntry = {
      ...firstEntry,
      actorId: "u_admin_2",
      actorEmail: "admin2@roll.example",
      actorLabel: "admin2@roll.example",
      targetLabel: "org_roll_1",
      metadata: {},
      createdAt: retryTs,
    };

    const secondAttempt = await persistAuditLogEntry(env, retryEntry, {
      idempotent: true,
      waitUntil: (p) => bgTasks.push(p),
    });
    expect(secondAttempt).toEqual(firstEntry);

    // Third redundant retry in 2027-01 must also return the canonical 2026-12 record without duplicating
    vi.advanceTimersByTime(5000);
    const thirdAttempt = await persistAuditLogEntry(env, retryEntry, {
      idempotent: true,
      waitUntil: (p) => bgTasks.push(p),
    });
    expect(thirdAttempt).toEqual(firstEntry);
    await Promise.all(bgTasks);

    // Both global and app copies must hold the ORIGINAL immutable actor, label, metadata, and timestamp
    const globalRows = (await queryGlobalAuditLogs({ action: "org.deleted" })).items;
    const appRows = (await queryAppAuditLogs("app_roll", { action: "org.deleted" })).items;
    expect(globalRows).toEqual([firstEntry]);
    expect(appRows).toEqual([firstEntry]);
    expect(
      (await t.AUDIT_LOG_DO.getByName(globalAuditShardName("2027-01")).listAuditLogs()).items,
    ).toEqual([]);
    expect(
      (await t.AUDIT_LOG_DO.getByName(appAuditShardName("app_roll", "2027-01")).listAuditLogs()).items,
    ).toEqual([]);

    // Basin must receive the repaired event EXACTLY ONCE with the canonical payload
    const archivedForEvent = sentToBasin.filter((r) => r.id === "aud_org_del_rollover_1");
    expect(archivedForEvent).toHaveLength(1);
    expect(archivedForEvent[0].actor_id).toBe("u_admin_1");
    expect(JSON.parse(archivedForEvent[0].metadata_json)).toEqual({ slug: "acme-corp" });
  });

  it("retries failed Basin cold-archive sends via AuditLogDO alarm and marks archived only after delivery", async () => {
    const env = getEnv();
    const sentToBasin: Array<{ id: string }> = [];
    const bgTasks: Promise<unknown>[] = [];
    let basinOnline = false;
    const mockStream: AuditLogStream = {
      async send(records) {
        if (!basinOnline) throw new Error("basin temporarily unreachable");
        sentToBasin.push(...(records as Array<{ id: string }>));
      },
    };
    env.AUDIT_LOG_STREAM = mockStream;
    (t.env as BouncerEnv).AUDIT_LOG_STREAM = mockStream;
    const errSpy = vi.spyOn(console, "error").mockImplementation(() => {});

    const entry = {
      id: "aud_basin_retry_1",
      appId: "app_basin",
      appName: "BasinRetry",
      appOrigin: "https://basin.example",
      action: "org.deleted",
      category: "org" as const,
      actorType: "user" as const,
      actorId: "u_admin_1",
      actorEmail: "admin@basin.example",
      actorLabel: "admin@basin.example",
      targetType: "org",
      targetId: "org_b1",
      targetLabel: "Basin Org",
      orgId: "org_b1",
      ipCountry: "US",
      userAgent: "UA",
      metadata: { slug: "basin-org" },
      createdAt: Date.now(),
    };

    // Hot write succeeds even though Basin fails; delivery intent was persisted BEFORE the first
    // send, so even if the background send is aborted or rejects, the alarm is already armed.
    let dropBgWork = true;
    const res = await persistAuditLogEntry(env, entry, {
      idempotent: true,
      waitUntil: (p) => {
        if (!dropBgWork) bgTasks.push(p);
        else void p.catch(() => {});
      },
    });
    expect(res).toEqual(entry);
    // Alarm must already be armed synchronously on return, before background work settles
    expect(await t.AUDIT_LOG_DO.alarmAt(globalAuditIndexName())).not.toBeNull();
    expect(sentToBasin).toHaveLength(0);
    dropBgWork = false;

    // Basin recovers -> firing index:global alarm delivers the event and marks it archived
    basinOnline = true;
    errSpy.mockRestore();
    await t.AUDIT_LOG_DO.fireAlarm(globalAuditIndexName());
    expect(sentToBasin.filter((r) => r.id === "aud_basin_retry_1")).toHaveLength(1);
    expect(await t.AUDIT_LOG_DO.alarmAt(globalAuditIndexName())).toBeNull();

    // Subsequent idempotent retry must NOT re-send now that Basin acknowledged delivery
    const bg2: Promise<unknown>[] = [];
    await persistAuditLogEntry(env, entry, {
      idempotent: true,
      waitUntil: (p) => bg2.push(p),
    });
    await Promise.all(bg2);
    expect(sentToBasin.filter((r) => r.id === "aud_basin_retry_1")).toHaveLength(1);
  });

  it("preserves original actor, org metadata, and timestamp on OrgDO.destroy() tombstone across interrupted retries", async () => {
    const orgStub = t.ORG_DO.getByName("org_interrupted");
    await orgStub.init({
      id: "org_interrupted",
      appId: "app_org_del",
      name: "Original Corp",
      slug: "original-corp",
      domains: [],
      autoJoinDomains: false,
      metadata: {},
      createdAt: Date.now(),
    });
    await orgStub.registerMemberRef({
      email: "member@example.com",
      membershipKey: "app_org_del:org_interrupted:member@example.com",
      userId: "u_mem_1",
    });

    // Fail membership cleanup on Admin 1's first delete attempt after tombstone commits
    const memberStub = t.MEMBERSHIP_DO.getByName(
      "app_org_del:org_interrupted:member@example.com",
    );
    const failOnce = vi
      .spyOn(memberStub, "removeOrgMembership")
      .mockRejectedValueOnce(new Error("transient membership cleanup error"));

    const originalTs = Date.now();
    await expect(
      orgStub.destroy({
        actorType: "user",
        actorId: "u_admin_1",
        actorEmail: "admin1@example.com",
        actorLabel: "admin1@example.com",
        ipCountry: "US",
        userAgent: "Admin1-UA",
      }),
    ).rejects.toThrow("transient membership cleanup error");
    failOnce.mockRestore();

    // Admin 2 retries deletion later: returned tombstone must still attribute deletion to Admin 1
    vi.advanceTimersByTime(60_000);
    const resumed = await orgStub.destroy({
      actorType: "user",
      actorId: "u_admin_2",
      actorEmail: "admin2@example.com",
      actorLabel: "admin2@example.com",
      ipCountry: "DE",
      userAgent: "Admin2-UA",
    });
    expect(resumed).toEqual({
      org: {
        id: "org_interrupted",
        appId: "app_org_del",
        name: "Original Corp",
        slug: "original-corp",
      },
      at: originalTs,
      audit: {
        actorType: "user",
        actorId: "u_admin_1",
        actorEmail: "admin1@example.com",
        actorLabel: "admin1@example.com",
        ipCountry: "US",
        userAgent: "Admin1-UA",
      },
    });
  });

  it("refuses backdated hot writes older than the retention cutoff without recreating unindexed shards", async () => {
    const env = getEnv();
    const sentToBasin: unknown[] = [];
    env.AUDIT_LOG_STREAM = {
      async send(records) {
        sentToBasin.push(...records);
      },
    };

    vi.setSystemTime(Date.UTC(2027, 5, 10, 12, 0, 0)); // 2027-06 (cutoff = 2026-07)
    const expiredTs = Date.UTC(2025, 0, 15, 12, 0, 0); // 2025-01 (< cutoff)
    const rejected = await recordAuditLog({
      action: "org.created",
      category: "org",
      app: { id: "app_backdated", name: "Backdated", origin: "https://old.example" },
      actor: { type: "system" },
      createdAt: expiredTs,
    });
    expect(rejected).toBeNull();
    expect(
      (await t.AUDIT_LOG_DO.getByName(globalAuditShardName("2025-01")).listAuditLogs()).items,
    ).toEqual([]);
    expect(
      (await t.AUDIT_LOG_DO.getByName(appAuditShardName("app_backdated", "2025-01")).listAuditLogs())
        .items,
    ).toEqual([]);
    expect(sentToBasin).toHaveLength(0);
  });

  it("keeps RegistryDO clean and drains per-app audit shards via AuditLogDO alarm on transient cleanup failures", async () => {
    const registry = t.REGISTRY.getByName(REGISTRY_DO_NAME);
    const app = await registry.ensureApp({
      clientId: "https://retry-del.example",
      origin: "https://retry-del.example",
      name: "RetryDelete",
      ownerEmail: SUPERADMIN,
    });

    // Simulate a transient failure when destroying the per-app monthly shard
    const shardName = appAuditShardName(app.id, auditMonthKey(Date.now()));
    const appShard = t.AUDIT_LOG_DO.getByName(shardName);
    const failDestroy = vi
      .spyOn(appShard, "destroyShard")
      .mockRejectedValueOnce(new Error("transient shard error"));
    const errSpy = vi.spyOn(console, "error").mockImplementation(() => {});

    await registry.deleteApp(app.id);
    failDestroy.mockRestore();
    errSpy.mockRestore();

    // Registry row is already gone so ensureApp cannot resurrect the deleted app ID
    expect(await registry.getAppById(app.id)).toBeNull();
    const recreated = await registry.ensureApp({
      clientId: "https://retry-del.example",
      origin: "https://retry-del.example",
      name: "RetryDelete",
      ownerEmail: SUPERADMIN,
    });
    expect(recreated.id).not.toBe(app.id);

    // AuditLogDO alarm on index:app:<appId> is armed and drains + tombstones the shard on fire
    const appIndex = appAuditIndexName(app.id);
    expect(await t.AUDIT_LOG_DO.alarmAt(appIndex)).not.toBeNull();
    await t.AUDIT_LOG_DO.fireAlarm(appIndex);
    expect(await t.AUDIT_LOG_DO.alarmAt(appIndex)).toBeNull();
    expect((await appShard.listAuditLogs()).items).toEqual([]);

    // Also test full AUDIT_LOG_DO outage when markAppDeleted fails: RegistryDO keeps the
    // cleanup job durably in pending_audit_cleanups and retries via RegistryDO.alarm()
    const app2 = await registry.ensureApp({
      clientId: "https://retry-del-2.example",
      origin: "https://retry-del-2.example",
      name: "RetryDelete2",
      ownerEmail: SUPERADMIN,
    });
    const app2IndexStub = t.AUDIT_LOG_DO.getByName(appAuditIndexName(app2.id));
    const failMark = vi
      .spyOn(app2IndexStub, "markAppDeleted")
      .mockRejectedValueOnce(new Error("audit namespace outage"));
    const errSpy2 = vi.spyOn(console, "error").mockImplementation(() => {});

    await registry.deleteApp(app2.id);
    failMark.mockRestore();
    errSpy2.mockRestore();

    expect(await registry.getAppById(app2.id)).toBeNull();
    const registryAlarm = await t.REGISTRY.alarmAt(REGISTRY_DO_NAME);
    expect(registryAlarm).not.toBeNull();
    vi.setSystemTime(registryAlarm!);
    await t.REGISTRY.fireAlarm(REGISTRY_DO_NAME);
    expect(await t.REGISTRY.alarmAt(REGISTRY_DO_NAME)).toBeNull();
    expect((await queryAppAuditLogs(app2.id)).items).toEqual([]);
  });

  it("enforces UTC 12-month calendar cutoff on inactive apps and retries failed shard deletions", async () => {
    expect(auditRetentionCutoffMonth(Date.UTC(2027, 11, 1), 12)).toBe("2027-01");
    expect(auditRetentionCutoffMonth(Date.UTC(2026, 2, 15), 12)).toBe("2025-04");

    // Write one event for an app in Jan 2026, then leave the app completely idle for >12 months
    vi.setSystemTime(Date.UTC(2026, 0, 10, 12, 0, 0));
    await recordAuditLog({
      action: "org.created",
      category: "org",
      app: { id: "app_idle", name: "Idle", origin: "https://idle.example" },
      actor: { type: "system" },
    });

    // Advance 13 months to Feb 2027: fail destroyShard once to verify pending delete is retried
    vi.setSystemTime(Date.UTC(2027, 1, 5, 12, 0, 0));
    const idleJanShard = t.AUDIT_LOG_DO.getByName(appAuditShardName("app_idle", "2026-01"));
    const failDestroy = vi
      .spyOn(idleJanShard, "destroyShard")
      .mockRejectedValueOnce(new Error("storage blip"));
    const errSpy = vi.spyOn(console, "error").mockImplementation(() => {});

    const bg1: Promise<unknown>[] = [];
    const read1 = await queryAppAuditLogs("app_idle", {}, { waitUntil: (p) => bg1.push(p) });
    expect(read1.items).toEqual([]);
    await Promise.all(bg1);

    // Month must still be tracked in `deleting` state until destroyShard actually succeeds
    const indexStub = t.AUDIT_LOG_DO.getByName(appAuditIndexName("app_idle"));
    const cutoff = auditRetentionCutoffMonth(Date.now());
    expect((await indexStub.listMonths(cutoff)).pendingDeleteMonths).toEqual(["2026-01"]);

    failDestroy.mockRestore();
    errSpy.mockRestore();

    // Next read retries and completes deletion cleanly
    const bg2: Promise<unknown>[] = [];
    const read2 = await queryAppAuditLogs("app_idle", {}, { waitUntil: (p) => bg2.push(p) });
    expect(read2.items).toEqual([]);
    await Promise.all(bg2);
    expect(await indexStub.listMonths(cutoff)).toEqual({
      activeMonths: [],
      pendingDeleteMonths: [],
      fenced: false,
    });
    expect((await idleJanShard.listAuditLogs()).items).toEqual([]);
  });

  it("fences late per-app writes across isolates after destroyAppAuditLogs and handles missing AUDIT_LOG_DO", async () => {
    const app = { id: "app_fenced", name: "Fenced", origin: "https://fenced.example" };
    await recordAuditLog({
      action: "org.created",
      category: "org",
      app,
      actor: { type: "system" },
    });

    await destroyAppAuditLogs(getEnv(), app.id);

    // Simulate a second isolate (different namespace proxy object -> cold in-memory shard cache)
    const freshIsolateEnv: BouncerEnv = {
      ...getEnv(),
      AUDIT_LOG_DO: {
        getByName: (name: string) => t.AUDIT_LOG_DO.getByName(name),
      } as unknown as BouncerEnv["AUDIT_LOG_DO"],
    };
    const lateEntry = {
      id: "aud_late_write",
      appId: app.id,
      appName: app.name,
      appOrigin: app.origin,
      action: "org.updated",
      category: "org" as const,
      actorType: "system" as const,
      actorId: null,
      actorEmail: null,
      actorLabel: null,
      targetType: null,
      targetId: null,
      targetLabel: null,
      orgId: null,
      ipCountry: null,
      userAgent: null,
      metadata: {},
      createdAt: Date.now(),
    };

    await persistAuditLogEntry(freshIsolateEnv, lateEntry);
    // Global retains history, while tombstoned per-app shard refuses late writes
    expect((await queryAppAuditLogs(app.id)).items).toEqual([]);
    expect((await queryGlobalAuditLogs({ appId: app.id })).items.map((e) => e.id)).toContain(
      "aud_late_write",
    );

    // Late write arriving in a brand-new unseen month (after month-end rollover) must also be
    // fenced BEFORE any row is stored in the new monthly app shard
    const nextMonthTs = Date.UTC(2027, 0, 1, 0, 1, 0);
    vi.setSystemTime(nextMonthTs);
    await persistAuditLogEntry(freshIsolateEnv, {
      ...lateEntry,
      id: "aud_late_next_month",
      createdAt: nextMonthTs,
    });
    expect(
      (await t.AUDIT_LOG_DO.getByName(appAuditShardName(app.id, "2027-01")).listAuditLogs()).items,
    ).toEqual([]);

    // Missing AUDIT_LOG_DO binding returns null cleanly instead of throwing
    const errSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    const brokenEnv = { ...getEnv(), AUDIT_LOG_DO: undefined as unknown as BouncerEnv["AUDIT_LOG_DO"] };
    expect(await persistAuditLogEntry(brokenEnv, lateEntry)).toBeNull();
    errSpy.mockRestore();
  });
});
