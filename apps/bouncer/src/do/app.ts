import { DurableObject } from "cloudflare:workers";
import { eq } from "drizzle-orm";
import { type DrizzleSqliteDODatabase, drizzle } from "drizzle-orm/durable-sqlite";
import { migrate } from "drizzle-orm/durable-sqlite/migrator";
import {
  type PolicyRoleConfig,
  emailMatchesAdminHashes,
  emailMatchesAllowedDomainHashes,
} from "@/lib/policy";
import migrations from "./migrations/app/migrations.js";
import * as schema from "./schema/app";
import {
  type AccessDecision,
  type AppRecord,
  type MembershipRecord,
  type MembershipRole,
  type MembershipStatus,
  REGISTRY_DO_NAME,
  membershipDoKey,
} from "./types";

const DEFAULT_POLICY_CONFIG: PolicyRoleConfig = {
  allowedDomainHashes: [],
  waitlistMode: "bouncer",
  orgs: false,
  defaultRole: "member",
  multipleRoles: false,
  roles: {},
};

function parsePolicyConfig(raw: string | null | undefined): PolicyRoleConfig {
  if (!raw) return DEFAULT_POLICY_CONFIG;
  try {
    const parsed = JSON.parse(raw) as Partial<PolicyRoleConfig>;
    return {
      allowedDomainHashes: Array.isArray(parsed.allowedDomainHashes)
        ? parsed.allowedDomainHashes.filter((h): h is string => typeof h === "string")
        : [],
      waitlistMode: parsed.waitlistMode === "app" ? "app" : "bouncer",
      orgs: Boolean(parsed.orgs),
      defaultRole: parsed.defaultRole || "member",
      multipleRoles: Boolean(parsed.multipleRoles),
      roles: parsed.roles && typeof parsed.roles === "object" ? parsed.roles : {},
    };
  } catch {
    return DEFAULT_POLICY_CONFIG;
  }
}

function toAppRecord(row: typeof schema.appConfig.$inferSelect): AppRecord {
  return {
    id: row.id,
    origin: row.origin,
    policyHash: row.policyHash,
    activeConfigId: row.activeConfigId ?? null,
    adminHashes: JSON.parse(row.adminHashes || "[]") as string[],
    policyConfig: parsePolicyConfig(row.policyJson),
    name: row.name,
    accessMode: row.accessMode === "waitlist" ? "waitlist" : "open",
    allowRememberMe: row.allowRememberMe === 1,
    ownerUserId: row.ownerUserId,
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
  };
}

const STATUS_ORDER: Record<MembershipStatus, number> = {
  waitlisted: 0,
  approved: 1,
  denied: 2,
};

export interface AppOrgRefRecord {
  orgId: string;
  name: string;
  slug: string;
  domains: string[];
  autoJoinDomains: boolean;
  createdAt: number;
}

/**
 * Per-app Durable Object keyed by `appId`.
 * Stores app configuration, `memberRefs` pointers to MembershipDO,
 * and `orgRefs` pointers to every OrgDO belonging to this app.
 */
export class AppDO extends DurableObject<Env> {
  private readonly db: DrizzleSqliteDODatabase<typeof schema>;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.db = drizzle(ctx.storage, { schema });
    ctx.blockConcurrencyWhile(async () => {
      await migrate(this.db, migrations);
    });
  }

  async init(input: {
    id: string;
    origin: string;
    policyHash: string;
    activeConfigId?: string | null;
    adminHashes: string[];
    policyConfig: PolicyRoleConfig;
    name: string;
    accessMode: "open" | "waitlist";
    allowRememberMe: boolean;
    ownerUserId: string;
    createdAt: number;
  }): Promise<AppRecord> {
    const existing = this.db.select().from(schema.appConfig).limit(1).get();
    if (existing) {
      return toAppRecord(existing);
    }

    this.db
      .insert(schema.appConfig)
      .values({
        id: input.id,
        origin: input.origin,
        policyHash: input.policyHash,
        activeConfigId: input.activeConfigId ?? null,
        adminHashes: JSON.stringify(input.adminHashes),
        policyJson: JSON.stringify(input.policyConfig),
        name: input.name,
        accessMode: input.accessMode,
        allowRememberMe: input.allowRememberMe ? 1 : 0,
        ownerUserId: input.ownerUserId,
        createdAt: input.createdAt,
        updatedAt: input.createdAt,
      })
      .run();

    return {
      ...input,
      activeConfigId: input.activeConfigId ?? null,
      updatedAt: input.createdAt,
    };
  }

  async getConfig(): Promise<AppRecord | null> {
    const row = this.db.select().from(schema.appConfig).limit(1).get();
    return row ? toAppRecord(row) : null;
  }

  async updateConfig(input: { name: string; allowRememberMe: boolean }): Promise<AppRecord | null> {
    const existing = this.db.select().from(schema.appConfig).limit(1).get();
    if (!existing) return null;
    const now = Date.now();
    this.db
      .update(schema.appConfig)
      .set({
        name: input.name,
        allowRememberMe: input.allowRememberMe ? 1 : 0,
        updatedAt: now,
      })
      .where(eq(schema.appConfig.id, existing.id))
      .run();

    await this.env.REGISTRY.getByName(REGISTRY_DO_NAME).updateAppIndex({
      appId: existing.id,
      name: input.name,
      allowRememberMe: input.allowRememberMe,
      updatedAt: now,
    });

    return {
      ...toAppRecord(existing),
      name: input.name,
      allowRememberMe: input.allowRememberMe,
      updatedAt: now,
    };
  }

  async syncAdminHashes(adminHashes: string[]): Promise<AppRecord | null> {
    const existing = this.db.select().from(schema.appConfig).limit(1).get();
    if (!existing) return null;
    const uniqueSorted = Array.from(new Set(adminHashes.filter(Boolean))).sort();
    const now = Date.now();
    this.db
      .update(schema.appConfig)
      .set({
        adminHashes: JSON.stringify(uniqueSorted),
        updatedAt: now,
      })
      .where(eq(schema.appConfig.id, existing.id))
      .run();

    await this.env.REGISTRY.getByName(REGISTRY_DO_NAME).updateAppAdminHashes({
      appId: existing.id,
      adminHashes: uniqueSorted,
      updatedAt: now,
    });

    return {
      ...toAppRecord(existing),
      adminHashes: uniqueSorted,
      updatedAt: now,
    };
  }

  async syncActiveConfig(input: {
    activeConfigId: string;
    adminHashes: string[];
    policyConfig: PolicyRoleConfig;
    accessMode: "open" | "waitlist";
  }): Promise<AppRecord | null> {
    const existing = this.db.select().from(schema.appConfig).limit(1).get();
    if (!existing) return null;
    const uniqueSorted = Array.from(new Set(input.adminHashes.filter(Boolean))).sort();
    const now = Date.now();
    this.db
      .update(schema.appConfig)
      .set({
        activeConfigId: input.activeConfigId,
        adminHashes: JSON.stringify(uniqueSorted),
        policyJson: JSON.stringify(input.policyConfig),
        accessMode: input.accessMode,
        updatedAt: now,
      })
      .where(eq(schema.appConfig.id, existing.id))
      .run();

    await this.env.REGISTRY.getByName(REGISTRY_DO_NAME).updateAppActiveConfigIndex({
      appId: existing.id,
      activeConfigId: input.activeConfigId,
      adminHashes: uniqueSorted,
      policyConfig: input.policyConfig,
      accessMode: input.accessMode,
      updatedAt: now,
    });

    return {
      ...toAppRecord(existing),
      activeConfigId: input.activeConfigId,
      adminHashes: uniqueSorted,
      policyConfig: input.policyConfig,
      accessMode: input.accessMode,
      updatedAt: now,
    };
  }

  async registerMemberRef(input: {
    email: string;
    membershipKey: string;
    userId: string | null;
  }): Promise<void> {
    const email = input.email.trim().toLowerCase();
    const now = Date.now();
    this.db
      .insert(schema.memberRefs)
      .values({
        email,
        membershipKey: input.membershipKey,
        userId: input.userId,
        addedAt: now,
      })
      .onConflictDoUpdate({
        target: schema.memberRefs.email,
        set: {
          membershipKey: input.membershipKey,
          userId: input.userId,
        },
      })
      .run();
  }

  async removeMemberRef(email: string): Promise<void> {
    this.db
      .delete(schema.memberRefs)
      .where(eq(schema.memberRefs.email, email.trim().toLowerCase()))
      .run();
  }

  async listMembers(): Promise<MembershipRecord[]> {
    const refs = this.db.select().from(schema.memberRefs).all();
    if (refs.length === 0) return [];

    const records = await Promise.all(
      refs.map((ref) => this.env.MEMBERSHIP_DO.getByName(ref.membershipKey).get()),
    );

    const active: MembershipRecord[] = [];
    for (const r of records) {
      if (r !== null) {
        active.push({
          id: r.id,
          appId: r.appId,
          orgId: r.orgId ?? null,
          email: r.email,
          userId: r.userId,
          status: r.status,
          role: r.role,
          note: r.note,
          createdAt: r.createdAt,
          updatedAt: r.updatedAt,
        });
      }
    }
    active.sort((a, b) => {
      const orderDiff = STATUS_ORDER[a.status] - STATUS_ORDER[b.status];
      if (orderDiff !== 0) return orderDiff;
      return b.createdAt - a.createdAt;
    });
    return active;
  }

  async getCounts(): Promise<{ waitlistCount: number; approvedCount: number }> {
    const members = await this.listMembers();
    let waitlistCount = 0;
    let approvedCount = 0;
    for (const m of members) {
      if (m.status === "waitlisted") waitlistCount++;
      else if (m.status === "approved") approvedCount++;
    }
    return { waitlistCount, approvedCount };
  }

  async isPolicyAdmin(email: string, isSuperadmin: boolean): Promise<boolean> {
    if (isSuperadmin) return true;
    const cfg = await this.getConfig();
    if (!cfg || cfg.adminHashes.length === 0) return false;
    return emailMatchesAdminHashes(cfg.origin, email, cfg.adminHashes);
  }

  async getRoleForUser(email: string, isSuperadmin: boolean): Promise<MembershipRole> {
    if (await this.isPolicyAdmin(email, isSuperadmin)) return "admin";
    return this.getExplicitMemberRole(email, isSuperadmin);
  }

  async getExplicitMemberRole(email: string, isSuperadmin: boolean): Promise<MembershipRole> {
    if (isSuperadmin) return "admin";
    const cfg = await this.getConfig();
    if (!cfg) return "member";
    const key = membershipDoKey(cfg.id, email);
    const mem = await this.env.MEMBERSHIP_DO.getByName(key).get();
    return mem?.status === "approved" && mem.role === "admin" ? "admin" : "member";
  }

  async canUserManage(email: string, isSuperadmin: boolean): Promise<boolean> {
    return (await this.getRoleForUser(email, isSuperadmin)) === "admin";
  }

  async evaluateAccess(input: {
    userId: string;
    email: string;
    isSuperadmin: boolean;
  }): Promise<AccessDecision> {
    const cfg = await this.getConfig();
    if (!cfg) {
      throw new Error("App not initialized");
    }
    const [isPolicyAdmin, isDomainAllowed] = await Promise.all([
      this.isPolicyAdmin(input.email, input.isSuperadmin),
      emailMatchesAllowedDomainHashes(
        cfg.origin,
        input.email,
        cfg.policyConfig.allowedDomainHashes,
      ),
    ]);
    const key = membershipDoKey(cfg.id, input.email);
    return this.env.MEMBERSHIP_DO.getByName(key).evaluateAccess({
      appId: cfg.id,
      email: input.email,
      userId: input.userId,
      accessMode: cfg.accessMode,
      isPolicyAdmin,
      isDomainAllowed,
    });
  }

  async findMemberById(memberId: string): Promise<MembershipRecord | null> {
    const members = await this.listMembers();
    return members.find((m) => m.id === memberId) ?? null;
  }

  // --- Organization Pointer Refs ---

  async registerOrgRef(input: AppOrgRefRecord): Promise<void> {
    this.db
      .insert(schema.orgRefs)
      .values({
        orgId: input.orgId,
        name: input.name,
        slug: input.slug,
        domainsJson: JSON.stringify(input.domains),
        autoJoinDomains: input.autoJoinDomains ? 1 : 0,
        createdAt: input.createdAt,
      })
      .onConflictDoUpdate({
        target: schema.orgRefs.orgId,
        set: {
          name: input.name,
          slug: input.slug,
          domainsJson: JSON.stringify(input.domains),
          autoJoinDomains: input.autoJoinDomains ? 1 : 0,
        },
      })
      .run();
  }

  async removeOrgRef(orgId: string): Promise<void> {
    this.db.delete(schema.orgRefs).where(eq(schema.orgRefs.orgId, orgId)).run();
  }

  async listOrgRefs(): Promise<AppOrgRefRecord[]> {
    const rows = this.db.select().from(schema.orgRefs).all();
    return rows.map((r) => ({
      orgId: r.orgId,
      name: r.name,
      slug: r.slug,
      domains: JSON.parse(r.domainsJson || "[]") as string[],
      autoJoinDomains: r.autoJoinDomains === 1,
      createdAt: r.createdAt,
    }));
  }

  /**
   * Finds all organizations in this app configured with autoJoinDomains matching
   * the user's email domain (WorkOS-style JIT provisioning).
   */
  async findAutoJoinOrgsForEmail(email: string): Promise<AppOrgRefRecord[]> {
    const at = email.lastIndexOf("@");
    if (at <= 0) return [];
    const domain = email.slice(at + 1).trim().toLowerCase();
    if (!domain) return [];
    const orgs = await this.listOrgRefs();
    return orgs.filter((o) => o.autoJoinDomains && o.domains.includes(domain));
  }

  async destroy(): Promise<void> {
    const orgRows = this.db.select().from(schema.orgRefs).all();
    await Promise.all(orgRows.map((o) => this.env.ORG_DO.getByName(o.orgId).destroy()));

    const refs = this.db.select().from(schema.memberRefs).all();
    await Promise.all(
      refs.map((ref) => this.env.MEMBERSHIP_DO.getByName(ref.membershipKey).remove()),
    );
    this.db.delete(schema.orgRefs).run();
    this.db.delete(schema.memberRefs).run();
    this.db.delete(schema.appConfig).run();
  }
}
