import { index, integer, sqliteTable, text } from "drizzle-orm/sqlite-core";

export const profile = sqliteTable("profile", {
  id: text("id").primaryKey(),
  email: text("email").notNull().unique(),
  name: text("name"),
  firstName: text("first_name"),
  lastName: text("last_name"),
  dateOfBirth: text("date_of_birth"),
  createdAt: integer("created_at").notNull(),
  lastLoginAt: integer("last_login_at").notNull(),
});

/**
 * Pointer table inside each UserDO referencing the common MembershipDO
 * (`${appId}:${email}`) for every app this user belongs to or was waitlisted for.
 */
export const appRefs = sqliteTable("app_refs", {
  appId: text("app_id").primaryKey(),
  membershipKey: text("membership_key").notNull().unique(),
  addedAt: integer("added_at").notNull(),
});

/**
 * Pointer table inside each UserDO referencing the common MembershipDO
 * (`${appId}:${orgId}:${email}`) for every organization this user belongs to.
 */
export const orgRefs = sqliteTable(
  "org_refs",
  {
    orgId: text("org_id").primaryKey(),
    appId: text("app_id").notNull(),
    membershipKey: text("membership_key").notNull().unique(),
    addedAt: integer("added_at").notNull(),
  },
  (table) => [index("idx_user_org_refs_app").on(table.appId)],
);

export const sessions = sqliteTable(
  "sessions",
  {
    id: text("id").primaryKey(),
    tokenHash: text("token_hash").notNull().unique(),
    rememberMe: integer("remember_me").notNull().default(0),
    userAgent: text("user_agent"),
    ipCountry: text("ip_country"),
    createdAt: integer("created_at").notNull(),
    lastSeenAt: integer("last_seen_at").notNull(),
    expiresAt: integer("expires_at").notNull(),
    revokedAt: integer("revoked_at"),
  },
  (table) => [index("idx_user_sessions_active").on(table.revokedAt, table.expiresAt)],
);

export const refreshTokens = sqliteTable(
  "refresh_tokens",
  {
    tokenHash: text("token_hash").primaryKey(),
    clientId: text("client_id").notNull(),
    appId: text("app_id").notNull(),
    orgId: text("org_id"),
    policyHash: text("policy_hash").notNull().default(""),
    configId: text("config_id"),
    adminHash: text("admin_hash"),
    resource: text("resource"),
    scope: text("scope").notNull(),
    expiresAt: integer("expires_at").notNull(),
    revokedAt: integer("revoked_at"),
    createdAt: integer("created_at").notNull(),
  },
  (table) => [index("idx_user_refresh_app").on(table.appId)],
);
