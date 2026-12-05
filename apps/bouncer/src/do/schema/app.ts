import { integer, sqliteTable, text } from "drizzle-orm/sqlite-core";

export const appConfig = sqliteTable("app_config", {
  id: text("id").primaryKey(),
  origin: text("origin").notNull(),
  name: text("name").notNull(),
  allowRememberMe: integer("allow_remember_me").notNull().default(1),
  ownerUserId: text("owner_user_id").notNull(),
  createdAt: integer("created_at").notNull(),
  updatedAt: integer("updated_at").notNull(),
});

/**
 * Pointer table inside each AppDO referencing the common MembershipDO
 * (`${appId}:${email}`) that atomically owns membership state.
 */
export const memberRefs = sqliteTable("member_refs", {
  email: text("email").primaryKey(),
  membershipKey: text("membership_key").notNull().unique(),
  userId: text("user_id"),
  addedAt: integer("added_at").notNull(),
});

/**
 * Pointer table inside each AppDO referencing every OrgDO belonging to this app,
 * including its domains for instant JIT auto-join matching on sign-in.
 */
export const orgRefs = sqliteTable("org_refs", {
  orgId: text("org_id").primaryKey(),
  name: text("name").notNull(),
  slug: text("slug").notNull(),
  domainsJson: text("domains_json").notNull().default("[]"),
  autoJoinDomains: integer("auto_join_domains").notNull().default(0),
  createdAt: integer("created_at").notNull(),
});

/**
 * Reverse index of the pairwise `sub`s this app has been issued (`sub` → user id), so a
 * management API call can act on behalf of a user named by `Bouncer-Act-Sub`.
 */
export const subjects = sqliteTable("subjects", {
  sub: text("sub").primaryKey(),
  userId: text("user_id").notNull(),
  createdAt: integer("created_at").notNull(),
});
