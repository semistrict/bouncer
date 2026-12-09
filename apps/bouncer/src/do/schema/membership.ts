import { integer, sqliteTable, text } from "drizzle-orm/sqlite-core";

/**
 * Single authoritative row inside MembershipDO (keyed by `${appId}:${email}`).
 * Both AppDO.memberRefs and UserDO.appRefs point to this DO so all status, role,
 * and note transitions are strictly atomic. Roles belong to org memberships only: an app-level
 * row's role columns are unused (app admins come from the policy, see `isAppAdmin`).
 */
export const membership = sqliteTable("membership", {
  id: text("id").primaryKey(),
  appId: text("app_id").notNull(),
  orgId: text("org_id"), // null for app-level waitlist membership; set for org membership
  email: text("email").notNull(),
  userId: text("user_id"),
  status: text("status").notNull().default("waitlisted"), // app: 'approved'|'waitlisted'|'denied'; org: 'active'|'pending'|'inactive'
  role: text("role").notNull().default("member"), // org membership: primary role slug
  rolesJson: text("roles_json").notNull().default("[]"), // all assigned role slugs (single or multi-role mode)
  customAttributesJson: text("custom_attributes_json").notNull().default("{}"),
  note: text("note"),
  username: text("username"), // per-app unique username chosen by this user
  avatarStyle: text("avatar_style"), // app-level row: the avatar style this user picked (lib/avatar.ts)
  avatarVariant: integer("avatar_variant"), // app-level row: the avatar variant this user picked
  createdAt: integer("created_at").notNull(),
  updatedAt: integer("updated_at").notNull(),
});

/**
 * Strongly-consistent per-(appId, username) claim table hosted in MembershipDO
 * keyed by `${appId}:uname:${normalizedUsername}` so concurrent signups across
 * different users cannot claim the same username for an app.
 */
export const usernameClaims = sqliteTable("username_claims", {
  username: text("username").primaryKey(),
  appId: text("app_id").notNull(),
  userId: text("user_id").notNull(),
  email: text("email").notNull(),
  claimedAt: integer("claimed_at").notNull(),
});

/**
 * One-time grants this membership object has made (e.g. `founder`: an auto domain org's first
 * admin), kept after the membership is removed so a retried grant never restores it.
 */
export const membershipGrants = sqliteTable("membership_grants", {
  key: text("key").primaryKey(),
  grantedAt: integer("granted_at").notNull(),
});
