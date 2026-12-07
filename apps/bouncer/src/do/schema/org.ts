import { index, integer, sqliteTable, text } from "drizzle-orm/sqlite-core";

export const orgConfig = sqliteTable("org_config", {
  id: text("id").primaryKey(),
  appId: text("app_id").notNull(),
  name: text("name").notNull(),
  slug: text("slug").notNull(),
  domainsJson: text("domains_json").notNull().default("[]"),
  autoJoinDomains: integer("auto_join_domains").notNull().default(0),
  /** The work email domain Bouncer created this org for (auto domain orgs); never shown to the app. */
  autoDomain: text("auto_domain"),
  /** Non-null while this org is an unclaimed temporary workspace (AppDO `temporary_accounts.id`). */
  temporaryAccountId: text("temporary_account_id"),
  /** Epoch ms when this temporary org expires if unclaimed; cleared upon claim promotion. */
  temporaryExpiresAt: integer("temporary_expires_at"),
  metadataJson: text("metadata_json").notNull().default("{}"),
  createdAt: integer("created_at").notNull(),
  updatedAt: integer("updated_at").notNull(),
});

export const orgCustomRoles = sqliteTable("org_custom_roles", {
  slug: text("slug").primaryKey(),
  name: text("name").notNull(),
  description: text("description"),
  permissionsJson: text("permissions_json").notNull().default("[]"),
  createdAt: integer("created_at").notNull(),
  updatedAt: integer("updated_at").notNull(),
});

/**
 * Pointer table inside each OrgDO referencing the common MembershipDO
 * (`${appId}:${orgId}:${email}`) that atomically owns org membership state.
 */
export const orgMemberRefs = sqliteTable("org_member_refs", {
  email: text("email").primaryKey(),
  membershipKey: text("membership_key").notNull().unique(),
  userId: text("user_id"),
  addedAt: integer("added_at").notNull(),
});

export const orgInvitations = sqliteTable(
  "org_invitations",
  {
    id: text("id").primaryKey(),
    tokenHash: text("token_hash").notNull().unique(),
    email: text("email").notNull(),
    roleSlugsJson: text("role_slugs_json").notNull().default('["member"]'),
    state: text("state").notNull().default("pending"), // 'pending' | 'accepted' | 'expired' | 'revoked'
    invitedByUserId: text("invited_by_user_id"),
    expiresAt: integer("expires_at").notNull(),
    createdAt: integer("created_at").notNull(),
    acceptedAt: integer("accepted_at"),
  },
  (table) => [
    index("idx_org_invitations_email").on(table.email),
    index("idx_org_invitations_state").on(table.state),
    index("idx_org_invitations_created_at").on(table.createdAt),
  ],
);

/**
 * Small per-org flags. `deleted_at`: the org was deleted; kept for good so a late initialization or
 * membership (an auto domain org's completion racing its deletion) cannot bring it back.
 */
export const orgMeta = sqliteTable("org_meta", {
  key: text("key").primaryKey(),
  value: text("value").notNull(),
});
