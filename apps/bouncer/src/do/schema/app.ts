import { index, integer, sqliteTable, text } from "drizzle-orm/sqlite-core";

export const appConfig = sqliteTable("app_config", {
  id: text("id").primaryKey(),
  origin: text("origin").notNull(),
  /** Null on rows written before apps had a `client_id`: every one of them is a public app, whose
   * `client_id` is its origin. */
  clientId: text("client_id"),
  name: text("name").notNull(),
  allowRememberMe: integer("allow_remember_me").notNull().default(1),
  ownerUserId: text("owner_user_id").notNull(),
  createdAt: integer("created_at").notNull(),
  updatedAt: integer("updated_at").notNull(),
});

/**
 * Pointer table inside each AppDO referencing the common MembershipDO
 * (`${appId}:${email}`) that atomically owns membership state. It also holds what the app's tokens
 * disclose about each member, so org member listings read every member's in one call.
 */
export const memberRefs = sqliteTable("member_refs", {
  email: text("email").primaryKey(),
  membershipKey: text("membership_key").notNull().unique(),
  userId: text("user_id"),
  /** Mirrored from the membership by every write of it (`MembershipDO.syncPointers`). */
  membershipId: text("membership_id"),
  /** The mirrored membership's `updatedAt`: a mirror older than the one held is ignored. */
  membershipUpdatedAt: integer("membership_updated_at"),
  status: text("status"),
  username: text("username"),
  /**
   * 0 on rows written before the membership was mirrored here: the mirror is read from the
   * membership the first time it is needed (`memberDisclosures`).
   */
  synced: integer("synced").notNull().default(0),
  /**
   * The full name (`name` claim) the app's tokens last carried for this membership of this user,
   * with their consent. Cleared when the membership is re-created or the email changes hands.
   */
  sharedName: text("shared_name"),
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
 * The app's auto domain organizations: one per work email domain (`auto_domain_orgs`), claimed
 * here before the org exists so concurrent first sign-ins create exactly one. A claim whose
 * `completed_at` is null is finished by whichever sign-in reaches it next. Deleting the org
 * releases the claim.
 */
export const domainOrgs = sqliteTable("domain_orgs", {
  domain: text("domain").primaryKey(),
  orgId: text("org_id").notNull().unique(),
  creatorUserId: text("creator_user_id").notNull(),
  creatorEmail: text("creator_email").notNull(),
  createdAt: integer("created_at").notNull(),
  completedAt: integer("completed_at"),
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

/**
 * Client-assertion `jti`s this app has used (hashed), kept until the assertion could no longer be
 * accepted, so each assertion authenticates exactly one token request (RFC 7523 / OIDC Core §9).
 */
export const assertionJtis = sqliteTable(
  "assertion_jtis",
  {
    jtiHash: text("jti_hash").primaryKey(),
    expiresAt: integer("expires_at").notNull(),
  },
  (table) => [index("idx_assertion_jtis_expires").on(table.expiresAt)],
);

/** Small per-app flags (e.g. one-time backfills that have run). */
export const appMeta = sqliteTable("app_meta", {
  key: text("key").primaryKey(),
  value: text("value").notNull(),
});

/**
 * A private app's registered document (at most one row): its origin, its one ML-DSA-65 key and its
 * policy, still sealed to Bouncer. Replaced by every registration that changes it.
 */
export const privateDocument = sqliteTable("private_document", {
  id: integer("id").primaryKey(),
  /** The validated `bouncer_json` (AppManifestDocument) as JSON. */
  documentJson: text("document_json").notNull(),
  updatedAt: integer("updated_at").notNull(),
});
