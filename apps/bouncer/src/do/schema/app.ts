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
export const memberRefs = sqliteTable(
  "member_refs",
  {
    email: text("email").primaryKey(),
    /** The email's domain (`emailDomain`), indexed so an org's auto-join backfill finds its members. */
    emailDomain: text("email_domain"),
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
  },
  (table) => [index("idx_member_refs_email_domain").on(table.emailDomain, table.email)],
);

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
 * Pending auto-join backfills (lib/org-backfill.ts), one per org, run a page at a time by the
 * AppDO alarm. A new request bumps `generation` and restarts from the first page; a page's outcome
 * is stored only if the generation is unchanged.
 */
export const orgBackfills = sqliteTable("org_backfills", {
  orgId: text("org_id").primaryKey(),
  generation: integer("generation").notNull(),
  /** The last member (email) the job has processed; null before the first page. */
  afterEmail: text("after_email"),
  /** Not run before this time (ms): now, or later after a failure. */
  runAfter: integer("run_after").notNull(),
  failures: integer("failures").notNull().default(0),
  requestedAt: integer("requested_at").notNull(),
});

/**
 * Reverse index of the pairwise `sub`s this app has been issued (`sub` → user id), so a
 * management API call can act on behalf of a user named by `Bouncer-Act-Sub`.
 */
export const subjects = sqliteTable("subjects", {
  sub: text("sub").primaryKey(),
  userId: text("user_id").notNull(),
  createdAt: integer("created_at").notNull(),
  /**
   * When Bouncer last minted the user a grant of their own for this app (never an impersonated
   * one, never the management API listing them): only such users can be impersonated.
   */
  signedInAt: integer("signed_in_at"),
  /**
   * The user's latest decision, at an approval (`/authorize`, `/device`), to share their name with
   * this app: 1 with the names as approved (`shared_given_name`, `shared_family_name`), which an
   * impersonation of them carries, never their current profile. `name_consent_at` is when (ms).
   */
  nameConsent: integer("name_consent").notNull().default(0),
  nameConsentAt: integer("name_consent_at"),
  sharedGivenName: text("shared_given_name"),
  sharedFamilyName: text("shared_family_name"),
});

/**
 * Admin impersonations of this app (docs/impersonation-design.md): the live state each grant and
 * token of one is checked against. The log of starts and ends is the audit log.
 */
export const impersonations = sqliteTable(
  "impersonations",
  {
    id: text("id").primaryKey(),
    /** `user`: acting as `subject_user_id`; `org`: the actor entering `org_id` as themselves. */
    kind: text("kind").notNull(),
    actorUserId: text("actor_user_id").notNull(),
    actorEmail: text("actor_email").notNull(),
    /** The actor's Bouncer session that confirmed it: it ends when that session does. */
    actorSessionId: text("actor_session_id").notNull(),
    /** Whose tokens it mints: the target, or the actor for an org entry. */
    subjectUserId: text("subject_user_id").notNull(),
    subjectEmail: text("subject_email").notNull(),
    orgId: text("org_id"),
    startedAt: integer("started_at").notNull(),
    expiresAt: integer("expires_at").notNull(),
    /** The refresh family the code exchange started (in the subject's UserDO), once it has. */
    familyId: text("family_id"),
    endedAt: integer("ended_at"),
    endReason: text("end_reason"),
    /** Who ended it: a user (the actor stopping, an admin in the console), or NULL for Bouncer itself. */
    endedByUserId: text("ended_by_user_id"),
    /** When its `impersonation.ended` audit event was written; null while that is still owed. */
    endAuditedAt: integer("end_audited_at"),
  },
  (table) => [index("idx_impersonations_live").on(table.endedAt, table.expiresAt)],
);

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

/**
 * Atomic per-app pairwise subject seed reservation (`user_id` -> `seed_user_id`). Normally
 * `seed_user_id === user_id`; when a first-time user of an `orgs: false` app claims a temporary
 * account, `seed_user_id` is set to the temporary principal's `temp_user_id` so their pairwise
 * `sub` matches the temporary account's `sub` without migrating app data. Contending on this
 * primary key serializes simultaneous first sign-ins and personal-mode claims.
 */
export const userSubjects = sqliteTable("user_subjects", {
  userId: text("user_id").primaryKey(),
  seedUserId: text("seed_user_id").notNull(),
  createdAt: integer("created_at").notNull(),
});

/**
 * Temporary ("burner") accounts provisioned for AI agents / CLIs (docs/temporary-accounts-design.md).
 * Written BEFORE remote UserDO/OrgDO/RegistryDO state so `AppDO.alarm()` can always garbage-collect
 * or finalize every record across crashes.
 */
export const temporaryAccounts = sqliteTable(
  "temporary_accounts",
  {
    id: text("id").primaryKey(),
    /** Pinned immutably at creation from `policy.orgs`: `"org"` or `"personal"`. */
    mode: text("mode").notNull(),
    tempUserId: text("temp_user_id").notNull().unique(),
    tempEmail: text("temp_email").notNull(),
    clientId: text("client_id").notNull(),
    orgId: text("org_id"),
    resource: text("resource"),
    scope: text("scope").notNull(),
    agentName: text("agent_name"),
    workspaceName: text("workspace_name"),
    /** Chosen workspace name persisted atomically at claim so retries converge. */
    claimedWorkspaceName: text("claimed_workspace_name"),
    returnUri: text("return_uri"),
    claimTokenHash: text("claim_token_hash").notNull().unique(),
    /** `"unclaimed"` | `"claimed"` | `"expired"` */
    state: text("state").notNull().default("unclaimed"),
    expiresAt: integer("expires_at").notNull(),
    createdAt: integer("created_at").notNull(),
    claimedAt: integer("claimed_at"),
    claimedByUserId: text("claimed_by_user_id"),
    claimedByEmail: text("claimed_by_email"),
    /** 1 when the agent's temporary session was revoked on claim (always 1 for personal mode). */
    agentTokensRevoked: integer("agent_tokens_revoked").notNull().default(0),
    familyId: text("family_id"),
    /** Set once post-claim finalization (org promotion / membership / revocation) has succeeded. */
    claimFinalizedAt: integer("claim_finalized_at"),
    /** Set once expiry cleanup (membership removal, org destroy, temp user wipe, audit) has run. */
    cleanedAt: integer("cleaned_at"),
    /** Set once the RegistryDO `temporary_claims` lookup row has been pruned after retention. */
    claimIndexPrunedAt: integer("claim_index_pruned_at"),
  },
  (table) => [
    index("idx_temporary_accounts_state_expires").on(table.state, table.expiresAt),
    index("idx_temporary_accounts_claimed_prune").on(table.state, table.claimIndexPrunedAt, table.claimedAt),
  ],
);
