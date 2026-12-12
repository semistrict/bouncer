import { index, integer, sqliteTable, text, uniqueIndex } from "drizzle-orm/sqlite-core";

export const signingKeys = sqliteTable("signing_keys", {
  kid: text("kid").primaryKey(),
  algorithm: text("algorithm").notNull().default("ML-DSA-65"),
  publicJwk: text("public_jwk").notNull(),
  privateJwk: text("private_jwk").notNull(),
  pairwiseSecret: text("pairwise_secret").notNull(),
  active: integer("active").notNull().default(1),
  createdAt: integer("created_at").notNull(),
});

/**
 * Bouncer's FIPS 203 ML-KEM-768 keys. Apps seal their policy to the active key; retired keys
 * (`active = 0`) stay so policies sealed to them keep decrypting.
 */
export const encryptionKeys = sqliteTable("encryption_keys", {
  kid: text("kid").primaryKey(),
  /** Base64url 64-byte ML-KEM-768 seed (`d || z`). */
  seed: text("seed").notNull(),
  /** Base64url 1184-byte encapsulation key. */
  publicKey: text("public_key").notNull(),
  active: integer("active").notNull().default(1),
  createdAt: integer("created_at").notNull(),
});

export const appsIndex = sqliteTable(
  "apps_index",
  {
    id: text("id").primaryKey(),
    /** Where the app runs: its redirect URIs live here. */
    origin: text("origin").notNull(),
    /**
     * The app's identity, unique: its origin for a public app, `urn:bouncer:private:…` for a
     * private one. Null only on rows from before policies moved to bouncer.json (one per inline
     * policy, carrying its hash in `policy_hash`): kept, unreferenced, never canonical.
     */
    clientId: text("client_id"),
    policyHash: text("policy_hash").notNull().default(""),
    name: text("name").notNull(),
    allowRememberMe: integer("allow_remember_me").notNull().default(1),
    ownerUserId: text("owner_user_id").notNull(),
    createdAt: integer("created_at").notNull(),
    updatedAt: integer("updated_at").notNull(),
  },
  (table) => [
    uniqueIndex("idx_apps_client_id").on(table.clientId),
    index("idx_apps_origin").on(table.origin),
  ],
);

export const usersIndex = sqliteTable("users_index", {
  id: text("id").primaryKey(),
  email: text("email").notNull().unique(),
  name: text("name"),
  createdAt: integer("created_at").notNull(),
  lastLoginAt: integer("last_login_at").notNull(),
});

export const pendingInvites = sqliteTable(
  "pending_invites",
  {
    email: text("email").notNull(),
    appId: text("app_id").notNull(),
    membershipKey: text("membership_key").notNull(),
    createdAt: integer("created_at").notNull(),
  },
  (table) => [
    uniqueIndex("idx_pending_invites_email_app").on(table.email, table.appId),
    index("idx_pending_invites_email").on(table.email),
  ],
);

export const sessionIndex = sqliteTable(
  "session_index",
  {
    tokenHash: text("token_hash").primaryKey(),
    sessionId: text("session_id").notNull().unique(),
    userId: text("user_id").notNull(),
    userEmail: text("user_email").notNull(),
    rememberMe: integer("remember_me").notNull().default(0),
    userAgent: text("user_agent"),
    ipCountry: text("ip_country"),
    createdAt: integer("created_at").notNull(),
    lastSeenAt: integer("last_seen_at").notNull(),
    expiresAt: integer("expires_at").notNull(),
    revokedAt: integer("revoked_at"),
  },
  (table) => [
    index("idx_session_index_user").on(table.userId),
    index("idx_session_index_active").on(table.revokedAt, table.expiresAt),
  ],
);

/**
 * LEGACY: routes refresh tokens minted before they named their UserDO themselves. Read-only;
 * drop 30 days (the refresh token lifetime) after routed refresh tokens shipped.
 */
export const refreshTokenIndex = sqliteTable(
  "refresh_token_index",
  {
    tokenHash: text("token_hash").primaryKey(),
    userId: text("user_id").notNull(),
    clientId: text("client_id").notNull(),
    appId: text("app_id").notNull(),
    expiresAt: integer("expires_at").notNull(),
    revokedAt: integer("revoked_at"),
  },
  (table) => [index("idx_refresh_index_user").on(table.userId)],
);

export const magicChallenges = sqliteTable(
  "magic_challenges",
  {
    id: text("id").primaryKey(),
    email: text("email").notNull(),
    tokenHash: text("token_hash").notNull().unique(),
    codeHash: text("code_hash").notNull(),
    pollTokenHash: text("poll_token_hash").notNull(),
    // Hash of the initiating client's normalized IP binding (locks 6-digit code & polling to this IP).
    createdIpHash: text("created_ip_hash"),
    rememberMe: integer("remember_me").notNull().default(0),
    returnTo: text("return_to"),
    status: text("status").notNull().default("pending"),
    verifiedUserId: text("verified_user_id"),
    attempts: integer("attempts").notNull().default(0),
    createdAt: integer("created_at").notNull(),
    expiresAt: integer("expires_at").notNull(),
  },
  (table) => [
    index("idx_magic_expires").on(table.expiresAt),
    index("idx_magic_email_status").on(table.email, table.status),
  ],
);

/** Single-use bot-challenge nonces, kept until their signed challenge token expires. */
export const spentBotNonces = sqliteTable(
  "spent_bot_nonces",
  {
    nonceHash: text("nonce_hash").primaryKey(),
    expiresAt: integer("expires_at").notNull(),
  },
  (table) => [index("idx_spent_bot_nonces_expires").on(table.expiresAt)],
);

export const accessTokens = sqliteTable(
  "access_tokens",
  {
    tokenHash: text("token_hash").primaryKey(),
    clientId: text("client_id").notNull(),
    appId: text("app_id").notNull(),
    orgId: text("org_id"),
    resource: text("resource"),
    grantType: text("grant_type"),
    // 1 when the user agreed, at authorization, to share their name with this app.
    shareName: integer("share_name").notNull().default(0),
    userId: text("user_id").notNull(),
    scope: text("scope").notNull(),
    claimsJson: text("claims_json"),
    // The admin impersonation the token's grant belongs to (AppDO `impersonations`), or NULL.
    impersonationId: text("impersonation_id"),
    // The temporary account this token's grant belongs to (AppDO `temporary_accounts`), or NULL.
    temporaryAccountId: text("temporary_account_id"),
    expiresAt: integer("expires_at").notNull(),
    revokedAt: integer("revoked_at"),
    createdAt: integer("created_at").notNull(),
  },
  (table) => [
    index("idx_access_tokens_user").on(table.userId),
    index("idx_access_tokens_expires").on(table.expiresAt),
  ],
);

export const deviceCodes = sqliteTable(
  "device_codes",
  {
    deviceCodeHash: text("device_code_hash").primaryKey(),
    userCode: text("user_code").notNull().unique(),
    clientId: text("client_id").notNull(),
    appId: text("app_id").notNull(),
    orgId: text("org_id"),
    resource: text("resource"),
    // JSON array of additional target app resources requested for cross-app token exchange, or NULL.
    additionalResourcesJson: text("additional_resources_json"),
    scope: text("scope").notNull(),
    status: text("status").notNull().default("pending"),
    userId: text("user_id"),
    authTime: integer("auth_time"),
    // 1 when the user agreed, at authorization, to share their name with this app.
    shareName: integer("share_name").notNull().default(0),
    // What the device asked to have certified (docs/app-protocol.md, "Device certificates"):
    // its name, its keys' canonical JSON, and its proof's jti (unique: each proof is used once).
    deviceName: text("device_name"),
    deviceKeys: text("device_keys"),
    deviceProofJti: text("device_proof_jti").unique(),
    // Where the approved card sends the user back: one of the app's device_return_uris.
    returnUri: text("return_uri"),
    expiresAt: integer("expires_at").notNull(),
    createdAt: integer("created_at").notNull(),
  },
  (table) => [index("idx_device_codes_expires").on(table.expiresAt)],
);

export const devOutbox = sqliteTable(
  "dev_outbox",
  {
    id: text("id").primaryKey(),
    toEmail: text("to_email").notNull(),
    fromEmail: text("from_email").notNull(),
    subject: text("subject").notNull(),
    textBody: text("text_body").notNull(),
    htmlBody: text("html_body").notNull(),
    metaJson: text("meta_json"),
    createdAt: integer("created_at").notNull(),
  },
  (table) => [index("idx_dev_outbox_to").on(table.toEmail, table.createdAt)],
);

export const loginTransfers = sqliteTable(
  "login_transfers",
  {
    id: text("id").primaryKey(),
    // "pull": unauthenticated device shows QR, signed-in phone approves.
    // "push": signed-in device shows QR, scanning device signs in once initiator approves.
    direction: text("direction").notNull().default("pull"),
    pollTokenHash: text("poll_token_hash").notNull(),
    // Set when a scanner claims the QR code; only this token (pull) or claimerPollToken (push) proceeds.
    claimedTokenHash: text("claimed_token_hash").unique(),
    // Push-only: private poll secret returned once to the claiming browser, plus its IP binding.
    claimerPollTokenHash: text("claimer_poll_token_hash"),
    claimerIpHash: text("claimer_ip_hash"),
    // Push-only: initiator's Bouncer session id (verified still live before approving).
    initiatorSessionId: text("initiator_session_id"),
    // Push-only: short 4-digit code shown on both devices after scan to guard against phishing.
    confirmCode: text("confirm_code"),
    // Hash of the initiating browser's normalized IP binding (locks QR polling & rotation).
    createdIpHash: text("created_ip_hash"),
    rememberMe: integer("remember_me").notNull().default(0),
    returnTo: text("return_to"),
    appName: text("app_name"),
    targetUserAgent: text("target_user_agent"),
    targetCountry: text("target_country"),
    status: text("status").notNull().default("pending"), // LoginTransferStatus
    approvedUserId: text("approved_user_id"),
    approvedEmail: text("approved_email"),
    createdAt: integer("created_at").notNull(),
    expiresAt: integer("expires_at").notNull(),
  },
  (table) => [index("idx_login_transfers_expires").on(table.expiresAt)],
);

// Rotating QR tokens of a pending login transfer; several stay live briefly while the code re-keys.
export const loginTransferTokens = sqliteTable(
  "login_transfer_tokens",
  {
    tokenHash: text("token_hash").primaryKey(),
    transferId: text("transfer_id").notNull(),
    expiresAt: integer("expires_at").notNull(),
  },
  (table) => [
    index("idx_login_transfer_tokens_transfer").on(table.transferId, table.expiresAt),
    index("idx_login_transfer_tokens_expires").on(table.expiresAt),
  ],
);

export const orgIndex = sqliteTable(
  "org_index",
  {
    orgId: text("org_id").primaryKey(),
    appId: text("app_id").notNull(),
    name: text("name").notNull(),
    slug: text("slug").notNull(),
    createdAt: integer("created_at").notNull(),
  },
  (table) => [index("idx_org_index_app").on(table.appId)],
);

export const invitationIndex = sqliteTable(
  "invitation_index",
  {
    tokenHash: text("token_hash").primaryKey(),
    invitationId: text("invitation_id").notNull().unique(),
    orgId: text("org_id").notNull(),
    appId: text("app_id").notNull(),
    email: text("email").notNull(),
    expiresAt: integer("expires_at").notNull(),
  },
  (table) => [index("idx_invitation_index_org").on(table.orgId)],
);

export const pendingOrgMemberships = sqliteTable(
  "pending_org_memberships",
  {
    email: text("email").notNull(),
    orgId: text("org_id").notNull(),
    appId: text("app_id").notNull(),
    membershipKey: text("membership_key").notNull(),
    createdAt: integer("created_at").notNull(),
  },
  (table) => [
    uniqueIndex("idx_pending_org_email_org").on(table.email, table.orgId),
    index("idx_pending_org_email").on(table.email),
  ],
);

/**
 * Dynamically registered (RFC 7591) and pre-registered static OAuth 2.1 / MCP clients.
 */
export const oauthClients = sqliteTable(
  "oauth_clients",
  {
    clientId: text("client_id").primaryKey(),
    registrationType: text("registration_type").notNull(), // 'dynamic' | 'static'
    appId: text("app_id"),
    orgId: text("org_id"),
    clientName: text("client_name").notNull(),
    clientType: text("client_type").notNull().default("public"), // 'public' | 'confidential'
    tokenEndpointAuthMethod: text("token_endpoint_auth_method").notNull().default("none"),
    clientSecretHash: text("client_secret_hash"),
    clientSecretPrefix: text("client_secret_prefix"),
    redirectUrisJson: text("redirect_uris_json").notNull().default("[]"),
    grantTypesJson: text("grant_types_json").notNull().default('["authorization_code","refresh_token"]'),
    responseTypesJson: text("response_types_json").notNull().default('["code"]'),
    scopesJson: text("scopes_json").notNull().default("[]"),
    allowedResourcesJson: text("allowed_resources_json").notNull().default("[]"),
    role: text("role").notNull().default("member"),
    rolesJson: text("roles_json").notNull().default('["member"]'),
    permissionsJson: text("permissions_json").notNull().default("[]"),
    agentName: text("agent_name"),
    agentKind: text("agent_kind"),
    metadataJson: text("metadata_json").notNull().default("{}"),
    createdByUserId: text("created_by_user_id"),
    revokedAt: integer("revoked_at"),
    createdAt: integer("created_at").notNull(),
    updatedAt: integer("updated_at").notNull(),
  },
  (table) => [
    index("idx_oauth_clients_app").on(table.appId),
    index("idx_oauth_clients_org").on(table.orgId),
    index("idx_oauth_clients_type").on(table.registrationType),
  ],
);

/**
 * Bouncer's global waitlist bypass: emails (`alice@example.com`) and email domains (`acme.com`)
 * that skip the waitlist of every app, managed by the superadmin.
 */
export const waitlistBypass = sqliteTable("waitlist_bypass", {
  entry: text("entry").primaryKey(),
  note: text("note"),
  createdBy: text("created_by").notNull(),
  createdAt: integer("created_at").notNull(),
});

/**
 * Durable queue of deleted apps whose per-app audit shards still need handoff to `AuditLogDO`.
 * Inserted atomically alongside `apps_index` deletion so even a full `AUDIT_LOG_DO` namespace
 * outage during `deleteApp()` retries automatically via `RegistryDO.alarm()`.
 */
export const pendingAuditCleanups = sqliteTable("pending_audit_cleanups", {
  appId: text("app_id").primaryKey(),
  failures: integer("failures").notNull().default(0),
  runAfter: integer("run_after").notNull(),
  createdAt: integer("created_at").notNull(),
});

/**
 * Lookup index mapping a temporary account's claim token hash to its owning AppDO so `/claim`
 * routes straight to the app. Pruned by `AppDO.alarm()` 24 hours after claim or expiry cleanup.
 */
export const temporaryClaims = sqliteTable(
  "temporary_claims",
  {
    claimTokenHash: text("claim_token_hash").primaryKey(),
    tempAccountId: text("temp_account_id").notNull(),
    appId: text("app_id").notNull(),
    expiresAt: integer("expires_at").notNull(),
    createdAt: integer("created_at").notNull(),
  },
  (table) => [index("idx_temporary_claims_expires").on(table.expiresAt)],
);

/** Console-managed sign-in rules, separate from app-visible org domains and backfills. */
export const orgSignupRules = sqliteTable(
  "org_signup_rules",
  {
    id: text("id").primaryKey(),
    appId: text("app_id").notNull(),
    domain: text("domain").notNull(),
    orgId: text("org_id").notNull(),
    role: text("role").notNull(),
    enabled: integer("enabled", { mode: "boolean" }).notNull(),
  },
  (t) => [uniqueIndex("idx_signup_rule_target").on(t.appId, t.domain, t.orgId)],
);
