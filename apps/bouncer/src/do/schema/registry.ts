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

export const appsIndex = sqliteTable(
  "apps_index",
  {
    id: text("id").primaryKey(),
    origin: text("origin").notNull(),
    policyHash: text("policy_hash").notNull().default(""),
    activeConfigId: text("active_config_id"),
    adminHashes: text("admin_hashes").notNull().default("[]"),
    policyJson: text("policy_json").notNull().default("{}"),
    name: text("name").notNull(),
    accessMode: text("access_mode").notNull().default("open"),
    allowRememberMe: integer("allow_remember_me").notNull().default(1),
    ownerUserId: text("owner_user_id").notNull(),
    createdAt: integer("created_at").notNull(),
    updatedAt: integer("updated_at").notNull(),
  },
  (table) => [
    uniqueIndex("idx_apps_origin_policy").on(table.origin, table.policyHash),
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
    rememberMe: integer("remember_me").notNull().default(0),
    returnTo: text("return_to"),
    status: text("status").notNull().default("pending"),
    verifiedUserId: text("verified_user_id"),
    attempts: integer("attempts").notNull().default(0),
    createdAt: integer("created_at").notNull(),
    expiresAt: integer("expires_at").notNull(),
  },
  (table) => [index("idx_magic_expires").on(table.expiresAt)],
);

export const authCodes = sqliteTable(
  "auth_codes",
  {
    codeHash: text("code_hash").primaryKey(),
    clientId: text("client_id").notNull(),
    appId: text("app_id").notNull(),
    orgId: text("org_id"),
    policyHash: text("policy_hash").notNull().default(""),
    configId: text("config_id"),
    adminHash: text("admin_hash"),
    resource: text("resource"),
    userId: text("user_id").notNull(),
    redirectUri: text("redirect_uri").notNull(),
    scope: text("scope").notNull(),
    nonce: text("nonce"),
    codeChallenge: text("code_challenge"),
    codeChallengeMethod: text("code_challenge_method"),
    authTime: integer("auth_time").notNull(),
    rememberMe: integer("remember_me").notNull().default(0),
    expiresAt: integer("expires_at").notNull(),
    consumedAt: integer("consumed_at"),
  },
  (table) => [index("idx_auth_codes_expires").on(table.expiresAt)],
);

export const accessTokens = sqliteTable(
  "access_tokens",
  {
    tokenHash: text("token_hash").primaryKey(),
    clientId: text("client_id").notNull(),
    appId: text("app_id").notNull(),
    orgId: text("org_id"),
    policyHash: text("policy_hash").notNull().default(""),
    configId: text("config_id"),
    adminHash: text("admin_hash"),
    resource: text("resource"),
    grantType: text("grant_type"),
    userId: text("user_id").notNull(),
    scope: text("scope").notNull(),
    claimsJson: text("claims_json"),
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
    policyHash: text("policy_hash").notNull().default(""),
    configId: text("config_id"),
    adminHash: text("admin_hash"),
    resource: text("resource"),
    scope: text("scope").notNull(),
    requestAdminHashesJson: text("request_admin_hashes_json").notNull().default("[]"),
    status: text("status").notNull().default("pending"),
    userId: text("user_id"),
    authTime: integer("auth_time"),
    expiresAt: integer("expires_at").notNull(),
    createdAt: integer("created_at").notNull(),
  },
  (table) => [index("idx_device_codes_expires").on(table.expiresAt)],
);

export const rateLimits = sqliteTable("rate_limits", {
  key: text("key").primaryKey(),
  count: integer("count").notNull(),
  resetAt: integer("reset_at").notNull(),
});

/**
 * Server-stored client configurations pushed via `POST /oauth/config`.
 * Deduplicated by internal `contentHash` (origin + normalized config JSON) so
 * identical restarts reuse the same `cfg_...` ID without consuming creation rate limits.
 */
export const appConfigs = sqliteTable(
  "app_configs",
  {
    id: text("id").primaryKey(),
    origin: text("origin").notNull(),
    contentHash: text("content_hash").notNull().unique(),
    configJson: text("config_json").notNull(),
    createdAt: integer("created_at").notNull(),
  },
  (table) => [index("idx_app_configs_origin").on(table.origin)],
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
    pollTokenHash: text("poll_token_hash").notNull(),
    // Set when a phone scans the QR code; only this token may then decide the transfer.
    claimedTokenHash: text("claimed_token_hash").unique(),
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
 * Post-quantum (FIPS 204 ML-DSA-65) verified origin claims & pinned public keys.
 */
export const originVerifications = sqliteTable(
  "origin_verifications",
  {
    origin: text("origin").primaryKey(),
    appId: text("app_id").notNull(),
    verificationMethod: text("verification_method").notNull(), // 'well_known' | 'dns_txt'
    sourceUrl: text("source_url").notNull(),
    keysJson: text("keys_json").notNull().default("[]"),
    requirePqAppAuth: integer("require_pq_app_auth").notNull().default(0),
    verifiedAt: integer("verified_at").notNull(),
    updatedAt: integer("updated_at").notNull(),
  },
  (table) => [index("idx_origin_verifications_app").on(table.appId)],
);

/**
 * Single-use replay-protection nonces for ML-DSA-65 Bouncer-PQ request assertions.
 */
export const pqAuthNonces = sqliteTable(
  "pq_auth_nonces",
  {
    jtiHash: text("jti_hash").primaryKey(),
    origin: text("origin").notNull(),
    expiresAt: integer("expires_at").notNull(),
    createdAt: integer("created_at").notNull(),
  },
  (table) => [index("idx_pq_nonces_expires").on(table.expiresAt)],
);
