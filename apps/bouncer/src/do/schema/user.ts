import { index, integer, primaryKey, sqliteTable, text } from "drizzle-orm/sqlite-core";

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
    // How the session was created (lib/impersonation-core.ts `SessionAuthMethod`); NULL on
    // sessions from before it was recorded.
    authMethod: text("auth_method"),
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
    resource: text("resource"),
    // JSON array of additional target app resources consented during login for cross-app token exchange.
    additionalResourcesJson: text("additional_resources_json"),
    // 1 when issued to a public native client of an origin app (no client authentication).
    publicClient: integer("public_client").notNull().default(0),
    // 1 when the user agreed, at the original authorization, to share their name with the app.
    nameConsent: integer("name_consent").notNull().default(0),
    // When the user originally authenticated (carried across rotations, OIDC `auth_time`). NULL
    // only on tokens issued before apps published bouncer.json; those are refused ("Sign in
    // again") because nothing records whether they went to a public or confidential client.
    authTime: integer("auth_time"),
    scope: text("scope").notNull(),
    expiresAt: integer("expires_at").notNull(),
    revokedAt: integer("revoked_at"),
    // When this token was consumed by rotation (it stays usable for the rotation overlap).
    rotatedAt: integer("rotated_at"),
    // Every token descended from one authorization shares a family; reuse of a rotated token
    // after the overlap, and explicit revocation, revoke the whole family. NULL = its own hash.
    familyId: text("family_id"),
    // The admin impersonation this family belongs to (AppDO `impersonations`), or NULL.
    impersonationId: text("impersonation_id"),
    // The temporary account this family belongs to (AppDO `temporary_accounts`), or NULL.
    temporaryAccountId: text("temporary_account_id"),
    createdAt: integer("created_at").notNull(),
  },
  (table) => [
    index("idx_user_refresh_app").on(table.appId),
    index("idx_user_refresh_family").on(table.familyId),
  ],
);

/**
 * The device a refresh family certifies (docs/app-protocol.md, "Device certificates"), written
 * with the family's first token and fixed for its lifetime. Deleted when the family is revoked, or
 * once every token of the family has expired.
 */
export const refreshDevices = sqliteTable(
  "refresh_devices",
  {
    familyId: text("family_id").primaryKey(),
    deviceId: text("device_id").notNull(),
    clientId: text("client_id").notNull(),
    appId: text("app_id").notNull(),
    deviceName: text("device_name"),
    // RFC 8785 canonical JSON.
    deviceKeys: text("device_keys").notNull(),
    createdAt: integer("created_at").notNull(),
    lastRefreshedAt: integer("last_refreshed_at").notNull(),
  },
  (table) => [index("idx_user_refresh_devices_device").on(table.appId, table.deviceId)],
);

/**
 * Devices the user removed recently: a keyed device code created before the removal can no longer
 * be redeemed (it was approved for a device the user has since removed). Kept an hour, longer than
 * any device code lives.
 */
export const deviceRemovals = sqliteTable(
  "device_removals",
  {
    appId: text("app_id").notNull(),
    deviceId: text("device_id").notNull(),
    removedAt: integer("removed_at").notNull(),
  },
  (table) => [primaryKey({ columns: [table.appId, table.deviceId] })],
);

/**
 * Authorization codes. A code names this UserDO itself (lib/routed-token-core.ts), so redeeming
 * it touches no global object. Rows outlive consumption until they expire, so a replay is told
 * apart from an unknown code.
 */
export const authCodes = sqliteTable(
  "auth_codes",
  {
    codeHash: text("code_hash").primaryKey(),
    clientId: text("client_id").notNull(),
    appId: text("app_id").notNull(),
    orgId: text("org_id"),
    resource: text("resource"),
    // JSON array of additional target app resources consented during authorization.
    additionalResourcesJson: text("additional_resources_json"),
    redirectUri: text("redirect_uri").notNull(),
    scope: text("scope").notNull(),
    nonce: text("nonce"),
    codeChallenge: text("code_challenge").notNull(),
    authTime: integer("auth_time").notNull(),
    // 1 when the user agreed, at authorization, to share their name with this app.
    shareName: integer("share_name").notNull().default(0),
    // The admin impersonation this code starts (AppDO `impersonations`), or NULL.
    impersonationId: text("impersonation_id"),
    expiresAt: integer("expires_at").notNull(),
    consumedAt: integer("consumed_at"),
  },
  (table) => [index("idx_user_auth_codes_expires").on(table.expiresAt)],
);

/**
 * Short-lived, single-use cross-app web session handoff codes (`bhc_...`). Minted via RFC 8693
 * token exchange from a delegated primary refresh grant, and redeemable only by the target app's
 * backend using `private_key_jwt`.
 */
export const handoffCodes = sqliteTable(
  "handoff_codes",
  {
    codeHash: text("code_hash").primaryKey(),
    primaryClientId: text("primary_client_id").notNull(),
    targetClientId: text("target_client_id").notNull(),
    targetAppId: text("target_app_id").notNull(),
    orgId: text("org_id"),
    scope: text("scope").notNull(),
    authTime: integer("auth_time").notNull(),
    shareName: integer("share_name").notNull().default(0),
    expiresAt: integer("expires_at").notNull(),
    consumedAt: integer("consumed_at"),
  },
  (table) => [index("idx_user_handoff_codes_expires").on(table.expiresAt)],
);
