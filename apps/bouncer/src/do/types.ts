import type { AvatarClaim } from "@/lib/avatar";
import type { PrivateJwk, PublicJwk } from "@/lib/crypto";
import type { ImpersonationKind, SessionAuthMethod } from "@/lib/impersonation-core";
import type { LoginTransferDirection, LoginTransferStatus } from "@/lib/login-transfer-core";

export const REGISTRY_DO_NAME = "global";

export function membershipDoKey(appId: string, email: string): string {
  return `${appId}:${email.trim().toLowerCase()}`;
}

export function orgMembershipDoKey(appId: string, orgId: string, email: string): string {
  return `${appId}:${orgId}:${email.trim().toLowerCase()}`;
}

export function usernameClaimDoKey(appId: string, username: string): string {
  return `${appId}:uname:${username.trim().toLowerCase()}`;
}

export interface SigningKeyRecord {
  kid: string;
  publicJwk: PublicJwk;
  privateJwk: PrivateJwk;
  pairwiseSecret: string;
}

export interface EncryptionKeyRecord {
  kid: string;
  /** Base64url 64-byte ML-KEM-768 seed (`d || z`). */
  seed: string;
  /** Base64url 1184-byte ML-KEM-768 encapsulation key. */
  publicKey: string;
  active: boolean;
  createdAt: number;
}

/**
 * An app: one per origin. Its policy is not stored here; it comes from the origin's
 * `/.well-known/bouncer.json` (see `lib/app-manifest.ts`).
 */
export interface AppRecord {
  id: string;
  /**
   * The app's identity: its origin for a public app, `urn:bouncer:private:…` for a private one
   * (lib/private-app-core.ts). Pairwise subs, app tokens and the policy seal bind it.
   */
  clientId: string;
  /** Where the app runs: its redirect URIs live here. Verified only for public apps. */
  origin: string;
  /** Stored display name (the hostname when created); the policy's `name` takes precedence. */
  name: string;
  allowRememberMe: boolean;
  ownerUserId: string;
  createdAt: number;
  updatedAt: number;
}

/**
 * One entry of Bouncer's global waitlist bypass: an email address or an email domain whose users
 * skip every app's waitlist (see `lib/waitlist-bypass.ts`).
 */
export interface WaitlistBypassRecord {
  /** A lowercased email (`alice@example.com`) or registrable email domain (`acme.com`). */
  entry: string;
  note: string | null;
  /** Email of the superadmin who added it. */
  createdBy: string;
  createdAt: number;
}

export interface UserProfileRecord {
  id: string;
  email: string;
  name: string | null;
  firstName?: string | null;
  lastName?: string | null;
  dateOfBirth?: string | null;
  createdAt: number;
  lastLoginAt: number;
}

export type MembershipStatus = "approved" | "waitlisted" | "denied";

export type OrgMembershipStatus = "active" | "pending" | "inactive";

export interface MembershipRecord {
  id: string;
  appId: string;
  orgId: string | null;
  email: string;
  userId: string | null;
  status: MembershipStatus;
  note: string | null;
  username?: string | null;
  /** The avatar style this user picked in the app (lib/avatar.ts), or null. */
  avatarStyle?: string | null;
  /** The avatar variant this user picked in the app, or null. */
  avatarVariant?: number | null;
  createdAt: number;
  updatedAt: number;
}

/** What an app's tokens disclose about one member (see `AppDO.memberDisclosures`). */
export interface MemberDisclosure {
  email: string;
  userId: string | null;
  /** The app membership's status, or null if it is unknown (its membership is gone). */
  status: MembershipStatus | null;
  /** The per-app username, or null if none was chosen. */
  username: string | null;
  /** The full name the app's tokens last carried, or null if the member never shared one. */
  sharedName: string | null;
}

export type MetadataValue = string | number | boolean | null;
export type MetadataMap = Record<string, MetadataValue>;

export interface OrgMembershipRecord {
  id: string;
  appId: string;
  orgId: string;
  email: string;
  userId: string | null;
  status: OrgMembershipStatus;
  role: string; // primary role slug
  roles: string[]; // all assigned role slugs
  customAttributes: MetadataMap;
  createdAt: number;
  updatedAt: number;
}

export interface OrgRecord {
  id: string;
  appId: string;
  name: string;
  slug: string;
  /** Email domains the app set (auto-join matches them when `autoJoinDomains`). */
  domains: string[];
  autoJoinDomains: boolean;
  /**
   * The work email domain Bouncer created this org for (auto domain orgs), matched like `domains`
   * but never shown to the app; null for every other org.
   */
  autoDomain: string | null;
  /** Non-null while this org is an unclaimed temporary workspace (AppDO `temporary_accounts.id`). */
  temporaryAccountId: string | null;
  /** Epoch ms when this temporary org expires if unclaimed; null for permanent orgs. */
  temporaryExpiresAt: number | null;
  metadata: MetadataMap;
  createdAt: number;
  updatedAt: number;
}

export interface OrgCustomRoleRecord {
  slug: string;
  name: string;
  description: string | null;
  permissions: string[];
  createdAt: number;
  updatedAt: number;
}

export type OrgInvitationState = "pending" | "accepted" | "expired" | "revoked";

export interface OrgInvitationRecord {
  id: string;
  orgId: string;
  appId: string;
  email: string;
  roleSlugs: string[];
  state: OrgInvitationState;
  invitedByUserId: string | null;
  expiresAt: number;
  createdAt: number;
  acceptedAt: number | null;
}

export interface AccessDecision {
  allowed: boolean;
  status: MembershipStatus;
  membership: MembershipRecord;
}

export interface SessionRecord {
  id: string;
  userId: string;
  rememberMe: boolean;
  userAgent: string | null;
  ipCountry: string | null;
  /** How the session was created (lib/impersonation-core.ts `SessionAuthMethod`); null on older ones. */
  authMethod: SessionAuthMethod | null;
  createdAt: number;
  lastSeenAt: number;
  expiresAt: number;
}

export interface RefreshTokenRecord {
  tokenHash: string;
  clientId: string;
  appId: string;
  orgId: string | null;
  resource?: string | null;
  /** Additional target app resources consented during this login for cross-app token exchange. */
  additionalResources?: string[];
  /** Issued to a public native client of an origin app (refresh needs no client authentication). */
  publicClient: boolean;
  /** The user agreed, at the original authorization, to share their name with the app. */
  nameConsent: boolean;
  /** When the user originally authenticated (seconds); null on pre-migration tokens. */
  authTime: number | null;
  /** Shared by every token descended from one authorization (see lib/refresh-rotation.ts). */
  familyId: string;
  /** When rotation consumed this token; null while unused. */
  rotatedAt: number | null;
  scope: string;
  expiresAt: number;
  createdAt: number;
  /** The device whose keys the family certifies (docs/app-protocol.md, "Device certificates"). */
  device: DeviceBinding | null;
  /** The admin impersonation the family belongs to (AppDO `impersonations`), or null. */
  impersonationId: string | null;
  /** The temporary account the family belongs to (AppDO `temporary_accounts`), or null. */
  temporaryAccountId: string | null;
}

/** A certified device, fixed for its refresh family's lifetime. */
export interface DeviceBinding {
  /** `dev_...`, derived from the app, the user and the keys (lib/crypto.ts `computeDeviceId`). */
  deviceId: string;
  deviceName: string | null;
  /** The RFC 8785 canonical JSON of the device's keys. */
  deviceKeys: string;
}

/** A certified device with a live refresh family, as the user's "Your devices" list shows it. */
export interface UserDeviceRecord extends DeviceBinding {
  clientId: string;
  appId: string;
  /** When its first live family was certified. */
  createdAt: number;
  /** When any of its families last minted a certificate. */
  lastRefreshedAt: number;
}

export interface MagicChallengeRecord {
  id: string;
  email: string;
  tokenHash: string;
  codeHash: string;
  pollTokenHash: string;
  createdIpHash: string | null;
  rememberMe: boolean;
  returnTo: string | null;
  status: string;
  verifiedUserId: string | null;
  attempts: number;
  createdAt: number;
  expiresAt: number;
}

/** An authorization code, kept in its user's UserDO until it expires. */
export interface AuthCodeRecord {
  codeHash: string;
  clientId: string;
  appId: string;
  orgId: string | null;
  resource: string | null;
  /** Additional target app resources consented during authorization for cross-app token exchange. */
  additionalResources?: string[];
  redirectUri: string;
  scope: string;
  nonce: string | null;
  /** PKCE S256 challenge (PKCE is required). */
  codeChallenge: string;
  authTime: number;
  /** The user agreed at authorization to share their name with the app. */
  shareName: boolean;
  /** The admin impersonation this code starts (AppDO `impersonations`), or null. */
  impersonationId: string | null;
  expiresAt: number;
  consumedAt: number | null;
}

/**
 * A short-lived, single-use cross-app web session handoff code, minted from a primary app's
 * delegated refresh grant and redeemable only by the target app's confidential backend.
 */
export interface HandoffCodeRecord {
  codeHash: string;
  /** Primary app origin that exchanged its refresh token to mint this handoff code. */
  primaryClientId: string;
  /** Target public app origin allowed to redeem this code with `private_key_jwt`. */
  targetClientId: string;
  targetAppId: string;
  orgId: string | null;
  scope: string;
  authTime: number;
  /** The user agreed, at the original primary authorization, to share their name. */
  shareName: boolean;
  expiresAt: number;
  consumedAt: number | null;
}

/**
 * Wire format of the access tokens minted for an app's resources (RFC 8707 and agent tokens),
 * chosen by the app in its policy (`access_token_format`). Opaque is the default.
 */
export type AccessTokenFormat = "opaque" | "jwt";

/**
 * Claims of an access token, fixed when it is minted. A JWT access token carries them in its
 * payload; an opaque one resolves to them through `/oauth/introspect`.
 */
export interface AccessTokenClaims {
  iss: string;
  /** Pairwise user ID (`usr_...`) or agent ID (`agt_...`). */
  sub: string;
  /** RFC 8707 resource, or the client_id for tokens issued without one. */
  aud: string;
  client_id: string;
  /** `"none"`: issued to a public native client of an origin app. */
  client_auth?: "none";
  scope: string;
  iat: number;
  exp: number;
  jti: string;
  actor_type: "user" | "agent";
  /** The role in the app itself, independent of `org_id`. */
  app_role: "admin" | "member";
  role: string;
  roles: string[];
  permissions: string[];
  waitlisted?: boolean;
  org_id?: string;
  org_name?: string;
  /** Only with the name consent the grant carried. */
  name?: string;
  given_name?: string;
  family_name?: string;
  preferred_username?: string;
  agent_name?: string;
  agent_kind?: string;
  /** The certified device the grant was issued to (provenance, not proof of the caller). */
  device_id?: string;
  /** RFC 8693 actor: the admin acting through an impersonation (lib/impersonation.ts). */
  act?: ActorClaim;
  /** `true` while this grant belongs to an unclaimed temporary account. */
  temporary?: boolean;
  /** Unix timestamp (seconds) when the unclaimed temporary account expires. */
  temporary_expires_at?: number;
  /** A user's avatar SVG URL (lib/avatar.ts); never on agent tokens. */
  picture?: string;
  /** A user's avatar spec, to render locally (lib/avatar.ts); never on agent tokens. */
  avatar?: AvatarClaim;
}

/** The `act` claim of an impersonated grant: the admin's pairwise sub for the app. */
export interface ActorClaim {
  sub: string;
  app_role: "admin";
}

export interface AccessTokenRecord {
  tokenHash: string;
  clientId: string;
  appId: string;
  orgId: string | null;
  resource?: string | null;
  grantType?: string | null;
  /** The grant this token came from included consent to share the user's name. */
  shareName: boolean;
  /** User ID, or the agent `sub` for `client_credentials` tokens. */
  userId: string;
  scope: string;
  /** Null for tokens minted before claims were recorded; those never introspect as active. */
  claims: AccessTokenClaims | null;
  /** The admin impersonation the grant belongs to (never in `claims`), or null. */
  impersonationId?: string | null;
  /** The temporary account the grant belongs to (never in `claims`), or null. */
  temporaryAccountId?: string | null;
  expiresAt: number;
  revokedAt: number | null;
  createdAt: number;
}

export interface DeviceCodeRecord {
  deviceCodeHash: string;
  userCode: string;
  clientId: string;
  appId: string;
  orgId: string | null;
  resource?: string | null;
  /** Additional target app resources requested for cross-app token exchange on this device login. */
  additionalResources?: string[];
  scope: string;
  status: string;
  userId: string | null;
  authTime: number | null;
  /** Set at approval: the user agreed to share their name with the app. */
  shareName: boolean;
  /** The name the device gave itself, if any. */
  deviceName: string | null;
  /** The RFC 8785 canonical JSON of the device's keys, when it asked for a certificate. */
  deviceKeys: string | null;
  /** The used-up `jti` of the device's proof of possession. */
  deviceProofJti: string | null;
  /** Where approving sends the user back to the device's app (one of its `device_return_uris`). */
  returnUri: string | null;
  expiresAt: number;
  createdAt: number;
}

export type OAuthClientRegistrationType = "dynamic" | "static";
export type OAuthClientType = "public" | "confidential";
export type TokenEndpointAuthMethod = "none" | "client_secret_basic" | "client_secret_post";

export interface AppPublicKeyRecord {
  kid: string;
  alg: "ML-DSA-65";
  /** Base64url 1952-byte FIPS 204 ML-DSA-65 public key. */
  public_key: string;
}

export interface OAuthClientRecord {
  clientId: string;
  registrationType: OAuthClientRegistrationType;
  appId: string | null;
  orgId: string | null;
  clientName: string;
  clientType: OAuthClientType;
  tokenEndpointAuthMethod: TokenEndpointAuthMethod;
  clientSecretHash: string | null;
  clientSecretPrefix: string | null;
  redirectUris: string[];
  grantTypes: string[];
  responseTypes: string[];
  scopes: string[];
  allowedResources: string[];
  role: string;
  roles: string[];
  permissions: string[];
  agentName: string | null;
  agentKind: string | null;
  metadata: MetadataMap;
  createdByUserId: string | null;
  revokedAt: number | null;
  createdAt: number;
  updatedAt: number;
}

export interface DevOutboxRecord {
  id: string;
  to: string;
  from: string;
  subject: string;
  text: string;
  html: string;
  meta: Record<string, unknown> | null;
  createdAt: number;
}

export interface LoginTransferRecord {
  id: string;
  direction: LoginTransferDirection;
  pollTokenHash: string;
  claimedTokenHash: string | null;
  claimerPollTokenHash: string | null;
  claimerIpHash: string | null;
  initiatorSessionId: string | null;
  confirmCode: string | null;
  createdIpHash: string | null;
  rememberMe: boolean;
  returnTo: string | null;
  appName: string | null;
  targetUserAgent: string | null;
  targetCountry: string | null;
  status: LoginTransferStatus;
  approvedUserId: string | null;
  approvedEmail: string | null;
  createdAt: number;
  expiresAt: number;
}

export type AuditLogCategory =
  | "auth"
  | "session"
  | "app"
  | "member"
  | "oauth"
  | "client"
  | "org"
  | "impersonation";

export type AuditActorType = "user" | "app" | "agent" | "system";

export interface AuditLogRecord {
  id: string;
  appId: string | null;
  appName: string | null;
  appOrigin: string | null;
  action: string;
  category: AuditLogCategory;
  actorType: AuditActorType;
  actorId: string | null;
  actorEmail: string | null;
  actorLabel: string | null;
  targetType: string | null;
  targetId: string | null;
  targetLabel: string | null;
  orgId: string | null;
  ipCountry: string | null;
  userAgent: string | null;
  metadata: MetadataMap;
  createdAt: number;
}

export interface AuditLogCursor {
  createdAt: number;
  id: string;
}

export interface AuditLogQuery {
  limit?: number;
  before?: AuditLogCursor | null;
  category?: AuditLogCategory;
  action?: string;
  signInsOnly?: boolean;
  /** Filter by app id on global queries; use `"__global__"` for events without an app. */
  appId?: string;
  targetType?: string;
  targetId?: string;
  search?: string;
  /**
   * When true (app-facing `/api/v1/audit-logs`), restrict `search` to non-PII fields so callers
   * cannot probe user emails or platform-wide user IDs.
   */
  publicSearchOnly?: boolean;
}

export interface AuditLogPage {
  items: AuditLogRecord[];
  nextCursor: AuditLogCursor | null;
}

/** An admin impersonation's live state (AppDO `impersonations`, docs/impersonation-design.md). */
export interface ImpersonationRecord {
  id: string;
  kind: ImpersonationKind;
  actorUserId: string;
  actorEmail: string;
  /** The actor's Bouncer session that confirmed it. */
  actorSessionId: string;
  /** Whose tokens it mints: the target, or the actor for an org entry. */
  subjectUserId: string;
  subjectEmail: string;
  orgId: string | null;
  startedAt: number;
  expiresAt: number;
  familyId: string | null;
  endedAt: number | null;
  endReason: string | null;
  /** Who ended it (a user id), or null when Bouncer did. */
  endedByUserId: string | null;
  /** When the end's audit event was written; null while it is owed (or the row is live). */
  endAuditedAt: number | null;
}

/** A user's own standing with an app (AppDO `subjects`): whether, and how, they signed in themselves. */
export interface SubjectRecord {
  sub: string;
  userId: string;
  signedInAt: number | null;
  /** The names their latest approval shared with this app, or null when it shared none. */
  sharedName: SharedName | null;
}

/** A name a user shared with an app, as they shared it. */
export interface SharedName {
  givenName: string;
  familyName: string;
}

export type TemporaryAccountMode = "org" | "personal";
export type TemporaryAccountState = "unclaimed" | "claimed" | "expired";

/** Authoritative live state of a temporary account (AppDO `temporary_accounts`). */
export interface TemporaryAccountRecord {
  id: string;
  mode: TemporaryAccountMode;
  tempUserId: string;
  tempEmail: string;
  clientId: string;
  orgId: string | null;
  resource: string | null;
  scope: string;
  agentName: string | null;
  workspaceName: string | null;
  claimedWorkspaceName: string | null;
  returnUri: string | null;
  claimTokenHash: string;
  state: TemporaryAccountState;
  expiresAt: number;
  createdAt: number;
  claimedAt: number | null;
  claimedByUserId: string | null;
  claimedByEmail: string | null;
  agentTokensRevoked: boolean;
  familyId: string | null;
  claimFinalizedAt: number | null;
  cleanedAt: number | null;
  claimIndexPrunedAt: number | null;
}

/** Global claim-token lookup entry (RegistryDO `temporary_claims`). */
export interface TemporaryClaimIndexRecord {
  claimTokenHash: string;
  tempAccountId: string;
  appId: string;
  expiresAt: number;
  createdAt: number;
}
