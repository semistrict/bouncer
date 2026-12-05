import type { PrivateJwk, PublicJwk } from "@/lib/crypto";
import type { LoginTransferStatus } from "@/lib/login-transfer-core";
import type { PolicyRoleConfig } from "@/lib/policy";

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

export interface AppRecord {
  id: string;
  origin: string;
  policyHash: string;
  activeConfigId: string | null;
  adminHashes: string[];
  policyConfig: PolicyRoleConfig;
  name: string;
  accessMode: "open" | "waitlist";
  allowRememberMe: boolean;
  ownerUserId: string;
  createdAt: number;
  updatedAt: number;
}

export interface StoredAppConfigPayload {
  waitlist: boolean;
  waitlistMode: "bouncer" | "app";
  admins: string[];
  allowedDomains: string[];
  orgs: boolean;
  defaultRole: string;
  multipleRoles: boolean;
  roles: Record<string, string[]>;
  requestName?: boolean;
  requestUsername?: boolean;
  minAge?: number | null;
}

export interface AppConfigRecord {
  id: string;
  origin: string;
  contentHash: string;
  config: StoredAppConfigPayload;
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
export type MembershipRole = "admin" | "member";

export type OrgMembershipStatus = "active" | "pending" | "inactive";

export interface MembershipRecord {
  id: string;
  appId: string;
  orgId: string | null;
  email: string;
  userId: string | null;
  status: MembershipStatus;
  role: MembershipRole;
  note: string | null;
  username?: string | null;
  createdAt: number;
  updatedAt: number;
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
  domains: string[];
  autoJoinDomains: boolean;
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
  role: MembershipRole;
  membership: MembershipRecord;
}

export interface SessionRecord {
  id: string;
  userId: string;
  rememberMe: boolean;
  userAgent: string | null;
  ipCountry: string | null;
  createdAt: number;
  lastSeenAt: number;
  expiresAt: number;
}

export interface RefreshTokenRecord {
  tokenHash: string;
  clientId: string;
  appId: string;
  orgId: string | null;
  policyHash: string;
  configId: string | null;
  adminHash: string | null;
  resource?: string | null;
  scope: string;
  expiresAt: number;
  createdAt: number;
}

export interface MagicChallengeRecord {
  id: string;
  email: string;
  tokenHash: string;
  codeHash: string;
  pollTokenHash: string;
  rememberMe: boolean;
  returnTo: string | null;
  status: string;
  verifiedUserId: string | null;
  attempts: number;
  createdAt: number;
  expiresAt: number;
}

export interface AuthCodeRecord {
  codeHash: string;
  clientId: string;
  appId: string;
  orgId: string | null;
  policyHash: string;
  configId: string | null;
  adminHash: string | null;
  resource?: string | null;
  userId: string;
  redirectUri: string;
  scope: string;
  nonce: string | null;
  codeChallenge: string | null;
  codeChallengeMethod: string | null;
  authTime: number;
  rememberMe: boolean;
  expiresAt: number;
  consumedAt: number | null;
}

/**
 * Wire format of a resource-bound access token, chosen by the resource server in its protected
 * resource metadata (`bouncer.access_token_format`). Opaque is the default.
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
  scope: string;
  iat: number;
  exp: number;
  jti: string;
  actor_type: "user" | "agent";
  role: string;
  roles: string[];
  permissions: string[];
  waitlisted?: boolean;
  org_id?: string;
  org_name?: string;
  /** User tokens: the binding claims also carried by the ID token. */
  policy_hash?: string;
  config_id?: string;
  admin_hash?: string;
  name?: string;
  given_name?: string;
  family_name?: string;
  preferred_username?: string;
  agent_name?: string;
  agent_kind?: string;
}

export interface AccessTokenRecord {
  tokenHash: string;
  clientId: string;
  appId: string;
  orgId: string | null;
  policyHash: string;
  configId: string | null;
  adminHash: string | null;
  resource?: string | null;
  grantType?: string | null;
  /** User ID, or the agent `sub` for `client_credentials` tokens. */
  userId: string;
  scope: string;
  /** Null for tokens minted before claims were recorded; those never introspect as active. */
  claims: AccessTokenClaims | null;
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
  policyHash: string;
  configId: string | null;
  adminHash: string | null;
  resource?: string | null;
  requestAdminHashes: string[];
  scope: string;
  status: string;
  userId: string | null;
  authTime: number | null;
  expiresAt: number;
  createdAt: number;
}

export type OAuthClientRegistrationType = "dynamic" | "static";
export type OAuthClientType = "public" | "confidential";
export type TokenEndpointAuthMethod = "none" | "client_secret_basic" | "client_secret_post";

export interface PqOriginPublicKeyRecord {
  kid: string;
  alg: "ML-DSA-65";
  public_key: string;
  pk_sha256: string;
}

export interface OriginVerificationRecord {
  origin: string;
  appId: string;
  verificationMethod: "well_known" | "dns_txt";
  sourceUrl: string;
  keys: PqOriginPublicKeyRecord[];
  requirePqAppAuth: boolean;
  verifiedAt: number;
  updatedAt: number;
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
  pollTokenHash: string;
  claimedTokenHash: string | null;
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
