import type {
  MetadataMap,
  OAuthClientRecord,
  OAuthClientType,
  TokenEndpointAuthMethod,
} from "@/do";
import { randomId, randomToken, sha256Base64Url, timingSafeEqual } from "./crypto";
import { getEnv, getRegistryStub, isDevMode } from "./db";
import {
  ALLOWED_DYNAMIC_GRANT_TYPES,
  ALLOWED_STATIC_GRANT_TYPES,
  ALLOWED_TOKEN_AUTH_METHODS,
  type ExtractedClientAuth,
  MAX_REDIRECT_URIS,
  OAuthClientError,
  STATIC_CLIENT_ID_PATTERN,
  type ValidatedCimdDocument,
  type VerifiedProtectedResourceMetadata,
  assertSafeCimdUrl,
  buildProtectedResourceMetadataUrls,
  clearCimdCacheForTests,
  extractClientAuth,
  fetchClientMetadataDocumentCore,
  fetchProtectedResourceMetadataCore,
  getCimdFromIsolate,
  getPrmFromIsolate,
  isBlockedSsrfHostname,
  isCimdClientId,
  isLoopbackHostname,
  isValidOAuthRedirectUri,
  normalizeResourceUri,
  parseScopeList,
  redirectUriMatchesRegistered,
  resourceMatchesAllowed,
  setCimdInIsolate,
  setPrmInIsolate,
  validateCimdPayload,
  validateProtectedResourceMetadataPayload,
} from "./oauth-clients-core";
import { sanitizeMetadataMap } from "./orgs";
import { normalizeRoleSlug } from "./policy";

export {
  ALLOWED_DYNAMIC_GRANT_TYPES,
  ALLOWED_STATIC_GRANT_TYPES,
  ALLOWED_TOKEN_AUTH_METHODS,
  OAuthClientError,
  assertSafeCimdUrl,
  buildProtectedResourceMetadataUrls,
  clearCimdCacheForTests,
  extractClientAuth,
  isBlockedSsrfHostname,
  isCimdClientId,
  isLoopbackHostname,
  isValidOAuthRedirectUri,
  normalizeResourceUri,
  parseScopeList,
  redirectUriMatchesRegistered,
  resourceMatchesAllowed,
  validateCimdPayload,
  validateProtectedResourceMetadataPayload,
  type ExtractedClientAuth,
  type ValidatedCimdDocument,
  type VerifiedProtectedResourceMetadata,
};

const CIMD_KV_PREFIX = "cimd:v1:";
const PRM_KV_PREFIX = "prm:v1:";

export async function fetchClientMetadataDocument(
  rawClientId: string,
  opts?: { fetchImpl?: typeof fetch; useKvCache?: boolean },
): Promise<ValidatedCimdDocument> {
  const clientId = rawClientId.trim();
  assertSafeCimdUrl(clientId);

  const memHit = getCimdFromIsolate(clientId);
  if (memHit) return memHit;

  const useKv = opts?.useKvCache ?? true;
  let kv: KVNamespace | null = null;
  let kvKey = "";
  if (useKv) {
    try {
      kv = getEnv().CONFIG_KV ?? null;
    } catch {
      kv = null;
    }
    if (kv) {
      kvKey = `${CIMD_KV_PREFIX}${await sha256Base64Url(clientId)}`;
      const cached = (await kv.get(kvKey, { type: "json" })) as ValidatedCimdDocument | null;
      if (cached && cached.clientId === clientId && cached.expiresAt > Date.now()) {
        setCimdInIsolate(cached);
        return cached;
      }
    }
  }

  const fetchImpl = opts?.fetchImpl ?? globalThis.fetch.bind(globalThis);
  const { doc, ttlSec, noStore } = await fetchClientMetadataDocumentCore(clientId, fetchImpl);

  if (!noStore && ttlSec > 0 && kv && kvKey) {
    await kv.put(kvKey, JSON.stringify(doc), { expirationTtl: ttlSec }).catch(() => {});
  }
  return doc;
}

export async function fetchProtectedResourceMetadata(
  rawResource: string,
  opts?: { expectedIssuer?: string; fetchImpl?: typeof fetch; useKvCache?: boolean },
): Promise<VerifiedProtectedResourceMetadata | null> {
  const resource = normalizeResourceUri(rawResource);
  if (!resource) return null;
  const allowLoopbackHttp = isDevMode();
  if (buildProtectedResourceMetadataUrls(resource, { allowLoopbackHttp }).length === 0) return null;

  const cacheKey = `${opts?.expectedIssuer ?? ""}|${resource}`;
  const memHit = getPrmFromIsolate(cacheKey);
  if (memHit.hit) return memHit.value;

  const useKv = opts?.useKvCache ?? true;
  let kv: KVNamespace | null = null;
  let kvKey = "";
  if (useKv) {
    try {
      kv = getEnv().CONFIG_KV ?? null;
    } catch {
      kv = null;
    }
    if (kv) {
      kvKey = `${PRM_KV_PREFIX}${await sha256Base64Url(cacheKey)}`;
      const cached = (await kv.get(kvKey, { type: "json" })) as
        | { found: true; doc: VerifiedProtectedResourceMetadata }
        | { found: false; expiresAt: number }
        | null;
      if (cached) {
        if (cached.found && cached.doc.expiresAt > Date.now()) {
          setPrmInIsolate(cacheKey, cached.doc);
          return cached.doc;
        }
        if (!cached.found && cached.expiresAt > Date.now()) {
          setPrmInIsolate(cacheKey, null);
          return null;
        }
      }
    }
  }

  const fetchImpl = opts?.fetchImpl ?? globalThis.fetch.bind(globalThis);
  const { doc, ttlSec, noStore } = await fetchProtectedResourceMetadataCore(resource, {
    expectedIssuer: opts?.expectedIssuer,
    fetchImpl,
    allowLoopbackHttp,
  });

  if (!noStore && ttlSec > 0 && kv && kvKey) {
    const payload = doc
      ? { found: true as const, doc }
      : { found: false as const, expiresAt: Date.now() + ttlSec * 1000 };
    await kv.put(kvKey, JSON.stringify(payload), { expirationTtl: ttlSec }).catch(() => {});
  }

  return doc;
}

export async function authenticateRegisteredClient(
  client: OAuthClientRecord,
  auth: ExtractedClientAuth,
): Promise<void> {
  if (client.revokedAt !== null) {
    throw new OAuthClientError("invalid_client", "OAuth client has been revoked", 401);
  }

  if (client.clientType === "confidential" || client.clientSecretHash) {
    if (!auth.clientSecret || !client.clientSecretHash) {
      throw new OAuthClientError(
        "invalid_client",
        "Client authentication failed: missing client_secret",
        401,
      );
    }
    const providedHash = await sha256Base64Url(auth.clientSecret);
    if (!timingSafeEqual(providedHash, client.clientSecretHash)) {
      throw new OAuthClientError(
        "invalid_client",
        "Client authentication failed: invalid client_secret",
        401,
      );
    }
    return;
  }

  if (auth.clientSecret) {
    throw new OAuthClientError(
      "invalid_client",
      "Public client must not send client_secret",
      401,
    );
  }
}

// ---------------------------------------------------------------------------
// Dynamic Client Registration (RFC 7591 — POST /oauth/register)
// ---------------------------------------------------------------------------

export interface DynamicClientRegistrationInput {
  client_name?: unknown;
  redirect_uris?: unknown;
  grant_types?: unknown;
  response_types?: unknown;
  token_endpoint_auth_method?: unknown;
  scope?: unknown;
}

export interface DynamicClientRegistrationResponse {
  client_id: string;
  client_name: string;
  redirect_uris: string[];
  grant_types: string[];
  response_types: string[];
  token_endpoint_auth_method: TokenEndpointAuthMethod;
  scope?: string;
  client_id_issued_at: number;
  client_secret?: string;
  client_secret_expires_at?: number;
}

export async function registerDynamicClient(
  input: DynamicClientRegistrationInput,
): Promise<DynamicClientRegistrationResponse> {
  const clientName =
    typeof input.client_name === "string" && input.client_name.trim()
      ? input.client_name.trim().slice(0, 120)
      : "MCP Client";

  let grantTypes: string[];
  if (input.grant_types === undefined) {
    grantTypes = ["authorization_code", "refresh_token"];
  } else {
    if (!Array.isArray(input.grant_types) || input.grant_types.length === 0) {
      throw new OAuthClientError("invalid_client_metadata", "grant_types must be a non-empty array");
    }
    grantTypes = [];
    for (const g of input.grant_types) {
      if (typeof g !== "string" || !ALLOWED_DYNAMIC_GRANT_TYPES.has(g)) {
        throw new OAuthClientError(
          "invalid_client_metadata",
          `Unsupported grant_type "${String(g)}" for dynamic registration (use static client registration for client_credentials)`,
        );
      }
      if (!grantTypes.includes(g)) grantTypes.push(g);
    }
  }

  let responseTypes: string[];
  if (input.response_types === undefined) {
    responseTypes = grantTypes.includes("authorization_code") ? ["code"] : [];
  } else {
    if (!Array.isArray(input.response_types)) {
      throw new OAuthClientError("invalid_client_metadata", "response_types must be an array");
    }
    responseTypes = [];
    for (const r of input.response_types) {
      if (r !== "code") {
        throw new OAuthClientError(
          "invalid_client_metadata",
          `Unsupported response_type "${String(r)}" (only "code" is supported)`,
        );
      }
      if (!responseTypes.includes(r)) responseTypes.push(r);
    }
  }
  if (grantTypes.includes("authorization_code") && !responseTypes.includes("code")) {
    throw new OAuthClientError(
      "invalid_client_metadata",
      'response_types must include "code" when grant_types includes "authorization_code"',
    );
  }

  let redirectUris: string[] = [];
  if (input.redirect_uris !== undefined) {
    if (!Array.isArray(input.redirect_uris)) {
      throw new OAuthClientError("invalid_redirect_uri", "redirect_uris must be an array");
    }
    if (input.redirect_uris.length > MAX_REDIRECT_URIS) {
      throw new OAuthClientError(
        "invalid_redirect_uri",
        `At most ${MAX_REDIRECT_URIS} redirect_uris are allowed`,
      );
    }
    for (const item of input.redirect_uris) {
      if (typeof item !== "string" || !isValidOAuthRedirectUri(item)) {
        throw new OAuthClientError(
          "invalid_redirect_uri",
          `Invalid redirect_uri: "${String(item)}"`,
        );
      }
      const trimmed = item.trim();
      if (!redirectUris.includes(trimmed)) redirectUris.push(trimmed);
    }
  }
  if (grantTypes.includes("authorization_code") && redirectUris.length === 0) {
    throw new OAuthClientError(
      "invalid_redirect_uri",
      "At least one valid redirect_uri is required for authorization_code grant",
    );
  }

  let authMethod: TokenEndpointAuthMethod = "none";
  if (input.token_endpoint_auth_method !== undefined) {
    if (
      typeof input.token_endpoint_auth_method !== "string" ||
      !ALLOWED_TOKEN_AUTH_METHODS.has(input.token_endpoint_auth_method as TokenEndpointAuthMethod)
    ) {
      throw new OAuthClientError(
        "invalid_client_metadata",
        `Unsupported token_endpoint_auth_method "${String(input.token_endpoint_auth_method)}"`,
      );
    }
    authMethod = input.token_endpoint_auth_method as TokenEndpointAuthMethod;
  }

  const scopes = typeof input.scope === "string" ? parseScopeList(input.scope) : [];
  const isConfidential = authMethod !== "none";
  const clientId = randomId("dcr_", 16);
  const rawSecret = isConfidential ? `bcs_${randomToken(32)}` : null;
  const secretHash = rawSecret ? await sha256Base64Url(rawSecret) : null;
  const secretPrefix = rawSecret ? rawSecret.slice(0, 12) : null;
  const now = Date.now();

  const created = await getRegistryStub().createOAuthClient({
    clientId,
    registrationType: "dynamic",
    appId: null,
    orgId: null,
    clientName,
    clientType: isConfidential ? "confidential" : "public",
    tokenEndpointAuthMethod: authMethod,
    clientSecretHash: secretHash,
    clientSecretPrefix: secretPrefix,
    redirectUris,
    grantTypes,
    responseTypes,
    scopes,
    allowedResources: [],
    role: "member",
    roles: ["member"],
    permissions: [],
    agentName: null,
    agentKind: null,
    metadata: {},
    createdByUserId: null,
    revokedAt: null,
    createdAt: now,
    updatedAt: now,
  });

  if (!created.ok) {
    throw new OAuthClientError("server_error", "Client ID collision, please retry", 500);
  }

  return {
    client_id: clientId,
    client_name: clientName,
    redirect_uris: redirectUris,
    grant_types: grantTypes,
    response_types: responseTypes,
    token_endpoint_auth_method: authMethod,
    ...(scopes.length > 0 ? { scope: scopes.join(" ") } : {}),
    client_id_issued_at: Math.floor(now / 1000),
    ...(rawSecret ? { client_secret: rawSecret, client_secret_expires_at: 0 } : {}),
  };
}

// ---------------------------------------------------------------------------
// Pre-Registered / Static OAuth Clients (API & Console UI)
// ---------------------------------------------------------------------------

export interface CreateStaticClientInput {
  appId: string;
  orgId?: string | null;
  createdByUserId?: string | null;
  clientId?: string;
  clientName: string;
  clientType?: OAuthClientType;
  tokenEndpointAuthMethod?: TokenEndpointAuthMethod;
  redirectUris?: string[];
  grantTypes?: string[];
  scopes?: string[] | string;
  allowedResources?: string[];
  role?: string;
  roles?: string[];
  permissions?: string[];
  agentName?: string | null;
  agentKind?: string | null;
  metadata?: Record<string, unknown>;
}

export interface UpdateStaticClientInput {
  clientName?: string;
  orgId?: string | null;
  redirectUris?: string[];
  grantTypes?: string[];
  scopes?: string[] | string;
  allowedResources?: string[];
  role?: string;
  roles?: string[];
  permissions?: string[];
  agentName?: string | null;
  agentKind?: string | null;
  metadata?: Record<string, unknown>;
  rotateSecret?: boolean;
}

export function validateStaticClientId(raw: string): string {
  const clean = raw.trim();
  if (!STATIC_CLIENT_ID_PATTERN.test(clean) || clean.startsWith("dcr_")) {
    throw new OAuthClientError(
      "invalid_request",
      "client_id must be 3-80 alphanumeric/._- characters and cannot start with dcr_",
      400,
    );
  }
  return clean;
}

export function validateStaticClientRedirectUris(uris: string[]): string[] {
  if (uris.length > MAX_REDIRECT_URIS) {
    throw new OAuthClientError(
      "invalid_request",
      `At most ${MAX_REDIRECT_URIS} redirect_uris are allowed`,
      400,
    );
  }
  const out: string[] = [];
  for (const raw of uris) {
    const trimmed = raw.trim();
    if (!trimmed) continue;
    if (!isValidOAuthRedirectUri(trimmed)) {
      throw new OAuthClientError("invalid_redirect_uri", `Invalid redirect_uri: "${trimmed}"`, 400);
    }
    if (!out.includes(trimmed)) out.push(trimmed);
  }
  return out;
}

export function validateStaticAllowedResources(resources: string[]): string[] {
  const out: string[] = [];
  for (const raw of resources) {
    const trimmed = raw.trim();
    if (!trimmed) continue;
    const normalized = normalizeResourceUri(trimmed);
    if (!normalized) {
      throw new OAuthClientError("invalid_request", `Invalid resource URI: "${trimmed}"`, 400);
    }
    if (!out.includes(normalized)) out.push(normalized);
  }
  return out;
}

export function serializeOAuthClient(
  client: OAuthClientRecord,
  clientSecret?: string | null,
): Record<string, unknown> {
  return {
    object: "oauth_client",
    client_id: client.clientId,
    registration_type: client.registrationType,
    app_id: client.appId,
    org_id: client.orgId,
    client_name: client.clientName,
    client_type: client.clientType,
    token_endpoint_auth_method: client.tokenEndpointAuthMethod,
    client_secret_prefix: client.clientSecretPrefix,
    ...(clientSecret ? { client_secret: clientSecret } : {}),
    redirect_uris: client.redirectUris,
    grant_types: client.grantTypes,
    response_types: client.responseTypes,
    scopes: client.scopes,
    scope: client.scopes.join(" "),
    allowed_resources: client.allowedResources,
    role: client.role,
    roles: client.roles,
    permissions: client.permissions,
    agent_name: client.agentName,
    agent_kind: client.agentKind,
    metadata: client.metadata,
    created_at: client.createdAt,
    updated_at: client.updatedAt,
  };
}

export async function createStaticOAuthClient(
  input: CreateStaticClientInput,
): Promise<{ client: OAuthClientRecord; clientSecret: string | null }> {
  const clientName = input.clientName.trim();
  if (!clientName || clientName.length > 120) {
    throw new OAuthClientError("invalid_request", "client_name is required (1-120 characters)", 400);
  }

  const clientType: OAuthClientType =
    input.clientType === "confidential" ||
    input.tokenEndpointAuthMethod === "client_secret_basic" ||
    input.tokenEndpointAuthMethod === "client_secret_post" ||
    Boolean(input.grantTypes?.includes("client_credentials"))
      ? "confidential"
      : "public";

  let tokenEndpointAuthMethod: TokenEndpointAuthMethod;
  if (input.tokenEndpointAuthMethod) {
    if (!ALLOWED_TOKEN_AUTH_METHODS.has(input.tokenEndpointAuthMethod)) {
      throw new OAuthClientError(
        "invalid_request",
        `Invalid token_endpoint_auth_method "${input.tokenEndpointAuthMethod}"`,
        400,
      );
    }
    tokenEndpointAuthMethod = input.tokenEndpointAuthMethod;
  } else {
    tokenEndpointAuthMethod = clientType === "confidential" ? "client_secret_basic" : "none";
  }

  if (clientType === "confidential" && tokenEndpointAuthMethod === "none") {
    tokenEndpointAuthMethod = "client_secret_basic";
  }
  if (clientType === "public" && tokenEndpointAuthMethod !== "none") {
    throw new OAuthClientError(
      "invalid_request",
      'Public clients must use token_endpoint_auth_method="none"',
      400,
    );
  }

  const defaultGrants =
    clientType === "confidential"
      ? ["client_credentials"]
      : ["authorization_code", "refresh_token"];
  const rawGrants =
    input.grantTypes && input.grantTypes.length > 0 ? input.grantTypes : defaultGrants;
  const grantTypes: string[] = [];
  for (const g of rawGrants) {
    if (!ALLOWED_STATIC_GRANT_TYPES.has(g)) {
      throw new OAuthClientError("invalid_request", `Unsupported grant_type "${g}"`, 400);
    }
    if (g === "client_credentials" && clientType !== "confidential") {
      throw new OAuthClientError(
        "invalid_request",
        'client_credentials grant requires client_type="confidential"',
        400,
      );
    }
    if (!grantTypes.includes(g)) grantTypes.push(g);
  }

  const redirectUris = validateStaticClientRedirectUris(input.redirectUris ?? []);
  if (grantTypes.includes("authorization_code") && redirectUris.length === 0) {
    throw new OAuthClientError(
      "invalid_redirect_uri",
      "At least one valid redirect_uri is required when authorization_code grant is enabled",
      400,
    );
  }

  const responseTypes = grantTypes.includes("authorization_code") ? ["code"] : [];
  const scopes = parseScopeList(input.scopes);
  const allowedResources = validateStaticAllowedResources(input.allowedResources ?? []);

  const rolesList =
    input.roles && input.roles.length > 0
      ? Array.from(new Set(input.roles.map((r) => normalizeRoleSlug(r))))
      : [normalizeRoleSlug(input.role || "member")];
  const primaryRole = rolesList[0] || "member";
  const permissions = Array.from(
    new Set(
      (input.permissions ?? [])
        .map((p) => p.trim())
        .filter((p) => p.length > 0 && p.length <= 80),
    ),
  );

  const clientId = input.clientId
    ? validateStaticClientId(input.clientId)
    : randomId("cli_", 12);
  const rawSecret = clientType === "confidential" ? `bcs_${randomToken(32)}` : null;
  const secretHash = rawSecret ? await sha256Base64Url(rawSecret) : null;
  const secretPrefix = rawSecret ? rawSecret.slice(0, 12) : null;

  const agentName = input.agentName?.trim() ? input.agentName.trim().slice(0, 120) : null;
  const agentKind = input.agentKind?.trim() ? input.agentKind.trim().slice(0, 80) : null;
  const metadata: MetadataMap = sanitizeMetadataMap(input.metadata);
  const now = Date.now();

  const created = await getRegistryStub().createOAuthClient({
    clientId,
    registrationType: "static",
    appId: input.appId,
    orgId: input.orgId ?? null,
    clientName,
    clientType,
    tokenEndpointAuthMethod,
    clientSecretHash: secretHash,
    clientSecretPrefix: secretPrefix,
    redirectUris,
    grantTypes,
    responseTypes,
    scopes,
    allowedResources,
    role: primaryRole,
    roles: rolesList,
    permissions,
    agentName,
    agentKind,
    metadata,
    createdByUserId: input.createdByUserId ?? null,
    revokedAt: null,
    createdAt: now,
    updatedAt: now,
  });

  if (!created.ok) {
    throw new OAuthClientError(
      "conflict",
      `OAuth client_id "${clientId}" already exists`,
      409,
    );
  }

  return { client: created.record, clientSecret: rawSecret };
}

export async function updateStaticOAuthClient(
  existing: OAuthClientRecord,
  input: UpdateStaticClientInput,
): Promise<{ client: OAuthClientRecord; clientSecret: string | null }> {
  const patch: Parameters<ReturnType<typeof getRegistryStub>["updateOAuthClient"]>[1] = {};

  if (input.clientName !== undefined) {
    const clean = input.clientName.trim();
    if (!clean || clean.length > 120) {
      throw new OAuthClientError("invalid_request", "client_name must be 1-120 characters", 400);
    }
    patch.clientName = clean;
  }

  if (input.orgId !== undefined) {
    patch.orgId = input.orgId;
  }

  const nextGrantTypes =
    input.grantTypes !== undefined
      ? Array.from(new Set(input.grantTypes))
      : existing.grantTypes;
  if (input.grantTypes !== undefined) {
    if (nextGrantTypes.length === 0) {
      throw new OAuthClientError("invalid_request", "grant_types must be non-empty", 400);
    }
    for (const g of nextGrantTypes) {
      if (!ALLOWED_STATIC_GRANT_TYPES.has(g)) {
        throw new OAuthClientError("invalid_request", `Unsupported grant_type "${g}"`, 400);
      }
      if (g === "client_credentials" && existing.clientType !== "confidential") {
        throw new OAuthClientError(
          "invalid_request",
          'client_credentials requires client_type="confidential"',
          400,
        );
      }
    }
    patch.grantTypes = nextGrantTypes;
    patch.responseTypes = nextGrantTypes.includes("authorization_code") ? ["code"] : [];
  }

  const nextRedirectUris =
    input.redirectUris !== undefined
      ? validateStaticClientRedirectUris(input.redirectUris)
      : existing.redirectUris;
  if (input.redirectUris !== undefined) {
    patch.redirectUris = nextRedirectUris;
  }
  if (nextGrantTypes.includes("authorization_code") && nextRedirectUris.length === 0) {
    throw new OAuthClientError(
      "invalid_redirect_uri",
      "At least one valid redirect_uri is required when authorization_code grant is enabled",
      400,
    );
  }

  if (input.scopes !== undefined) {
    patch.scopes = parseScopeList(input.scopes);
  }
  if (input.allowedResources !== undefined) {
    patch.allowedResources = validateStaticAllowedResources(input.allowedResources);
  }
  if (input.roles !== undefined || input.role !== undefined) {
    const rolesList =
      input.roles && input.roles.length > 0
        ? Array.from(new Set(input.roles.map((r) => normalizeRoleSlug(r))))
        : [normalizeRoleSlug(input.role || existing.role || "member")];
    patch.roles = rolesList;
    patch.role = rolesList[0] || "member";
  }
  if (input.permissions !== undefined) {
    patch.permissions = Array.from(
      new Set(
        input.permissions
          .map((p) => p.trim())
          .filter((p) => p.length > 0 && p.length <= 80),
      ),
    );
  }
  if (input.agentName !== undefined) {
    patch.agentName = input.agentName?.trim() ? input.agentName.trim().slice(0, 120) : null;
  }
  if (input.agentKind !== undefined) {
    patch.agentKind = input.agentKind?.trim() ? input.agentKind.trim().slice(0, 80) : null;
  }
  if (input.metadata !== undefined) {
    patch.metadata = sanitizeMetadataMap(input.metadata);
  }

  let newSecret: string | null = null;
  if (input.rotateSecret) {
    if (existing.clientType !== "confidential") {
      throw new OAuthClientError(
        "invalid_request",
        "Cannot rotate secret for a public client",
        400,
      );
    }
    newSecret = `bcs_${randomToken(32)}`;
    patch.clientSecretHash = await sha256Base64Url(newSecret);
    patch.clientSecretPrefix = newSecret.slice(0, 12);
  }

  const updated = await getRegistryStub().updateOAuthClient(existing.clientId, patch);
  if (!updated) {
    throw new OAuthClientError("not_found", "OAuth client not found", 404);
  }
  return { client: updated, clientSecret: newSecret };
}
