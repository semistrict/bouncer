import { introspectToken, isJwtAccessToken, verifyOpaqueAccessToken } from "./access-token.js";
import {
  bouncerJwksUri,
  fetchJwks,
  sharedJwksCache,
  verifyAccessTokenWithJwks,
  verifyIdTokenWithJwks,
  verifyWithJwksRefresh,
} from "./jwt.js";
import { deepFreeze, setBounded } from "./cache.js";
import { generatePkcePair, generateRandomString } from "./pkce.js";
import { type ComputedBouncerPolicy, computeBouncerPolicy } from "./policy.js";
import { PQ_AUTH_SCHEME, generateOriginKeyPair, signAppAuthToken } from "./pq.js";
import { claimsToUser } from "./user.js";
import {
  type AccessTokenFormat,
  type AddOrgMemberParams,
  type AuthorizationUrlResult,
  type BouncerAccessTokenClaims,
  type BouncerAuthResult,
  type BouncerCacheEntry,
  type BouncerClientCache,
  type BouncerClientConfig,
  BouncerError,
  type BouncerIdTokenClaims,
  type BouncerIntrospectionResponse,
  type BouncerOAuthClient,
  type BouncerOrgInvitation,
  type BouncerOrgMember,
  type BouncerOrgRolesList,
  type BouncerOrgWithMembership,
  type BouncerOrganization,
  type BouncerOriginKeyConfig,
  type BouncerPqPublicKeyEntry,
  type BouncerRole,
  type BouncerUserOrgEntry,
  type ClientCredentialsTokenParams,
  type ClientCredentialsTokenResult,
  type CreateAuthorizationUrlOptions,
  type CreateLogoutUrlOptions,
  type CreateOrgInvitationParams,
  type CreateOrgParams,
  type CreateStaticClientParams,
  DEFAULT_BOUNCER_ISSUER,
  type DeviceAuthorizationResponse,
  type DeviceLoginPollResult,
  type ExchangeCodeParams,
  type JwksDocument,
  type LogoutOptions,
  type LogoutResult,
  type OidcDiscoveryDocument,
  type OriginVerificationResult,
  type PollDeviceLoginParams,
  type RefreshTokenParams,
  type StartDeviceLoginOptions,
  type TokenResponse,
  type UpdateOrgMemberParams,
  type UpdateOrgParams,
  type UpdateStaticClientParams,
  type UpsertOrgRoleParams,
  type UserInfoResponse,
  type VerifyAccessTokenOptions,
} from "./types.js";

function normalizeOrigin(input: string): string {
  const trimmed = input.trim();
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new BouncerError("invalid_config", `Invalid origin URL: "${input}"`);
  }
  if (parsed.origin !== trimmed) {
    throw new BouncerError(
      "invalid_config",
      `origin must be an exact origin without path or trailing slash (e.g. "${parsed.origin}")`,
    );
  }
  return parsed.origin;
}

/** RFC 8628 §3.2: clients poll every 5 seconds when the server sends no `interval`. */
const DEFAULT_DEVICE_POLL_INTERVAL_SEC = 5;

/** `application/x-www-form-urlencoded` encoding, as RFC 6749 §2.3.1 requires for Basic credentials. */
function formEncode(value: string): string {
  return encodeURIComponent(value).replace(/%20/g, "+");
}

function parseDeviceAuthorizationResponse(data: Record<string, unknown>): DeviceAuthorizationResponse {
  const { device_code, user_code, verification_uri, expires_in } = data;
  if (
    typeof device_code !== "string" ||
    !device_code ||
    typeof user_code !== "string" ||
    !user_code ||
    typeof verification_uri !== "string" ||
    !verification_uri ||
    typeof expires_in !== "number"
  ) {
    throw new BouncerError(
      "device_authorization_failed",
      "Device authorization response is missing device_code, user_code, verification_uri, or expires_in",
      undefined,
      data,
    );
  }
  let verificationUriComplete = data.verification_uri_complete;
  if (typeof verificationUriComplete !== "string" || !verificationUriComplete) {
    const url = new URL(verification_uri);
    url.searchParams.set("user_code", user_code);
    verificationUriComplete = url.toString();
  }
  return {
    device_code,
    user_code,
    verification_uri,
    verification_uri_complete: verificationUriComplete as string,
    expires_in,
    interval:
      typeof data.interval === "number" && data.interval > 0
        ? data.interval
        : DEFAULT_DEVICE_POLL_INTERVAL_SEC,
  };
}

/** A fresh, empty cache: pass it as `cache` to keep a client's lookups to itself. */
export function createBouncerClientCache(): BouncerClientCache {
  return { configIds: new Map(), discovery: new Map(), jwks: new Map() };
}

/** Shared by every client in the isolate that is not given its own `cache`. */
const defaultClientCache: BouncerClientCache = {
  configIds: new Map(),
  discovery: new Map(),
  jwks: sharedJwksCache,
};

/** How long a cached `config_id` or discovery document is reused before it is looked up again. */
const LOOKUP_CACHE_TTL_MS = 60 * 60 * 1000;

/**
 * Returns `key`'s cached value while fresh, else runs `load` and caches its result (frozen,
 * since every client sharing the cache gets the same object; at most 256 keys). Only
 * settled values are shared: a request in flight belongs to the request that started it (a
 * Worker request that is cancelled may never settle it), so concurrent misses each load.
 */
async function cachedLookup<T>(
  cache: Map<string, BouncerCacheEntry<T>>,
  key: string,
  load: () => Promise<T>,
): Promise<T> {
  const now = Date.now();
  const hit = cache.get(key);
  if (hit && hit.expiresAt > now) {
    setBounded(cache, key, hit);
    return hit.value;
  }
  const value = deepFreeze(await load());
  setBounded(cache, key, { value, expiresAt: Date.now() + LOOKUP_CACHE_TTL_MS });
  return value;
}

function sleep(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(new BouncerError("aborted", "Polling aborted"));
      return;
    }
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      reject(new BouncerError("aborted", "Polling aborted"));
    };
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

/**
 * Bouncer OpenID Connect & Organizations client for servers and CLIs.
 *
 * Every user-token-returning method (`exchangeCode`, `refresh`, `pollDeviceLogin`,
 * `pollDeviceLoginOnce`) verifies the ML-DSA-65 ID token signature, `typ`, `iss`, `aud`,
 * `sub`, `exp`, and that its `config_id` is this client's current config (which commits
 * Bouncer to this client's waitlist, admins, and roles) before returning.
 */
export class BouncerClient {
  readonly issuer: string;
  readonly origin: string;
  readonly clientId: string;
  readonly redirectUri?: string;
  readonly waitlist: boolean;
  readonly admins: string[];
  readonly allowedDomains: string[];
  readonly waitlistMode: "bouncer" | "app";
  readonly orgs: boolean;
  readonly defaultRole?: string;
  readonly multipleRoles: boolean;
  readonly roles?: Record<string, string[]>;
  readonly requestName: boolean;
  readonly requestUsername: boolean;
  readonly minAge?: number;
  readonly accessTokenFormat?: AccessTokenFormat;
  readonly offlineAccess: boolean;
  readonly originKey?: BouncerOriginKeyConfig;

  private readonly plainConfig: Omit<BouncerClientConfig, "fetch" | "cache">;
  private readonly customFetch?: typeof fetch;
  private readonly cache: BouncerClientCache;
  private readonly jwksCacheTtlMs: number;
  private policyPromise: Promise<ComputedBouncerPolicy> | null = null;

  constructor(config: BouncerClientConfig) {
    const { fetch: customFetch, cache, ...plainConfig } = config;
    this.cache = cache ?? defaultClientCache;
    this.plainConfig = structuredClone(plainConfig);
    const rawOrigin = config.origin ?? config.clientId;
    if (!rawOrigin) {
      throw new BouncerError(
        "invalid_config",
        'BouncerClient requires an "origin" (e.g. "https://myapp.com" or "http://127.0.0.1")',
      );
    }

    this.origin = normalizeOrigin(rawOrigin);
    this.clientId = this.origin;
    this.issuer = (config.issuer ?? DEFAULT_BOUNCER_ISSUER).replace(/\/+$/, "");
    this.redirectUri = config.redirectUri;
    this.waitlist = Boolean(config.waitlist);
    this.admins = [...(config.admins ?? [])];
    this.allowedDomains = [...(config.allowedDomains ?? [])];
    this.waitlistMode = config.waitlistMode === "app" ? "app" : "bouncer";
    this.orgs = Boolean(config.orgs);
    this.defaultRole = config.defaultRole;
    this.multipleRoles = Boolean(config.multipleRoles);
    this.roles = config.roles ? { ...config.roles } : undefined;
    this.requestName = Boolean(config.requestName);
    this.requestUsername = Boolean(config.requestUsername);
    if (config.minAge !== undefined) {
      if (!Number.isInteger(config.minAge) || config.minAge < 1 || config.minAge > 120) {
        throw new BouncerError("invalid_config", "minAge must be an integer between 1 and 120");
      }
      this.minAge = config.minAge;
    }
    if (config.accessTokenFormat !== undefined) {
      if (config.accessTokenFormat !== "opaque" && config.accessTokenFormat !== "jwt") {
        throw new BouncerError("invalid_config", 'accessTokenFormat must be "opaque" or "jwt"');
      }
      this.accessTokenFormat = config.accessTokenFormat;
    }
    this.offlineAccess = Boolean(config.offlineAccess);
    this.originKey = config.originKey;
    this.customFetch = customFetch;
    this.jwksCacheTtlMs = config.jwksCacheTtlMs ?? 5 * 60 * 1000;
  }

  /** The configured `fetch`, else the global one looked up now (so later overrides apply). */
  private fetchImpl(input: string | URL | Request, init?: RequestInit): Promise<Response> {
    return (this.customFetch ?? globalThis.fetch)(input, init);
  }

  /** The `POST /oauth/config` body for this client's configuration. */
  private configPayload(): Record<string, unknown> {
    const payload: Record<string, unknown> = {
      origin: this.origin,
      waitlist: this.waitlist,
    };
    if (this.waitlistMode !== "bouncer") payload.waitlist_mode = this.waitlistMode;
    if (this.admins.length > 0) payload.admins = this.admins;
    if (this.allowedDomains.length > 0) payload.allowed_domains = this.allowedDomains;
    if (this.orgs) payload.orgs = true;
    if (this.defaultRole && this.defaultRole !== "member") payload.default_role = this.defaultRole;
    if (this.multipleRoles) payload.multiple_roles = true;
    if (this.roles && Object.keys(this.roles).length > 0) payload.roles = this.roles;
    if (this.requestName) payload.request_name = true;
    if (this.requestUsername) payload.request_username = true;
    if (this.minAge !== undefined) payload.min_age = this.minAge;
    return payload;
  }

  /**
   * Registers (idempotently) this client's configuration with Bouncer via `POST /oauth/config`
   * and returns the opaque `config_id` (`cfg_...`). The id is cached per issuer and configuration
   * in this client's `cache` for an hour, so clients rebuilt from the same config reuse it.
   */
  getConfigId(): Promise<string> {
    const body = JSON.stringify(this.configPayload());
    return cachedLookup(this.cache.configIds, `${this.issuer} ${body}`, async () => {
      const res = await this.fetchImpl(`${this.issuer}/oauth/config`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json",
        },
        body,
      });
      const data = (await res.json().catch(() => ({}))) as Record<string, unknown>;
      if (!res.ok || typeof data.config_id !== "string" || !data.config_id) {
        throw new BouncerError(
          typeof data.error === "string" ? data.error : "config_failed",
          typeof data.error_description === "string"
            ? data.error_description
            : `Failed to register Bouncer config (${res.status})`,
          res.status,
          data,
        );
      }
      return data.config_id;
    });
  }

  /**
   * @deprecated Legacy helper for local `bouncer_policy` hashing. `BouncerClient` now uses `getConfigId()`.
   */
  getPolicy(): Promise<ComputedBouncerPolicy> {
    if (!this.policyPromise) {
      this.policyPromise = computeBouncerPolicy({
        origin: this.origin,
        waitlist: this.waitlist,
        admins: this.admins,
        allowedDomains: this.allowedDomains,
        waitlistMode: this.waitlistMode,
        orgs: this.orgs,
        defaultRole: this.defaultRole,
        multipleRoles: this.multipleRoles,
        roles: this.roles,
      });
    }
    return this.policyPromise;
  }

  getDiscovery(): Promise<OidcDiscoveryDocument> {
    return cachedLookup(this.cache.discovery, this.issuer, async () => {
      const res = await this.fetchImpl(`${this.issuer}/.well-known/openid-configuration`, {
        headers: { Accept: "application/json" },
      });
      if (!res.ok) {
        throw new BouncerError(
          "discovery_failed",
          `Failed to fetch OpenID configuration (${res.status})`,
          res.status,
        );
      }
      return (await res.json()) as OidcDiscoveryDocument;
    });
  }

  getJwks(forceRefresh = false): Promise<JwksDocument> {
    return fetchJwks(bouncerJwksUri(this.issuer), {
      fetch: this.customFetch,
      cacheTtlMs: this.jwksCacheTtlMs,
      forceRefresh,
      cache: this.cache.jwks,
    });
  }

  /**
   * Builds a PKCE S256 `/oauth/authorize` URL carrying the cached `config_id`.
   */
  async createAuthorizationUrl(
    options: CreateAuthorizationUrlOptions = {},
  ): Promise<AuthorizationUrlResult> {
    const redirectUri = options.redirectUri ?? this.redirectUri;
    if (!redirectUri) {
      throw new BouncerError(
        "missing_redirect_uri",
        "redirectUri must be set in BouncerClient config or createAuthorizationUrl options",
      );
    }

    const [pkce, configId] = await Promise.all([generatePkcePair(), this.getConfigId()]);
    const state = options.state ?? generateRandomString(24);
    const useOffline = options.offlineAccess ?? this.offlineAccess;
    const scope = useOffline ? "openid offline_access" : "openid";

    const url = new URL(`${this.issuer}/oauth/authorize`);
    url.searchParams.set("response_type", "code");
    url.searchParams.set("client_id", this.clientId);
    url.searchParams.set("redirect_uri", redirectUri);
    url.searchParams.set("scope", scope);
    url.searchParams.set("state", state);
    url.searchParams.set("code_challenge", pkce.codeChallenge);
    url.searchParams.set("code_challenge_method", pkce.codeChallengeMethod);
    url.searchParams.set("config_id", configId);

    if (options.prompt) url.searchParams.set("prompt", options.prompt);
    if (options.loginHint) url.searchParams.set("login_hint", options.loginHint);
    if (options.maxAge !== undefined) url.searchParams.set("max_age", String(options.maxAge));
    if (options.organizationId) url.searchParams.set("organization_id", options.organizationId);

    return {
      url: url.toString(),
      state,
      codeVerifier: pkce.codeVerifier,
      codeChallenge: pkce.codeChallenge,
      configId,
    };
  }

  /**
   * Exchanges an authorization code AND automatically verifies the returned
   * ML-DSA-65 `id_token` signature, `typ`, `iss`, `aud`, `sub`, `exp`, and `config_id`.
   */
  async exchangeCode(params: ExchangeCodeParams): Promise<BouncerAuthResult> {
    const redirectUri = params.redirectUri ?? this.redirectUri;
    if (!redirectUri) {
      throw new BouncerError(
        "missing_redirect_uri",
        "redirectUri must be set in BouncerClient config or exchangeCode params",
      );
    }

    const body = new URLSearchParams();
    body.set("grant_type", "authorization_code");
    body.set("code", params.code);
    body.set("redirect_uri", redirectUri);
    body.set("client_id", this.clientId);
    body.set("code_verifier", params.codeVerifier);

    const [configId, tokenRes] = await Promise.all([
      this.getConfigId(),
      this.postTokenEndpoint(body),
    ]);
    return this.verifyAndBuildAuthResult(tokenRes, {
      expectedConfigId: configId,
      maxAge: params.maxAge,
      clockSkewSec: params.clockSkewSec,
    });
  }

  /**
   * Rotates a single-use refresh token against this client's current `config_id`
   * AND automatically verifies the freshly minted ML-DSA-65 `id_token`.
   * Updating admins, allowedDomains, or roles never breaks existing refresh tokens.
   */
  async refresh(params: RefreshTokenParams): Promise<BouncerAuthResult> {
    const configId = await this.getConfigId();
    const body = new URLSearchParams();
    body.set("grant_type", "refresh_token");
    body.set("refresh_token", params.refreshToken);
    body.set("client_id", this.clientId);
    body.set("config_id", configId);
    if (params.organizationId) {
      body.set("organization_id", params.organizationId);
    }

    const tokenRes = await this.postTokenEndpoint(body);
    return this.verifyAndBuildAuthResult(tokenRes, {
      expectedConfigId: configId,
      clockSkewSec: params.clockSkewSec,
    });
  }

  /**
   * Starts RFC 8628 Device Authorization Flow (for CLIs and headless devices).
   */
  async startDeviceLogin(
    options: StartDeviceLoginOptions = {},
  ): Promise<DeviceAuthorizationResponse> {
    const configId = await this.getConfigId();
    const useOffline = options.offlineAccess ?? true;
    const scope = useOffline ? "openid offline_access" : "openid";

    const body = new URLSearchParams();
    body.set("client_id", this.clientId);
    body.set("scope", scope);
    body.set("config_id", configId);

    const data = await this.postForm("/oauth/device_authorization", body, "device_authorization_failed");
    return parseDeviceAuthorizationResponse(data);
  }

  /**
   * Polls `/oauth/token` once for a Device Authorization Grant. Use this when each poll is its
   * own request (e.g. a browser polling your backend); `pollDeviceLogin` loops over it.
   * On approval, verifies the ID token like `exchangeCode`.
   */
  async pollDeviceLoginOnce(params: {
    deviceCode: string;
    /** The current poll interval in seconds (default 5); `slow_down` raises it by 5 (RFC 8628 §3.5). */
    intervalSec?: number;
    signal?: AbortSignal;
    clockSkewSec?: number;
  }): Promise<DeviceLoginPollResult> {
    const intervalSec = params.intervalSec ?? DEFAULT_DEVICE_POLL_INTERVAL_SEC;
    const body = new URLSearchParams();
    body.set("grant_type", "urn:ietf:params:oauth:grant-type:device_code");
    body.set("device_code", params.deviceCode);
    body.set("client_id", this.clientId);

    let tokenRes: TokenResponse;
    try {
      tokenRes = await this.postTokenEndpoint(body, { signal: params.signal });
    } catch (err) {
      if (err instanceof BouncerError && err.code === "authorization_pending") {
        return { status: "pending", intervalSec };
      }
      if (err instanceof BouncerError && err.code === "slow_down") {
        return { status: "pending", intervalSec: intervalSec + 5 };
      }
      throw err;
    }
    const configId = await this.getConfigId();
    const result = await this.verifyAndBuildAuthResult(tokenRes, {
      expectedConfigId: configId,
      clockSkewSec: params.clockSkewSec,
    });
    return { status: "approved", result };
  }

  /**
   * Polls `/oauth/token` for a Device Authorization Grant until the user completes
   * approval in their browser, then verifies the ID token like `exchangeCode`.
   */
  async pollDeviceLogin(params: PollDeviceLoginParams): Promise<BouncerAuthResult> {
    let intervalSec = Math.max(1, params.intervalSec ?? DEFAULT_DEVICE_POLL_INTERVAL_SEC);
    while (true) {
      if (params.signal?.aborted) {
        throw new BouncerError("aborted", "Device login polling aborted");
      }
      const poll = await this.pollDeviceLoginOnce({
        deviceCode: params.deviceCode,
        intervalSec,
        signal: params.signal,
        clockSkewSec: params.clockSkewSec,
      });
      if (poll.status === "approved") return poll.result;
      intervalSec = poll.intervalSec;
      await sleep(intervalSec * 1000, params.signal);
    }
  }

  /**
   * Gets an `at+jwt` access token for a static confidential client (`cli_...`) with the
   * OAuth `client_credentials` grant, e.g. for an agent calling an MCP server. When `resource`
   * is passed, the token is verified with it as the expected audience and `claims` is returned.
   */
  async getClientCredentialsToken(
    params: ClientCredentialsTokenParams,
  ): Promise<ClientCredentialsTokenResult> {
    const body = new URLSearchParams();
    body.set("grant_type", "client_credentials");
    if (params.resource) body.set("resource", params.resource);
    if (params.scope !== undefined) {
      body.set("scope", Array.isArray(params.scope) ? params.scope.join(" ") : params.scope);
    }
    const headers: Record<string, string> = {};
    if ((params.authMethod ?? "client_secret_basic") === "client_secret_basic") {
      // RFC 6749 §2.3.1: form-encode each part before Base64.
      headers.Authorization = `Basic ${btoa(
        `${formEncode(params.clientId)}:${formEncode(params.clientSecret)}`,
      )}`;
    } else {
      body.set("client_id", params.clientId);
      body.set("client_secret", params.clientSecret);
    }

    const tokenRes = await this.postTokenEndpoint(body, { headers });
    if (typeof tokenRes.access_token !== "string" || !tokenRes.access_token) {
      throw new BouncerError("invalid_token_response", "Token response has no access_token", undefined, tokenRes);
    }
    const claims = params.resource
      ? await this.verifyAccessToken(tokenRes.access_token, { resource: params.resource })
      : undefined;
    return {
      accessToken: tokenRes.access_token,
      tokenType: tokenRes.token_type,
      expiresIn: tokenRes.expires_in,
      scope: tokenRes.scope,
      ...(claims ? { claims } : {}),
    };
  }

  /**
   * Verifies an ML-DSA-65 ID token offline via cached JWKS (`typ`, `iss`, `aud`, `sub`, `exp`).
   * Stored ID tokens remain valid across config updates unless `expectedConfigId` is passed;
   * `exchangeCode`, `refresh`, and the device-login methods enforce `config_id` automatically.
   */
  async verifyIdToken(
    idToken: string,
    options: {
      expectedConfigId?: string;
      maxAge?: number;
      clockSkewSec?: number;
      /** Current Unix time in seconds (for deterministic tests). */
      nowSec?: number;
    } = {},
  ): Promise<BouncerIdTokenClaims> {
    return verifyWithJwksRefresh(
      (forceRefresh) => this.getJwks(forceRefresh),
      (jwks) =>
        verifyIdTokenWithJwks(idToken, jwks, {
          issuer: this.issuer,
          audience: this.clientId,
          expectedConfigId: options.expectedConfigId,
          maxAge: options.maxAge,
          clockSkewSec: options.clockSkewSec,
          nowSec: options.nowSec,
        }),
    );
  }

  /**
   * Verifies a Bouncer access token issued for an RFC 8707 `resource` or a `client_credentials`
   * grant: JWTs (`typ: "at+jwt"`) offline via cached JWKS, opaque `bat_...` tokens by introspection.
   * Defaults `audience` to this client's `origin` when neither `audience` nor `resource` is passed.
   * Tokens issued to this origin itself must carry this client's `config_id` (refresh after a
   * config change).
   */
  async verifyAccessToken(
    accessToken: string,
    options: VerifyAccessTokenOptions = {},
  ): Promise<BouncerAccessTokenClaims> {
    const verifyOptions = {
      ...options,
      issuer: this.issuer,
      audience: options.audience ?? options.resource ?? this.origin,
      resource: undefined,
      // Same-origin client tokens are accepted only under this client's own config.
      ownConfigId: () => this.getConfigId(),
    };
    return isJwtAccessToken(accessToken)
      ? verifyWithJwksRefresh(
          (forceRefresh) => this.getJwks(forceRefresh),
          (jwks) => verifyAccessTokenWithJwks(accessToken, jwks, verifyOptions),
        )
      : verifyOpaqueAccessToken(accessToken, {
          ...verifyOptions,
          fetch: (input, init) => this.fetchImpl(input, init),
        });
  }

  /**
   * RFC 7662 introspection of an access token (opaque or JWT) for `resource`, which defaults
   * to this client's `origin`. Prefer `verifyAccessToken`, which also checks required scopes.
   */
  async introspectToken(
    token: string,
    options: { resource?: string } = {},
  ): Promise<BouncerIntrospectionResponse> {
    return introspectToken(token, {
      issuer: this.issuer,
      resource: options.resource ?? this.origin,
      fetch: (input, init) => this.fetchImpl(input, init),
    });
  }

  async getUserInfo(accessToken: string): Promise<UserInfoResponse> {
    const res = await this.fetchImpl(`${this.issuer}/oauth/userinfo`, {
      headers: {
        Authorization: `Bearer ${accessToken}`,
        Accept: "application/json",
      },
    });
    if (!res.ok) {
      throw new BouncerError(
        "userinfo_failed",
        `Failed to fetch userinfo (${res.status})`,
        res.status,
      );
    }
    return (await res.json()) as UserInfoResponse;
  }

  async revokeToken(token: string): Promise<void> {
    const body = new URLSearchParams();
    body.set("token", token);
    const res = await this.fetchImpl(`${this.issuer}/oauth/revoke`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: body.toString(),
    });
    if (!res.ok) {
      throw new BouncerError("revoke_failed", `Failed to revoke token (${res.status})`, res.status);
    }
  }

  /**
   * Builds an OIDC RP-Initiated Logout URL (`/oauth/logout`) that clears Bouncer's
   * remembered browser session cookie and redirects back to `postLogoutRedirectUri`.
   */
  createLogoutUrl(options: CreateLogoutUrlOptions = {}): string {
    const url = new URL(`${this.issuer}/oauth/logout`);
    url.searchParams.set("client_id", this.clientId);
    if (options.postLogoutRedirectUri) {
      url.searchParams.set("post_logout_redirect_uri", options.postLogoutRedirectUri);
    }
    if (options.idTokenHint) {
      url.searchParams.set("id_token_hint", options.idTokenHint);
    }
    if (options.state) {
      url.searchParams.set("state", options.state);
    }
    return url.toString();
  }

  /**
   * Server-side signout helper: revokes any provided `refreshToken` / `accessToken`
   * via `/oauth/revoke` and returns the browser `/oauth/logout` URL to redirect to
   * so Bouncer's remembered session cookie is also cleared.
   */
  async logout(options: LogoutOptions = {}): Promise<LogoutResult> {
    const tokens = Array.from(
      new Set([options.refreshToken, options.accessToken].filter((t): t is string => Boolean(t))),
    );
    if (tokens.length > 0) {
      await Promise.all(tokens.map((t) => this.revokeToken(t)));
    }
    return {
      url: this.createLogoutUrl({
        postLogoutRedirectUri: options.postLogoutRedirectUri,
        idTokenHint: options.idTokenHint,
        state: options.state,
      }),
    };
  }

  // -------------------------------------------------------------------------
  // Post-Quantum (ML-DSA-65) Origin Claiming & `/.well-known/bouncer.json`
  // -------------------------------------------------------------------------

  /**
   * The plain (structured-cloneable) config this client was built from, without `fetch` or
   * `cache`: store or pass it (e.g. to a Durable Object) and rebuild with `new BouncerClient(config)`.
   */
  toConfig(): Omit<BouncerClientConfig, "fetch" | "cache"> {
    return structuredClone(this.plainConfig);
  }

  /** This client's policy, in the snake_case form Bouncer reads from published documents. */
  private policyFields(): Record<string, unknown> {
    return {
      orgs: this.orgs,
      waitlist: this.waitlist,
      waitlist_mode: this.waitlistMode,
      default_role: this.defaultRole ?? "member",
      multiple_roles: this.multipleRoles,
      ...(this.roles && Object.keys(this.roles).length > 0 ? { roles: this.roles } : {}),
      ...(this.requestName ? { request_name: true } : {}),
      ...(this.requestUsername ? { request_username: true } : {}),
      ...(this.minAge !== undefined ? { min_age: this.minAge } : {}),
      ...(this.accessTokenFormat ? { access_token_format: this.accessTokenFormat } : {}),
    };
  }

  /** Public origin-key entries: the configured seed's key, then `extraKeys` with new kids. */
  private async originKeyEntries(extraKeys: BouncerPqPublicKeyEntry[] = []): Promise<BouncerPqPublicKeyEntry[]> {
    const keys: BouncerPqPublicKeyEntry[] = [];
    if (this.originKey?.seed) {
      const derived = await generateOriginKeyPair({
        seed: this.originKey.seed,
        kid: this.originKey.kid,
      });
      keys.push(derived.wellKnownKey);
    }
    for (const k of extraKeys) {
      if (!keys.some((existing) => existing.kid === k.kid)) {
        keys.push(k);
      }
    }
    return keys;
  }

  /**
   * Builds the JSON document to serve at `https://<your-origin>/.well-known/bouncer.json`
   * publishing your Post-Quantum `ML-DSA-65` public key(s) and org/role policy.
   */
  async getWellKnownBouncerJson(options?: {
    requirePqAppAuth?: boolean;
    extraKeys?: BouncerPqPublicKeyEntry[];
  }): Promise<Record<string, unknown>> {
    return {
      origin: this.origin,
      ...this.policyFields(),
      ...(options?.requirePqAppAuth ? { require_pq_app_auth: true } : {}),
      keys: await this.originKeyEntries(options?.extraKeys),
    };
  }

  /**
   * Builds the RFC 9728 OAuth Protected Resource Metadata document for a resource server
   * (e.g. an MCP server), served at `/.well-known/oauth-protected-resource`. Names Bouncer as
   * the authorization server; its `bouncer` block carries this client's policy, `config_id`, and
   * origin keys (Bouncer falls back to this document when `/.well-known/bouncer.json` is absent).
   */
  async getProtectedResourceMetadata(options: {
    /** The protected resource URI (e.g. `"https://myapp.com/mcp"`). */
    resource: string;
    scopesSupported?: string[];
    /**
     * Include `config_id` (default `true`). It costs one `POST /oauth/config` per client
     * instance (then cached); pass `false` to build the document without any network call.
     */
    includeConfigId?: boolean;
    requirePqAppAuth?: boolean;
    extraKeys?: BouncerPqPublicKeyEntry[];
  }): Promise<Record<string, unknown>> {
    const keys = await this.originKeyEntries(options.extraKeys);
    const configId = options.includeConfigId === false ? undefined : await this.getConfigId();
    return {
      resource: options.resource,
      authorization_servers: [this.issuer],
      ...(options.scopesSupported?.length ? { scopes_supported: options.scopesSupported } : {}),
      bearer_methods_supported: ["header"],
      bouncer: {
        ...(configId ? { config_id: configId } : {}),
        origin: this.origin,
        ...this.policyFields(),
        ...(options.requirePqAppAuth ? { require_pq_app_auth: true } : {}),
        ...(keys.length > 0 ? { keys } : {}),
      },
    };
  }

  /**
   * Cryptographically claims and verifies this origin with Bouncer using an ML-DSA-65 signed
   * `POST /api/v1/origin/verify` request against `/.well-known/bouncer.json` or `_bouncer` DNS TXT.
   */
  async verifyOrigin(options?: { name?: string }): Promise<OriginVerificationResult> {
    if (!this.originKey) {
      throw new BouncerError(
        "invalid_config",
        "originKey (ML-DSA-65 seed or secretKey) must be configured on BouncerClient to call verifyOrigin()",
      );
    }
    return this.apiJson<OriginVerificationResult>(
      null,
      "POST",
      "/api/v1/origin/verify",
      options?.name ? { name: options.name } : {},
    );
  }

  // -------------------------------------------------------------------------
  // Organizations, Memberships, Roles & Invitations API (Bouncer-PQ or Bearer)
  // -------------------------------------------------------------------------

  /** Lists organizations in this app (all app orgs when `accessToken` is `null` with `originKey`, or caller's orgs with a user token). */
  async listOrgs(accessToken: string | null = null): Promise<BouncerUserOrgEntry[]> {
    const res = await this.apiJson<{ data: BouncerUserOrgEntry[] }>(
      accessToken,
      "GET",
      "/api/v1/orgs",
    );
    return res.data;
  }

  /** Creates a new organization (`accessToken: null` uses Post-Quantum `Bouncer-PQ` app auth). */
  async createOrg(
    accessToken: string | null,
    params: CreateOrgParams,
  ): Promise<BouncerOrgWithMembership> {
    return this.apiJson<BouncerOrgWithMembership>(accessToken, "POST", "/api/v1/orgs", params);
  }

  /** Fetches an organization and the caller's membership details. */
  async getOrg(accessToken: string | null, orgId: string): Promise<BouncerOrgWithMembership> {
    return this.apiJson<BouncerOrgWithMembership>(
      accessToken,
      "GET",
      `/api/v1/orgs/${encodeURIComponent(orgId)}`,
    );
  }

  /** Updates organization settings (`name`, `slug`, `domains`, `auto_join_domains`, `metadata`). */
  async updateOrg(
    accessToken: string | null,
    orgId: string,
    params: UpdateOrgParams,
  ): Promise<BouncerOrganization> {
    return this.apiJson<BouncerOrganization>(
      accessToken,
      "PATCH",
      `/api/v1/orgs/${encodeURIComponent(orgId)}`,
      params,
    );
  }

  /** Permanently deletes an organization and its memberships/invitations. */
  async deleteOrg(accessToken: string | null, orgId: string): Promise<{ deleted: true; id: string }> {
    return this.apiJson<{ deleted: true; id: string }>(
      accessToken,
      "DELETE",
      `/api/v1/orgs/${encodeURIComponent(orgId)}`,
    );
  }

  /** Lists organization memberships (returns pairwise `user_sub`, never raw emails). */
  async listOrgMembers(accessToken: string | null, orgId: string): Promise<BouncerOrgMember[]> {
    const res = await this.apiJson<{ data: BouncerOrgMember[] }>(
      accessToken,
      "GET",
      `/api/v1/orgs/${encodeURIComponent(orgId)}/members`,
    );
    return res.data;
  }

  /** Adds or updates a member by email (requires `Bouncer-PQ` or `org:members:manage`). */
  async addOrgMember(
    accessToken: string | null,
    orgId: string,
    params: AddOrgMemberParams,
  ): Promise<BouncerOrgMember> {
    return this.apiJson<BouncerOrgMember>(
      accessToken,
      "POST",
      `/api/v1/orgs/${encodeURIComponent(orgId)}/members`,
      params,
    );
  }

  /** Updates a member's roles, status (`active`/`inactive`/`pending`), or custom attributes. */
  async updateOrgMember(
    accessToken: string | null,
    orgId: string,
    memberId: string,
    params: UpdateOrgMemberParams,
  ): Promise<BouncerOrgMember> {
    return this.apiJson<BouncerOrgMember>(
      accessToken,
      "PATCH",
      `/api/v1/orgs/${encodeURIComponent(orgId)}/members/${encodeURIComponent(memberId)}`,
      params,
    );
  }

  /** Removes a member from an organization. */
  async removeOrgMember(
    accessToken: string | null,
    orgId: string,
    memberId: string,
  ): Promise<{ deleted: true; id: string }> {
    return this.apiJson<{ deleted: true; id: string }>(
      accessToken,
      "DELETE",
      `/api/v1/orgs/${encodeURIComponent(orgId)}/members/${encodeURIComponent(memberId)}`,
    );
  }

  /** Lists environment roles plus org-scoped custom `org-*` roles. */
  async listOrgRoles(accessToken: string | null, orgId: string): Promise<BouncerOrgRolesList> {
    return this.apiJson<BouncerOrgRolesList>(
      accessToken,
      "GET",
      `/api/v1/orgs/${encodeURIComponent(orgId)}/roles`,
    );
  }

  /** Creates or updates an organization-scoped custom role (`org-*`). */
  async upsertOrgRole(
    accessToken: string | null,
    orgId: string,
    params: UpsertOrgRoleParams,
  ): Promise<BouncerRole> {
    return this.apiJson<BouncerRole>(
      accessToken,
      "POST",
      `/api/v1/orgs/${encodeURIComponent(orgId)}/roles`,
      params,
    );
  }

  /** Deletes an org-scoped custom role (`org-*`); affected members fall back to `defaultRole`. */
  async deleteOrgRole(
    accessToken: string | null,
    orgId: string,
    slug: string,
  ): Promise<{ deleted: true; slug: string }> {
    return this.apiJson<{ deleted: true; slug: string }>(
      accessToken,
      "DELETE",
      `/api/v1/orgs/${encodeURIComponent(orgId)}/roles/${encodeURIComponent(slug)}`,
    );
  }

  /** Lists organization invitations (returns masked `invited_hint`, never raw emails). */
  async listOrgInvitations(
    accessToken: string | null,
    orgId: string,
  ): Promise<BouncerOrgInvitation[]> {
    const res = await this.apiJson<{ data: BouncerOrgInvitation[] }>(
      accessToken,
      "GET",
      `/api/v1/orgs/${encodeURIComponent(orgId)}/invitations`,
    );
    return res.data;
  }

  /** Creates an email invitation to join the organization (sends email unless `send_email: false`). */
  async createOrgInvitation(
    accessToken: string | null,
    orgId: string,
    params: CreateOrgInvitationParams,
  ): Promise<BouncerOrgInvitation> {
    return this.apiJson<BouncerOrgInvitation>(
      accessToken,
      "POST",
      `/api/v1/orgs/${encodeURIComponent(orgId)}/invitations`,
      params,
    );
  }

  /** Revokes a pending organization invitation. */
  async revokeOrgInvitation(
    accessToken: string | null,
    orgId: string,
    invitationId: string,
  ): Promise<{ revoked: true; id: string }> {
    return this.apiJson<{ revoked: true; id: string }>(
      accessToken,
      "DELETE",
      `/api/v1/orgs/${encodeURIComponent(orgId)}/invitations/${encodeURIComponent(invitationId)}`,
    );
  }

  // -------------------------------------------------------------------------
  // Static OAuth 2.1 / Agent Clients API (Bouncer-PQ or Bearer)
  // -------------------------------------------------------------------------

  /** Lists pre-registered static OAuth clients for this app (or scoped to an org). */
  async listClients(accessToken: string | null, orgId?: string): Promise<BouncerOAuthClient[]> {
    const path = orgId
      ? `/api/v1/orgs/${encodeURIComponent(orgId)}/clients`
      : "/api/v1/clients";
    const res = await this.apiJson<{ data: BouncerOAuthClient[] }>(accessToken, "GET", path);
    return res.data;
  }

  /** Creates a pre-registered static OAuth client (public PKCE or confidential/agent). */
  async createClient(
    accessToken: string | null,
    params: CreateStaticClientParams,
  ): Promise<BouncerOAuthClient> {
    return this.apiJson<BouncerOAuthClient>(accessToken, "POST", "/api/v1/clients", params);
  }

  /** Fetches a pre-registered static OAuth client by `client_id`. */
  async getClient(accessToken: string | null, clientId: string): Promise<BouncerOAuthClient> {
    return this.apiJson<BouncerOAuthClient>(
      accessToken,
      "GET",
      `/api/v1/clients/${encodeURIComponent(clientId)}`,
    );
  }

  /** Updates a static OAuth client (pass `rotate_secret: true` to rotate a confidential secret). */
  async updateClient(
    accessToken: string | null,
    clientId: string,
    params: UpdateStaticClientParams,
  ): Promise<BouncerOAuthClient> {
    return this.apiJson<BouncerOAuthClient>(
      accessToken,
      "PATCH",
      `/api/v1/clients/${encodeURIComponent(clientId)}`,
      params,
    );
  }

  /** Permanently deletes a static OAuth client. */
  async deleteClient(
    accessToken: string | null,
    clientId: string,
  ): Promise<{ deleted: true; client_id: string }> {
    return this.apiJson<{ deleted: true; client_id: string }>(
      accessToken,
      "DELETE",
      `/api/v1/clients/${encodeURIComponent(clientId)}`,
    );
  }

  private async apiJson<T>(
    accessToken: string | null,
    method: "GET" | "POST" | "PATCH" | "DELETE",
    path: string,
    body?: unknown,
  ): Promise<T> {
    const url = `${this.issuer}${path}`;
    const serializedBody = body !== undefined ? JSON.stringify(body) : undefined;
    const headers: Record<string, string> = {
      Accept: "application/json",
    };

    if (accessToken) {
      headers.Authorization = `Bearer ${accessToken}`;
    } else if (this.originKey) {
      const pqToken = await signAppAuthToken({
        origin: this.origin,
        issuer: this.issuer,
        originKey: this.originKey,
        method,
        url,
        body: serializedBody,
      });
      headers.Authorization = `${PQ_AUTH_SCHEME} ${pqToken}`;
    } else {
      throw new BouncerError(
        "unauthorized",
        "Provide either a Bearer accessToken or configure originKey (ML-DSA-65) on BouncerClient",
      );
    }

    if (serializedBody !== undefined) {
      headers["Content-Type"] = "application/json";
    }
    const res = await this.fetchImpl(url, {
      method,
      headers,
      ...(serializedBody !== undefined ? { body: serializedBody } : {}),
    });
    const data = (await res.json().catch(() => ({}))) as Record<string, unknown>;
    if (!res.ok) {
      throw new BouncerError(
        typeof data.error === "string" ? data.error : "api_error",
        typeof data.error_description === "string"
          ? data.error_description
          : `Bouncer API request failed (${res.status})`,
        res.status,
        data,
      );
    }
    return data as unknown as T;
  }

  private async postTokenEndpoint(
    body: URLSearchParams,
    options: { headers?: Record<string, string>; signal?: AbortSignal } = {},
  ): Promise<TokenResponse> {
    const data = await this.postForm("/oauth/token", body, "token_exchange_failed", options);
    return data as unknown as TokenResponse;
  }

  /** POSTs a form to a Bouncer endpoint; throws `BouncerError` with the OAuth error on failure. */
  private async postForm(
    path: string,
    body: URLSearchParams,
    fallbackError: string,
    options: { headers?: Record<string, string>; signal?: AbortSignal } = {},
  ): Promise<Record<string, unknown>> {
    const res = await this.fetchImpl(`${this.issuer}${path}`, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Accept: "application/json",
        ...options.headers,
      },
      body: body.toString(),
      ...(options.signal ? { signal: options.signal } : {}),
    });

    const data = (await res.json().catch(() => ({}))) as Record<string, unknown>;
    if (!res.ok) {
      throw new BouncerError(
        typeof data.error === "string" ? data.error : fallbackError,
        typeof data.error_description === "string"
          ? data.error_description
          : `${path} failed (${res.status})`,
        res.status,
        data,
      );
    }
    return data;
  }

  private async verifyAndBuildAuthResult(
    tokenRes: TokenResponse,
    opts: { expectedConfigId?: string; maxAge?: number; clockSkewSec?: number },
  ): Promise<BouncerAuthResult> {
    if (typeof tokenRes.id_token !== "string" || !tokenRes.id_token) {
      throw new BouncerError("invalid_token_response", "Token response has no id_token", undefined, tokenRes);
    }
    if (typeof tokenRes.access_token !== "string" || !tokenRes.access_token) {
      throw new BouncerError("invalid_token_response", "Token response has no access_token", undefined, tokenRes);
    }
    const claims = await this.verifyIdToken(tokenRes.id_token, opts);
    const user = claimsToUser(claims);

    if (
      this.minAge !== undefined &&
      (!user.ageVerified || user.minAgeVerified === undefined || user.minAgeVerified < this.minAge)
    ) {
      throw new BouncerError(
        "age_not_verified",
        `ID token did not verify required minimum age (${this.minAge}+)`,
      );
    }

    return {
      user,
      claims,
      idToken: tokenRes.id_token,
      accessToken: tokenRes.access_token,
      ...(tokenRes.refresh_token ? { refreshToken: tokenRes.refresh_token } : {}),
      expiresIn: tokenRes.expires_in,
      scope: tokenRes.scope,
    };
  }
}
