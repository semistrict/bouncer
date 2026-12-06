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
import {
  CLIENT_ASSERTION_TYPE,
  decodeSeed,
  deriveOriginKey,
  signClientAssertionWithKey,
} from "./origin-key.js";
import { base64UrlEncode, generatePkcePair, generateRandomString } from "./pkce.js";
import {
  type PolicyEncryptionKey,
  findPolicyEncryptionKey,
  policyFromConfig,
  sealPolicy,
} from "./policy.js";
import { sleep } from "./sleep.js";
import { claimsToUser } from "./user.js";
import { BouncerWeb } from "./web.js";
import {
  type AddOrgMemberParams,
  type BearerRequestResult,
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
  type BouncerPolicy,
  type BouncerRole,
  type BouncerSessionResult,
  type BouncerUserOrgEntry,
  type BouncerWellKnownDocument,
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
  type GetSessionOptions,
  type JwksDocument,
  type LogoutOptions,
  type LogoutResult,
  type ManagementRequestOptions,
  type OidcDiscoveryDocument,
  type OriginKeyMaterial,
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
  type VerifyBearerRequestOptions,
  WELL_KNOWN_BOUNCER_PATH,
} from "./types.js";

export { WELL_KNOWN_BOUNCER_PATH };


/** Header naming the user (pairwise `sub`) a management API call acts for. */
const ACT_SUB_HEADER = "Bouncer-Act-Sub";

const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1"]);

/**
 * Validates an app origin: `https://<host>` on the default port, or a loopback `http` origin
 * (which only a Bouncer in development mode accepts).
 */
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
  const isHttps = parsed.protocol === "https:" && parsed.port === "";
  const isLoopback = parsed.protocol === "http:" && LOOPBACK_HOSTS.has(parsed.hostname);
  if (!isHttps && !isLoopback) {
    throw new BouncerError(
      "invalid_config",
      `origin must be https on port 443 (or http://localhost / http://127.0.0.1 for development), got "${parsed.origin}"`,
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

/** `/api/v1/<segments>`, each segment percent-encoded. */
function apiPath(...segments: string[]): string {
  return `/api/v1/${segments.map(encodeURIComponent).join("/")}`;
}

/** A fresh, empty cache: pass it as `cache` to keep a client's lookups to itself. */
export function createBouncerClientCache(): BouncerClientCache {
  return { discovery: new Map(), jwks: new Map(), appTokens: new Map(), originKeys: new Map(), wellKnown: new Map() };
}

/** Shared by every client in the isolate that is not given its own `cache`. */
const defaultClientCache: BouncerClientCache = {
  discovery: new Map(),
  jwks: sharedJwksCache,
  appTokens: new Map(),
  originKeys: new Map(),
  wellKnown: new Map(),
};

/** How long a cached discovery document is reused before it is looked up again. */
const DISCOVERY_CACHE_TTL_MS = 60 * 60 * 1000;

/** An app token is replaced this long before Bouncer says it expires. */
const APP_TOKEN_EXPIRY_MARGIN_SEC = 60;

/**
 * Returns `key`'s cached value while fresh, else runs `load` and caches its result (frozen,
 * since every client sharing the cache gets the same object; at most 256 keys). Only
 * settled values are shared: a request in flight belongs to the request that started it (a
 * Worker request that is cancelled may never settle it), so concurrent misses each load.
 */
async function cachedLookup<T>(
  cache: Map<string, BouncerCacheEntry<T>>,
  key: string,
  ttlMs: number,
  load: () => Promise<T>,
): Promise<T> {
  const hit = cache.get(key);
  if (hit && hit.expiresAt > Date.now()) {
    setBounded(cache, key, hit);
    return hit.value;
  }
  const value = deepFreeze(await load());
  setBounded(cache, key, { value, expiresAt: Date.now() + ttlMs });
  return value;
}

/** Turns a failed Bouncer response's OAuth-style error body into a `BouncerError`. */
async function errorFromResponse(res: Response, fallbackCode: string, what: string): Promise<BouncerError> {
  const data = (await res.json().catch(() => ({}))) as Record<string, unknown>;
  return new BouncerError(
    typeof data.error === "string" ? data.error : fallbackCode,
    typeof data.error_description === "string" ? data.error_description : `${what} failed (${res.status})`,
    res.status,
    data,
  );
}

/**
 * Bouncer OpenID Connect & Organizations client (docs/app-protocol.md).
 *
 * With `originKey` it is the web app: it serves `/.well-known/bouncer.json` (its public key and
 * its policy sealed to Bouncer), signs a client assertion on every token request, and calls the
 * management API with an app token. Without `originKey` it is a native client of `origin`
 * (loopback redirect or device login, PKCE only).
 *
 * Every user-token-returning method (`exchangeCode`, `refresh`, `pollDeviceLogin`,
 * `pollDeviceLoginOnce`) verifies the ML-DSA-65 ID token signature, `typ`, `iss`, `aud`,
 * `sub`, and `exp` before returning.
 */
export class BouncerClient {
  readonly issuer: string;
  /** The app's origin, which is also its OAuth `client_id`. */
  readonly origin: string;
  readonly redirectUri?: string;
  readonly offlineAccess: boolean;
  /** The policy plaintext the web app seals into `/.well-known/bouncer.json`. */
  readonly policy: Readonly<BouncerPolicy>;

  private readonly plainConfig: Omit<BouncerClientConfig, "fetch" | "cache">;
  private readonly customFetch?: typeof fetch;
  private readonly cache: BouncerClientCache;
  private readonly jwksCacheTtlMs: number;
  private readonly originKeyConfig?: BouncerOriginKeyConfig;
  private originKeyMaterial: Promise<OriginKeyMaterial> | null = null;
  /** The app-token request in flight, shared by this client's concurrent callers. */
  private appTokenRequest: Promise<string> | null = null;
  private web: BouncerWeb | null = null;

  constructor(config: BouncerClientConfig) {
    const { fetch: customFetch, cache, ...plainConfig } = config;
    this.cache = cache ?? defaultClientCache;
    this.plainConfig = structuredClone(plainConfig);
    if (!config.origin) {
      throw new BouncerError(
        "invalid_config",
        'BouncerClient requires an "origin" (e.g. "https://myapp.com")',
      );
    }
    this.origin = normalizeOrigin(config.origin);
    this.issuer = (config.issuer ?? DEFAULT_BOUNCER_ISSUER).replace(/\/+$/, "");
    this.redirectUri = config.redirectUri;
    this.offlineAccess = Boolean(config.offlineAccess);
    this.policy = deepFreeze(policyFromConfig(config));
    this.originKeyConfig = config.originKey;
    this.customFetch = customFetch;
    this.jwksCacheTtlMs = config.jwksCacheTtlMs ?? 5 * 60 * 1000;
  }

  /** The configured `fetch`, else the global one looked up now (so later overrides apply). */
  private fetchImpl(input: string | URL | Request, init?: RequestInit): Promise<Response> {
    return (this.customFetch ?? globalThis.fetch)(input, init);
  }

  /**
   * The plain (structured-cloneable) config this client was built from, without `fetch` or
   * `cache`: store or pass it (e.g. to a Durable Object) and rebuild with `new BouncerClient(config)`.
   */
  toConfig(): Omit<BouncerClientConfig, "fetch" | "cache"> {
    return structuredClone(this.plainConfig);
  }

  getDiscovery(): Promise<OidcDiscoveryDocument> {
    return cachedLookup(this.cache.discovery, this.issuer, DISCOVERY_CACHE_TTL_MS, async () => {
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

  // -------------------------------------------------------------------------
  // The web app's identity: origin key, `/.well-known/bouncer.json`, app token
  // -------------------------------------------------------------------------

  /** The derived origin key (derived once per client); `operation` names what needed it. */
  private originKey(operation: string): Promise<OriginKeyMaterial> {
    if (!this.originKeyConfig) {
      return Promise.reject(
        new BouncerError(
          "invalid_config",
          `${operation} needs originKey (the origin's ML-DSA-65 seed), which only the web app holds`,
        ),
      );
    }
    this.originKeyMaterial ??= this.loadOriginKey(this.originKeyConfig);
    return this.originKeyMaterial;
  }

  /** Derives the origin key, or reuses the one a client sharing this cache already derived. */
  private async loadOriginKey(config: BouncerOriginKeyConfig): Promise<OriginKeyMaterial> {
    const seed = decodeSeed(config.seed);
    const seedHash = base64UrlEncode(await crypto.subtle.digest("SHA-256", new Uint8Array(seed)));
    const cacheKey = `${seedHash} ${config.kid?.trim() ?? ""}`;
    const hit = this.cache.originKeys.get(cacheKey);
    if (hit) {
      setBounded(this.cache.originKeys, cacheKey, hit);
      return hit;
    }
    const key = await deriveOriginKey({ seed, kid: config.kid });
    setBounded(this.cache.originKeys, cacheKey, key);
    return key;
  }

  /** Bouncer's policy encryption key, refetching the JWKS once if the cached one has none. */
  private async policyEncryptionKey(): Promise<PolicyEncryptionKey> {
    const key =
      findPolicyEncryptionKey(await this.getJwks()) ?? findPolicyEncryptionKey(await this.getJwks(true));
    if (!key) {
      throw new BouncerError(
        "jwks_failed",
        'Bouncer\'s JWKS has no ML-KEM-768 encryption key (use "enc") to seal the policy to',
      );
    }
    return key;
  }

  /**
   * Builds the document to serve at `https://<origin>/.well-known/bouncer.json`: the origin, its
   * ML-DSA-65 public key, and the policy sealed to Bouncer's JWKS encryption key. The sealed
   * document is cached (shared by clients with the same cache, origin, key, and policy) until
   * that encryption key's `kid` changes.
   */
  async getWellKnownBouncerJson(): Promise<BouncerWellKnownDocument> {
    const [originKey, encryptionKey] = await Promise.all([
      this.originKey("getWellKnownBouncerJson"),
      this.policyEncryptionKey(),
    ]);
    const cacheKey = [
      this.issuer,
      this.origin,
      originKey.kid,
      originKey.wellKnownKey.public_key,
      encryptionKey.kid,
      JSON.stringify(this.policy),
    ].join(" ");
    const hit = this.cache.wellKnown.get(cacheKey);
    if (hit) {
      setBounded(this.cache.wellKnown, cacheKey, hit);
      return hit;
    }
    const policy = await sealPolicy({ origin: this.origin, policy: this.policy, key: encryptionKey });
    const document = deepFreeze({ origin: this.origin, keys: [originKey.wellKnownKey], policy });
    setBounded(this.cache.wellKnown, cacheKey, document);
    return document;
  }

  /**
   * Serves `GET /.well-known/bouncer.json` (`Content-Type: application/json`,
   * `Cache-Control: public, max-age=300`). Returns `null` for any other path, so it can sit in
   * front of the app's own routing. Throws on every request when the client has no `originKey`,
   * so a misconfigured app fails at once instead of publishing a document without keys.
   */
  async handleWellKnownRequest(request: Request): Promise<Response | null> {
    await this.originKey("handleWellKnownRequest");
    if (new URL(request.url).pathname !== WELL_KNOWN_BOUNCER_PATH) return null;
    if (request.method !== "GET" && request.method !== "HEAD") {
      return new Response(null, { status: 405, headers: { Allow: "GET, HEAD" } });
    }
    const body = JSON.stringify(await this.getWellKnownBouncerJson());
    return new Response(request.method === "HEAD" ? null : body, {
      status: 200,
      headers: {
        "Content-Type": "application/json",
        "Cache-Control": "public, max-age=300",
      },
    });
  }

  /**
   * Adds `client_id` to a token request and, for the web app, its RFC 7523 client assertion.
   * A native client sends `client_id` alone (its PKCE verifier or device code proves the rest).
   */
  private async authenticateClient(body: URLSearchParams): Promise<void> {
    body.set("client_id", this.origin);
    if (!this.originKeyConfig) return;
    const key = await this.originKey("authenticateClient");
    body.set("client_assertion_type", CLIENT_ASSERTION_TYPE);
    body.set("client_assertion", signClientAssertionWithKey(key, this.origin, this.issuer));
  }

  private appTokenCacheKey(key: OriginKeyMaterial): string {
    return `${this.issuer} ${this.origin} ${key.kid} ${key.wellKnownKey.public_key}`;
  }

  /**
   * The app token (`bapp_...`) for the management API: a `client_credentials` grant authenticated
   * with a client assertion. Cached (in this client's `cache`) until a minute before it expires;
   * concurrent callers on this client share one request, and a failure is not cached.
   */
  async getAppToken(): Promise<string> {
    const key = await this.originKey("getAppToken");
    const cacheKey = this.appTokenCacheKey(key);
    const hit = this.cache.appTokens.get(cacheKey);
    if (hit && hit.expiresAt > Date.now()) {
      setBounded(this.cache.appTokens, cacheKey, hit);
      return hit.value;
    }
    this.appTokenRequest ??= this.requestAppToken(cacheKey).finally(() => {
      this.appTokenRequest = null;
    });
    return this.appTokenRequest;
  }

  private async requestAppToken(cacheKey: string): Promise<string> {
    const body = new URLSearchParams({ grant_type: "client_credentials" });
    await this.authenticateClient(body);
    const tokenRes = await this.postTokenEndpoint(body);
    if (
      typeof tokenRes.access_token !== "string" ||
      !tokenRes.access_token ||
      typeof tokenRes.expires_in !== "number"
    ) {
      throw new BouncerError(
        "invalid_token_response",
        "App token response has no access_token or expires_in",
        undefined,
        tokenRes,
      );
    }
    const reuseForSec = Math.max(0, tokenRes.expires_in - APP_TOKEN_EXPIRY_MARGIN_SEC);
    setBounded(this.cache.appTokens, cacheKey, {
      value: tokenRes.access_token,
      expiresAt: Date.now() + reuseForSec * 1000,
    });
    return tokenRes.access_token;
  }

  /** Drops `token` from the cache (once Bouncer rejected it), unless it was already replaced. */
  private async discardAppToken(token: string): Promise<void> {
    const cacheKey = this.appTokenCacheKey(await this.originKey("discardAppToken"));
    if (this.cache.appTokens.get(cacheKey)?.value === token) {
      this.cache.appTokens.delete(cacheKey);
    }
  }

  // -------------------------------------------------------------------------
  // Sign-in (authorization code + PKCE, refresh, device login)
  // -------------------------------------------------------------------------

  /** Builds a PKCE S256 `/oauth/authorize` URL. */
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

    const pkce = await generatePkcePair();
    const state = options.state ?? generateRandomString(24);
    const useOffline = options.offlineAccess ?? this.offlineAccess;

    const url = new URL(`${this.issuer}/oauth/authorize`);
    url.searchParams.set("response_type", "code");
    url.searchParams.set("client_id", this.origin);
    url.searchParams.set("redirect_uri", redirectUri);
    url.searchParams.set("scope", useOffline ? "openid offline_access" : "openid");
    url.searchParams.set("state", state);
    url.searchParams.set("code_challenge", pkce.codeChallenge);
    url.searchParams.set("code_challenge_method", pkce.codeChallengeMethod);

    if (options.prompt) url.searchParams.set("prompt", options.prompt);
    if (options.loginHint) url.searchParams.set("login_hint", options.loginHint);
    if (options.maxAge !== undefined) url.searchParams.set("max_age", String(options.maxAge));
    if (options.organizationId) url.searchParams.set("organization_id", options.organizationId);

    return {
      url: url.toString(),
      state,
      codeVerifier: pkce.codeVerifier,
      codeChallenge: pkce.codeChallenge,
    };
  }

  /**
   * Exchanges an authorization code (with the client assertion for the web app, PKCE only for a
   * native client) AND verifies the returned ML-DSA-65 `id_token`.
   */
  async exchangeCode(params: ExchangeCodeParams): Promise<BouncerAuthResult> {
    const redirectUri = params.redirectUri ?? this.redirectUri;
    if (!redirectUri) {
      throw new BouncerError(
        "missing_redirect_uri",
        "redirectUri must be set in BouncerClient config or exchangeCode params",
      );
    }

    const body = new URLSearchParams({
      grant_type: "authorization_code",
      code: params.code,
      redirect_uri: redirectUri,
      code_verifier: params.codeVerifier,
    });
    await this.authenticateClient(body);
    return this.verifyAndBuildAuthResult(await this.postTokenEndpoint(body), {
      maxAge: params.maxAge,
      clockSkewSec: params.clockSkewSec,
    });
  }

  /** Rotates a single-use refresh token AND verifies the freshly minted ML-DSA-65 `id_token`. */
  async refresh(params: RefreshTokenParams): Promise<BouncerAuthResult> {
    const body = new URLSearchParams({
      grant_type: "refresh_token",
      refresh_token: params.refreshToken,
    });
    if (params.organizationId) body.set("organization_id", params.organizationId);
    await this.authenticateClient(body);
    return this.verifyAndBuildAuthResult(await this.postTokenEndpoint(body), {
      clockSkewSec: params.clockSkewSec,
    });
  }

  /** Starts the RFC 8628 Device Authorization Flow (native clients: CLIs and headless devices). */
  async startDeviceLogin(
    options: StartDeviceLoginOptions = {},
  ): Promise<DeviceAuthorizationResponse> {
    const useOffline = options.offlineAccess ?? true;
    const body = new URLSearchParams({
      client_id: this.origin,
      scope: useOffline ? "openid offline_access" : "openid",
    });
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
    const body = new URLSearchParams({
      grant_type: "urn:ietf:params:oauth:grant-type:device_code",
      device_code: params.deviceCode,
      client_id: this.origin,
    });

    let tokenRes: TokenResponse;
    try {
      tokenRes = await this.postTokenEndpoint(body, { signal: params.signal });
    } catch (err) {
      if (err instanceof BouncerError && err.code === "authorization_pending") {
        return { status: "pending", intervalSec, slowDown: false };
      }
      if (err instanceof BouncerError && err.code === "slow_down") {
        return { status: "pending", intervalSec: intervalSec + 5, slowDown: true };
      }
      throw err;
    }
    const result = await this.verifyAndBuildAuthResult(tokenRes, {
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
   * Gets an access token for a static confidential client (`cli_...`) with the OAuth
   * `client_credentials` grant, e.g. for an agent calling an MCP server. When `resource` is
   * passed and this client can verify the token, it is verified with `resource` as the expected
   * audience and `claims` is returned: always for `at+jwt`, and for opaque tokens when this
   * client is the resource's own web app (`originKey`, to introspect with its app token).
   */
  async getClientCredentialsToken(
    params: ClientCredentialsTokenParams,
  ): Promise<ClientCredentialsTokenResult> {
    const body = new URLSearchParams({ grant_type: "client_credentials" });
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
    const canVerify = isJwtAccessToken(tokenRes.access_token) || this.originKeyConfig !== undefined;
    const claims =
      params.resource && canVerify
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

  // -------------------------------------------------------------------------
  // Token verification, userinfo, revocation, logout
  // -------------------------------------------------------------------------

  /** Verifies an ML-DSA-65 ID token offline via cached JWKS (`typ`, `iss`, `aud`, `sub`, `exp`). */
  async verifyIdToken(
    idToken: string,
    options: {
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
          audience: this.origin,
          maxAge: options.maxAge,
          clockSkewSec: options.clockSkewSec,
          nowSec: options.nowSec,
        }),
    );
  }

  /**
   * Verifies a Bouncer access token issued for an RFC 8707 `resource` or a `client_credentials`
   * grant: JWTs (`typ: "at+jwt"`) offline via cached JWKS, opaque `bat_...` tokens by
   * introspection with this app's app token (which needs `originKey`). Defaults `audience` to
   * this client's `origin` when neither `audience` nor `resource` is passed.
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
    };
    return isJwtAccessToken(accessToken)
      ? verifyWithJwksRefresh(
          (forceRefresh) => this.getJwks(forceRefresh),
          (jwks) => verifyAccessTokenWithJwks(accessToken, jwks, verifyOptions),
        )
      : verifyOpaqueAccessToken({
          ...verifyOptions,
          introspect: (resource) => this.introspectToken(accessToken, { resource }),
        });
  }

  /**
   * RFC 7662 introspection of an access token (opaque or JWT) for `resource`, which defaults to
   * this client's `origin` and must be on it. Authenticated with this app's app token, so it
   * needs `originKey`. Prefer `verifyAccessToken`, which also checks the claims.
   */
  async introspectToken(
    token: string,
    options: { resource?: string } = {},
  ): Promise<BouncerIntrospectionResponse> {
    return this.withAppToken((appToken) =>
      introspectToken(token, {
        issuer: this.issuer,
        resource: options.resource ?? this.origin,
        appToken,
        fetch: (input, init) => this.fetchImpl(input, init),
      }),
    );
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
    const res = await this.fetchImpl(`${this.issuer}/oauth/revoke`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ token }).toString(),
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
    url.searchParams.set("client_id", this.origin);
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

  /**
   * Builds the RFC 9728 OAuth Protected Resource Metadata document for a resource server
   * (e.g. an MCP server), served at `/.well-known/oauth-protected-resource`, naming Bouncer as
   * the authorization server.
   */
  getProtectedResourceMetadata(options: {
    /** The protected resource URI (e.g. `"https://myapp.com/mcp"`). */
    resource: string;
    scopesSupported?: string[];
    /** Human-readable name of the resource (RFC 9728 `resource_name`). */
    resourceName?: string;
  }): Record<string, unknown> {
    return {
      resource: options.resource,
      ...(options.resourceName ? { resource_name: options.resourceName } : {}),
      authorization_servers: [this.issuer],
      ...(options.scopesSupported?.length ? { scopes_supported: options.scopesSupported } : {}),
      bearer_methods_supported: ["header"],
    };
  }

  // -------------------------------------------------------------------------
  // Web layer: sign-in routes, sessions, device-login proxy, bearer verification
  // -------------------------------------------------------------------------

  /**
   * The web layer, built on first use. It reads the origin key's seed only when a route or
   * session needs it, so requests it does not serve never depend on the seed.
   */
  private webLayer(): BouncerWeb {
    this.web ??= new BouncerWeb(
      this,
      (operation) => {
        if (!this.originKeyConfig) {
          throw new BouncerError(
            "invalid_config",
            `${operation} needs originKey (the origin's ML-DSA-65 seed), which only the web app holds`,
          );
        }
        return decodeSeed(this.originKeyConfig.seed);
      },
      this.plainConfig.web ?? {},
    );
    return this.web;
  }

  /**
   * Serves everything Bouncer needs from the web app, so it hand-rolls none of it:
   * `/.well-known/bouncer.json`, protected resource metadata (`web.protectedResource`), and the
   * sign-in, session, and device-login routes under `web.basePath` (see `BouncerWebOptions`).
   * Returns `null` for any other request, so it sits in front of the app's own routing; those
   * never touch the origin key, so they keep working while it is misconfigured.
   */
  async handleRequest(request: Request): Promise<Response | null> {
    return this.webLayer().handle(request);
  }

  /**
   * The signed-in user of a request (session cookie, or a token-mode `Authorization: Bearer`
   * session), refreshed with Bouncer once its claims are `web.refreshAfterSec` old. Append
   * `setCookie` to the response. Pass `refresh: false` for a read that never calls Bouncer
   * (claims stay trusted until their ID token expires).
   */
  async getSession(request: Request, options: GetSessionOptions = {}): Promise<BouncerSessionResult> {
    return this.webLayer().getSession(request, options);
  }

  /**
   * Re-scopes the request's cookie session to `organizationId` from server code (the HTTP form is
   * `POST <basePath>/switch-org`). Append `setCookie` to the response. A refusal (not a member)
   * throws a `BouncerError` and leaves the session as it was.
   */
  async switchOrganization(request: Request, organizationId: string): Promise<BouncerSessionResult> {
    return this.webLayer().switchOrganization(request, organizationId);
  }

  /**
   * Verifies a resource server request's `Authorization: Bearer` access token (at+jwt) for
   * `resource`. Returns the caller, or the `401`/`403` response with an RFC 9728
   * `WWW-Authenticate` (pointing MCP clients at the protected resource metadata) to return as is.
   * Waitlisted users are refused. Opaque tokens are introspected with this app's app token, so it
   * needs `originKey`; with `accessTokenFormat: "jwt"` it needs none (offline verification).
   */
  async verifyBearerRequest(
    request: Request,
    options: VerifyBearerRequestOptions,
  ): Promise<BearerRequestResult> {
    return this.webLayer().verifyBearerRequest(request, options);
  }

  // -------------------------------------------------------------------------
  // Management API (app token): organizations, memberships, roles, invitations.
  // Each call runs as the app, or as the user `options.actSub` names.
  // -------------------------------------------------------------------------

  /** Lists the app's organizations. */
  async listOrgs(options?: ManagementRequestOptions): Promise<BouncerUserOrgEntry[]> {
    const res = await this.apiJson<{ data: BouncerUserOrgEntry[] }>("GET", apiPath("orgs"), options);
    return res.data;
  }

  /** Creates a new organization. */
  async createOrg(
    params: CreateOrgParams,
    options?: ManagementRequestOptions,
  ): Promise<BouncerOrgWithMembership> {
    return this.apiJson("POST", apiPath("orgs"), options, params);
  }

  /** Fetches an organization (with the acting user's membership, when `actSub` is given). */
  async getOrg(orgId: string, options?: ManagementRequestOptions): Promise<BouncerOrgWithMembership> {
    return this.apiJson("GET", apiPath("orgs", orgId), options);
  }

  /** Updates organization settings (`name`, `slug`, `domains`, `auto_join_domains`, `metadata`). */
  async updateOrg(
    orgId: string,
    params: UpdateOrgParams,
    options?: ManagementRequestOptions,
  ): Promise<BouncerOrganization> {
    return this.apiJson("PATCH", apiPath("orgs", orgId), options, params);
  }

  /** Permanently deletes an organization and its memberships/invitations. */
  async deleteOrg(
    orgId: string,
    options?: ManagementRequestOptions,
  ): Promise<{ deleted: true; id: string }> {
    return this.apiJson("DELETE", apiPath("orgs", orgId), options);
  }

  /** Lists organization memberships (returns pairwise `user_sub`, never raw emails). */
  async listOrgMembers(orgId: string, options?: ManagementRequestOptions): Promise<BouncerOrgMember[]> {
    const res = await this.apiJson<{ data: BouncerOrgMember[] }>(
      "GET",
      apiPath("orgs", orgId, "members"),
      options,
    );
    return res.data;
  }

  /** Adds or updates a member by email. */
  async addOrgMember(
    orgId: string,
    params: AddOrgMemberParams,
    options?: ManagementRequestOptions,
  ): Promise<BouncerOrgMember> {
    return this.apiJson("POST", apiPath("orgs", orgId, "members"), options, params);
  }

  /** Updates a member's roles, status (`active`/`inactive`/`pending`), or custom attributes. */
  async updateOrgMember(
    orgId: string,
    memberId: string,
    params: UpdateOrgMemberParams,
    options?: ManagementRequestOptions,
  ): Promise<BouncerOrgMember> {
    return this.apiJson("PATCH", apiPath("orgs", orgId, "members", memberId), options, params);
  }

  /** Removes a member from an organization. */
  async removeOrgMember(
    orgId: string,
    memberId: string,
    options?: ManagementRequestOptions,
  ): Promise<{ deleted: true; id: string }> {
    return this.apiJson("DELETE", apiPath("orgs", orgId, "members", memberId), options);
  }

  /** Lists environment roles plus org-scoped custom `org-*` roles. */
  async listOrgRoles(orgId: string, options?: ManagementRequestOptions): Promise<BouncerOrgRolesList> {
    return this.apiJson("GET", apiPath("orgs", orgId, "roles"), options);
  }

  /** Creates or updates an organization-scoped custom role (`org-*`). */
  async upsertOrgRole(
    orgId: string,
    params: UpsertOrgRoleParams,
    options?: ManagementRequestOptions,
  ): Promise<BouncerRole> {
    return this.apiJson("POST", apiPath("orgs", orgId, "roles"), options, params);
  }

  /** Deletes an org-scoped custom role (`org-*`); affected members fall back to `defaultRole`. */
  async deleteOrgRole(
    orgId: string,
    slug: string,
    options?: ManagementRequestOptions,
  ): Promise<{ deleted: true; slug: string }> {
    return this.apiJson("DELETE", apiPath("orgs", orgId, "roles", slug), options);
  }

  /** Lists organization invitations (returns masked `invited_hint`, never raw emails). */
  async listOrgInvitations(
    orgId: string,
    options?: ManagementRequestOptions,
  ): Promise<BouncerOrgInvitation[]> {
    const res = await this.apiJson<{ data: BouncerOrgInvitation[] }>(
      "GET",
      apiPath("orgs", orgId, "invitations"),
      options,
    );
    return res.data;
  }

  /** Creates an email invitation to join the organization (sends email unless `send_email: false`). */
  async createOrgInvitation(
    orgId: string,
    params: CreateOrgInvitationParams,
    options?: ManagementRequestOptions,
  ): Promise<BouncerOrgInvitation> {
    return this.apiJson("POST", apiPath("orgs", orgId, "invitations"), options, params);
  }

  /** Revokes a pending organization invitation. */
  async revokeOrgInvitation(
    orgId: string,
    invitationId: string,
    options?: ManagementRequestOptions,
  ): Promise<{ revoked: true; id: string }> {
    return this.apiJson("DELETE", apiPath("orgs", orgId, "invitations", invitationId), options);
  }

  // -------------------------------------------------------------------------
  // Management API (app token): static OAuth 2.1 / agent clients
  // -------------------------------------------------------------------------

  /** Lists pre-registered static OAuth clients for this app (or scoped to an org). */
  async listClients(
    orgId?: string,
    options?: ManagementRequestOptions,
  ): Promise<BouncerOAuthClient[]> {
    const path = orgId ? apiPath("orgs", orgId, "clients") : apiPath("clients");
    const res = await this.apiJson<{ data: BouncerOAuthClient[] }>("GET", path, options);
    return res.data;
  }

  /** Creates a pre-registered static OAuth client (public PKCE or confidential/agent). */
  async createClient(
    params: CreateStaticClientParams,
    options?: ManagementRequestOptions,
  ): Promise<BouncerOAuthClient> {
    return this.apiJson("POST", apiPath("clients"), options, params);
  }

  /** Fetches a pre-registered static OAuth client by `client_id`. */
  async getClient(clientId: string, options?: ManagementRequestOptions): Promise<BouncerOAuthClient> {
    return this.apiJson("GET", apiPath("clients", clientId), options);
  }

  /** Updates a static OAuth client (pass `rotate_secret: true` to rotate a confidential secret). */
  async updateClient(
    clientId: string,
    params: UpdateStaticClientParams,
    options?: ManagementRequestOptions,
  ): Promise<BouncerOAuthClient> {
    return this.apiJson("PATCH", apiPath("clients", clientId), options, params);
  }

  /** Permanently deletes a static OAuth client. */
  async deleteClient(
    clientId: string,
    options?: ManagementRequestOptions,
  ): Promise<{ deleted: true; client_id: string }> {
    return this.apiJson("DELETE", apiPath("clients", clientId), options);
  }

  // -------------------------------------------------------------------------
  // Transport
  // -------------------------------------------------------------------------

  /**
   * Calls the management API with the app token, as the app or as `options.actSub`. A 401 means
   * Bouncer no longer accepts the cached token (e.g. its signing key was unpublished), so it is
   * retried once with a fresh one.
   */
  private async apiJson<T>(
    method: "GET" | "POST" | "PATCH" | "DELETE",
    path: string,
    options: ManagementRequestOptions | undefined,
    body?: unknown,
  ): Promise<T> {
    // An empty actSub (e.g. a missing session subject) must never fall back to acting as the app.
    if (options?.actSub !== undefined && !options.actSub.trim()) {
      throw new BouncerError("invalid_request", "actSub must be a non-empty pairwise sub");
    }
    const serializedBody = body !== undefined ? JSON.stringify(body) : undefined;
    const send = (token: string) =>
      this.fetchImpl(`${this.issuer}${path}`, {
        method,
        headers: {
          Accept: "application/json",
          Authorization: `Bearer ${token}`,
          ...(options?.actSub !== undefined ? { [ACT_SUB_HEADER]: options.actSub } : {}),
          ...(serializedBody !== undefined ? { "Content-Type": "application/json" } : {}),
        },
        ...(serializedBody !== undefined ? { body: serializedBody } : {}),
      });

    return this.withAppToken(async (token) => {
      const res = await send(token);
      if (!res.ok) {
        throw await errorFromResponse(res, "api_error", `Bouncer API ${method} ${path}`);
      }
      return (await res.json()) as T;
    });
  }

  /**
   * Runs `call` with the cached app token, and once more with a fresh one if Bouncer rejects it
   * (401: expired early, or its key was rotated out of `bouncer.json`).
   */
  private async withAppToken<T>(call: (appToken: string) => Promise<T>): Promise<T> {
    const token = await this.getAppToken();
    try {
      return await call(token);
    } catch (err) {
      if (!(err instanceof BouncerError) || err.status !== 401) throw err;
      await this.discardAppToken(token);
      return call(await this.getAppToken());
    }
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
    if (!res.ok) {
      throw await errorFromResponse(res, fallbackError, path);
    }
    return (await res.json().catch(() => ({}))) as Record<string, unknown>;
  }

  private async verifyAndBuildAuthResult(
    tokenRes: TokenResponse,
    opts: { maxAge?: number; clockSkewSec?: number },
  ): Promise<BouncerAuthResult> {
    if (typeof tokenRes.id_token !== "string" || !tokenRes.id_token) {
      throw new BouncerError("invalid_token_response", "Token response has no id_token", undefined, tokenRes);
    }
    if (typeof tokenRes.access_token !== "string" || !tokenRes.access_token) {
      throw new BouncerError("invalid_token_response", "Token response has no access_token", undefined, tokenRes);
    }
    const claims = await this.verifyIdToken(tokenRes.id_token, opts);
    return {
      user: claimsToUser(claims),
      claims,
      idToken: tokenRes.id_token,
      accessToken: tokenRes.access_token,
      ...(tokenRes.refresh_token ? { refreshToken: tokenRes.refresh_token } : {}),
      expiresIn: tokenRes.expires_in,
      scope: tokenRes.scope,
    };
  }
}
