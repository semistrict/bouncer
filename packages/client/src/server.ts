import type { GetWorkloadTokenParams } from "./workload.js";
import {
  introspectToken,
  isJwtAccessToken,
  isOpaqueAccessToken,
  normalizeShortAccessToken,
  verifyOpaqueAccessToken,
} from "./access-token.js";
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
import { base64UrlDecode, base64UrlEncode, generatePkcePair, generateRandomString } from "./pkce.js";
import {
  type PolicyEncryptionKey,
  findPolicyEncryptionKey,
  policyFromConfig,
  sealPolicy,
} from "./policy.js";
import {
  PRIVATE_APP_PATH,
  derivePrivateClientId,
  discoverPrivateClientId,
  isLoopbackHost,
  isPrivateClientId,
} from "./private-app.js";
import { verifyDeviceCertWithJwks } from "./device.js";
import {
  DEFAULT_DEVICE_POLL_INTERVAL_SEC,
  DEVICE_CODE_GRANT,
  HANDOFF_CODE_GRANT,
  buildAuthResult,
  deviceAuthorizationForm,
  errorFromResponse,
  handoffCodeExchangeForm,
  parseDeviceAuthorizationResponse,
  parseHandoffCodeResponse,
  parseTokenExchangeResponse,
  pollDeviceCodeOnce,
  postBouncerForm,
  toDeviceLoginPollResult,
  tokenExchangeForm,
} from "./native-flow.js";
import { sleep } from "./sleep.js";
import { runCreateTemporaryAccount, runProvisionTemporaryAccount } from "./temporary.js";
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
  type CreateHandoffCodeParams,
  type CreateHandoffCodeResult,
  type CreateImpersonationUrlOptions,
  type CreateLogoutUrlOptions,
  type CreateOrgInvitationParams,
  type CreateOrgParams,
  type CreateSessionHandoffCodeParams,
  type CreateStaticClientParams,
  type CreateTemporaryAccountOptions,
  DEFAULT_BOUNCER_ISSUER,
  type DeviceAuthorizationResponse,
  type DeviceKeys,
  type DeviceLoginPollResult,
  type ExchangeCodeParams,
  type ExchangeForAppParams,
  type ExchangeForAppResult,
  type ExchangeHandoffCodeParams,
  type ExchangeSessionForAppParams,
  type GetSessionOptions,
  type ImpersonationUrlResult,
  type JwksDocument,
  type LogoutOptions,
  type LogoutResult,
  type ManagementRequestOptions,
  type OidcDiscoveryDocument,
  type OriginKeyMaterial,
  type PollDeviceLoginParams,
  type ProvisionTemporaryAccountOptions,
  type RefreshAccessTokenResult,
  type RefreshTokenParams,
  type StartDeviceLoginOptions,
  type TemporaryAccountResult,
  type TokenResponse,
  type UpdateOrgMemberParams,
  type UpdateOrgParams,
  type UpdateStaticClientParams,
  type UpsertOrgRoleParams,
  type UserInfoResponse,
  type VerifiedDeviceCert,
  type VerifyAccessTokenOptions,
  type VerifyBearerRequestOptions,
  WELL_KNOWN_BOUNCER_PATH,
} from "./types.js";

export { WELL_KNOWN_BOUNCER_PATH };


/** Header naming the user (pairwise `sub`) a management API call acts for. */
const ACT_SUB_HEADER = "Bouncer-Act-Sub";

/**
 * Validates an app origin and decides whether it is a private app (`config.privateApp`, by
 * default: anything but `https` on port 443). A public app's origin is `https` on port 443, or
 * loopback `http` (which only a Bouncer in development mode fetches). A private app's is any exact
 * `http(s)` origin, but plain `http` off loopback only with `insecureHttp`.
 */
function normalizeOrigin(
  input: string,
  config: Pick<BouncerClientConfig, "privateApp" | "insecureHttp" | "originKey" | "clientId">,
): { origin: string; privateApp: boolean } {
  const trimmed = input.trim();
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new BouncerError("invalid_config", `Invalid origin URL: "${input}"`);
  }
  if (parsed.origin !== trimmed || (parsed.protocol !== "https:" && parsed.protocol !== "http:")) {
    throw new BouncerError(
      "invalid_config",
      `origin must be an exact http(s) origin without path or trailing slash (e.g. "${parsed.origin}")`,
    );
  }
  const isDefaultHttps = parsed.protocol === "https:" && parsed.port === "";
  const isLoopbackHttp = parsed.protocol === "http:" && isLoopbackHost(parsed.hostname);
  const privateApp = config.privateApp ?? !isDefaultHttps;
  if (!privateApp && !isDefaultHttps && !isLoopbackHttp) {
    throw new BouncerError(
      "invalid_config",
      `A public app's origin must be https on port 443, got "${parsed.origin}" (leave privateApp unset or true for an origin Bouncer cannot reach)`,
    );
  }
  // A keyless native client with a pinned clientId never talks to the app's origin: its sessions
  // and identity do not cross that network, so it needs no opt-in.
  const talksToOrigin = config.originKey !== undefined || config.clientId === undefined;
  if (parsed.protocol === "http:" && !isLoopbackHttp && talksToOrigin && !config.insecureHttp) {
    throw new BouncerError(
      "invalid_config",
      `"${parsed.origin}" is plain http on a network: sign-in cookies and sessions would cross it unencrypted. Serve the app over https (e.g. a tailnet certificate), or set insecureHttp: true to accept that.`,
    );
  }
  return { origin: parsed.origin, privateApp };
}

/** `application/x-www-form-urlencoded` encoding, as RFC 6749 §2.3.1 requires for Basic credentials. */
function formEncode(value: string): string {
  return encodeURIComponent(value).replace(/%20/g, "+");
}

/** `/api/v1/<segments>`, each segment percent-encoded. */
function apiPath(...segments: string[]): string {
  return `/api/v1/${segments.map(encodeURIComponent).join("/")}`;
}

/** A fresh, empty cache: pass it as `cache` to keep a client's lookups to itself. */
export function createBouncerClientCache(): BouncerClientCache {
  return {
    discovery: new Map(),
    jwks: new Map(),
    appTokens: new Map(),
    originKeys: new Map(),
    wellKnown: new Map(),
    privateApps: new Map(),
  };
}

/** Shared by every client in the isolate that is not given its own `cache`. */
const defaultClientCache: BouncerClientCache = {
  discovery: new Map(),
  jwks: sharedJwksCache,
  appTokens: new Map(),
  originKeys: new Map(),
  wellKnown: new Map(),
  privateApps: new Map(),
};

/**
 * Private-app registrations in flight per shared cache. Only the POST is shared, never a Worker
 * request's fate: a waiter whose shared registration fails, or has not settled within
 * {@link SHARED_REGISTRATION_WAIT_MS} (its request may have been cancelled), registers itself.
 */
const registrationsInFlight = new WeakMap<BouncerClientCache, Map<string, Promise<void>>>();
const SHARED_REGISTRATION_WAIT_MS = 10_000;

/** Whether `promise` fulfills within `ms` (false when it rejects or is still pending). */
async function settlesWithin(promise: Promise<unknown>, ms: number): Promise<boolean> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<false>((resolve) => {
    timer = setTimeout(() => resolve(false), ms);
  });
  try {
    return await Promise.race([promise.then(() => true, () => false), timeout]);
  } finally {
    clearTimeout(timer);
  }
}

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

/**
 * Bouncer OpenID Connect & Organizations client (docs/app-protocol.md).
 *
 * With `originKey` it is the web app: it serves `/.well-known/bouncer.json` (its public key and
 * its policy sealed to Bouncer), signs a client assertion on every token request, and calls the
 * management API with an app token. Without `originKey` it is a native client of `origin`
 * (loopback redirect or device login, PKCE only).
 *
 * A private app (an origin Bouncer cannot reach: `privateApp`) works the same way, except that its
 * `client_id` is derived from its origin and key, and the web app registers its document with
 * Bouncer itself before it first needs it.
 *
 * Every user-token-returning method (`exchangeCode`, `refresh`, `pollDeviceLogin`,
 * `pollDeviceLoginOnce`) verifies the ML-DSA-65 ID token signature, `typ`, `iss`, `aud`,
 * `sub`, and `exp` before returning.
 */
export class BouncerClient {
  readonly issuer: string;
  /** Where the app runs: a public app's origin is also its `client_id` (see `getClientId`). */
  readonly origin: string;
  /** Whether this is a private app, identified by its origin and key (`urn:bouncer:private:…`). */
  readonly privateApp: boolean;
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
  private clientIdRequest: Promise<string> | null = null;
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
    const { origin, privateApp } = normalizeOrigin(config.origin, config);
    this.origin = origin;
    this.privateApp = privateApp;
    if (config.clientId !== undefined && !(privateApp && isPrivateClientId(config.clientId))) {
      throw new BouncerError(
        "invalid_config",
        `clientId is only for a private app, and must be a urn:bouncer:private:… client_id (got "${config.clientId}")`,
      );
    }
    this.issuer = (config.issuer ?? DEFAULT_BOUNCER_ISSUER).replace(/\/+$/, "");
    this.redirectUri = config.redirectUri;
    this.offlineAccess = Boolean(config.offlineAccess);
    this.policy = deepFreeze(policyFromConfig(config, origin));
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
   * The app's OAuth `client_id`: a public app's origin, or a private app's
   * `urn:bouncer:private:…`, derived from its origin and key (a keyless native client of a
   * private app takes it from `clientId`, else from the app's own `/.well-known/bouncer.json`).
   */
  async getClientId(): Promise<string> {
    if (!this.privateApp) return this.origin;
    this.clientIdRequest ??= this.resolvePrivateClientId().catch((err: unknown) => {
      this.clientIdRequest = null;
      throw err;
    });
    return this.clientIdRequest;
  }

  private async resolvePrivateClientId(): Promise<string> {
    const configured = this.plainConfig.clientId;
    if (!this.originKeyConfig) {
      return (
        configured ??
        discoverPrivateClientId(this.origin, WELL_KNOWN_BOUNCER_PATH, (input, init) =>
          this.fetchImpl(input, init),
        )
      );
    }
    const key = await this.originKey("getClientId");
    const derived = await derivePrivateClientId(this.origin, base64UrlDecode(key.wellKnownKey.public_key));
    if (configured !== undefined && configured !== derived) {
      throw new BouncerError(
        "invalid_config",
        `clientId "${configured}" is not this app's: its origin and key give "${derived}"`,
      );
    }
    return derived;
  }

  /**
   * Registers a private web app's document with Bouncer (`POST /oauth/private-app`), once per
   * issuer, `client_id`, Bouncer encryption key and policy in the shared cache. A no-op for a
   * public app (Bouncer fetches its document) and for a native client (it has no key).
   */
  async ensureRegistered(): Promise<void> {
    return this.register(false);
  }

  private async registrationCacheKey(): Promise<{ key: string; document: BouncerWellKnownDocument }> {
    const document = await this.getWellKnownBouncerJson();
    const clientId = await this.getClientId();
    return {
      // The signing kid too: a renamed key keeps the client_id but publishes another document.
      key: [this.issuer, clientId, document.keys[0].kid, document.policy.kid, JSON.stringify(this.policy)].join(" "),
      document,
    };
  }

  /**
   * Registers this private web app's document, once per shared cache: clients built per request
   * share the registration in flight. `recover` (after `private_app_not_registered`) asks Bouncer
   * to store it only if it holds none, so a recovering instance never replaces a newer document.
   */
  private async register(recover: boolean): Promise<void> {
    if (!this.privateApp || !this.originKeyConfig) return;
    const { key, document } = await this.registrationCacheKey();
    if (!recover && this.cache.privateApps.has(key)) return;

    let inFlight = registrationsInFlight.get(this.cache);
    if (!inFlight) {
      inFlight = new Map();
      registrationsInFlight.set(this.cache, inFlight);
    }
    const flightKey = `${recover ? "recover" : "register"} ${key}`;
    const shared = inFlight.get(flightKey);
    if (shared && (await settlesWithin(shared, SHARED_REGISTRATION_WAIT_MS))) return;

    const own = this.postRegistration(document, recover).then(() => {
      setBounded(this.cache.privateApps, key, true);
    });
    inFlight.set(flightKey, own);
    try {
      await own;
    } finally {
      if (inFlight.get(flightKey) === own) inFlight.delete(flightKey);
    }
  }

  private async postRegistration(document: BouncerWellKnownDocument, recover: boolean): Promise<void> {
    const [originKey, clientId] = await Promise.all([this.originKey("ensureRegistered"), this.getClientId()]);
    const body = new URLSearchParams({
      client_id: clientId,
      client_assertion_type: CLIENT_ASSERTION_TYPE,
      client_assertion: signClientAssertionWithKey(originKey, clientId, this.issuer, {
        endpoint: PRIVATE_APP_PATH,
        claims: { bouncer_json: document },
      }),
    });
    if (recover) body.set("recover", "1");
    await this.postForm(PRIVATE_APP_PATH, body, "private_app_registration_failed");
  }



  /**
   * Builds the document to serve at `<origin>/.well-known/bouncer.json`: the origin, its ML-DSA-65
   * public key, and the policy sealed to Bouncer's JWKS encryption key for the app's `client_id`.
   * A private app registers this same document with Bouncer. The sealed document is cached
   * (shared by clients with the same cache, `client_id`, key, and policy) until that encryption
   * key's `kid` changes.
   */
  async getWellKnownBouncerJson(): Promise<BouncerWellKnownDocument> {
    const [originKey, encryptionKey, clientId] = await Promise.all([
      this.originKey("getWellKnownBouncerJson"),
      this.policyEncryptionKey(),
      this.getClientId(),
    ]);
    // Publish only public fields, even if the caller passed an object with extra properties.
    // A 1952-byte ML-DSA-65 public key encodes to 2603 unpadded base64url characters.
    const extraKeys = (this.plainConfig.additionalOriginPublicKeys ?? []).map(({ kid, alg, use, public_key }) => {
      if (alg !== "ML-DSA-65" || use !== "sig" || !kid || kid !== kid.trim() || kid.length > 128 ||
          !/^[A-Za-z0-9_-]{2603}$/.test(public_key)) {
        throw new BouncerError("invalid_config", "Invalid additional origin public key");
      }
      return { kid, alg, use, public_key };
    });
    const keys = [originKey.wellKnownKey, ...extraKeys];
    if ((this.privateApp && extraKeys.length) || keys.length > 10 ||
        new Set(keys.map((key) => key.kid)).size !== keys.length) {
      throw new BouncerError("invalid_config", "Expected 1–10 distinct public app keys, or one private app key");
    }
    const cacheKey = [
      this.issuer,
      JSON.stringify(extraKeys),
      clientId,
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
    const policy = await sealPolicy({ clientId, policy: this.policy, key: encryptionKey });
    const document = deepFreeze({ origin: this.origin, keys, policy });
    setBounded(this.cache.wellKnown, cacheKey, document);
    return document;
  }

  /**
   * Serves `GET /.well-known/bouncer.json` (`Content-Type: application/json`,
   * `Cache-Control: public, max-age=300`). Returns `null` for any other path, so it can sit in
   * front of the app's own routing. Throws on every request when the client has no `originKey`,
   * so a misconfigured app fails at once instead of publishing a document without keys. A private
   * app registers with Bouncer first: a native client reads this document right before it signs
   * in, so a freshly started app is known to Bouncer by then.
   */
  async handleWellKnownRequest(request: Request): Promise<Response | null> {
    await this.originKey("handleWellKnownRequest");
    if (new URL(request.url).pathname !== WELL_KNOWN_BOUNCER_PATH) return null;
    if (request.method !== "GET" && request.method !== "HEAD") {
      return new Response(null, { status: 405, headers: { Allow: "GET, HEAD" } });
    }
    await this.ensureRegistered();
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
   * Adds `client_id` to a token request and, for the web app, its RFC 7523 client assertion (a
   * private one registers first). A native client sends `client_id` alone (its PKCE verifier or
   * device code proves the rest).
   */
  private async authenticateClient(body: URLSearchParams): Promise<void> {
    const clientId = await this.getClientId();
    body.set("client_id", clientId);
    if (!this.originKeyConfig) return;
    const [key] = await Promise.all([this.originKey("authenticateClient"), this.ensureRegistered()]);
    body.set("client_assertion_type", CLIENT_ASSERTION_TYPE);
    body.set("client_assertion", signClientAssertionWithKey(key, clientId, this.issuer));
  }

  /** Obtain a fresh, organization-bound workload identity without a user session or refresh token. */
  async getWorkloadToken(params: GetWorkloadTokenParams): Promise<{ accessToken: string; expiresIn: number }> {
    if (this.privateApp || !params.resource?.trim() || !params.organizationId?.trim()) {
      throw new BouncerError("invalid_config", "Workload tokens require a public app, resource and organizationId");
    }
    const endpoint = "/oauth/workload";
    const key = await this.originKey("getWorkloadToken");
    const body = new URLSearchParams({
      client_id: this.origin,
      client_assertion_type: CLIENT_ASSERTION_TYPE,
      client_assertion: signClientAssertionWithKey(key, this.origin, this.issuer, {
        endpoint,
        claims: { resource: params.resource, organization_id: params.organizationId },
      }),
    });
    const data = await this.postForm(endpoint, body, "workload_token_failed", { signal: params.signal });
    if (typeof data.access_token !== "string" || !data.access_token.trim() || data.token_type !== "Bearer" ||
        typeof data.expires_in !== "number" || !Number.isSafeInteger(data.expires_in) ||
        data.expires_in <= 0 || data.expires_in > 120) {
      throw new BouncerError("invalid_response", "Invalid workload token response");
    }
    return { accessToken: data.access_token, expiresIn: data.expires_in };
  }

  private async appTokenCacheKey(key: OriginKeyMaterial): Promise<string> {
    return `${this.issuer} ${await this.getClientId()} ${key.kid} ${key.wellKnownKey.public_key}`;
  }

  /**
   * The app token (`bapp_...`) for the management API: a `client_credentials` grant authenticated
   * with a client assertion. Cached (in this client's `cache`) until a minute before it expires;
   * concurrent callers on this client share one request, and a failure is not cached.
   */
  async getAppToken(): Promise<string> {
    const key = await this.originKey("getAppToken");
    const cacheKey = await this.appTokenCacheKey(key);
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
    const tokenRes = await this.postAuthenticatedToken(body);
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
    const cacheKey = await this.appTokenCacheKey(await this.originKey("discardAppToken"));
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
    // Bouncer must know a private app's document before the browser gets there.
    const [clientId] = await Promise.all([this.getClientId(), this.ensureRegistered()]);

    const url = new URL(`${this.issuer}/oauth/authorize`);
    url.searchParams.set("response_type", "code");
    url.searchParams.set("client_id", clientId);
    url.searchParams.set("redirect_uri", redirectUri);
    url.searchParams.set("scope", useOffline ? "openid offline_access" : "openid");
    url.searchParams.set("state", state);
    url.searchParams.set("code_challenge", pkce.codeChallenge);
    url.searchParams.set("code_challenge_method", pkce.codeChallengeMethod);

    if (options.prompt) url.searchParams.set("prompt", options.prompt);
    if (options.loginHint) url.searchParams.set("login_hint", options.loginHint);
    if (options.maxAge !== undefined) url.searchParams.set("max_age", String(options.maxAge));
    if (options.organizationId) url.searchParams.set("organization_id", options.organizationId);
    const additionalResources = (options.additionalResources ?? [])
      .map((r) => r.trim())
      .filter(Boolean);
    if (additionalResources.length > 0) {
      if (!useOffline) {
        throw new BouncerError(
          "invalid_request",
          "additionalResources requires offlineAccess (delegated token exchange uses the refresh token)",
        );
      }
      url.searchParams.set("additional_resources", additionalResources.join(" "));
    }

    return {
      url: url.toString(),
      state,
      codeVerifier: pkce.codeVerifier,
      codeChallenge: pkce.codeChallenge,
    };
  }

  /**
   * Builds the URL that sends an app admin to Bouncer to start an impersonation (PKCE S256, a
   * `nonce`, `openid offline_access`): Bouncer checks they may, asks for a fresh email sign-in,
   * lets them pick the user and workspace (or takes `targetSub` / `organizationId`), and returns a
   * code to `redirectUri`. Exchange it with `exchangeCode({ ..., nonce })`. The web layer's
   * `<basePath>/impersonate` route does all of this.
   */
  async createImpersonationUrl(options: CreateImpersonationUrlOptions = {}): Promise<ImpersonationUrlResult> {
    const redirectUri = options.redirectUri ?? this.redirectUri;
    if (!redirectUri) {
      throw new BouncerError(
        "missing_redirect_uri",
        "redirectUri must be set in BouncerClient config or createImpersonationUrl options",
      );
    }
    const pkce = await generatePkcePair();
    const state = options.state ?? generateRandomString(24);
    const nonce = generateRandomString(24);
    const [clientId] = await Promise.all([this.getClientId(), this.ensureRegistered()]);

    const url = new URL(`${this.issuer}/impersonate`);
    url.searchParams.set("response_type", "code");
    url.searchParams.set("client_id", clientId);
    url.searchParams.set("redirect_uri", redirectUri);
    url.searchParams.set("scope", "openid offline_access");
    url.searchParams.set("state", state);
    url.searchParams.set("nonce", nonce);
    url.searchParams.set("code_challenge", pkce.codeChallenge);
    url.searchParams.set("code_challenge_method", pkce.codeChallengeMethod);
    if (options.targetSub) url.searchParams.set("target_sub", options.targetSub);
    if (options.organizationId) url.searchParams.set("organization_id", options.organizationId);
    return { url: url.toString(), state, nonce, codeVerifier: pkce.codeVerifier, codeChallenge: pkce.codeChallenge };
  }

  /**
   * Exchanges an authorization code (with the client assertion for the web app, PKCE only for a
   * native client) AND verifies the returned ML-DSA-65 `id_token` (and its `nonce`, when given).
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
    const tokenRes = await this.postAuthenticatedToken(body);
    // Bouncer has issued (and, for an impersonation, activated) this grant: one this client cannot
    // accept is revoked, never left live with nobody holding it.
    const discard = async (err: unknown): Promise<never> => {
      if (typeof tokenRes.refresh_token === "string") await this.revokeToken(tokenRes.refresh_token).catch(() => undefined);
      throw err;
    };
    let auth: BouncerAuthResult;
    try {
      auth = await this.verifyAndBuildAuthResult(tokenRes, { maxAge: params.maxAge, clockSkewSec: params.clockSkewSec });
    } catch (err) {
      return discard(err);
    }
    if (params.nonce !== undefined && auth.claims.nonce !== params.nonce) {
      return discard(new BouncerError("invalid_nonce", "The ID token's nonce is not the one the sign-in sent"));
    }
    return auth;
  }

  /** Rotates a single-use refresh token AND verifies the freshly minted ML-DSA-65 `id_token`. */
  async refresh(params: RefreshTokenParams): Promise<BouncerAuthResult> {
    const body = new URLSearchParams({
      grant_type: "refresh_token",
      refresh_token: params.refreshToken,
    });
    if (params.organizationId) body.set("organization_id", params.organizationId);
    if (params.resource) body.set("resource", params.resource);
    return this.verifyAndBuildAuthResult(await this.postAuthenticatedToken(body), {
      clockSkewSec: params.clockSkewSec,
      deviceKeys: params.deviceKeys,
    });
  }

  /**
   * Rotates a single-use refresh token when `id_token` may be omitted (such as an unclaimed
   * personal-mode temporary account). Verifies `id_token` and populates `claims` + `user` whenever
   * Bouncer returns one.
   */
  async refreshAccessToken(params: RefreshTokenParams): Promise<RefreshAccessTokenResult> {
    const body = new URLSearchParams({
      grant_type: "refresh_token",
      refresh_token: params.refreshToken,
    });
    if (params.organizationId) body.set("organization_id", params.organizationId);
    if (params.resource) body.set("resource", params.resource);
    const tokenRes = await this.postAuthenticatedToken(body);
    if (typeof tokenRes.access_token !== "string" || !tokenRes.access_token) {
      throw new BouncerError("invalid_token_response", "Token response has no access_token", undefined, tokenRes);
    }
    const idToken =
      typeof tokenRes.id_token === "string" && tokenRes.id_token ? tokenRes.id_token : undefined;
    const claims = idToken
      ? await this.verifyIdToken(idToken, { clockSkewSec: params.clockSkewSec })
      : undefined;
    return {
      accessToken: tokenRes.access_token,
      tokenType: "Bearer",
      expiresIn: tokenRes.expires_in,
      scope: tokenRes.scope,
      ...(typeof tokenRes.refresh_token === "string" && tokenRes.refresh_token
        ? { refreshToken: tokenRes.refresh_token }
        : {}),
      ...(idToken ? { idToken } : {}),
      ...(claims ? { claims, user: claimsToUser(claims) } : {}),
    };
  }

  /**
   * Exchanges this app's live refresh token (from a login that requested `additionalResources`)
   * for an access token for an allowlisted target app (whose policy lists this app in
   * `trusted_clients`). Authenticates with a client assertion when `originKey` is configured,
   * or as a public native client without one. Does not rotate `refreshToken`.
   */
  async exchangeForApp(params: ExchangeForAppParams): Promise<ExchangeForAppResult> {
    const body = tokenExchangeForm(params);
    const data = await this.retryUnregistered(async () => {
      await this.authenticateClient(body);
      return this.postForm("/oauth/token", body, "token_exchange_failed", {
        signal: params.signal,
      });
    });
    return parseTokenExchangeResponse(data);
  }

  /**
   * Exchanges this app's live refresh token (from a login that requested `additionalResources`)
   * for a short-lived, single-use web session handoff code (`bhc_...`) redeemable only by the
   * target app's backend (at `<basePath>/handoff?code=...`). Does not rotate `refreshToken`.
   */
  async createHandoffCode(params: CreateHandoffCodeParams): Promise<CreateHandoffCodeResult> {
    const body = handoffCodeExchangeForm(params);
    const data = await this.retryUnregistered(async () => {
      await this.authenticateClient(body);
      return this.postForm("/oauth/token", body, "token_exchange_failed", {
        signal: params.signal,
      });
    });
    return parseHandoffCodeResponse(data);
  }

  /**
   * Redeems a single-use cross-app web session handoff code (`bhc_...`) issued for this app,
   * authenticating with this app's origin key (`private_key_jwt`), and verifies the returned ID
   * token. Returns full OIDC tokens (`accessToken`, `idToken`, `refreshToken`, `user`).
   */
  async exchangeHandoffCode(params: ExchangeHandoffCodeParams): Promise<BouncerAuthResult> {
    const code = params.code?.trim();
    if (!code) {
      throw new BouncerError("invalid_request", "exchangeHandoffCode requires a handoff code");
    }
    await this.originKey("exchangeHandoffCode");
    const body = new URLSearchParams({
      grant_type: HANDOFF_CODE_GRANT,
      code,
    });
    const additionalResources = (params.additionalResources ?? []).map((r) => r.trim()).filter(Boolean);
    if (additionalResources.length > 0) {
      body.set("additional_resources", additionalResources.join(" "));
    }
    const tokenRes = (await this.retryUnregistered(async () => {
      await this.authenticateClient(body);
      return this.postForm("/oauth/token", body, "handoff_exchange_failed", {
        signal: params.signal,
      });
    })) as unknown as TokenResponse;
    try {
      return await this.verifyAndBuildAuthResult(tokenRes, { clockSkewSec: params.clockSkewSec });
    } catch (err) {
      if (typeof tokenRes.refresh_token === "string") {
        await this.revokeToken(tokenRes.refresh_token).catch(() => undefined);
      }
      throw err;
    }
  }

  /**
   * Provisions a temporary ("burner") account for this app by requesting a PoW challenge, solving
   * it locally, and redeeming it at Bouncer. Returns OAuth 2.1 tokens and a single-use `claimUrl`.
   */
  async createTemporaryAccount(
    options: Omit<CreateTemporaryAccountOptions, "issuer" | "clientId" | "fetch"> = {},
  ): Promise<TemporaryAccountResult> {
    const [clientId] = await Promise.all([this.getClientId(), this.ensureRegistered()]);
    return this.retryUnregistered(() =>
      runCreateTemporaryAccount({
        issuer: this.issuer,
        clientId,
        options,
        fetchImpl: (input, init) => this.fetchImpl(input, init),
        loadDiscovery: () => this.getDiscovery(),
        loadJwks: (forceRefresh) => this.getJwks(forceRefresh),
      }),
    );
  }

  /**
   * Server-side app-proxied temporary account provisioning (requires `originKey` and policy
   * `temporaryAccounts: true`, `temporaryAccountPow: "optional"`). Authenticates to Bouncer with
   * this app's ML-DSA-65 app token (`Authorization: Bearer bapp_...`) and optionally forwards the
   * end-user/agent IP via `Bouncer-Client-IP` so per-IP rate limits apply to the agent. Works
   * identically for public origins, preview deployments, and private local dev apps.
   */
  async provisionTemporaryAccount(
    options: ProvisionTemporaryAccountOptions = {},
  ): Promise<TemporaryAccountResult> {
    await this.originKey("provisionTemporaryAccount");
    const [clientId] = await Promise.all([this.getClientId(), this.ensureRegistered()]);
    return this.retryUnregistered(() =>
      this.withAppToken((appToken) =>
        runProvisionTemporaryAccount({
          issuer: this.issuer,
          clientId,
          appToken,
          options,
          fetchImpl: (input, init) => this.fetchImpl(input, init),
          loadDiscovery: () => this.getDiscovery(),
          loadJwks: (forceRefresh) => this.getJwks(forceRefresh),
        }),
      ),
    );
  }

  /**
   * Starts the RFC 8628 Device Authorization Flow (native clients: CLIs and headless devices).
   * With `deviceKeys` and `signDeviceProof`, Bouncer certifies the device's keys once the user
   * approves (docs/app-protocol.md, "Device certificates"): show `device_fingerprint` too.
   */
  async startDeviceLogin(
    options: StartDeviceLoginOptions = {},
  ): Promise<DeviceAuthorizationResponse> {
    const [clientId] = await Promise.all([this.getClientId(), this.ensureRegistered()]);
    // The proof is signed once: a retry after re-registering sends the same, unused one.
    const { body, expectedFingerprint } = await deviceAuthorizationForm({
      issuer: this.issuer,
      clientId,
      options,
    });
    const data = await this.retryUnregistered(() =>
      this.postForm("/oauth/device_authorization", body, "device_authorization_failed"),
    );
    return parseDeviceAuthorizationResponse(data, expectedFingerprint);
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
    /** A keyed login: the keys it submitted, which the certificate must certify. */
    deviceKeys?: DeviceKeys;
  }): Promise<DeviceLoginPollResult> {
    const intervalSec = params.intervalSec ?? DEFAULT_DEVICE_POLL_INTERVAL_SEC;
    const body = new URLSearchParams({
      grant_type: DEVICE_CODE_GRANT,
      device_code: params.deviceCode,
      client_id: await this.getClientId(),
    });

    // A keyed poll (the web layer's device proxy) recovers a lost registration like a start.
    const poll = await pollDeviceCodeOnce(
      () => this.retryUnregistered(() => this.postTokenEndpoint(body, { signal: params.signal })),
      intervalSec,
    );
    return toDeviceLoginPollResult(poll, (tokenRes) =>
      this.verifyAndBuildAuthResult(tokenRes, {
        clockSkewSec: params.clockSkewSec,
        deviceKeys: params.deviceKeys,
      }),
    );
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
        deviceKeys: params.deviceKeys,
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
    // A private app owns no resource URL: it never verifies a token issued for one.
    const canVerify =
      !this.privateApp && (isJwtAccessToken(tokenRes.access_token) || this.originKeyConfig !== undefined);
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
    const clientId = await this.getClientId();
    return verifyWithJwksRefresh(
      (forceRefresh) => this.getJwks(forceRefresh),
      (jwks) =>
        verifyIdTokenWithJwks(idToken, jwks, {
          issuer: this.issuer,
          audience: clientId,
          maxAge: options.maxAge,
          clockSkewSec: options.clockSkewSec,
          nowSec: options.nowSec,
        }),
    );
  }

  /**
   * Checks another device's certificate (docs/app-protocol.md, "Device certificates"): issued by
   * Bouncer for this app, to `expectedSub` (your own `sub`, from your own verified sign-in), and
   * unexpired. Use it on every certificate a peer presents.
   */
  async verifyDeviceCert(
    cert: string,
    options: { expectedSub: string; maxAgeSec?: number; clockSkewSec?: number; nowSec?: number },
  ): Promise<VerifiedDeviceCert> {
    const clientId = await this.getClientId();
    return verifyWithJwksRefresh(
      (forceRefresh) => this.getJwks(forceRefresh),
      (jwks) => verifyDeviceCertWithJwks(cert, jwks, { ...options, issuer: this.issuer, clientId }),
    );
  }

  /**
   * Verifies a Bouncer access token issued for an RFC 8707 `resource` or a `client_credentials`
   * grant: JWTs (`typ: "at+jwt"`) offline via cached JWKS, opaque tokens (`bat_...` and 12-char
   * Crockford Base32 short tokens) by introspection with this app's app token (which needs
   * `originKey`). Defaults `audience` to this app's `client_id` when neither `audience` nor
   * `resource` is passed; a private app accepts no other audience.
   */
  async verifyAccessToken(
    accessToken: string,
    options: VerifyAccessTokenOptions = {},
  ): Promise<BouncerAccessTokenClaims> {
    const verifyOptions = {
      ...options,
      issuer: this.issuer,
      audience: await this.ownAudience(options.audience ?? options.resource),
      resource: undefined,
    };
    const trimmed = accessToken.trim();
    if (isJwtAccessToken(trimmed)) {
      return verifyWithJwksRefresh(
        (forceRefresh) => this.getJwks(forceRefresh),
        (jwks) => verifyAccessTokenWithJwks(trimmed, jwks, verifyOptions),
      );
    }
    if (!isOpaqueAccessToken(trimmed)) {
      throw new BouncerError(
        "invalid_token",
        "Access token is malformed: expected a JWT, bat_... token, or 12-character Crockford Base32 token",
        401,
      );
    }
    const normalizedToken = normalizeShortAccessToken(trimmed) ?? trimmed;
    return verifyOpaqueAccessToken({
      ...verifyOptions,
      introspect: (resource) => this.introspectToken(normalizedToken, { resource }),
    });
  }

  /**
   * The audience(s) this app accepts tokens for: `requested` (resources on a public app's
   * origin), else its `client_id`. A private app owns no URL, so it accepts only its `client_id`.
   */
  private async ownAudience<T extends string | string[]>(requested: T | undefined): Promise<T | string> {
    const clientId = await this.getClientId();
    if (requested === undefined) return clientId;
    const audiences: string[] = Array.isArray(requested) ? requested : [requested];
    if (this.privateApp && audiences.some((aud) => aud !== clientId)) {
      throw new BouncerError(
        "invalid_config",
        `A private app accepts tokens only for its own client_id (${clientId}), not "${audiences.join(", ")}"`,
      );
    }
    return requested;
  }

  /**
   * RFC 7662 introspection of an access token (opaque or JWT) for `resource`, which defaults to
   * this app's `client_id` and must be its own. Authenticated with this app's app token, so it
   * needs `originKey`. Prefer `verifyAccessToken`, which also checks the claims.
   */
  async introspectToken(
    token: string,
    options: { resource?: string } = {},
  ): Promise<BouncerIntrospectionResponse> {
    const resource = await this.ownAudience(options.resource);
    const normalizedToken = normalizeShortAccessToken(token) ?? token.trim();
    return this.withAppToken((appToken) =>
      introspectToken(normalizedToken, {
        issuer: this.issuer,
        resource,
        appToken,
        fetch: (input, init) => this.fetchImpl(input, init),
      }),
    );
  }

  async getUserInfo(accessToken: string): Promise<UserInfoResponse> {
    const normalizedToken = normalizeShortAccessToken(accessToken) ?? accessToken.trim();
    const res = await this.fetchImpl(`${this.issuer}/oauth/userinfo`, {
      headers: {
        Authorization: `Bearer ${normalizedToken}`,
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
    const normalizedToken = normalizeShortAccessToken(token) ?? token.trim();
    const res = await this.fetchImpl(`${this.issuer}/oauth/revoke`, {
      method: "POST",
      credentials: "omit",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ token: normalizedToken }).toString(),
    });
    if (!res.ok) {
      throw new BouncerError("revoke_failed", `Failed to revoke token (${res.status})`, res.status);
    }
  }

  /**
   * Builds an OIDC RP-Initiated Logout URL (`/oauth/logout`) that forgets this app's
   * remembered account choice on Bouncer and redirects back to `postLogoutRedirectUri`,
   * leaving the user signed in to Bouncer itself.
   */
  async createLogoutUrl(options: CreateLogoutUrlOptions = {}): Promise<string> {
    const url = new URL(`${this.issuer}/oauth/logout`);
    url.searchParams.set("client_id", await this.getClientId());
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
   * via `/oauth/revoke` and returns the browser `/oauth/logout` URL that forgets this
   * app's remembered account choice on Bouncer without signing the user out of Bouncer itself.
   */
  async logout(options: LogoutOptions = {}): Promise<LogoutResult> {
    const tokens = Array.from(
      new Set([options.refreshToken, options.accessToken].filter((t): t is string => Boolean(t))),
    );
    if (tokens.length > 0) {
      await Promise.all(tokens.map((t) => this.revokeToken(t)));
    }
    return {
      url: await this.createLogoutUrl({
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
    if (this.privateApp) {
      throw new BouncerError(
        "invalid_config",
        "A private app cannot be an RFC 9728 protected resource: Bouncer cannot tell which app a private URL belongs to",
      );
    }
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
   * Gets an access token for another app named in `web.additionalResources` (whose policy lists
   * this app in `trustedClients`) from the request's own session (cookie or token mode), with
   * `exchangeForApp` and the refresh token the session holds. Never rotates or rewrites the
   * session, so there is no cookie to send back. Throws a `BouncerError`: `session_ended`,
   * `impersonating` (Bouncer delegates nothing during an impersonation), or Bouncer's refusal.
   */
  async exchangeSessionForApp(request: Request, params: ExchangeSessionForAppParams): Promise<ExchangeForAppResult> {
    return this.webLayer().exchangeSessionForApp(request, params);
  }

  /**
   * Mints a short-lived, single-use web session handoff code (`bhc_...`) for another app named in
   * `web.additionalResources` from the request's own session, without rotating the session's
   * refresh token. Navigate the browser to `<targetOrigin>/auth/handoff?code=...&return_to=...`.
   */
  async createSessionHandoffCode(
    request: Request,
    params: CreateSessionHandoffCodeParams,
  ): Promise<CreateHandoffCodeResult> {
    return this.webLayer().createSessionHandoffCode(request, params);
  }

  /**
   * The path that starts an impersonation (`GET <basePath>/impersonate`), for an admin's "Act as"
   * link or button: by the user's `sub`, optionally in `organizationId`; or, without `sub`, letting
   * the admin pick on Bouncer's page (or enter `organizationId` as themselves).
   */
  impersonationPath(options: { sub?: string; organizationId?: string; returnTo?: string } = {}): string {
    return this.webLayer().impersonationPath(options);
  }

  /**
   * Ends the request's impersonation from server code (the HTTP form is
   * `POST <basePath>/impersonate/stop`): revokes it at Bouncer and returns the admin's own session.
   * Append `setCookie` to the response.
   */
  async stopImpersonation(request: Request): Promise<BouncerSessionResult> {
    return this.webLayer().stopImpersonation(request);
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

  /** A token request authenticated as this app (`client_id`, and its assertion for the web app). */
  private postAuthenticatedToken(body: URLSearchParams): Promise<TokenResponse> {
    return this.retryUnregistered(async () => {
      await this.authenticateClient(body); // a fresh assertion on every attempt
      return this.postTokenEndpoint(body);
    });
  }

  /**
   * Runs `call`, and once more after registering again when Bouncer answers that this private web
   * app is not registered (`error_reason: "private_app_not_registered"`, e.g. its data was reset).
   * Nothing else forgets a registration, so an unrelated failure never re-registers a stale policy.
   */
  private async retryUnregistered<T>(call: () => Promise<T>): Promise<T> {
    try {
      return await call();
    } catch (err) {
      const unregistered =
        err instanceof BouncerError &&
        (err.details as { error_reason?: unknown } | undefined)?.error_reason === "private_app_not_registered";
      if (!unregistered || !this.privateApp || !this.originKeyConfig) throw err;
      await this.register(true);
      return call();
    }
  }

  /** POSTs a form to a Bouncer endpoint; throws `BouncerError` with the OAuth error on failure. */
  private postForm(
    path: string,
    body: URLSearchParams,
    fallbackError: string,
    options: { headers?: Record<string, string>; signal?: AbortSignal } = {},
  ): Promise<Record<string, unknown>> {
    return postBouncerForm(
      (input, init) => this.fetchImpl(input, init),
      `${this.issuer}${path}`,
      body,
      fallbackError,
      options,
    );
  }

  private verifyAndBuildAuthResult(
    tokenRes: TokenResponse,
    opts: { maxAge?: number; clockSkewSec?: number; deviceKeys?: DeviceKeys },
  ): Promise<BouncerAuthResult> {
    return buildAuthResult({
      tokenRes,
      deviceKeys: opts.deviceKeys,
      verifyIdToken: (idToken) => this.verifyIdToken(idToken, opts),
      verifyDeviceCert: (cert, expectedSub) =>
        this.verifyDeviceCert(cert, { expectedSub, clockSkewSec: opts.clockSkewSec }),
    });
  }
}
