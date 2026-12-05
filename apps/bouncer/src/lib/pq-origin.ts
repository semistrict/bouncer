import type { AppRecord, OriginVerificationRecord, PqOriginPublicKeyRecord } from "@/do";
import { sha256Base64Url } from "./crypto";
import {
  ensureResourceApp,
  ensureSigningKey,
  getEnv,
  getIssuer,
  getRegistryStub,
  isDevMode,
} from "./db";
import {
  type DiscoveredOriginPqConfig,
  PQ_ALG,
  PQ_AUTH_SCHEME,
  PqAuthError,
  discoverOriginPqKeysCore,
  getPqOriginFromIsolate,
  parsePqAppAuthToken,
  setPqOriginInIsolate,
  sha256BytesBase64Url,
  validatePqAppAuthClaims,
  verifyMlDsa65Signature,
  wellKnownBouncerUrl,
} from "./pq-origin-core";

export { PqAuthError, PQ_ALG, PQ_AUTH_SCHEME };

const PQ_ORIGIN_KV_PREFIX = "pqorigin:v2:";

export async function discoverOriginPqKeys(
  origin: string,
  opts?: { forceRefresh?: boolean; fetchImpl?: typeof fetch },
): Promise<DiscoveredOriginPqConfig | null> {
  if (!opts?.forceRefresh) {
    const memHit = getPqOriginFromIsolate(origin);
    if (memHit.hit) return memHit.value;
  }

  let kv: KVNamespace | null = null;
  let kvKey = "";
  try {
    kv = getEnv().CONFIG_KV ?? null;
  } catch {
    kv = null;
  }

  if (kv && !opts?.forceRefresh) {
    kvKey = `${PQ_ORIGIN_KV_PREFIX}${await sha256Base64Url(origin)}`;
    const cached = (await kv.get(kvKey, { type: "json" })) as
      | { found: true; config: DiscoveredOriginPqConfig }
      | { found: false; expiresAt: number }
      | null;
    if (cached) {
      if (cached.found && cached.config.expiresAt > Date.now()) {
        setPqOriginInIsolate(origin, cached.config);
        return cached.config;
      }
      if (!cached.found && cached.expiresAt > Date.now()) {
        setPqOriginInIsolate(origin, null);
        return null;
      }
    }
  }

  const fetchImpl = opts?.fetchImpl ?? globalThis.fetch.bind(globalThis);
  const { config, ttlSec, noStore } = await discoverOriginPqKeysCore(origin, {
    fetchImpl,
    allowLoopbackHttp: isDevMode(),
    forceRefresh: opts?.forceRefresh,
  });

  if (!noStore && ttlSec > 0 && kv) {
    if (!kvKey) kvKey = `${PQ_ORIGIN_KV_PREFIX}${await sha256Base64Url(origin)}`;
    const payload = config
      ? { found: true as const, config }
      : { found: false as const, expiresAt: Date.now() + ttlSec * 1000 };
    await kv.put(kvKey, JSON.stringify(payload), { expirationTtl: ttlSec }).catch(() => {});
  }

  return config;
}

export interface VerifiedPqAppRequest {
  origin: string;
  app: AppRecord;
  kid: string;
  actSub: string | null;
  rawBody: string;
  verificationRecord: OriginVerificationRecord;
}

/** Finds the published key for `kid` in the origin's `/.well-known/bouncer.json`. */
async function resolveMatchingKey(params: {
  origin: string;
  kid: string;
  forceRefresh: boolean;
}): Promise<{ key: PqOriginPublicKeyRecord; discovered: DiscoveredOriginPqConfig } | null> {
  const discovered = await discoverOriginPqKeys(params.origin, {
    forceRefresh: params.forceRefresh,
  });
  const key = discovered?.keys.find((k) => k.kid === params.kid);
  return discovered && key ? { key, discovered } : null;
}

/**
 * Verifies an incoming `Authorization: Bouncer-PQ <jws>` (or `X-Bouncer-App-Auth: <jws>`)
 * FIPS 204 ML-DSA-65 request-bound assertion against the keys published at `<origin>/.well-known/bouncer.json`,
 * enforces body hash + method + URL + single-use `jti` replay protection, and persists the verified
 * origin claim in RegistryDO.
 */
export async function verifyPqAppAuthRequest(
  request: Request,
  rawToken: string,
  opts?: { forceLiveDiscovery?: boolean },
): Promise<VerifiedPqAppRequest> {
  const parsed = parsePqAppAuthToken(rawToken);
  const rawBodyBytes = new Uint8Array(await request.clone().arrayBuffer());
  const rawBodyText = new TextDecoder().decode(rawBodyBytes);
  const expectedBodyHash = await sha256BytesBase64Url(rawBodyBytes);

  const claims = validatePqAppAuthClaims({
    payload: parsed.payload,
    expectedIssuer: getIssuer(request),
    expectedMethod: request.method,
    expectedUrl: request.url,
    expectedBodyHash,
    allowLoopbackHttp: isDevMode(),
  });

  const registry = getRegistryStub();
  let matched = await resolveMatchingKey({
    origin: claims.origin,
    kid: parsed.header.kid,
    forceRefresh: Boolean(opts?.forceLiveDiscovery),
  });

  // Key rotation support: if kid wasn't in cached well-known doc, do a forced refresh once
  if (!matched && !opts?.forceLiveDiscovery) {
    matched = await resolveMatchingKey({
      origin: claims.origin,
      kid: parsed.header.kid,
      forceRefresh: true,
    });
  }

  if (!matched) {
    throw new PqAuthError(
      "unknown_kid",
      `No ML-DSA-65 public key with kid "${parsed.header.kid}" found at ${wellKnownBouncerUrl(claims.origin)}`,
      401,
    );
  }

  const validSig = await verifyMlDsa65Signature({
    signingInput: parsed.signingInput,
    signatureBytes: parsed.signatureBytes,
    publicKeyB64Url: matched.key.public_key,
  });
  if (!validSig) {
    throw new PqAuthError("invalid_signature", "ML-DSA-65 signature verification failed", 401);
  }

  // Single-use replay protection on (origin, jti)
  const jtiHash = await sha256Base64Url(`${claims.origin}:${claims.jti}`);
  const freshNonce = await registry.consumePqAuthNonce({
    jtiHash,
    origin: claims.origin,
    expiresAt: claims.expMs,
  });
  if (!freshNonce) {
    throw new PqAuthError("replay_detected", "Bouncer-PQ token jti has already been used", 401);
  }

  // Resolve (or initialize) the canonical AppDO for this cryptographically proven origin
  const [app] = await Promise.all([ensureResourceApp(claims.origin), ensureSigningKey()]);
  const now = Date.now();
  const verificationRecord = await registry.upsertOriginVerification({
    origin: claims.origin,
    appId: app.id,
    keys: matched.discovered.keys,
    requirePqAppAuth: matched.discovered.requirePqAppAuth,
    verifiedAt: now,
    updatedAt: now,
  });

  return {
    origin: claims.origin,
    app,
    kid: parsed.header.kid,
    actSub: claims.actSub,
    rawBody: rawBodyText,
    verificationRecord,
  };
}
