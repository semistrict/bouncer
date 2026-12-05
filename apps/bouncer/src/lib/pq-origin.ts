import type { AppRecord, OriginVerificationRecord, PqOriginPublicKeyRecord } from "@/do";
import { base64UrlDecode, sha256Base64Url } from "./crypto";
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
  ML_DSA_65_PUBLIC_KEY_BYTES,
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
} from "./pq-origin-core";

export { PqAuthError, PQ_ALG, PQ_AUTH_SCHEME };

const PQ_ORIGIN_KV_PREFIX = "pqorigin:v1:";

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
  verificationMethod: "well_known" | "dns_txt" | "pinned";
  sourceUrl: string;
  actSub: string | null;
  rawBody: string;
  verificationRecord: OriginVerificationRecord;
}

async function resolveMatchingKey(params: {
  origin: string;
  kid: string;
  headerPk?: string;
  forceRefresh: boolean;
}): Promise<{
  publicKeyB64Url: string;
  pkRecord: PqOriginPublicKeyRecord;
  verificationMethod: "well_known" | "dns_txt";
  sourceUrl: string;
  allKeys: PqOriginPublicKeyRecord[];
  requirePqAppAuth: boolean;
} | null> {
  const discovered = await discoverOriginPqKeys(params.origin, {
    forceRefresh: params.forceRefresh,
  });
  if (!discovered) return null;

  // Case 1: Well-known JSON published ML-DSA-65 public keys
  const direct = discovered.keys.find((k) => k.kid === params.kid);
  if (direct) {
    return {
      publicKeyB64Url: direct.public_key,
      pkRecord: direct,
      verificationMethod: "well_known",
      sourceUrl: discovered.sourceUrl,
      allKeys: discovered.keys,
      requirePqAppAuth: discovered.requirePqAppAuth,
    };
  }

  // Case 2: DNS TXT `_bouncer.<host>` commitment (`pk_sha256`) matched against `header.pk`
  if (discovered.dnsCommitments.length > 0 && params.headerPk) {
    const commitment = discovered.dnsCommitments.find((c) => c.kid === params.kid);
    if (commitment) {
      let pkBytes: Uint8Array;
      try {
        pkBytes = base64UrlDecode(params.headerPk);
      } catch {
        return null;
      }
      if (pkBytes.length === ML_DSA_65_PUBLIC_KEY_BYTES) {
        const computedHash = await sha256BytesBase64Url(pkBytes);
        if (computedHash === commitment.pk_sha256) {
          const pkRecord: PqOriginPublicKeyRecord = {
            kid: commitment.kid,
            alg: PQ_ALG,
            public_key: params.headerPk,
            pk_sha256: computedHash,
          };
          return {
            publicKeyB64Url: params.headerPk,
            pkRecord,
            verificationMethod: "dns_txt",
            sourceUrl: discovered.sourceUrl,
            allKeys: [pkRecord],
            requirePqAppAuth: discovered.requirePqAppAuth,
          };
        }
      }
    }
  }

  return null;
}

/**
 * Verifies an incoming `Authorization: Bouncer-PQ <jws>` (or `X-Bouncer-App-Auth: <jws>`)
 * FIPS 204 ML-DSA-65 request-bound assertion against the origin's published well-known or DNS TXT keys,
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
    headerPk: parsed.header.pk,
    forceRefresh: Boolean(opts?.forceLiveDiscovery),
  });

  // Key rotation support: if kid wasn't in cached well-known doc, do a forced refresh once
  if (!matched && !opts?.forceLiveDiscovery) {
    matched = await resolveMatchingKey({
      origin: claims.origin,
      kid: parsed.header.kid,
      headerPk: parsed.header.pk,
      forceRefresh: true,
    });
  }

  if (!matched) {
    throw new PqAuthError(
      "unknown_kid",
      `No ML-DSA-65 public key with kid "${parsed.header.kid}" found at ${claims.origin}/.well-known/bouncer.json or _bouncer DNS TXT`,
      401,
    );
  }

  const validSig = await verifyMlDsa65Signature({
    signingInput: parsed.signingInput,
    signatureBytes: parsed.signatureBytes,
    publicKeyB64Url: matched.publicKeyB64Url,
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
    verificationMethod: matched.verificationMethod,
    sourceUrl: matched.sourceUrl,
    keys: matched.allKeys,
    requirePqAppAuth: matched.requirePqAppAuth,
    verifiedAt: now,
    updatedAt: now,
  });

  return {
    origin: claims.origin,
    app,
    kid: parsed.header.kid,
    verificationMethod: matched.verificationMethod,
    sourceUrl: matched.sourceUrl,
    actSub: claims.actSub,
    rawBody: rawBodyText,
    verificationRecord,
  };
}
