import type { AppPublicKeyRecord } from "@/do";
import {
  type AppManifestDocument,
  MANIFEST_FAILURE_TTL_SEC,
  fetchManifestDocument,
} from "./app-manifest-core";
import { type AppPolicy, DEFAULT_APP_POLICY, parseAppPolicy } from "./app-policy";
import { sha256Base64Url } from "./crypto";
import { getEnv, isDevMode } from "./db";
import { IsolateCache } from "./isolate-cache";
import { getDecryptionKey } from "./issuer-keys";
import { openPolicy } from "./policy-seal";

/**
 * An app's manifest: its published ML-DSA-65 keys and its decrypted policy.
 *
 * Loaded from `<origin>/.well-known/bouncer.json` and cached in the isolate (decrypted) and
 * in KV (still sealed, as fetched). Failures are cached too, for 60 seconds, in both layers.
 */
export interface AppManifest {
  origin: string;
  keys: AppPublicKeyRecord[];
  policy: AppPolicy;
}

export class AppManifestError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "AppManifestError";
  }
}

type CachedResult = { ok: true; manifest: AppManifest } | { ok: false; error: string };

type KvEntry =
  | { ok: true; doc: AppManifestDocument; expiresAt: number }
  | { ok: false; error: string; expiresAt: number };

const KV_PREFIX = "manifest:v1:";
const REFRESH_MARKER_PREFIX = "manifest-refresh:v1:";
/** A live re-fetch for an unknown `kid` happens at most once per origin per minute. */
const FORCED_REFRESH_INTERVAL_MS = 60 * 1000;

const isolateCache = new IsolateCache<CachedResult>(500);
const lastForcedRefresh = new IsolateCache<true>(500);

async function kvKey(prefix: string, origin: string): Promise<string> {
  return `${prefix}${await sha256Base64Url(origin)}`;
}

async function openManifest(doc: AppManifestDocument): Promise<CachedResult> {
  if (!doc.sealedPolicy) {
    return { ok: true, manifest: { origin: doc.origin, keys: doc.keys, policy: DEFAULT_APP_POLICY } };
  }
  const secretKey = await getDecryptionKey(doc.sealedPolicy.kid);
  if (!secretKey) {
    return {
      ok: false,
      error: `${doc.origin}/.well-known/bouncer.json: policy is sealed to unknown Bouncer key "${doc.sealedPolicy.kid}" (re-seal it to the current key in Bouncer's JWKS)`,
    };
  }
  try {
    const plaintext = await openPolicy({
      origin: doc.origin,
      sealed: doc.sealedPolicy,
      secretKey,
    });
    const policy = parseAppPolicy(JSON.parse(plaintext));
    return { ok: true, manifest: { origin: doc.origin, keys: doc.keys, policy } };
  } catch (err) {
    return {
      ok: false,
      error: `${doc.origin}/.well-known/bouncer.json: policy is invalid (${err instanceof Error ? err.message : "cannot decrypt"})`,
    };
  }
}

async function fetchAndStore(origin: string): Promise<CachedResult> {
  const fetched = await fetchManifestDocument(origin, {
    fetchImpl: globalThis.fetch.bind(globalThis),
    allowLoopbackHttp: isDevMode(),
  });
  const expiresAt = Date.now() + fetched.ttlSec * 1000;
  const result = fetched.ok ? await openManifest(fetched.doc) : { ok: false as const, error: fetched.error };
  // An undecryptable policy is a failure: remember it only briefly.
  const effectiveExpiresAt = result.ok
    ? expiresAt
    : Math.min(expiresAt, Date.now() + MANIFEST_FAILURE_TTL_SEC * 1000);
  isolateCache.set(origin, result, effectiveExpiresAt);

  const kv = getEnv().CONFIG_KV;
  const entry: KvEntry = fetched.ok
    ? { ok: true, doc: fetched.doc, expiresAt: effectiveExpiresAt }
    : { ok: false, error: fetched.error, expiresAt: effectiveExpiresAt };
  const ttlSec = Math.max(60, Math.ceil((effectiveExpiresAt - Date.now()) / 1000));
  await kv.put(await kvKey(KV_PREFIX, origin), JSON.stringify(entry), { expirationTtl: ttlSec });
  return result;
}

async function loadResult(origin: string): Promise<CachedResult> {
  const cached = isolateCache.get(origin);
  if (cached.hit) return cached.value;

  const raw = await getEnv().CONFIG_KV.get(await kvKey(KV_PREFIX, origin), { type: "json" });
  const entry = raw as KvEntry | null;
  if (entry && entry.expiresAt > Date.now()) {
    const result = entry.ok ? await openManifest(entry.doc) : { ok: false as const, error: entry.error };
    isolateCache.set(origin, result, entry.expiresAt);
    return result;
  }
  return fetchAndStore(origin);
}

/** Loads `origin`'s manifest, or throws {@link AppManifestError} explaining why it is unusable. */
export async function loadAppManifest(origin: string): Promise<AppManifest> {
  const result = await loadResult(origin);
  if (!result.ok) throw new AppManifestError(result.error);
  return result.manifest;
}

/** Like {@link loadAppManifest} but returns null instead of throwing. */
export async function tryLoadAppManifest(origin: string): Promise<AppManifest | null> {
  const result = await loadResult(origin);
  return result.ok ? result.manifest : null;
}

async function claimForcedRefresh(origin: string): Promise<boolean> {
  if (lastForcedRefresh.get(origin).hit) return false;
  const now = Date.now();
  lastForcedRefresh.set(origin, true, now + FORCED_REFRESH_INTERVAL_MS);
  const kv = getEnv().CONFIG_KV;
  const markerKey = await kvKey(REFRESH_MARKER_PREFIX, origin);
  if (await kv.get(markerKey)) return false;
  await kv.put(markerKey, "1", { expirationTtl: FORCED_REFRESH_INTERVAL_MS / 1000 });
  return true;
}

/**
 * Finds the published key `kid` for `origin`. When the cached manifest lacks it (the app may
 * just have rotated keys) the manifest is re-fetched live, at most once per origin per minute.
 */
export async function findAppKey(
  origin: string,
  kid: string,
): Promise<{ key: AppPublicKeyRecord; manifest: AppManifest } | null> {
  const manifest = await tryLoadAppManifest(origin);
  const key = manifest?.keys.find((k) => k.kid === kid);
  if (manifest && key) return { key, manifest };

  if (!(await claimForcedRefresh(origin))) return null;
  const refreshed = await fetchAndStore(origin);
  if (!refreshed.ok) return null;
  const refreshedKey = refreshed.manifest.keys.find((k) => k.kid === kid);
  return refreshedKey ? { key: refreshedKey, manifest: refreshed.manifest } : null;
}
