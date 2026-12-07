import type { AppPublicKeyRecord } from "@/do";
import {
  type AppManifestDocument,
  MANIFEST_FAILURE_TTL_SEC,
  type ManifestFetchResult,
  fetchManifestDocument,
} from "./app-manifest-core";
import {
  type AppManifest,
  type ManifestKvEntry,
  type ManifestOutcome,
  ManifestStore,
} from "./app-manifest-store";
import { DEFAULT_APP_POLICY, parseAppPolicy, retiredPolicyFields } from "./app-policy";
import { background } from "./background";
import { sha256Base64Url } from "./crypto";
import { getAppStub, getEnv, getRegistryStub, isDevMode } from "./db";
import { getDecryptionKey } from "./issuer-keys";
import { OAuthError } from "./oauth-error";
import { openPolicy } from "./policy-seal";
import { isPrivateClientId } from "./private-app-core";

/**
 * An app's manifest: its ML-DSA-65 keys and its decrypted policy, by `client_id`. A public app's is
 * fetched from `<origin>/.well-known/bouncer.json`; a private app's is the document it registered
 * (`private-app.ts`), read from its AppDO. Cached in the isolate (decrypted) and in KV (the
 * validated, still-sealed document); failures are cached for 60 seconds in both.
 */
export type { AppManifest };

export class AppManifestError extends Error {
  constructor(
    message: string,
    /** The app is a private app that never registered (or whose registration Bouncer lost). */
    public readonly unregisteredPrivateApp = false,
  ) {
    super(message);
    this.name = "AppManifestError";
  }
}

/** The error of an unusable outcome for `clientId`. */
function manifestError(clientId: string, outcome: { error: string; absent?: true }): AppManifestError {
  return new AppManifestError(outcome.error, Boolean(outcome.absent) && isPrivateClientId(clientId));
}

/**
 * The OAuth error for an unusable app document: `invalid_client` (401) for the client itself,
 * `invalid_target` (400) for a resource. An unregistered private app says so (`error_reason`), so
 * its SDK registers again.
 */
export function manifestOAuthError(err: unknown, errorCode: "invalid_client" | "invalid_target"): never {
  if (err instanceof AppManifestError) {
    throw new OAuthError(
      errorCode,
      err.message,
      errorCode === "invalid_client" ? 401 : 400,
      err.unregisteredPrivateApp && errorCode === "invalid_client" ? "private_app_not_registered" : undefined,
    );
  }
  throw err;
}

// v3: documents carry their `client_id`.
const KV_PREFIX = "manifest:v3:";
const REFRESH_MARKER_PREFIX = "manifest-refresh:v1:";

/**
 * How long a private app's registered document is cached. Registration writes through to the
 * registering isolate and KV; other isolates see a new document within this time.
 */
export const PRIVATE_MANIFEST_TTL_SEC = 60;

async function kvKey(prefix: string, clientId: string): Promise<string> {
  return `${prefix}${await sha256Base64Url(clientId)}`;
}

/** Where a document came from, for error messages. */
function documentLabel(clientId: string, origin: string): string {
  return isPrivateClientId(clientId)
    ? `private app ${clientId} (${origin})`
    : `${origin}/.well-known/bouncer.json`;
}

async function openManifest(doc: AppManifestDocument): Promise<ManifestOutcome> {
  const base = { clientId: doc.clientId, origin: doc.origin, keys: doc.keys };
  if (!doc.sealedPolicy) {
    return { ok: true, manifest: { ...base, policy: DEFAULT_APP_POLICY } };
  }
  const where = documentLabel(doc.clientId, doc.origin);
  const secretKey = await getDecryptionKey(doc.sealedPolicy.kid);
  if (!secretKey) {
    return {
      ok: false,
      error: `${where}: policy is sealed to unknown Bouncer key "${doc.sealedPolicy.kid}" (re-seal it to the current key in Bouncer's JWKS)`,
    };
  }
  let plaintext: string;
  try {
    plaintext = await openPolicy({ clientId: doc.clientId, sealed: doc.sealedPolicy, secretKey });
  } catch {
    const forWhat = isPrivateClientId(doc.clientId) ? "client_id" : "origin";
    return { ok: false, error: `${where}: policy cannot be decrypted for this ${forWhat}` };
  }
  try {
    const raw: unknown = JSON.parse(plaintext);
    const policy = parseAppPolicy(raw, doc.origin);
    const retired = retiredPolicyFields(raw);
    if (retired.length > 0) {
      // Names the fields only: their values are sealed to Bouncer.
      console.warn(`${where}: policy sets ${retired.map((f) => `"${f}"`).join(", ")}, which Bouncer no longer reads`);
    }
    return { ok: true, manifest: { ...base, policy } };
  } catch (err) {
    // AppPolicyError messages name the field and rule, never the sealed value.
    return {
      ok: false,
      error: `${where}: policy is invalid (${err instanceof Error && err.name === "AppPolicyError" ? err.message : "not valid JSON"})`,
    };
  }
}

/**
 * A private app's registered document from its AppDO. Bouncer never fetches anything for a
 * private app: an unregistered one is simply absent.
 */
async function readPrivateDocument(clientId: string): Promise<ManifestFetchResult> {
  const fail = (error: string, absent: boolean): ManifestFetchResult => ({
    ok: false,
    error: `private app ${clientId}: ${error}`,
    ttlSec: MANIFEST_FAILURE_TTL_SEC,
    ...(absent ? { absent: true as const } : {}),
  });
  const appId = await getRegistryStub().getCanonicalAppId(clientId);
  const stored = appId ? await getAppStub(appId).getPrivateDocument() : null;
  if (!stored) {
    return fail(
      "is not registered (start the app: its Bouncer SDK registers it with POST /oauth/private-app)",
      true,
    );
  }
  if (stored.disabled) {
    return fail("has been disabled by Bouncer's administrator", false);
  }
  const doc = JSON.parse(stored.documentJson) as AppManifestDocument;
  return { ok: true, doc, ttlSec: PRIVATE_MANIFEST_TTL_SEC };
}

const store = new ManifestStore({
  fetchDocument: (clientId) =>
    isPrivateClientId(clientId)
      ? readPrivateDocument(clientId)
      : fetchManifestDocument(clientId, {
          fetchImpl: globalThis.fetch.bind(globalThis),
          allowLoopbackHttp: isDevMode(),
        }),
  open: openManifest,
  kvGet: async (clientId) =>
    (await getEnv().CONFIG_KV.get(await kvKey(KV_PREFIX, clientId), { type: "json" })) as ManifestKvEntry | null,
  kvPut: async (clientId, entry, ttlSec) => {
    await getEnv().CONFIG_KV.put(await kvKey(KV_PREFIX, clientId), JSON.stringify(entry), {
      expirationTtl: Math.max(60, ttlSec),
    });
  },
  kvClaimRefresh: async (clientId, intervalSec) => {
    // Best effort across isolates (KV is not atomic); each isolate also limits itself.
    const kv = getEnv().CONFIG_KV;
    const markerKey = await kvKey(REFRESH_MARKER_PREFIX, clientId);
    if (await kv.get(markerKey)) return false;
    background(kv.put(markerKey, "1", { expirationTtl: intervalSec }).catch(() => {}));
    return true;
  },
  background,
  now: () => Date.now(),
});

/** Loads the manifest of the app `clientId`, or throws {@link AppManifestError} explaining why it is unusable. */
export async function loadAppManifest(clientId: string): Promise<AppManifest> {
  const outcome = await store.load(clientId);
  if (!outcome.ok) throw manifestError(clientId, outcome);
  return outcome.manifest;
}

/**
 * Like {@link loadAppManifest}, read from the source (the origin, or a private app's registered
 * document) now, never from a cache: for decisions that must see the current policy.
 */
export async function loadAppManifestFresh(clientId: string): Promise<AppManifest> {
  const outcome = await store.loadFresh(clientId);
  if (!outcome.ok) throw manifestError(clientId, outcome);
  return outcome.manifest;
}

/**
 * For origins whose bouncer.json is optional (a client metadata document's own origin): null when
 * the origin publishes none (HTTP 404/410), but a published-yet-unusable one is an error, never a
 * silent fallback to the default policy.
 */
export async function loadOptionalAppManifest(origin: string): Promise<AppManifest | null> {
  const outcome = await store.load(origin);
  if (outcome.ok) return outcome.manifest;
  if (outcome.absent) return null;
  throw new AppManifestError(outcome.error);
}

/** Like {@link loadAppManifest} but returns null instead of throwing (console views only). */
export async function tryLoadAppManifest(clientId: string): Promise<AppManifest | null> {
  const outcome = await store.load(clientId);
  return outcome.ok ? outcome.manifest : null;
}

/** Finds the key `kid` of the app `clientId` (see {@link ManifestStore.findKey}). */
export function findAppKey(
  clientId: string,
  kid: string,
): Promise<{ key: AppPublicKeyRecord; manifest: AppManifest } | null> {
  return store.findKey(clientId, kid);
}

/**
 * Forgets the cached document of `clientId` in this isolate and KV (a private app was disabled),
 * so the next lookup reads it again. Other isolates follow within their cache lifetime.
 */
export async function forgetAppManifest(clientId: string): Promise<void> {
  store.forget(clientId);
  await getEnv().CONFIG_KV.delete(await kvKey(KV_PREFIX, clientId));
}

/**
 * Makes a private app's just-registered document current in this isolate and in KV, so the
 * authorization request that follows registration finds it at once.
 */
export async function primePrivateManifest(doc: AppManifestDocument): Promise<AppManifest> {
  const outcome = await store.prime(doc, PRIVATE_MANIFEST_TTL_SEC);
  if (!outcome.ok) throw new AppManifestError(outcome.error);
  return outcome.manifest;
}

/** Opens `doc`'s policy without caching anything; throws {@link AppManifestError} when it is unusable. */
export async function openAppDocument(doc: AppManifestDocument): Promise<AppManifest> {
  const outcome = await openManifest(doc);
  if (!outcome.ok) throw new AppManifestError(outcome.error);
  return outcome.manifest;
}
