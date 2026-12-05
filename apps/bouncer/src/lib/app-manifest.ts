import { waitUntil } from "cloudflare:workers";
import type { AppPublicKeyRecord } from "@/do";
import { type AppManifestDocument, fetchManifestDocument } from "./app-manifest-core";
import {
  type AppManifest,
  type ManifestKvEntry,
  type ManifestOutcome,
  ManifestStore,
} from "./app-manifest-store";
import { DEFAULT_APP_POLICY, parseAppPolicy } from "./app-policy";
import { sha256Base64Url } from "./crypto";
import { getEnv, isDevMode } from "./db";
import { getDecryptionKey } from "./issuer-keys";
import { openPolicy } from "./policy-seal";

/**
 * An app's manifest: its published ML-DSA-65 keys and its decrypted policy, loaded from
 * `<origin>/.well-known/bouncer.json`. Cached in the isolate (decrypted) and in KV (the
 * validated, still-sealed document); failures are cached for 60 seconds in both.
 */
export type { AppManifest };

export class AppManifestError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "AppManifestError";
  }
}

const KV_PREFIX = "manifest:v2:";
const REFRESH_MARKER_PREFIX = "manifest-refresh:v1:";

async function kvKey(prefix: string, origin: string): Promise<string> {
  return `${prefix}${await sha256Base64Url(origin)}`;
}

async function openManifest(doc: AppManifestDocument): Promise<ManifestOutcome> {
  if (!doc.sealedPolicy) {
    return { ok: true, manifest: { origin: doc.origin, keys: doc.keys, policy: DEFAULT_APP_POLICY } };
  }
  const where = `${doc.origin}/.well-known/bouncer.json`;
  const secretKey = await getDecryptionKey(doc.sealedPolicy.kid);
  if (!secretKey) {
    return {
      ok: false,
      error: `${where}: policy is sealed to unknown Bouncer key "${doc.sealedPolicy.kid}" (re-seal it to the current key in Bouncer's JWKS)`,
    };
  }
  let plaintext: string;
  try {
    plaintext = await openPolicy({ origin: doc.origin, sealed: doc.sealedPolicy, secretKey });
  } catch {
    return { ok: false, error: `${where}: policy cannot be decrypted for this origin` };
  }
  try {
    const policy = parseAppPolicy(JSON.parse(plaintext));
    return { ok: true, manifest: { origin: doc.origin, keys: doc.keys, policy } };
  } catch (err) {
    // AppPolicyError messages name the field and rule, never the sealed value.
    return {
      ok: false,
      error: `${where}: policy is invalid (${err instanceof Error && err.name === "AppPolicyError" ? err.message : "not valid JSON"})`,
    };
  }
}

function background(work: Promise<unknown>): void {
  try {
    waitUntil(work);
  } catch {
    void work; // Outside a request (tests): let it run unattended.
  }
}

const store = new ManifestStore({
  fetchDocument: (origin) =>
    fetchManifestDocument(origin, {
      fetchImpl: globalThis.fetch.bind(globalThis),
      allowLoopbackHttp: isDevMode(),
    }),
  open: openManifest,
  kvGet: async (origin) =>
    (await getEnv().CONFIG_KV.get(await kvKey(KV_PREFIX, origin), { type: "json" })) as ManifestKvEntry | null,
  kvPut: async (origin, entry, ttlSec) => {
    await getEnv().CONFIG_KV.put(await kvKey(KV_PREFIX, origin), JSON.stringify(entry), {
      expirationTtl: Math.max(60, ttlSec),
    });
  },
  kvClaimRefresh: async (origin, intervalSec) => {
    // Best effort across isolates (KV is not atomic); each isolate also limits itself.
    const kv = getEnv().CONFIG_KV;
    const markerKey = await kvKey(REFRESH_MARKER_PREFIX, origin);
    if (await kv.get(markerKey)) return false;
    background(kv.put(markerKey, "1", { expirationTtl: intervalSec }).catch(() => {}));
    return true;
  },
  background,
  now: () => Date.now(),
});

/** Loads `origin`'s manifest, or throws {@link AppManifestError} explaining why it is unusable. */
export async function loadAppManifest(origin: string): Promise<AppManifest> {
  const outcome = await store.load(origin);
  if (!outcome.ok) throw new AppManifestError(outcome.error);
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
export async function tryLoadAppManifest(origin: string): Promise<AppManifest | null> {
  const outcome = await store.load(origin);
  return outcome.ok ? outcome.manifest : null;
}

/** Finds the published key `kid` for `origin` (see {@link ManifestStore.findKey}). */
export function findAppKey(
  origin: string,
  kid: string,
): Promise<{ key: AppPublicKeyRecord; manifest: AppManifest } | null> {
  return store.findKey(origin, kid);
}
