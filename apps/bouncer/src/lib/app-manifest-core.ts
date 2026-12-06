import type { AppPublicKeyRecord } from "@/do";
import { base64UrlDecode, ML_DSA_65_PUBLIC_KEY_LEN } from "./crypto";
import {
  CIMD_FETCH_TIMEOUT_MS,
  isBlockedSsrfHostname,
  isLoopbackHostname,
} from "./oauth-clients-core";
import { type SealedPolicy, parseSealedPolicy } from "./policy-seal";

/**
 * Fetching and validating an app's `/.well-known/bouncer.json` (see `docs/app-protocol.md`).
 * Pure: no Worker bindings, so it is unit-testable with an injected `fetch`.
 */

export const MANIFEST_PATH = "/.well-known/bouncer.json";
export const MANIFEST_MAX_BYTES = 64 * 1024;
export const MANIFEST_MAX_KEYS = 10;
export const MANIFEST_DEFAULT_TTL_SEC = 300;
export const MANIFEST_MIN_TTL_SEC = 60;
export const MANIFEST_MAX_TTL_SEC = 3600;
/** How long a failed fetch is remembered before Bouncer tries again. */
export const MANIFEST_FAILURE_TTL_SEC = 60;

/**
 * The validated, still-sealed contents of an app's `bouncer.json`: fetched from a public app's
 * origin, or registered by a private app (`private-app-core.ts`).
 */
export interface AppManifestDocument {
  /** The app's identity: the origin of a public app, the derived URN of a private one. */
  clientId: string;
  origin: string;
  keys: AppPublicKeyRecord[];
  sealedPolicy: SealedPolicy | null;
}

export type ManifestFetchResult =
  | { ok: true; doc: AppManifestDocument; ttlSec: number }
  /** `absent`: the origin publishes no bouncer.json (HTTP 404 or 410), as opposed to a broken one. */
  | { ok: false; error: string; ttlSec: number; absent?: true };

export class ManifestError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ManifestError";
  }
}

export function manifestUrl(origin: string): string {
  return `${origin}${MANIFEST_PATH}`;
}

/**
 * Whether Bouncer may fetch `origin`'s manifest: an exact `https://host` origin on port 443
 * whose host is not blocked by the SSRF policy, or (development only) a loopback http origin.
 */
export function isManifestOrigin(origin: string, allowLoopbackHttp: boolean): boolean {
  let url: URL;
  try {
    url = new URL(origin);
  } catch {
    return false;
  }
  if (url.origin !== origin) return false;
  if (url.protocol === "https:") {
    return (!url.port || url.port === "443") && !isBlockedSsrfHostname(url.hostname);
  }
  return allowLoopbackHttp && url.protocol === "http:" && isLoopbackHostname(url.hostname);
}

/** Cache lifetime from `Cache-Control`: `max-age` clamped to 60–3600 s, 300 s when absent. */
export function manifestTtlSec(cacheControl: string | null): number {
  if (!cacheControl) return MANIFEST_DEFAULT_TTL_SEC;
  const lower = cacheControl.toLowerCase();
  if (/(?:^|[,\s])(?:no-store|no-cache)(?:$|[,\s=])/.test(lower)) return MANIFEST_MIN_TTL_SEC;
  const match = /(?:^|[,\s])max-age=(\d+)/.exec(lower);
  if (!match) return MANIFEST_DEFAULT_TTL_SEC;
  const parsed = Number.parseInt(match[1], 10);
  return Math.max(MANIFEST_MIN_TTL_SEC, Math.min(MANIFEST_MAX_TTL_SEC, parsed));
}

/**
 * Reads at most `maxBytes` of a request or response body. Returns null (and cancels the stream)
 * as soon as the body grows past the limit, so an oversized response is never fully buffered.
 */
export async function readBodyWithLimit(
  res: Request | Response,
  maxBytes: number,
): Promise<Uint8Array | null> {
  const declared = res.headers.get("content-length");
  if (declared && Number(declared) > maxBytes) {
    await res.body?.cancel();
    return null;
  }
  if (!res.body) return new Uint8Array(0);
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel();
      return null;
    }
    chunks.push(value);
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

/** Validates a document's `keys`: 1–10 entries, keeping the ML-DSA-65 ones (at least one). */
export function parseManifestKeys(raw: unknown): AppPublicKeyRecord[] {
  if (!Array.isArray(raw) || raw.length === 0) {
    throw new ManifestError('"keys" must be a non-empty array');
  }
  if (raw.length > MANIFEST_MAX_KEYS) {
    throw new ManifestError(`"keys" may list at most ${MANIFEST_MAX_KEYS} keys`);
  }
  const keys: AppPublicKeyRecord[] = [];
  const seen = new Set<string>();
  for (const item of raw) {
    if (!item || typeof item !== "object" || Array.isArray(item)) {
      throw new ManifestError('Every "keys" entry must be an object');
    }
    const entry = item as Record<string, unknown>;
    if (entry.alg !== "ML-DSA-65") continue;
    if (typeof entry.kid !== "string" || !entry.kid.trim() || entry.kid.length > 128) {
      throw new ManifestError("Every ML-DSA-65 key needs a kid of 1–128 characters");
    }
    const kid = entry.kid.trim();
    if (seen.has(kid)) {
      throw new ManifestError(`Duplicate key kid "${kid}"`);
    }
    if (typeof entry.public_key !== "string") {
      throw new ManifestError(`Key "${kid}" is missing public_key`);
    }
    let pk: Uint8Array;
    try {
      pk = base64UrlDecode(entry.public_key);
    } catch {
      throw new ManifestError(`Key "${kid}" public_key is not base64url`);
    }
    if (pk.length !== ML_DSA_65_PUBLIC_KEY_LEN) {
      throw new ManifestError(
        `Key "${kid}" public_key must be ${ML_DSA_65_PUBLIC_KEY_LEN} bytes (ML-DSA-65)`,
      );
    }
    seen.add(kid);
    keys.push({ kid, alg: "ML-DSA-65", public_key: entry.public_key });
  }
  if (keys.length === 0) {
    throw new ManifestError('"keys" lists no ML-DSA-65 key');
  }
  return keys;
}

/** Validates a parsed `bouncer.json` fetched from `origin`. */
export function parseManifestDocument(origin: string, raw: unknown): AppManifestDocument {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new ManifestError("bouncer.json must be a JSON object");
  }
  const doc = raw as Record<string, unknown>;
  if (doc.origin !== origin) {
    throw new ManifestError(`bouncer.json "origin" must be exactly "${origin}"`);
  }
  const keys = parseManifestKeys(doc.keys);
  let sealedPolicy: SealedPolicy | null = null;
  if (doc.policy !== undefined && doc.policy !== null) {
    try {
      sealedPolicy = parseSealedPolicy(doc.policy);
    } catch (err) {
      throw new ManifestError(err instanceof Error ? err.message : "Invalid policy");
    }
  }
  return { clientId: origin, origin, keys, sealedPolicy };
}

/** Fetches and validates `origin`'s manifest. Never throws: failures carry a message. */
export async function fetchManifestDocument(
  origin: string,
  opts: { fetchImpl: typeof fetch; allowLoopbackHttp: boolean },
): Promise<ManifestFetchResult> {
  const url = manifestUrl(origin);
  const fail = (error: string, absent = false): ManifestFetchResult => ({
    ok: false,
    error: `${url}: ${error}`,
    ttlSec: MANIFEST_FAILURE_TTL_SEC,
    ...(absent ? { absent: true as const } : {}),
  });
  if (!isManifestOrigin(origin, opts.allowLoopbackHttp)) {
    return fail("origin must be https:// on port 443 and publicly routable");
  }

  let res: Response;
  try {
    res = await opts.fetchImpl(url, {
      method: "GET",
      headers: { Accept: "application/json" },
      redirect: "manual",
      signal: AbortSignal.timeout(CIMD_FETCH_TIMEOUT_MS),
    });
  } catch (err) {
    return fail(`fetch failed (${err instanceof Error ? err.message : "network error"})`);
  }
  if (res.status < 200 || res.status >= 300) {
    await res.body?.cancel();
    return fail(
      res.status >= 300 && res.status < 400 ? "must not redirect" : `returned HTTP ${res.status}`,
      res.status === 404 || res.status === 410,
    );
  }
  const contentType = (res.headers.get("content-type") || "").toLowerCase();
  if (!contentType.includes("json")) {
    await res.body?.cancel();
    return fail(`must be served as application/json (got "${contentType || "none"}")`);
  }
  let body: Uint8Array | null;
  try {
    body = await readBodyWithLimit(res, MANIFEST_MAX_BYTES);
  } catch (err) {
    // Headers arrived but the body timed out or the connection dropped mid-read.
    return fail(`body could not be read (${err instanceof Error ? err.message : "network error"})`);
  }
  if (!body) {
    return fail(`exceeds ${MANIFEST_MAX_BYTES} bytes`);
  }

  let raw: unknown;
  try {
    raw = JSON.parse(new TextDecoder().decode(body));
  } catch {
    return fail("is not valid JSON");
  }
  try {
    return {
      ok: true,
      doc: parseManifestDocument(origin, raw),
      ttlSec: manifestTtlSec(res.headers.get("cache-control")),
    };
  } catch (err) {
    return fail(err instanceof Error ? err.message : "is invalid");
  }
}
