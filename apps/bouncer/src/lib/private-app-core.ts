import {
  type AppManifestDocument,
  MANIFEST_MAX_BYTES,
  ManifestError,
  parseManifestKeys,
} from "./app-manifest-core";
import { base64UrlDecode, base64UrlEncode } from "./crypto";
import { parseSealedPolicy } from "./policy-seal";

/**
 * Private apps: apps on origins Bouncer cannot reach (loopback, LAN, VPC, tailnet), identified by
 * their (origin, ML-DSA-65 public key) pair instead of their origin (see `docs/app-protocol.md`,
 * "Private apps"). Pure: unit-testable without Worker bindings.
 */

export const PRIVATE_CLIENT_ID_PREFIX = "urn:bouncer:private:";
const PRIVATE_CLIENT_ID_PATTERN = /^urn:bouncer:private:[A-Za-z0-9_-]{43}$/;
const DERIVATION_LABEL = "bouncer-private-app-v1";

const encoder = new TextEncoder();

/** Whether `clientId` is shaped as a private app's `client_id`. */
export function isPrivateClientId(clientId: string): boolean {
  return PRIVATE_CLIENT_ID_PATTERN.test(clientId);
}

/**
 * A private app's `client_id`: `urn:bouncer:private:` + base64url(SHA-256("bouncer-private-app-v1"
 * || 0x00 || origin || 0x00 || public key)). Self-certifying: anyone holding the origin and the key
 * recomputes it.
 */
export async function derivePrivateClientId(origin: string, publicKey: Uint8Array): Promise<string> {
  const label = encoder.encode(DERIVATION_LABEL);
  const originBytes = encoder.encode(origin);
  const input = new Uint8Array(label.length + 1 + originBytes.length + 1 + publicKey.length);
  input.set(label, 0);
  input.set(originBytes, label.length + 1);
  input.set(publicKey, label.length + 1 + originBytes.length + 1);
  return `${PRIVATE_CLIENT_ID_PREFIX}${base64UrlEncode(await crypto.subtle.digest("SHA-256", input))}`;
}

/**
 * Validates a private app's origin: an exact `http://` or `https://` origin (no path, query,
 * userinfo or fragment), on any host and port, except Bouncer's own origin.
 */
export function parsePrivateAppOrigin(raw: unknown, issuerOrigin: string): string {
  if (typeof raw !== "string" || !raw) {
    throw new ManifestError('"origin" is required');
  }
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new ManifestError(`"origin" is not a URL: "${raw}"`);
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new ManifestError('"origin" must be an http:// or https:// origin');
  }
  if (url.origin !== raw || !url.hostname) {
    throw new ManifestError(`"origin" must be an exact origin, e.g. "${url.origin}"`);
  }
  if (url.origin === issuerOrigin) {
    throw new ManifestError("A private app cannot claim Bouncer's own origin");
  }
  return url.origin;
}

/**
 * Validates the `bouncer_json` a private app registers: the `bouncer.json` format and size limit
 * (64 KiB), with exactly one key, an ML-DSA-65 one (the key is the app's identity, so it cannot
 * rotate), and its `client_id` derived from its origin and that key.
 */
export async function parsePrivateAppDocument(
  raw: unknown,
  issuerOrigin: string,
): Promise<AppManifestDocument> {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new ManifestError("bouncer_json must be a JSON object");
  }
  if (encoder.encode(JSON.stringify(raw)).length > MANIFEST_MAX_BYTES) {
    throw new ManifestError(`bouncer_json exceeds ${MANIFEST_MAX_BYTES} bytes`);
  }
  const doc = raw as Record<string, unknown>;
  const origin = parsePrivateAppOrigin(doc.origin, issuerOrigin);
  // Exactly one key of any kind: the public parser would skip keys of other algorithms.
  if (!Array.isArray(doc.keys) || doc.keys.length !== 1) {
    throw new ManifestError('A private app\'s "keys" must hold exactly one ML-DSA-65 key');
  }
  const keys = parseManifestKeys(doc.keys);
  let sealedPolicy = null;
  if (doc.policy !== undefined && doc.policy !== null) {
    try {
      sealedPolicy = parseSealedPolicy(doc.policy);
    } catch (err) {
      throw new ManifestError(err instanceof Error ? err.message : "Invalid policy");
    }
  }
  const clientId = await derivePrivateClientId(origin, base64UrlDecode(keys[0].public_key));
  return { clientId, origin, keys, sealedPolicy };
}

/** A short, comparable fingerprint of a private `client_id`, to tell two registrations apart on screen. */
export function privateClientFingerprint(clientId: string): string {
  return clientId.slice(PRIVATE_CLIENT_ID_PREFIX.length, PRIVATE_CLIENT_ID_PREFIX.length + 8);
}

const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]"]);

/** Whether `origin` sends its traffic over a network unencrypted: plain `http://` off loopback. */
export function isUnencryptedOrigin(origin: string): boolean {
  try {
    const url = new URL(origin);
    return url.protocol === "http:" && !LOOPBACK_HOSTS.has(url.hostname);
  } catch {
    return false;
  }
}
