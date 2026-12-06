import { base64UrlDecode, base64UrlEncode } from "./pkce.js";
import { BouncerError } from "./types.js";

/**
 * Private apps (docs/app-protocol.md, "Private apps"): an app on an origin Bouncer cannot reach is
 * identified by its origin and its ML-DSA-65 key together.
 */

export const PRIVATE_CLIENT_ID_PREFIX = "urn:bouncer:private:";
const PRIVATE_CLIENT_ID_PATTERN = /^urn:bouncer:private:[A-Za-z0-9_-]{43}$/;
const DERIVATION_LABEL = "bouncer-private-app-v1";
/** Where a private app registers its document with Bouncer. */
export const PRIVATE_APP_PATH = "/oauth/private-app";

const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]"]);
const encoder = new TextEncoder();

export function isPrivateClientId(clientId: string): boolean {
  return PRIVATE_CLIENT_ID_PATTERN.test(clientId);
}

export function isLoopbackHost(hostname: string): boolean {
  return LOOPBACK_HOSTS.has(hostname);
}

/**
 * A private app's `client_id`: `urn:bouncer:private:` + base64url(SHA-256("bouncer-private-app-v1"
 * || 0x00 || origin || 0x00 || public key)).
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
 * The `client_id` of the private app at `origin`, derived from the document it serves at
 * `<origin>/.well-known/bouncer.json` (for a native client, which holds no key).
 */
export async function discoverPrivateClientId(
  origin: string,
  wellKnownPath: string,
  fetchImpl: (input: string, init?: RequestInit) => Promise<Response>,
): Promise<string> {
  const url = `${origin}${wellKnownPath}`;
  const res = await fetchImpl(url, { headers: { Accept: "application/json" }, redirect: "error" });
  if (!res.ok) {
    throw new BouncerError(
      "client_id_discovery_failed",
      `Could not read ${url} (${res.status}) to learn the app's client_id: is the app running? Or set clientId.`,
      res.status,
    );
  }
  const doc = (await res.json().catch(() => null)) as {
    origin?: unknown;
    keys?: Array<{ alg?: unknown; public_key?: unknown }>;
  } | null;
  const key = doc?.keys?.find((k) => k.alg === "ML-DSA-65" && typeof k.public_key === "string");
  if (!doc || doc.origin !== origin || !key) {
    throw new BouncerError(
      "client_id_discovery_failed",
      `${url} is not this app's bouncer.json (it must name origin "${origin}" and one ML-DSA-65 key)`,
    );
  }
  return derivePrivateClientId(origin, base64UrlDecode(key.public_key as string));
}
