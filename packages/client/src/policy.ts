import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { base64UrlDecode, base64UrlEncode } from "./pkce.js";
import {
  BouncerError,
  type BouncerClientConfig,
  type BouncerPolicy,
  type JwksDocument,
  type PublicJwk,
  type SealedPolicy,
} from "./types.js";

const POLICY_SEAL_ALG = "ML-KEM-768+A256GCM";
const ML_KEM_768_PUBLIC_KEY_BYTES = 1184;
const AES_GCM_IV_BYTES = 12;

const encoder = new TextEncoder();

/** The longest `privacyPolicyUri`, as written and as normalized. */
const MAX_PRIVACY_POLICY_URI_LENGTH = 2048;
/**
 * Whitespace, a backslash or a control character: a URL parser would drop, encode or (a backslash)
 * read it as a slash silently.
 */
const WHITESPACE_OR_CONTROL = /[\s\\\u0000-\u001f\u007f-\u009f]/;
/**
 * Written with its scheme and a non-empty authority (`https://host`): a URL parser would otherwise
 * read `https:/privacy` or `https:privacy` as the host `privacy`, and `https:///legal.example/x`
 * as the host `legal.example`.
 */
const HTTP_URL_PREFIX = /^https?:\/\/[^/?#]/i;

/**
 * Validates `privacyPolicyUri` for the app at `origin` exactly as Bouncer does, and returns it
 * normalized (its WHATWG URL serialization): any absolute `https` URL, or one on the app's own
 * origin when that is plain `http` (a private or loopback app); never credentials, another scheme,
 * whitespace, backslashes, or more than 2048 characters. Test vector: docs/testdata/privacy-policy-uri-v1.json.
 */
export function normalizePrivacyPolicyUri(input: unknown, origin: string): string {
  const invalid = (rule: string) => new BouncerError("invalid_config", `privacyPolicyUri must ${rule}`);
  if (typeof input !== "string") throw invalid("be a string");
  if (input.length > MAX_PRIVACY_POLICY_URI_LENGTH) {
    throw invalid(`be at most ${MAX_PRIVACY_POLICY_URI_LENGTH} characters`);
  }
  if (WHITESPACE_OR_CONTROL.test(input)) {
    throw invalid("not contain whitespace, backslashes or control characters");
  }
  let url: URL;
  try {
    if (!HTTP_URL_PREFIX.test(input)) throw new TypeError("no https:// prefix");
    url = new URL(input);
  } catch {
    throw invalid("be an absolute URL starting with https://");
  }
  const ownHttpOrigin = url.protocol === "http:" && url.origin === origin;
  if (url.protocol !== "https:" && !ownHttpOrigin) {
    throw invalid(`be an https:// URL (or on the app's own origin ${origin})`);
  }
  if (url.username || url.password) throw invalid("not contain credentials");
  if (url.href.length > MAX_PRIVACY_POLICY_URI_LENGTH) {
    throw invalid(`be at most ${MAX_PRIVACY_POLICY_URI_LENGTH} characters once normalized`);
  }
  return url.href;
}

/** The longest `deviceReturnUris` entry, as written and as normalized. */
const MAX_DEVICE_RETURN_URI_LENGTH = 2048;
const MAX_DEVICE_RETURN_URIS = 10;
/** An RFC 3986 scheme and its colon, at the start: `myapp:`, `com.example.app:`, `https:`. */
const URI_SCHEME = /^([a-z][a-z0-9+.-]*):/i;
/** Schemes the browser handles itself: a link to one never means "back to the app". */
const BROWSER_SCHEMES = new Set([
  "about", "blob", "data", "file", "filesystem", "ftp", "intent", "javascript", "mailto", "sms",
  "tel", "vbscript", "view-source", "ws", "wss",
]);

/**
 * Validates a `deviceReturnUris` entry for the app at `origin` exactly as Bouncer does, and returns
 * it normalized (its WHATWG URL serialization): a URL on the app's own origin, or a custom scheme
 * that is not one the browser handles itself; never credentials, whitespace, backslashes, or more
 * than 2048 characters. Test vector: docs/testdata/device-return-uri-v1.json.
 */
export function normalizeDeviceReturnUri(input: unknown, origin: string): string {
  const invalid = (rule: string) => new BouncerError("invalid_config", `deviceReturnUris entries must ${rule}`);
  if (typeof input !== "string") throw invalid("be strings");
  if (input.length > MAX_DEVICE_RETURN_URI_LENGTH) {
    throw invalid(`be at most ${MAX_DEVICE_RETURN_URI_LENGTH} characters`);
  }
  if (WHITESPACE_OR_CONTROL.test(input)) {
    throw invalid("not contain whitespace, backslashes or control characters");
  }
  const scheme = URI_SCHEME.exec(input)?.[1].toLowerCase();
  if (!scheme) throw invalid("be absolute URLs with a scheme");
  if (BROWSER_SCHEMES.has(scheme)) throw invalid(`not use ${scheme}: (a scheme the browser handles itself)`);
  const web = scheme === "http" || scheme === "https";
  let url: URL;
  try {
    if (web && !HTTP_URL_PREFIX.test(input)) throw new TypeError("no authority");
    url = new URL(input);
  } catch {
    throw invalid("be absolute URLs (an http(s) one written with its host)");
  }
  if (web && url.origin !== origin) throw invalid(`be on the app's own origin ${origin}, or use a custom scheme`);
  if (url.username || url.password) throw invalid("not contain credentials");
  if (url.href.length > MAX_DEVICE_RETURN_URI_LENGTH) {
    throw invalid(`be at most ${MAX_DEVICE_RETURN_URI_LENGTH} characters once normalized`);
  }
  return url.href;
}

/** `deviceReturnUris` normalized, without duplicates, in the order written. */
function normalizeDeviceReturnUris(input: unknown, origin: string): string[] {
  if (!Array.isArray(input)) throw new BouncerError("invalid_config", "deviceReturnUris must be an array of strings");
  if (input.length > MAX_DEVICE_RETURN_URIS) {
    throw new BouncerError("invalid_config", `deviceReturnUris has at most ${MAX_DEVICE_RETURN_URIS} entries`);
  }
  return [...new Set(input.map((entry) => normalizeDeviceReturnUri(entry, origin)))];
}

/**
 * The version 1 policy plaintext for the config of the app at `origin` (normalized): `v` plus
 * every setting that is not its default, in the order docs/app-protocol.md lists them.
 */
export function policyFromConfig(config: BouncerClientConfig, origin: string): BouncerPolicy {
  if (
    config.minAge !== undefined &&
    (!Number.isInteger(config.minAge) || config.minAge < 1 || config.minAge > 120)
  ) {
    throw new BouncerError("invalid_config", "minAge must be an integer between 1 and 120");
  }
  if (config.autoDomainOrgs && !config.orgs) {
    throw new BouncerError("invalid_config", "autoDomainOrgs needs orgs: true");
  }
  const policy: BouncerPolicy = { v: 1 };
  if (config.name) policy.name = config.name;
  // null means unset, as in the policy plaintext Bouncer reads.
  if (config.privacyPolicyUri !== undefined && config.privacyPolicyUri !== null) {
    policy.privacy_policy_uri = normalizePrivacyPolicyUri(config.privacyPolicyUri, origin);
  }
  if (config.waitlist) policy.waitlist = true;
  if (config.waitlistMode === "app") policy.waitlist_mode = "app";
  if (config.admins?.length) policy.admins = [...config.admins];
  if (config.orgs) policy.orgs = true;
  // On by default with orgs: sent explicitly, since a policy without it means off.
  if (config.orgs && config.autoDomainOrgs !== false) policy.auto_domain_orgs = true;
  if (config.defaultRole && config.defaultRole !== "member") policy.default_role = config.defaultRole;
  if (config.multipleRoles) policy.multiple_roles = true;
  if (config.roles && Object.keys(config.roles).length > 0) {
    policy.roles = Object.fromEntries(
      Object.entries(config.roles).map(([role, permissions]) => [role, [...permissions]]),
    );
  }
  if (config.requestName) policy.request_name = true;
  if (config.requestUsername) policy.request_username = true;
  if (config.minAge !== undefined) policy.min_age = config.minAge;
  if (config.nativeClients) policy.native_clients = true;
  // null means unset, as in the policy plaintext Bouncer reads.
  const deviceReturnUris =
    config.deviceReturnUris === undefined || config.deviceReturnUris === null
      ? []
      : normalizeDeviceReturnUris(config.deviceReturnUris, origin);
  if (deviceReturnUris.length > 0) {
    if (!config.nativeClients) {
      throw new BouncerError("invalid_config", "deviceReturnUris needs nativeClients: true");
    }
    policy.device_return_uris = deviceReturnUris;
  }
  if (config.accessTokenFormat !== undefined && config.accessTokenFormat !== "opaque") {
    if (config.accessTokenFormat !== "jwt") {
      throw new BouncerError("invalid_config", 'accessTokenFormat must be "opaque" or "jwt"');
    }
    policy.access_token_format = "jwt";
  }
  if (config.impersonationSupported) policy.impersonation_supported = true;
  if (config.temporaryAccounts) {
    if (!config.nativeClients) {
      throw new BouncerError("invalid_config", "temporaryAccounts needs nativeClients: true");
    }
    policy.temporary_accounts = true;
  }
  if (config.temporaryAccountTtlSec !== undefined) {
    if (!config.temporaryAccounts) {
      throw new BouncerError("invalid_config", "temporaryAccountTtlSec needs temporaryAccounts: true");
    }
    if (
      !Number.isInteger(config.temporaryAccountTtlSec) ||
      config.temporaryAccountTtlSec < 300 ||
      config.temporaryAccountTtlSec > 86400
    ) {
      throw new BouncerError(
        "invalid_config",
        "temporaryAccountTtlSec must be an integer between 300 and 86400",
      );
    }
    if (config.temporaryAccountTtlSec !== 3600) {
      policy.temporary_account_ttl_seconds = config.temporaryAccountTtlSec;
    }
  }
  return policy;
}

/** A JWKS entry Bouncer publishes for apps to seal their policy to. */
export type PolicyEncryptionKey = PublicJwk & { alg: "ML-KEM-768"; kid: string };

/** Bouncer's ML-KEM-768 policy encryption key (`use: "enc"`) in its JWKS, if it publishes one. */
export function findPolicyEncryptionKey(jwks: JwksDocument): PolicyEncryptionKey | undefined {
  return jwks.keys.find(
    (k): k is PolicyEncryptionKey =>
      k.kty === "AKP" &&
      k.alg === "ML-KEM-768" &&
      k.use === "enc" &&
      typeof k.kid === "string" &&
      k.kid !== "" &&
      typeof k.pub === "string",
  );
}

/**
 * HKDF-SHA256 (empty salt, `info = "bouncer-policy-v1:" || client_id`) of an ML-KEM shared secret
 * into the AES-256-GCM key that seals the policy of the app `clientId`.
 */
async function policyKey(sharedSecret: Uint8Array, clientId: string): Promise<CryptoKey> {
  const ikm = await crypto.subtle.importKey("raw", new Uint8Array(sharedSecret), "HKDF", false, [
    "deriveKey",
  ]);
  return crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: new Uint8Array(0),
      info: encoder.encode(`bouncer-policy-v1:${clientId}`),
    },
    ikm,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt"],
  );
}

/**
 * Seals `policy` for the app `clientId` (a public app's origin, or a private app's
 * `urn:bouncer:private:…`) to Bouncer's ML-KEM-768 encryption key (`ML-KEM-768+A256GCM`,
 * docs/app-protocol.md). The `client_id` is bound into both the key and the AAD, so the sealed
 * policy only opens for that app.
 */
export async function sealPolicy(params: {
  clientId: string;
  policy: BouncerPolicy;
  /** Bouncer's JWKS `use: "enc"` ML-KEM-768 entry (`kid` and base64url `pub`). */
  key: { kid: string; pub: string };
}): Promise<SealedPolicy> {
  const publicKey = base64UrlDecode(params.key.pub);
  if (publicKey.length !== ML_KEM_768_PUBLIC_KEY_BYTES) {
    throw new BouncerError(
      "invalid_key",
      `ML-KEM-768 public key must be ${ML_KEM_768_PUBLIC_KEY_BYTES} bytes, got ${publicKey.length}`,
    );
  }
  const { cipherText, sharedSecret } = ml_kem768.encapsulate(publicKey);
  const iv = crypto.getRandomValues(new Uint8Array(AES_GCM_IV_BYTES));
  const ct = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: encoder.encode(params.clientId) },
    await policyKey(sharedSecret, params.clientId),
    encoder.encode(JSON.stringify(params.policy)),
  );
  return {
    alg: POLICY_SEAL_ALG,
    kid: params.key.kid,
    ek: base64UrlEncode(cipherText),
    iv: base64UrlEncode(iv),
    ct: base64UrlEncode(ct),
  };
}
