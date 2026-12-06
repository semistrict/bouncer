import { ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { base64UrlDecode, base64UrlEncode } from "./crypto";

/**
 * Device keys (docs/app-protocol.md, "Device certificates"): the public-key bundle a native
 * client submits in the device flow, its canonical form and fingerprint, the proof that the device
 * holds its signing key, and the device name. Pure: unit-testable without Worker bindings.
 */

/** A device-keys or device-name value Bouncer refuses (`400 invalid_request`). */
export class DeviceKeysError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "DeviceKeysError";
  }
}

export type DeviceKeysValue =
  | string
  | number
  | boolean
  | null
  | DeviceKeysValue[]
  | { [member: string]: DeviceKeysValue };

export type DeviceSigAlg = "ML-DSA-65" | "ML-DSA-87";

export interface DeviceKeys {
  suite: string;
  key_id: string;
  sig: { alg: DeviceSigAlg; pub: string };
  [member: string]: DeviceKeysValue;
}

/** Validated device keys: the object, its RFC 8785 canonical form and that form's SHA-256. */
export interface ParsedDeviceKeys {
  keys: DeviceKeys;
  canonical: string;
  /** base64url SHA-256 of the canonical form's UTF-8. */
  sha256: string;
  fingerprint: string;
}

export const DEVICE_KEYS_MAX_BYTES = 12 * 1024;
export const DEVICE_NAME_MAX_CHARS = 128;
export const DEVICE_PROOF_TYP = "bouncer-device-proof+jwt";
export const DEVICE_PROOF_MAX_LIFETIME_SEC = 120;
const MAX_DEPTH = 8;
const CLOCK_SKEW_SEC = 60;

const SIG_ALGS = {
  "ML-DSA-65": { dsa: ml_dsa65, publicKeyLen: 1952, signatureLen: 3309 },
  "ML-DSA-87": { dsa: ml_dsa87, publicKeyLen: 2592, signatureLen: 4627 },
} as const;

const PRINTABLE_ASCII = /^[\x20-\x7e]+$/;
const BASE64URL = /^[A-Za-z0-9_-]*$/;
// In `u` mode a valid surrogate pair is one code point, so this matches only lone surrogates.
const LONE_SURROGATE = /\p{Surrogate}/u;
// Control characters, and the bidirectional marks, embeddings, overrides and isolates that could
// make a name disguise the text around it.
const UNSAFE_NAME_CHARS = /[\p{Cc}؜‎‏‪-‮⁦-⁩]/u;

const encoder = new TextEncoder();
const decoder = new TextDecoder();

/** Decodes strict, unpadded, canonical base64url (no stray bits a re-encode would drop). */
function decodeStrictBase64Url(value: string): Uint8Array<ArrayBuffer> | null {
  if (!BASE64URL.test(value) || value.length % 4 === 1) return null;
  const bytes = base64UrlDecode(value);
  return base64UrlEncode(bytes) === value ? bytes : null;
}

/**
 * RFC 8785 (JCS) serialization of a value made of strings, safe integers, booleans, null, arrays
 * and objects: members sorted by UTF-16 code units, `JSON.stringify` for every scalar, no
 * whitespace. Anything else (fractions, exponents, lone surrogates, deeper than 8) is refused, so
 * every implementation canonicalizes identically.
 */
export function canonicalizeJson(value: unknown, depth = 0): string {
  if (value === null || typeof value === "boolean") return JSON.stringify(value);
  if (typeof value === "string") {
    if (LONE_SURROGATE.test(value)) throw new DeviceKeysError("device_keys holds an invalid string");
    return JSON.stringify(value);
  }
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) {
      throw new DeviceKeysError("device_keys numbers must be safe integers");
    }
    return JSON.stringify(value);
  }
  if (depth >= MAX_DEPTH) throw new DeviceKeysError(`device_keys is nested deeper than ${MAX_DEPTH}`);
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalizeJson(item, depth + 1)).join(",")}]`;
  }
  if (typeof value === "object") {
    const record = value as Record<string, unknown>;
    const members = Object.keys(record)
      .sort()
      .map((key) => `${canonicalizeJson(key, depth + 1)}:${canonicalizeJson(record[key], depth + 1)}`);
    return `{${members.join(",")}}`;
  }
  throw new DeviceKeysError("device_keys holds a value that is not JSON");
}

async function sha256(bytes: Uint8Array<ArrayBuffer>): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
}

/** The first 80 bits of a SHA-256 digest as lowercase hex in groups of four. */
function fingerprintOf(digest: Uint8Array): string {
  const hex = Array.from(digest.subarray(0, 10), (b) => b.toString(16).padStart(2, "0")).join("");
  return hex.match(/.{4}/g)!.join("-");
}

/** The fingerprint of device keys already in canonical form (as stored). */
export async function deviceKeysFingerprint(canonical: string): Promise<string> {
  return fingerprintOf(await sha256(encoder.encode(canonical)));
}

function requireAsciiLabel(value: unknown, name: string, maxLen: number): string {
  if (typeof value !== "string" || value.length > maxLen || !PRINTABLE_ASCII.test(value)) {
    throw new DeviceKeysError(`device_keys.${name} must be 1–${maxLen} printable ASCII characters`);
  }
  return value;
}

/** The pinned `sig` member: a supported ML-DSA algorithm and a public key of its exact size. */
function parseSigKey(value: unknown): { alg: DeviceSigAlg; pub: string } {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new DeviceKeysError("device_keys.sig must be an object { alg, pub }");
  }
  const { alg, pub } = value as { alg?: unknown; pub?: unknown };
  if (alg !== "ML-DSA-65" && alg !== "ML-DSA-87") {
    throw new DeviceKeysError('device_keys.sig.alg must be "ML-DSA-65" or "ML-DSA-87"');
  }
  const bytes = typeof pub === "string" ? decodeStrictBase64Url(pub) : null;
  if (!bytes || bytes.length !== SIG_ALGS[alg].publicKeyLen) {
    throw new DeviceKeysError(
      `device_keys.sig.pub must be the unpadded base64url ${alg} public key (${SIG_ALGS[alg].publicKeyLen} bytes)`,
    );
  }
  return { alg, pub: pub as string };
}

/**
 * Validates a device-keys object (already parsed from JSON) and computes its canonical form,
 * hash and fingerprint.
 */
export async function parseDeviceKeys(raw: unknown): Promise<ParsedDeviceKeys> {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new DeviceKeysError("device_keys must be a JSON object");
  }
  const record = raw as Record<string, unknown>;
  requireAsciiLabel(record.suite, "suite", 64);
  requireAsciiLabel(record.key_id, "key_id", 128);
  parseSigKey(record.sig);
  const canonical = canonicalizeJson(record);
  const bytes = encoder.encode(canonical);
  if (bytes.length > DEVICE_KEYS_MAX_BYTES) {
    throw new DeviceKeysError(`device_keys is larger than ${DEVICE_KEYS_MAX_BYTES} bytes`);
  }
  const digest = await sha256(bytes);
  return {
    // A fresh copy holding exactly what the canonical form says.
    keys: parseStrictJson(canonical) as DeviceKeys,
    canonical,
    sha256: base64UrlEncode(digest),
    fingerprint: fingerprintOf(digest),
  };
}

const INTEGER_LEXEME = /-?(?:0|[1-9][0-9]*)/y;
const WHITESPACE = /[ \t\n\r]*/y;

/**
 * Parses JSON text as strictly as device keys require, so every implementation accepts the same
 * texts and sees the same values: no duplicate member names, numbers only as plain integer lexemes
 * within ±(2^53−1), depth ≤ 8 (lone surrogates are refused when canonicalizing).
 */
export function parseStrictJson(text: string): unknown {
  let pos = 0;
  const fail = (what: string): never => {
    throw new DeviceKeysError(`device_keys is not valid JSON: ${what} at offset ${pos}`);
  };
  const skipWhitespace = () => {
    WHITESPACE.lastIndex = pos;
    WHITESPACE.exec(text);
    pos = WHITESPACE.lastIndex;
  };
  const parseString = (): string => {
    const start = pos;
    pos++; // opening quote
    for (;;) {
      if (pos >= text.length) fail("unterminated string");
      const ch = text.charCodeAt(pos);
      if (ch === 0x22) break;
      if (ch < 0x20) fail("control character in string");
      pos += ch === 0x5c ? 2 : 1;
    }
    pos++;
    try {
      // The slice is a well-formed JSON string token; JSON.parse resolves its escapes.
      return JSON.parse(text.slice(start, pos)) as string;
    } catch {
      return fail("invalid string escape");
    }
  };
  const parseValue = (depth: number): unknown => {
    skipWhitespace();
    const ch = text[pos];
    if (ch === "{" || ch === "[") {
      if (depth >= MAX_DEPTH) fail(`nesting deeper than ${MAX_DEPTH}`);
      pos++;
      const isObject = ch === "{";
      const close = isObject ? "}" : "]";
      const object: Record<string, unknown> = {};
      const array: unknown[] = [];
      skipWhitespace();
      if (text[pos] === close) {
        pos++;
        return isObject ? object : array;
      }
      for (;;) {
        if (isObject) {
          skipWhitespace();
          if (text[pos] !== '"') fail("expected a member name");
          const name = parseString();
          if (Object.hasOwn(object, name)) fail(`duplicate member "${name}"`);
          skipWhitespace();
          if (text[pos] !== ":") fail('expected ":"');
          pos++;
          Object.defineProperty(object, name, {
            value: parseValue(depth + 1),
            enumerable: true,
            writable: true,
            configurable: true,
          });
        } else {
          array.push(parseValue(depth + 1));
        }
        skipWhitespace();
        if (text[pos] === ",") {
          pos++;
          continue;
        }
        if (text[pos] === close) {
          pos++;
          return isObject ? object : array;
        }
        fail(`expected "," or "${close}"`);
      }
    }
    if (ch === '"') return parseString();
    for (const [literal, value] of [["true", true], ["false", false], ["null", null]] as const) {
      if (text.startsWith(literal, pos)) {
        pos += literal.length;
        return value;
      }
    }
    INTEGER_LEXEME.lastIndex = pos;
    const match = INTEGER_LEXEME.exec(text);
    if (!match) return fail("unexpected token");
    pos = INTEGER_LEXEME.lastIndex;
    if (text[pos] === "." || text[pos] === "e" || text[pos] === "E") {
      fail("numbers must be integers without fraction or exponent");
    }
    const value = Number(match[0]);
    if (!Number.isSafeInteger(value)) fail("integer out of the safe range");
    // -0 is an integer lexeme; it canonicalizes (and is certified) as 0.
    return value === 0 ? 0 : value;
  };
  const value = parseValue(0);
  skipWhitespace();
  if (pos !== text.length) fail("trailing characters");
  return value;
}

/** `device_keys` as sent: always JSON text, parsed strictly. */
export async function parseDeviceKeysParam(raw: unknown): Promise<ParsedDeviceKeys> {
  if (typeof raw !== "string") throw new DeviceKeysError("device_keys must be JSON text");
  return parseDeviceKeys(parseStrictJson(raw));
}

/**
 * A device's self-chosen name, as shown on the approval page and certified: trimmed, 1–128 code
 * points, no control characters and no bidirectional formatting.
 */
export function parseDeviceName(raw: unknown): string {
  if (typeof raw !== "string") throw new DeviceKeysError("device_name must be a string");
  const name = raw.trim();
  const length = [...name].length;
  if (length === 0 || length > DEVICE_NAME_MAX_CHARS) {
    throw new DeviceKeysError(`device_name must be 1–${DEVICE_NAME_MAX_CHARS} characters`);
  }
  if (UNSAFE_NAME_CHARS.test(name) || LONE_SURROGATE.test(name)) {
    throw new DeviceKeysError("device_name must not contain control or bidirectional formatting characters");
  }
  return name;
}

function decodeJsonSegment(segment: string): Record<string, unknown> | null {
  const bytes = decodeStrictBase64Url(segment);
  if (!bytes) return null;
  try {
    const value = JSON.parse(decoder.decode(bytes)) as unknown;
    return value && typeof value === "object" && !Array.isArray(value)
      ? (value as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}

/**
 * Verifies a `device_proof`: a JWS signed with the private key of `keys.sig`, for this client
 * and this issuer's device-authorization endpoint, fresh, and over exactly these keys. Returns its
 * `jti`, which the caller must use up.
 */
export function verifyDeviceProof(params: {
  proof: string;
  keys: ParsedDeviceKeys;
  clientId: string;
  /** `<issuer>/oauth/device_authorization`. */
  audience: string;
  nowSec: number;
}): { jti: string } {
  const fail = (why: string): never => {
    throw new DeviceKeysError(`device_proof ${why}`);
  };
  const parts = params.proof.split(".");
  if (parts.length !== 3) fail("must be a compact JWS");
  const [headerB64, payloadB64, sigB64] = parts;
  const header = decodeJsonSegment(headerB64) ?? fail("has a malformed header");
  const payload = decodeJsonSegment(payloadB64) ?? fail("has a malformed payload");

  const { alg, pub } = params.keys.keys.sig;
  if (header.typ !== DEVICE_PROOF_TYP) fail(`must have typ "${DEVICE_PROOF_TYP}"`);
  if (header.alg !== alg) fail(`must be signed with device_keys.sig (${alg})`);
  if (header.crit !== undefined) fail("must not carry crit");

  const spec = SIG_ALGS[alg];
  const signature = decodeStrictBase64Url(sigB64);
  if (!signature || signature.length !== spec.signatureLen) fail("has a malformed signature");
  const verified = spec.dsa.verify(
    signature!,
    encoder.encode(`${headerB64}.${payloadB64}`),
    base64UrlDecode(pub),
  );
  if (!verified) fail("signature does not verify with device_keys.sig");

  if (payload.iss !== params.clientId) fail("iss must be the client_id");
  if (payload.aud !== params.audience) fail(`aud must be "${params.audience}"`);
  const { iat, exp, jti } = payload;
  if (typeof iat !== "number" || typeof exp !== "number" || !Number.isInteger(iat) || !Number.isInteger(exp)) {
    fail("must carry integer iat and exp");
  }
  const iatSec = iat as number;
  const expSec = exp as number;
  if (expSec <= iatSec || expSec - iatSec > DEVICE_PROOF_MAX_LIFETIME_SEC) {
    fail(`must expire within ${DEVICE_PROOF_MAX_LIFETIME_SEC} seconds of iat`);
  }
  if (iatSec > params.nowSec + CLOCK_SKEW_SEC) fail("is issued in the future");
  if (expSec + CLOCK_SKEW_SEC < params.nowSec) fail("has expired");
  if (typeof jti !== "string" || jti.length < 16 || jti.length > 128 || !PRINTABLE_ASCII.test(jti)) {
    fail("jti must be 16–128 printable ASCII characters");
  }
  if (payload.device_keys_sha256 !== params.keys.sha256) {
    fail("device_keys_sha256 does not match device_keys");
  }
  return { jti: jti as string };
}
