import { base64UrlDecode, base64UrlEncode } from "./pkce.js";

const encoder = new TextEncoder();
const decoder = new TextDecoder();

/** AES-GCM nonce length in bytes. */
const IV_BYTES = 12;

/** Prefix of every sealed value; bumping it invalidates everything sealed before. */
const SEAL_VERSION = "bws1";

/**
 * What a sealed value is for. Each purpose gets its own key (HKDF `info`) and AAD, so a value
 * sealed for one purpose never opens as another (e.g. a sign-in state cookie as a session).
 */
export type SealPurpose = "state" | "session" | "device" | "impersonation";

/**
 * Seals and opens the web layer's values (sign-in state, sessions, device-login handles) with
 * AES-256-GCM. Keys come from the origin key's seed by HKDF-SHA256, one per purpose, so an app
 * needs no secret beyond `BOUNCER_ORIGIN_SEED`. The app's tenant (`binding`: a public app's
 * origin, a private app's `client_id`) is in both the HKDF `info` and the AAD, so one seed used as
 * two apps never opens the other's values; every payload carries its own expiry (`exp`, Unix
 * seconds).
 */
export class WebSealer {
  private readonly keys = new Map<SealPurpose, Promise<CryptoKey>>();

  constructor(
    private readonly seed: Uint8Array,
    private readonly binding: Promise<string>,
  ) {}

  private async label(purpose: SealPurpose): Promise<Uint8Array<ArrayBuffer>> {
    return encoder.encode(`bouncer-web-v1:${purpose}:${await this.binding}`);
  }

  private key(purpose: SealPurpose): Promise<CryptoKey> {
    let key = this.keys.get(purpose);
    if (!key) {
      key = Promise.all([
        crypto.subtle.importKey("raw", new Uint8Array(this.seed), "HKDF", false, ["deriveKey"]),
        this.label(purpose),
      ]).then(([ikm, info]) =>
          crypto.subtle.deriveKey(
            { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info },
            ikm,
            { name: "AES-GCM", length: 256 },
            false,
            ["encrypt", "decrypt"],
          ),
        );
      this.keys.set(purpose, key);
    }
    return key;
  }

  /** Seals `payload` (plus `exp`) as `bws1.<base64url(iv || ciphertext)>`. */
  async seal(purpose: SealPurpose, payload: object, exp: number): Promise<string> {
    const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
    const plaintext = encoder.encode(JSON.stringify({ ...payload, exp }));
    const ciphertext = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: await this.label(purpose) },
      await this.key(purpose),
      plaintext,
    );
    const sealed = new Uint8Array(IV_BYTES + ciphertext.byteLength);
    sealed.set(iv);
    sealed.set(new Uint8Array(ciphertext), IV_BYTES);
    return `${SEAL_VERSION}.${base64UrlEncode(sealed)}`;
  }

  /**
   * Opens a value sealed for `purpose`. Returns `null` for anything that is not one (wrong
   * version, malformed, tampered, sealed for another purpose or origin) or has expired by `nowSec`.
   */
  async open<T extends { exp: number }>(purpose: SealPurpose, value: string, nowSec: number): Promise<T | null> {
    const [version, body, extra] = value.split(".");
    if (version !== SEAL_VERSION || !body || extra !== undefined) return null;
    let sealed: Uint8Array<ArrayBuffer>;
    try {
      sealed = base64UrlDecode(body);
    } catch {
      return null;
    }
    if (sealed.length <= IV_BYTES) return null;
    let plaintext: ArrayBuffer;
    try {
      plaintext = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: sealed.subarray(0, IV_BYTES), additionalData: await this.label(purpose) },
        await this.key(purpose),
        sealed.subarray(IV_BYTES),
      );
    } catch {
      return null;
    }
    const payload = JSON.parse(decoder.decode(plaintext)) as T;
    return typeof payload.exp === "number" && payload.exp > nowSec ? payload : null;
  }
}
