import { isManifestOrigin, readBodyWithLimit } from "./app-manifest-core";
import { CIMD_FETCH_TIMEOUT_MS } from "./oauth-clients-core";

/**
 * Safe raster image fetching for app appearance assets (`icon_url`, `background_image_url`).
 * Pure: no Worker bindings, unit-testable with an injected `fetch`.
 *
 * Security invariants:
 * - Only fetches from an origin allowed by `isManifestOrigin` (SSRF-safe, https:443 or dev loopback).
 * - Never follows redirects (`redirect: "manual"`), preventing redirect-based SSRF.
 * - Enforces strict byte caps before buffering.
 * - Validates image format strictly by magic bytes (PNG, JPEG, WebP only — rejects SVG, HTML,
 *   animated GIF, scripts, and polyglots) instead of trusting upstream `Content-Type`.
 */

export type SafeRasterMime = "image/png" | "image/jpeg" | "image/webp";

export const APP_ICON_MAX_BYTES = 256 * 1024;
export const APP_BACKGROUND_MAX_BYTES = 512 * 1024;

export type AppAssetFetchResult =
  | { ok: true; bytes: Uint8Array; contentType: SafeRasterMime }
  | { ok: false; error: string };

/**
 * Identifies a safe static raster image from its leading magic bytes.
 * Returns `null` for anything other than PNG, JPEG, or WebP (including SVG, GIF, HTML, etc.).
 */
export function detectSafeRasterMime(bytes: Uint8Array): SafeRasterMime | null {
  // PNG: 89 50 4E 47 0D 0A 1A 0A
  if (
    bytes.length >= 8 &&
    bytes[0] === 0x89 &&
    bytes[1] === 0x50 &&
    bytes[2] === 0x4e &&
    bytes[3] === 0x47 &&
    bytes[4] === 0x0d &&
    bytes[5] === 0x0a &&
    bytes[6] === 0x1a &&
    bytes[7] === 0x0a
  ) {
    return "image/png";
  }

  // JPEG: FF D8 FF
  if (bytes.length >= 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) {
    return "image/jpeg";
  }

  // WebP: RIFF .... WEBP
  if (
    bytes.length >= 12 &&
    bytes[0] === 0x52 &&
    bytes[1] === 0x49 &&
    bytes[2] === 0x46 &&
    bytes[3] === 0x46 &&
    bytes[8] === 0x57 &&
    bytes[9] === 0x45 &&
    bytes[10] === 0x42 &&
    bytes[11] === 0x50
  ) {
    return "image/webp";
  }

  return null;
}

/**
 * Fetches an app appearance asset from `assetUrl`, verifying origin match, SSRF safety,
 * non-redirecting HTTP 200, byte limit, and raster magic bytes.
 */
export async function fetchSafeAppAsset(
  assetUrl: string,
  appOrigin: string,
  opts: {
    fetchImpl: typeof fetch;
    allowLoopbackHttp: boolean;
    maxBytes: number;
  },
): Promise<AppAssetFetchResult> {
  if (!isManifestOrigin(appOrigin, opts.allowLoopbackHttp)) {
    return { ok: false, error: "origin is not eligible for asset fetch" };
  }
  let parsed: URL;
  try {
    parsed = new URL(assetUrl);
  } catch {
    return { ok: false, error: "invalid asset URL" };
  }
  if (parsed.origin !== appOrigin) {
    return { ok: false, error: "asset URL must match the app's own origin" };
  }

  let res: Response;
  try {
    res = await opts.fetchImpl(parsed.href, {
      method: "GET",
      redirect: "manual",
      signal: AbortSignal.timeout(CIMD_FETCH_TIMEOUT_MS),
      headers: {
        Accept: "image/webp,image/png,image/jpeg",
      },
    });
  } catch {
    return { ok: false, error: "asset fetch failed" };
  }

  if (res.status !== 200) {
    await res.body?.cancel();
    return { ok: false, error: `asset returned HTTP ${res.status}` };
  }

  const bytes = await readBodyWithLimit(res, opts.maxBytes);
  if (!bytes) {
    return { ok: false, error: "asset exceeds maximum allowed size" };
  }

  const contentType = detectSafeRasterMime(bytes);
  if (!contentType) {
    return { ok: false, error: "asset must be a PNG, JPEG, or WebP image" };
  }

  return { ok: true, bytes, contentType };
}

/** Builds Bouncer's same-origin proxy URL for a verified app's appearance asset. */
export function buildAppAssetProxyUrl(origin: string, kind: "icon" | "background"): string {
  const params = new URLSearchParams({ origin, kind });
  return `/api/v1/app-asset?${params.toString()}`;
}
