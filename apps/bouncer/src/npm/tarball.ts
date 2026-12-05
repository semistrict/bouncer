/**
 * Node-only helpers for inspecting npm package tarballs (`.tgz`). Used by
 * `scripts/npm-publish.ts` and tests; never imported by the Worker.
 */
import { createHash } from "node:crypto";
import { gunzipSync } from "node:zlib";
import type { PackageManifest } from "./registry.ts";

const BLOCK = 512;

/** Returns the contents of `entryPath` inside a gzipped ustar archive, or null if absent. */
export function readTarEntry(tgz: Uint8Array, entryPath: string): Buffer | null {
  const tar = gunzipSync(tgz);
  for (let offset = 0; offset + BLOCK <= tar.length; ) {
    const header = tar.subarray(offset, offset + BLOCK);
    if (header.every((byte) => byte === 0)) return null;

    const name = cString(header.subarray(0, 100));
    const prefix = cString(header.subarray(345, 500));
    const size = Number.parseInt(cString(header.subarray(124, 136)).trim() || "0", 8);
    const dataStart = offset + BLOCK;
    if ((prefix ? `${prefix}/${name}` : name) === entryPath) {
      return tar.subarray(dataStart, dataStart + size);
    }
    offset = dataStart + Math.ceil(size / BLOCK) * BLOCK;
  }
  return null;
}

/** Reads `package/package.json` and computes the npm `dist` hashes for a packed tarball. */
export function inspectTarball(tgz: Uint8Array): {
  manifest: PackageManifest;
  integrity: string;
  shasum: string;
} {
  const raw = readTarEntry(tgz, "package/package.json");
  if (!raw) throw new Error("tarball has no package/package.json");
  return {
    manifest: JSON.parse(raw.toString("utf8")) as PackageManifest,
    integrity: `sha512-${createHash("sha512").update(tgz).digest("base64")}`,
    shasum: createHash("sha1").update(tgz).digest("hex"),
  };
}

function cString(bytes: Uint8Array): string {
  const end = bytes.indexOf(0);
  return Buffer.from(end === -1 ? bytes : bytes.subarray(0, end)).toString("utf8");
}
