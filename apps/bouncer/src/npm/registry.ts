/**
 * Read-only npm registry served at `/npm/` for Bouncer's own SDK packages.
 *
 * Published tarballs are immutable files committed under `public/npm/` (served as static
 * assets at npm's conventional `<name>/-/<basename>-<version>.tgz` path); their metadata lives
 * in `published.json`, written only by `scripts/npm-publish.ts`. This module is pure so both
 * the Worker route and the Node publish script can share it.
 */

export const NPM_REGISTRY_PATH = "/npm/";

export interface PackageManifest {
  name: string;
  version: string;
  [field: string]: unknown;
}

export interface PublishedVersion {
  /** ISO-8601 publish timestamp (npm `time` field; required by pnpm's `minimumReleaseAge`). */
  time: string;
  /** Subresource-integrity hash of the tarball (`sha512-...`). */
  integrity: string;
  /** Hex SHA-1 of the tarball (legacy npm `dist.shasum`). */
  shasum: string;
  /** The `package.json` packed inside the tarball. */
  manifest: PackageManifest;
}

/** Package name → version → published metadata. */
export type PublishedPackages = Record<string, Record<string, PublishedVersion>>;

export interface Packument {
  name: string;
  "dist-tags": { latest: string };
  versions: Record<
    string,
    PackageManifest & {
      _id: string;
      dist: { tarball: string; integrity: string; shasum: string };
    }
  >;
  time: Record<string, string>;
  modified: string;
}

const PACKAGE_NAME = /^(?:@[a-z0-9][a-z0-9._~-]*\/)?[a-z0-9][a-z0-9._~-]*$/;

/**
 * Parses the package name from a registry request path (after `/npm/`). npm and pnpm request
 * scoped packages as `@scope%2fname`; some clients send `@scope/name`.
 */
export function packageNameFromPath(path: string): string | null {
  let name: string;
  try {
    name = decodeURIComponent(path);
  } catch {
    return null;
  }
  return PACKAGE_NAME.test(name) ? name : null;
}

/** Registry-relative tarball path, following npm's `<name>/-/<basename>-<version>.tgz` layout. */
export function tarballPath(name: string, version: string): string {
  const basename = name.slice(name.lastIndexOf("/") + 1);
  return `${name}/-/${basename}-${version}.tgz`;
}

/**
 * Absolute tarball URL. Keeping npm's standard layout lets pnpm omit the URL from lockfiles, so
 * they resolve through whatever registry `.npmrc` maps the scope to. (Workers static assets
 * answer `@scope` paths with a 307 to `%40scope`, which package managers follow.)
 */
export function tarballUrl(name: string, version: string, registryUrl: string): string {
  return new URL(tarballPath(name, version), registryUrl).href;
}

/** SemVer prerelease: a `-` before any `+build` metadata (which may itself contain hyphens). */
export function isPrerelease(version: string): boolean {
  return version.split("+", 1)[0].includes("-");
}

/**
 * Builds the npm package document for `name`. `registryUrl` is the absolute registry base
 * ending in `/` (e.g. `https://bouncer.semistrict.com/npm/`). Returns null for unknown packages.
 */
export function buildPackument(
  name: string,
  registryUrl: string,
  packages: PublishedPackages,
): Packument | null {
  if (!Object.hasOwn(packages, name)) return null;

  // Oldest first, so `latest` follows npm's default: the most recently published stable version.
  const entries = Object.entries(packages[name]).sort(([, a], [, b]) => a.time.localeCompare(b.time));
  if (entries.length === 0) return null;
  const stable = entries.filter(([version]) => !isPrerelease(version));
  const latest = (stable.at(-1) ?? entries.at(-1)!)[0];

  return {
    name,
    "dist-tags": { latest },
    versions: Object.fromEntries(
      entries.map(([version, entry]) => [
        version,
        {
          ...entry.manifest,
          _id: `${name}@${version}`,
          dist: {
            tarball: tarballUrl(name, version, registryUrl),
            integrity: entry.integrity,
            shasum: entry.shasum,
          },
        },
      ]),
    ),
    time: {
      created: entries[0][1].time,
      modified: entries.at(-1)![1].time,
      ...Object.fromEntries(entries.map(([version, entry]) => [version, entry.time])),
    },
    modified: entries.at(-1)![1].time,
  };
}
