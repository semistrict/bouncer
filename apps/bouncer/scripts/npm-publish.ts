/**
 * Publishes a workspace package to Bouncer's read-only npm registry (`/npm/`).
 *
 *   pnpm --filter @bouncer/web npm:publish [package-dir]   (default: packages/client)
 *
 * Packs the package with `pnpm pack` (which runs its `prepack` build and rewrites
 * `workspace:` ranges), stores the tarball under `public/npm/`, and records its metadata in
 * `src/npm/published.json`. Published versions are immutable: re-publishing one is an error,
 * so bump `version` first. Commit both files and deploy to make the release live.
 *
 * `published.json` is the source of truth: a tarball without an entry there (left by an
 * interrupted publish) was never released and is replaced. An exclusive lock serializes
 * concurrent publishes so neither drops the other's entry.
 */
import { execFileSync } from "node:child_process";
import {
  closeSync,
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readFileSync,
  readdirSync,
  renameSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { type PublishedPackages, tarballPath } from "../src/npm/registry.ts";
import { inspectTarball } from "../src/npm/tarball.ts";

const appDir = resolve(import.meta.dirname, "..");
const repoRoot = resolve(appDir, "../..");
const publishedJsonPath = join(appDir, "src/npm/published.json");
const lockPath = `${publishedJsonPath}.lock`;
const tarballRoot = join(appDir, "public/npm");

const packageDir = resolve(repoRoot, process.argv[2] ?? "packages/client");

const packDir = mkdtempSync(join(tmpdir(), "bouncer-npm-pack-"));
try {
  execFileSync("pnpm", ["pack", "--pack-destination", packDir], { cwd: packageDir, stdio: "inherit" });
  const [tgzName, ...extra] = readdirSync(packDir);
  if (!tgzName || extra.length > 0) {
    throw new Error(`expected exactly one tarball in ${packDir}, found: ${readdirSync(packDir).join(", ")}`);
  }
  const tgzPath = join(packDir, tgzName);
  const { manifest, integrity, shasum } = inspectTarball(readFileSync(tgzPath));
  const { name, version } = manifest;

  withLock(() => {
    const published = JSON.parse(readFileSync(publishedJsonPath, "utf8")) as PublishedPackages;
    if (published[name]?.[version]) {
      throw new Error(`${name}@${version} is already published; bump "version" in ${packageDir}/package.json`);
    }

    const destination = join(tarballRoot, tarballPath(name, version));
    mkdirSync(dirname(destination), { recursive: true });
    copyFileSync(tgzPath, destination);
    published[name] = {
      ...published[name],
      [version]: { time: new Date().toISOString(), integrity, shasum, manifest },
    };
    const staged = `${publishedJsonPath}.tmp`;
    writeFileSync(staged, `${JSON.stringify(published, null, 2)}\n`);
    renameSync(staged, publishedJsonPath);

    console.log(`Published ${name}@${version} (${integrity})`);
    console.log(`  ${destination}`);
    console.log("Commit public/npm/ and src/npm/published.json, then deploy.");
  });
} finally {
  rmSync(packDir, { recursive: true, force: true });
}

function withLock(fn: () => void): void {
  let fd: number;
  try {
    fd = openSync(lockPath, "wx");
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "EEXIST") {
      throw new Error(`another publish holds ${lockPath}; if none is running, delete it and retry`);
    }
    throw error;
  }
  try {
    fn();
  } finally {
    closeSync(fd);
    rmSync(lockPath);
  }
}
