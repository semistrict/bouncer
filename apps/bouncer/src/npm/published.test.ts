import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import published from "./published.json";
import { type PublishedPackages, tarballPath } from "./registry";
import { inspectTarball } from "./tarball";

const tarballRoot = resolve(import.meta.dirname, "../../public/npm");
const packages: PublishedPackages = published;
const versions = Object.entries(packages).flatMap(([name, byVersion]) =>
  Object.entries(byVersion).map(([version, entry]) => ({ name, version, entry })),
);

// Guards the committed registry contents: every recorded version must match its tarball.
describe("published npm packages", () => {
  it("publishes @bouncer/client", () => {
    expect(Object.keys(packages)).toEqual(["@bouncer/client"]);
  });

  it.each(versions)("$name@$version matches its committed tarball", ({ name, version, entry }) => {
    const actual = inspectTarball(readFileSync(resolve(tarballRoot, tarballPath(name, version))));
    expect(actual).toEqual({ manifest: entry.manifest, integrity: entry.integrity, shasum: entry.shasum });
    expect(entry.manifest).toMatchObject({ name, version });
  });
});
