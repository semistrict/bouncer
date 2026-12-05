import { describe, expect, it } from "vitest";
import {
  type PublishedPackages,
  buildPackument,
  isPrerelease,
  packageNameFromPath,
  tarballPath,
  tarballUrl,
} from "./registry";

const REGISTRY = "https://bouncer.semistrict.com/npm/";

function version(v: string, time: string) {
  return {
    time,
    integrity: `sha512-${v}`,
    shasum: `sha1-${v}`,
    manifest: { name: "@bouncer/client", version: v, dependencies: { "@noble/post-quantum": "^0.7.1" } },
  };
}

const PACKAGES: PublishedPackages = {
  "@bouncer/client": {
    "0.2.0-beta.1": version("0.2.0-beta.1", "2026-12-03T00:00:00.000Z"),
    "0.1.0": version("0.1.0", "2026-12-01T00:00:00.000Z"),
    "0.1.1": version("0.1.1", "2026-12-02T00:00:00.000Z"),
  },
};

describe("packageNameFromPath", () => {
  it("decodes npm's escaped scoped names", () => {
    expect(packageNameFromPath("@bouncer%2fclient")).toBe("@bouncer/client");
    expect(packageNameFromPath("@bouncer%2Fclient")).toBe("@bouncer/client");
  });

  it("accepts unescaped scoped and unscoped names", () => {
    expect(packageNameFromPath("@bouncer/client")).toBe("@bouncer/client");
    expect(packageNameFromPath("left-pad")).toBe("left-pad");
  });

  it("rejects non-package paths", () => {
    expect(packageNameFromPath("@bouncer/client/-/client-0.1.0.tgz")).toBeNull();
    expect(packageNameFromPath("../etc/passwd")).toBeNull();
    expect(packageNameFromPath("%E0%A4%A")).toBeNull();
    expect(packageNameFromPath("")).toBeNull();
  });
});

describe("tarballPath", () => {
  it("follows npm's <name>/-/<basename>-<version>.tgz layout", () => {
    expect(tarballPath("@bouncer/client", "0.1.0")).toBe("@bouncer/client/-/client-0.1.0.tgz");
    expect(tarballPath("left-pad", "1.3.0")).toBe("left-pad/-/left-pad-1.3.0.tgz");
  });
});

describe("tarballUrl", () => {
  it("resolves the standard layout against the registry base", () => {
    expect(tarballUrl("@bouncer/client", "0.1.0", REGISTRY)).toBe(
      "https://bouncer.semistrict.com/npm/@bouncer/client/-/client-0.1.0.tgz",
    );
  });
});

describe("isPrerelease", () => {
  it("only looks for a hyphen before build metadata", () => {
    expect(isPrerelease("0.2.0")).toBe(false);
    expect(isPrerelease("0.2.0+build-1")).toBe(false);
    expect(isPrerelease("0.2.0-beta.1")).toBe(true);
    expect(isPrerelease("0.2.0-beta.1+build-1")).toBe(true);
  });
});

describe("buildPackument", () => {
  it("returns null for unknown packages, including inherited object keys", () => {
    expect(buildPackument("@bouncer/nope", REGISTRY, PACKAGES)).toBeNull();
    expect(buildPackument("constructor", REGISTRY, PACKAGES)).toBeNull();
  });

  it("serves every version with absolute tarball URLs and dist hashes", () => {
    const doc = buildPackument("@bouncer/client", REGISTRY, PACKAGES);
    expect(doc).toEqual({
      name: "@bouncer/client",
      "dist-tags": { latest: "0.1.1" },
      versions: {
        "0.1.0": {
          name: "@bouncer/client",
          version: "0.1.0",
          dependencies: { "@noble/post-quantum": "^0.7.1" },
          _id: "@bouncer/client@0.1.0",
          dist: {
            tarball: "https://bouncer.semistrict.com/npm/@bouncer/client/-/client-0.1.0.tgz",
            integrity: "sha512-0.1.0",
            shasum: "sha1-0.1.0",
          },
        },
        "0.1.1": {
          name: "@bouncer/client",
          version: "0.1.1",
          dependencies: { "@noble/post-quantum": "^0.7.1" },
          _id: "@bouncer/client@0.1.1",
          dist: {
            tarball: "https://bouncer.semistrict.com/npm/@bouncer/client/-/client-0.1.1.tgz",
            integrity: "sha512-0.1.1",
            shasum: "sha1-0.1.1",
          },
        },
        "0.2.0-beta.1": {
          name: "@bouncer/client",
          version: "0.2.0-beta.1",
          dependencies: { "@noble/post-quantum": "^0.7.1" },
          _id: "@bouncer/client@0.2.0-beta.1",
          dist: {
            tarball: "https://bouncer.semistrict.com/npm/@bouncer/client/-/client-0.2.0-beta.1.tgz",
            integrity: "sha512-0.2.0-beta.1",
            shasum: "sha1-0.2.0-beta.1",
          },
        },
      },
      time: {
        created: "2026-12-01T00:00:00.000Z",
        modified: "2026-12-03T00:00:00.000Z",
        "0.1.0": "2026-12-01T00:00:00.000Z",
        "0.1.1": "2026-12-02T00:00:00.000Z",
        "0.2.0-beta.1": "2026-12-03T00:00:00.000Z",
      },
      modified: "2026-12-03T00:00:00.000Z",
    });
  });

  it("tags a prerelease as latest only when no stable version exists", () => {
    const doc = buildPackument("@bouncer/client", REGISTRY, {
      "@bouncer/client": { "1.0.0-rc.1": version("1.0.0-rc.1", "2026-12-01T00:00:00.000Z") },
    });
    expect(doc?.["dist-tags"]).toEqual({ latest: "1.0.0-rc.1" });
  });

  it("treats a stable version with hyphenated build metadata as latest", () => {
    const doc = buildPackument("@bouncer/client", REGISTRY, {
      "@bouncer/client": {
        "0.1.0": version("0.1.0", "2026-12-01T00:00:00.000Z"),
        "0.2.0+build-1": version("0.2.0+build-1", "2026-12-02T00:00:00.000Z"),
      },
    });
    expect(doc?.["dist-tags"]).toEqual({ latest: "0.2.0+build-1" });
  });
});
