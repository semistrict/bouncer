import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { npmInstallSnippet } from "./install";

describe("npmInstallSnippet", () => {
  it("renders runnable shell for the issuer's registry", () => {
    expect(npmInstallSnippet("https://bouncer.semistrict.com")).toBe(
      `# Map the @bouncer scope to Bouncer's registry; commit .npmrc so every checkout and CI uses it
printf '\\n@bouncer:registry=https://bouncer.semistrict.com/npm/\\n' >> .npmrc &&
  pnpm add @bouncer/client   # or: npm install / yarn add`,
    );
  });

  it("appends the mapping on its own line to an .npmrc without a trailing newline", () => {
    const dir = mkdtempSync(join(tmpdir(), "bouncer-install-snippet-"));
    try {
      writeFileSync(join(dir, ".npmrc"), "strict-peer-dependencies=false");
      // Run only the `.npmrc` step; `pnpm add` is exercised by e2e/npm-registry.spec.ts.
      const script = npmInstallSnippet("https://bouncer.semistrict.com").replace(
        /&&\n\s+pnpm add .*$/,
        "",
      );
      execFileSync("sh", ["-c", script], { cwd: dir });
      expect(readFileSync(join(dir, ".npmrc"), "utf8")).toBe(
        "strict-peer-dependencies=false\n@bouncer:registry=https://bouncer.semistrict.com/npm/\n",
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
