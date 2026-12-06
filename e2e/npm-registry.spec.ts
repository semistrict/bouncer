import { execFileSync } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { expect, test } from "@playwright/test";
import {
  type JwksDocument,
  deviceKeysFingerprint,
  findPolicyEncryptionKey,
  generateOriginKeyPair,
} from "../packages/client/src";
import { BASE } from "./base-url";
import { reserveLoopbackPort } from "./support/ports";

const REGISTRY = `${BASE}/npm/`;
const FIXTURE = resolve(import.meta.dirname, "fixtures/npm-consumer");
const readJson = (path: string) => JSON.parse(readFileSync(resolve(import.meta.dirname, path), "utf8"));
const PUBLISHED = readJson("../apps/bouncer/src/npm/published.json");
// The release process publishes the client's current workspace version.
const CLIENT = readJson("../packages/client/package.json");
const CURRENT: string = CLIENT.version;
// The monorepo's pnpm: outside the repo corepack would otherwise pick the newest pnpm, whose
// defaults (e.g. a minimum release age) can resolve `*` to an older release than `latest`.
const PACKAGE_MANAGER: string = readJson("../package.json").packageManager;

test.describe("npm registry (/npm/)", () => {
  test("serves the current @bouncer/client version and its tarball", async ({ request }) => {
    const res = await request.get(`${REGISTRY}@bouncer%2fclient`);
    expect(res.status()).toBe(200);
    const doc = await res.json();
    const dist = doc.versions[CURRENT].dist;
    expect(dist.tarball).toBe(`${REGISTRY}@bouncer/client/-/client-${CURRENT}.tgz`);
    expect(doc.versions[CURRENT].dependencies).toEqual(CLIENT.dependencies);

    const tarball = await request.get(dist.tarball);
    expect(tarball.status()).toBe(200);
    expect((await tarball.body()).byteLength).toBeGreaterThan(1024);

    expect((await request.get(`${REGISTRY}@bouncer%2fmissing`)).status()).toBe(404);
  });

  test("an external project installs, typechecks and uses @bouncer/client", async ({ request }) => {
    test.setTimeout(180_000);
    // The fixture depends on `*`, which resolves to the `latest` tag (unit-tested in registry.test.ts).
    const doc = await (await request.get(`${REGISTRY}@bouncer%2fclient`)).json();
    const latest: string = doc["dist-tags"].latest;
    // Copy outside the monorepo so pnpm resolves it as a stand-alone project, not a workspace member.
    const project = mkdtempSync(join(tmpdir(), "bouncer-npm-consumer-"));
    try {
      cpSync(FIXTURE, project, { recursive: true });
      const manifest = join(project, "package.json");
      writeFileSync(
        manifest,
        JSON.stringify({ ...JSON.parse(readFileSync(manifest, "utf8")), packageManager: PACKAGE_MANAGER }, null, 2),
      );
      // Point the committed production scope mapping at the dev server under test.
      const npmrc = join(project, ".npmrc");
      writeFileSync(
        npmrc,
        readFileSync(npmrc, "utf8").replace("https://bouncer.semistrict.com/npm/", REGISTRY),
      );

      const run = (cmd: string, args: string[]) =>
        execFileSync(cmd, args, { cwd: project, encoding: "utf8", env: { ...process.env, CI: "" } });

      // A fresh store and metadata cache force pnpm to download the tarball from the registry.
      run("pnpm", [
        "install",
        "--ignore-workspace",
        "--no-frozen-lockfile",
        `--store-dir=${join(project, ".pnpm-store")}`,
        `--cache-dir=${join(project, ".pnpm-cache")}`,
      ]);
      // Standard tarball layout: pnpm records only the integrity, so the lockfile stays
      // registry-agnostic and resolves through `.npmrc`. It must match what we published.
      const lockfile = readFileSync(join(project, "pnpm-lock.yaml"), "utf8");
      const { integrity } = PUBLISHED["@bouncer/client"][latest];
      expect(lockfile).toContain(`'@bouncer/client@${latest}':\n    resolution: {integrity: ${integrity}}`);

      run("pnpm", ["typecheck"]);

      const output = JSON.parse(run("node", ["consumer.ts", BASE, String(await reserveLoopbackPort())]));
      // The same seed through the workspace SDK gives the kid the installed package must derive.
      const { kid } = await generateOriginKeyPair({ seed: new Uint8Array(32).fill(7) });
      const jwks = (await (await request.get(`${BASE}/.well-known/jwks.json`)).json()) as JwksDocument;
      expect(output).toEqual({
        originKey: { kid, alg: "ML-DSA-65" },
        wellKnown: {
          sameOrigin: true,
          kids: [kid],
          policyAlg: "ML-KEM-768+A256GCM",
          policyKid: findPolicyEncryptionKey(jwks)!.kid,
        },
        appTokenPrefix: "bapp_",
        orgs: [],
        authorize: {
          endpoint: `${BASE}/oauth/authorize`,
          clientIsOrigin: true,
          codeChallengeMethod: "S256",
        },
        deviceFingerprint: await deviceKeysFingerprint({
          suite: "consumer",
          key_id: "k_1",
          sig: { alg: "ML-DSA-65", pub: (await generateOriginKeyPair({ seed: new Uint8Array(32).fill(7) })).publicKey },
        }),
      });
    } finally {
      rmSync(project, { recursive: true, force: true });
    }
  });
});
