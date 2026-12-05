import { NPM_REGISTRY_PATH } from "./registry";

/**
 * Shell commands that install `@bouncer/client` from this issuer's registry (docs and
 * llms-full.txt). Must stay runnable as pasted: the scope mapping has to land in `.npmrc` before
 * `pnpm add`, or the name resolves on npmjs.org, where another publisher owns `@bouncer`.
 */
export function npmInstallSnippet(issuer: string): string {
  const registryUrl = new URL(NPM_REGISTRY_PATH, issuer).href;
  return `# Map the @bouncer scope to Bouncer's registry; commit .npmrc so every checkout and CI uses it
printf '\\n@bouncer:registry=${registryUrl}\\n' >> .npmrc &&
  pnpm add @bouncer/client   # or: npm install / yarn add`;
}
