import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { parseEnv } from "node:util";

/** The dev server's local config (DEV_MODE, SUPERADMIN_EMAIL), which the suite reads too. */
const DEV_VARS = resolve(import.meta.dirname, "../../apps/bouncer/.dev.vars");

/** `name` as the dev server under test sees it, from `apps/bouncer/.dev.vars`; throws when unset. */
export function devVar(name: string): string {
  let text: string;
  try {
    text = readFileSync(DEV_VARS, "utf8");
  } catch {
    throw new Error(`${DEV_VARS} is missing: the e2e dev server needs DEV_MODE and SUPERADMIN_EMAIL in it`);
  }
  const value = parseEnv(text)[name]?.trim();
  if (!value) throw new Error(`${name} is not set in ${DEV_VARS}`);
  return value;
}
