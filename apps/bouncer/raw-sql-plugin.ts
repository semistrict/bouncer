import type { Plugin } from "vite";

/** Imports drizzle-kit's `.sql` migration files as strings (the Worker and the unit tests alike). */
export function rawSqlPlugin(): Plugin {
  return {
    name: "bouncer-raw-sql",
    transform(code, id) {
      if (id.endsWith(".sql")) {
        return {
          code: `export default ${JSON.stringify(code)};`,
          map: null,
        };
      }
      return null;
    },
  };
}
