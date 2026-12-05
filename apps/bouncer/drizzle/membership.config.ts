import { defineConfig } from "drizzle-kit";

export default defineConfig({
  dialect: "sqlite",
  driver: "durable-sqlite",
  schema: "./src/do/schema/membership.ts",
  out: "./src/do/migrations/membership",
});
