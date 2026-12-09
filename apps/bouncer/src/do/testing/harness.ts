import { env as workerEnv } from "cloudflare:workers";
import { DatabaseSync, type SQLInputValue } from "node:sqlite";
import { RATE_LIMITS } from "@/lib/rate-limit-core";
import { AppDO } from "../app";
import { AuditLogDO } from "../audit-log";
import { MembershipDO } from "../membership";
import { OrgDO } from "../org";
import { RegistryDO } from "../registry";
import { UserDO } from "../user";

/**
 * Durable Objects in unit tests: each object gets its own in-memory SQLite database behind the
 * subset of `ctx.storage.sql` that drizzle's durable-sqlite driver uses, and `env` resolves
 * `getByName` to live instances, so cross-object calls run as they do in the Worker (minus RPC
 * serialization and input gates).
 */

type Row = Record<string, SqlStorageValue>;

class Cursor {
  constructor(
    private readonly columns: string[],
    private readonly rows: SqlStorageValue[][],
  ) {}

  private objects(): Row[] {
    return this.rows.map((row) => Object.fromEntries(this.columns.map((c, i) => [c, row[i]])));
  }

  toArray(): Row[] {
    return this.objects();
  }

  next(): IteratorResult<Row> {
    const [first] = this.objects();
    return first ? { done: false, value: first } : { done: true, value: undefined };
  }

  raw(): { toArray(): SqlStorageValue[][] } {
    return { toArray: () => this.rows };
  }
}

interface Storage {
  sql: { exec(query: string, ...params: SQLInputValue[]): Cursor };
}

function createStorage(): DurableObjectStorage {
  const db = new DatabaseSync(":memory:");
  const sql: Storage["sql"] = {
    exec(query: string, ...params: SQLInputValue[]): Cursor {
      // A migration chunk may hold several statements; only a single one can be prepared.
      if (params.length === 0 && /;\s*\S/.test(query.trim())) {
        db.exec(query);
        return new Cursor([], []);
      }
      const stmt = db.prepare(query);
      const columns = stmt.columns().map((c) => c.name);
      if (columns.length === 0) {
        stmt.run(...params);
        return new Cursor([], []);
      }
      stmt.setReturnArrays(true);
      return new Cursor(columns, stmt.all(...params) as unknown as SqlStorageValue[][]);
    },
  };
  let alarm: number | null = null;
  const storage = {
    sql,
    async getAlarm(): Promise<number | null> {
      return alarm;
    },
    async setAlarm(time: number | Date): Promise<void> {
      alarm = typeof time === "number" ? time : time.getTime();
    },
    async deleteAlarm(): Promise<void> {
      alarm = null;
    },
    transactionSync<T>(fn: () => T): T {
      db.exec("BEGIN");
      try {
        const result = fn();
        db.exec("COMMIT");
        return result;
      } catch (err) {
        db.exec("ROLLBACK");
        throw err;
      }
    },
  };
  return storage as unknown as DurableObjectStorage;
}

function createState(): DurableObjectState {
  const state = {
    storage: createStorage(),
    blockConcurrencyWhile<T>(fn: () => Promise<T>): Promise<T> {
      return fn();
    },
    waitUntil(promise: Promise<unknown>): void {
      void promise;
    },
  };
  return state as unknown as DurableObjectState;
}

type DurableObjectClass<T> = new (ctx: DurableObjectState, env: Env) => T;

class TestNamespace<T> {
  private readonly instances = new Map<string, { object: T; state: DurableObjectState }>();

  constructor(
    private readonly cls: DurableObjectClass<T>,
    private readonly env: () => Env,
  ) {}

  private instance(name: string): { object: T; state: DurableObjectState } {
    let instance = this.instances.get(name);
    if (!instance) {
      const state = createState();
      instance = { object: new this.cls(state, this.env()), state };
      this.instances.set(name, instance);
    }
    return instance;
  }

  getByName(name: string): T {
    return this.instance(name).object;
  }

  /** When the object's alarm is set for, or null. */
  async alarmAt(name: string): Promise<number | null> {
    return this.instance(name).state.storage.getAlarm();
  }

  /**
   * Fires the object's alarm as the runtime does: cleared first (so the handler sees none), then
   * `alarm()`. Throws if no alarm is set.
   */
  async fireAlarm(name: string): Promise<void> {
    const { object, state } = this.instance(name);
    if ((await state.storage.getAlarm()) === null) throw new Error(`${name} has no alarm set`);
    await state.storage.deleteAlarm();
    await (object as { alarm(): Promise<void> }).alarm();
  }

  /** Raw SQL on the object's storage, to set up rows its methods cannot create. */
  sql(name: string, query: string, ...params: SQLInputValue[]): Row[] {
    const storage = this.instance(name).state.storage as unknown as Storage;
    return storage.sql.exec(query, ...params).toArray();
  }
}

export interface TestEnv {
  env: Env;
  REGISTRY: TestNamespace<RegistryDO>;
  APP_DO: TestNamespace<AppDO>;
  USER_DO: TestNamespace<UserDO>;
  MEMBERSHIP_DO: TestNamespace<MembershipDO>;
  ORG_DO: TestNamespace<OrgDO>;
  AUDIT_LOG_DO: TestNamespace<AuditLogDO>;
}

/** An in-memory KV namespace (the `get`/`put`/`delete` subset Bouncer uses; no expiry). */
function createMemoryKv(): KVNamespace {
  const values = new Map<string, string>();
  const kv = {
    async get(key: string, options?: { type?: string } | string) {
      const value = values.get(key);
      if (value === undefined) return null;
      const type = typeof options === "string" ? options : options?.type;
      return type === "json" ? JSON.parse(value) : value;
    },
    async put(key: string, value: string) {
      values.set(key, value);
    },
    async delete(key: string) {
      values.delete(key);
    },
  };
  return kv as unknown as KVNamespace;
}

/** The `SUPERADMIN_EMAIL` every test env is configured with. */
export const TEST_SUPERADMIN_EMAIL = "superadmin@bouncer.test";

/** A fresh set of Durable Object namespaces (and KV) sharing one `env`. */
export function createTestEnv(): TestEnv {
  let env: Env;
  const getEnv = () => env;
  const namespaces = {
    REGISTRY: new TestNamespace(RegistryDO, getEnv),
    APP_DO: new TestNamespace(AppDO, getEnv),
    USER_DO: new TestNamespace(UserDO, getEnv),
    MEMBERSHIP_DO: new TestNamespace(MembershipDO, getEnv),
    ORG_DO: new TestNamespace(OrgDO, getEnv),
    AUDIT_LOG_DO: new TestNamespace(AuditLogDO, getEnv),
  };
  const allowAllRateLimit: RateLimit = {
    async limit() {
      return { success: true };
    },
  };
  const rateLimits = Object.fromEntries(
    Object.values(RATE_LIMITS).map((binding) => [binding, allowAllRateLimit]),
  );
  env = {
    ...namespaces,
    ...rateLimits,
    CONFIG_KV: createMemoryKv(),
    ISSUER_URL: "https://bouncer.semistrict.com",
    SUPERADMIN_EMAIL: TEST_SUPERADMIN_EMAIL,
  } as unknown as Env;
  return { env, ...namespaces };
}

/**
 * A fresh test env, installed as the Worker's `env` (what lib/ code reads through
 * `cloudflare:workers`), so request-level functions run against it.
 */
export function installTestEnv(): TestEnv {
  const t = createTestEnv();
  const installed = workerEnv as unknown as Record<string, unknown>;
  for (const key of Object.keys(installed)) delete installed[key];
  Object.assign(installed, t.env);
  return t;
}
