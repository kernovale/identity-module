import { copyFile, cp, mkdtemp, readdir, readFile, rm, writeFile } from "node:fs/promises";
import { execFile } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { migrate, SCHEMA_ENGINES } from "../src/migrate.js";
import { admin, bootstrap, migrateDatabase, query, roleName, urlFor } from "./server.js";
import { createPersistence } from "../src/index.js";
import { CONTEXT, createApi, createDatabase, DONE, PASSWORD, server, type TestDatabase } from "./support.js";

const root = new URL("../", import.meta.url);

/** Everything PostgreSQL knows about the schema, rights included. Prisma does not see CHECK constraints or rights. */
async function catalog(url: string): Promise<string> {
  const rows = await query<{ line: string }>(url, `
    SELECT format('column %s.%s %s%s%s%s', c.relname, a.attname, format_type(a.atttypid, a.atttypmod), CASE WHEN a.attnotnull THEN ' not null' ELSE '' END,
             ' default ' || pg_get_expr(d.adbin, d.adrelid), ' collate ' || nullif(co.collname, 'default')) AS line
      FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid LEFT JOIN pg_attrdef d ON d.adrelid = c.oid AND d.adnum = a.attnum LEFT JOIN pg_collation co ON co.oid = a.attcollation
     WHERE c.relnamespace = 'identity'::regnamespace AND c.relkind IN ('r', 'p', 'v', 'm') AND a.attnum > 0 AND NOT a.attisdropped
    UNION ALL SELECT format('constraint %s.%s %s', conrelid::regclass, conname, pg_get_constraintdef(oid)) FROM pg_constraint WHERE connamespace = 'identity'::regnamespace AND contype <> 'n'
    UNION ALL SELECT 'index ' || indexdef FROM pg_indexes WHERE schemaname = 'identity'
    UNION ALL SELECT format('right %s %s %s', c.relname, CASE WHEN r.grantee = 0 THEN 'PUBLIC' ELSE r.grantee::regrole::text END, string_agg(r.privilege_type, ', ' ORDER BY r.privilege_type))
      FROM pg_class c CROSS JOIN LATERAL aclexplode(c.relacl) r WHERE c.relnamespace = 'identity'::regnamespace AND r.grantee <> c.relowner GROUP BY c.relname, r.grantee
    UNION ALL SELECT format('right %s %s %s (%s)', c.relname, CASE WHEN r.grantee = 0 THEN 'PUBLIC' ELSE r.grantee::regrole::text END, r.privilege_type, string_agg(a.attname, ', ' ORDER BY a.attname))
      FROM pg_class c JOIN pg_attribute a ON a.attrelid = c.oid CROSS JOIN LATERAL aclexplode(a.attacl) r WHERE c.relnamespace = 'identity'::regnamespace GROUP BY c.relname, r.grantee, r.privilege_type
    UNION ALL SELECT format('trigger %s', t.tgname) FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid WHERE c.relnamespace = 'identity'::regnamespace AND NOT t.tgisinternal
    UNION ALL SELECT format('routine %s', oid::regprocedure) FROM pg_proc WHERE pronamespace = 'identity'::regnamespace
    ORDER BY 1`);
  return rows.map((row) => row.line.replaceAll(`${server.id}_`, "")).filter((line) => !line.includes("_prisma_migrations")).sort().join("\n") + "\n";
}

const prisma = (args: string[], env: Record<string, string> = {}) => new Promise<{ code: number; output: string }>((done) => {
  execFile(process.execPath, [fileURLToPath(new URL("node_modules/prisma/build/index.js", root)), ...args],
    { cwd: fileURLToPath(root), env: { ...process.env, CHECKPOINT_DISABLE: "1", PRISMA_SCHEMA_ENGINE_BINARY: server.enginePath, ...env } },
    (error, stdout, stderr) => { done({ code: error ? Number(error.code ?? 1) : 0, output: stdout + stderr }); });
});

describe("migration", () => {
  let db: TestDatabase;
  beforeAll(async () => { db = await createDatabase(); });
  afterAll(() => db.close());

  it("runs on PostgreSQL 18", async () => {
    const [row] = await db.query<{ version: number }>("SELECT current_setting('server_version_num')::integer / 10000 AS version");
    expect(row?.version).toBe(18);
  });

  it("creates the 12 tables of M2, the 5 of M3 and the gate, and no triggers or routines", async () => {
    const rows = await db.query<{ tablename: string }>("SELECT tablename FROM pg_tables WHERE schemaname = 'identity' ORDER BY 1");
    expect(rows.map((row) => row.tablename)).toEqual(["_prisma_migrations", "account_email_claims", "account_roles", "accounts", "authentication_lockouts", "authorization_gate", "familiar_devices", "outbox_messages",
      "password_credentials", "permissions", "rate_limit_attempts", "rate_limit_buckets", "refresh_tokens", "rejection_counts", "role_permissions", "roles", "security_action_tokens", "security_events", "sessions"]);
    expect(await catalog(db.url("admin"))).not.toMatch(/^(trigger|routine)/m);
  });

  it("matches the recorded catalog, rights included", async () => {
    await expect(await catalog(db.url("admin"))).toMatchFileSnapshot("./catalog.txt");
  });

  it("can be repeated, also at the same time, and changes nothing", async () => {
    const before = await catalog(db.url("admin"));
    await migrateDatabase(server, db.name);
    await Promise.all([migrateDatabase(server, db.name), migrateDatabase(server, db.name)]);
    expect(await catalog(db.url("admin"))).toBe(before);
    expect(await db.query("SELECT singleton FROM identity.authorization_gate")).toEqual([{ singleton: true }]);
  });

  it("takes back rights that somebody added by hand", async () => {
    const before = await catalog(db.url("admin"));
    await db.query(`GRANT DELETE ON identity.accounts TO ${roleName(server, "runtime")}`);
    await db.query(`GRANT UPDATE (is_default) ON identity.roles TO ${roleName(server, "runtime")}`);
    await db.query("GRANT SELECT ON identity.password_credentials TO PUBLIC");
    expect(await catalog(db.url("admin"))).not.toBe(before);
    await migrateDatabase(server, db.name);
    expect(await catalog(db.url("admin"))).toBe(before);
  });

  it("equals the Prisma schema", async () => {
    const url = `${db.url("admin")}?schema=identity`;
    const same = await prisma(["migrate", "diff", "--config", "prisma.config.mjs", "--from-config-datasource", "--to-schema", "prisma/schema.prisma", "--exit-code"], { DATABASE_URL: url });
    expect(same.code, same.output).toBe(0);
    await db.query("DROP INDEX identity.outbox_messages_due_idx");
    expect((await prisma(["migrate", "diff", "--config", "prisma.config.mjs", "--from-config-datasource", "--to-schema", "prisma/schema.prisma", "--exit-code"], { DATABASE_URL: url })).code).toBe(2);
  });

  it("keeps every file in one transaction of its own", async () => {
    const folder = new URL("prisma/migrations/", root);
    const names = (await readdir(folder, { withFileTypes: true })).filter((entry) => entry.isDirectory()).map((entry) => entry.name);
    expect(names.length).toBeGreaterThan(0);
    for (const name of names) {
      const statements = (await readFile(new URL(`${name}/migration.sql`, folder), "utf8")).replace(/--.*$/gm, "").trim();
      expect(statements).toMatch(/^BEGIN;[\s\S]*COMMIT;$/);
      expect(statements.match(/\b(BEGIN|COMMIT|ROLLBACK);/g)).toHaveLength(2);
    }
  });
});

describe("deployment", () => {
  const databases: string[] = [];
  const empty = async (suffix: string) => {
    const name = `${server.id}_${suffix}`;
    await bootstrap(server, name);
    databases.push(name);
    return name;
  };
  afterAll(async () => { for (const name of databases) await admin(`DROP DATABASE ${name} WITH (FORCE)`); });

  it("leaves the tables and the migration history of the product alone", async () => {
    const name = await empty("product");
    const url = urlFor(server, "admin", name);
    await query(url, "CREATE TABLE public._prisma_migrations (id text); CREATE TABLE public.goals (title text); INSERT INTO public.goals VALUES ('keep me')");
    await migrateDatabase(server, name);
    expect(await query(url, "SELECT title FROM public.goals")).toEqual([{ title: "keep me" }]);
    expect(await query(url, "SELECT * FROM public._prisma_migrations")).toEqual([]);
    expect(await query(url, "SELECT migration_name FROM identity._prisma_migrations ORDER BY 1")).toEqual([{ migration_name: "20270101000000_registration" }, { migration_name: "20270102000000_login_sessions" }]);
  });

  describe("from M2", () => {
    const LOGIN_SESSIONS = "20270102000000_login_sessions";
    /** Everything in the tables of M2, in a fixed order. */
    const content = async (url: string) => {
      const tables = ["accounts", "account_email_claims", "password_credentials", "security_action_tokens", "roles", "permissions", "account_roles", "role_permissions", "rate_limit_buckets", "rate_limit_attempts", "security_events", "outbox_messages", "authorization_gate"];
      return Promise.all(tables.map((table) => query(url, `SELECT '${table}' AS name, count(*)::integer AS n, md5(string_agg(t::text, ',' ORDER BY t::text)) AS hash FROM identity.${table} t`)));
    };
    /** A database with the schema of M2, filled by its use cases, which M3 did not change. */
    const filled = async (suffix: string) => {
      const name = await empty(suffix);
      const work = await mkdtemp(join(tmpdir(), "identity-m2-"));
      const first = "20270101000000_registration";
      try {
        for (const entry of [first, "migration_lock.toml"]) await cp(new URL(`prisma/migrations/${entry}`, root), join(work, "migrations", entry), { recursive: true });
        await writeFile(join(work, "prisma.config.mjs"), `export default { schema: ${JSON.stringify(fileURLToPath(new URL("prisma/schema.prisma", root)))}, migrations: { path: "migrations" }, datasource: { url: process.env.DATABASE_URL } };`);
        const applied = await prisma(["migrate", "deploy", "--config", join(work, "prisma.config.mjs")], { DATABASE_URL: `${urlFor(server, "migrator", name)}?schema=identity` });
        expect(applied.code, applied.output).toBe(0);
      } finally {
        await rm(work, { recursive: true });
      }
      const url = urlFor(server, "admin", name);
      // The rights of M2. Those of today name tables that do not exist yet.
      await query(url, `GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA identity TO ${roleName(server, "runtime")}`);
      const persistence = createPersistence({ connectionString: urlFor(server, "runtime", name) });
      try {
        expect(await persistence.check.check()).toContainEqual({ path: "database", reason: "NOT_READY" });
        const api = await createApi({ ...persistence, check: { check: () => Promise.resolve([]) } });
        for (let i = 0; i < 9; i++) {
          expect(await api.identity.authentication.register({ email: `user${String(i)}@example.test`, password: PASSWORD }, { ...CONTEXT, ipAddress: `192.0.2.${String(i)}` })).toEqual(DONE);
          if (i % 3) expect(await api.confirm()).toEqual(DONE);
        }
        await query(url, "UPDATE identity.accounts SET status = 'SUSPENDED' WHERE account_id = (SELECT account_id FROM identity.accounts WHERE status = 'ACTIVE' LIMIT 1)");
        await query(url, "INSERT INTO identity.accounts (account_id, status, created_at, updated_at, activated_at) SELECT gen_random_uuid(), 'ACTIVE', now(), now(), now() FROM generate_series(1, 20000)");
      } finally {
        await persistence.close();
      }
      return { name, url };
    };
    const login = async (name: string) => {
      const persistence = createPersistence({ connectionString: urlFor(server, "runtime", name) });
      try { return (await (await createApi(persistence)).login(PASSWORD, undefined, "user8@example.test")).ok; } finally { await persistence.close(); }
    };

    it("changes no row, can be repeated, and the accounts of M2 sign in", async () => {
      const { name, url } = await filled("m2");
      const before = await content(url);
      await migrateDatabase(server, name);
      expect(await content(url)).toEqual(before);
      await migrateDatabase(server, name);
      expect(await content(url)).toEqual(before);
      expect(await login(name)).toBe(true);
    });

    it("gives up after 5 seconds behind a lock, leaves nothing behind, and works after `migrate resolve`", async () => {
      const { name, url } = await filled("busy");
      const before = await content(url);
      const busy = new pg.Client({ connectionString: url });
      await busy.connect();
      await busy.query("BEGIN; UPDATE identity.accounts SET updated_at = updated_at");
      await expect(migrateDatabase(server, name)).rejects.toThrow("prisma migrate deploy failed");
      await busy.query("ROLLBACK");
      await busy.end();
      expect(await query(url, "SELECT 1 FROM pg_tables WHERE schemaname = 'identity' AND tablename = 'sessions'")).toEqual([]);
      // Prisma remembers the failure until somebody says that it was rolled back.
      await expect(migrateDatabase(server, name)).rejects.toThrow("prisma migrate deploy failed");
      const resolved = await prisma(["migrate", "resolve", "--rolled-back", LOGIN_SESSIONS, "--config", "prisma.config.mjs"], { DATABASE_URL: `${urlFor(server, "migrator", name)}?schema=identity` });
      expect(resolved.code, resolved.output).toBe(0);
      await migrateDatabase(server, name);
      expect(await content(url)).toEqual(before);
      expect(await login(name)).toBe(true);
    });
  });

  it("refuses a schema engine that is not pinned, before it touches the database", async () => {
    const name = await empty("engine");
    const work = await mkdtemp(join(tmpdir(), "identity-engine-"));
    try {
      const enginePath = join(work, "schema-engine");
      await copyFile(server.enginePath, enginePath);
      await writeFile(enginePath, "changed", { flag: "a" });
      const options = { connectionString: urlFor(server, "migrator", name), runtimeRole: roleName(server, "runtime"), maintenanceRole: roleName(server, "maintenance") };
      await expect(migrate({ ...options, enginePath })).rejects.toThrow("not the pinned one");
      expect(await query(urlFor(server, "admin", name), "SELECT 1 FROM pg_tables WHERE schemaname = 'identity'")).toEqual([]);
    } finally {
      await rm(work, { recursive: true });
    }
  });

  it("pins the engine of the installed Prisma version", async () => {
    expect((await prisma(["version"])).output).toMatch(/Schema Engine\s*: schema-engine-cli d1b3f377ca835d73fd50954a5e22128b9ebdd6b8/);
    expect(Object.values(SCHEMA_ENGINES).every((hash) => /^[0-9a-f]{64}$/.test(hash))).toBe(true);
  });

  it("fails without rights when a role does not exist", async () => {
    const name = await empty("norole");
    await expect(migrate({ connectionString: urlFor(server, "migrator", name), runtimeRole: "no_such_role", maintenanceRole: roleName(server, "maintenance"), enginePath: server.enginePath }))
      .rejects.toThrow("no_such_role");
    await expect(query(urlFor(server, "runtime", name), "SELECT 1 FROM identity.accounts")).rejects.toMatchObject({ code: "42501" });
  });
});
