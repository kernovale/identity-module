import { copyFile, mkdtemp, readdir, readFile, rm, writeFile } from "node:fs/promises";
import { execFile } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { migrate, SCHEMA_ENGINES } from "../src/migrate.js";
import { admin, bootstrap, migrateDatabase, query, roleName, urlFor } from "./server.js";
import { createDatabase, server, type TestDatabase } from "./support.js";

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

  it("creates the 12 tables of M2, the new one for limits and the gate, and no triggers or routines", async () => {
    const rows = await db.query<{ tablename: string }>("SELECT tablename FROM pg_tables WHERE schemaname = 'identity' ORDER BY 1");
    expect(rows.map((row) => row.tablename)).toEqual(["_prisma_migrations", "account_email_claims", "account_roles", "accounts", "authorization_gate", "outbox_messages",
      "password_credentials", "permissions", "rate_limit_attempts", "rate_limit_buckets", "role_permissions", "roles", "security_action_tokens", "security_events"]);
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
    expect(await query(url, "SELECT migration_name FROM identity._prisma_migrations")).toEqual([{ migration_name: "20270101000000_registration" }]);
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
