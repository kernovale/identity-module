// Shared by SP-002 and SP-003. Every test file gets its own database and roles.
import { execFile } from "node:child_process";
import { randomBytes } from "node:crypto";
import { readFile } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";

const here = dirname(fileURLToPath(import.meta.url));
export const spikeRoot = resolve(here, "..");

const adminUrl = process.env["SPIKE_ADMIN_URL"];
if (!adminUrl) throw new Error("Set SPIKE_ADMIN_URL to a disposable PostgreSQL 18 superuser URL");
const adminHost = new URL(adminUrl).hostname;
if (!["localhost", "127.0.0.1", "[::1]"].includes(adminHost)) {
  throw new Error(`Refusing to create roles and databases on non-local host ${adminHost}`);
}

export interface TestDatabase {
  readonly name: string;
  readonly roles: { readonly migrator: string; readonly runtime: string; readonly product: string };
  url(role: "admin" | "migrator" | "runtime" | "product", database?: string): string;
  query(role: "admin" | "migrator" | "runtime" | "product", sql: string, values?: unknown[]): Promise<pg.QueryResult>;
  createEmptyDatabase(suffix: string): Promise<string>;
  drop(): Promise<void>;
}

async function once(url: string, sql: string, values?: unknown[]): Promise<pg.QueryResult> {
  const client = new pg.Client({ connectionString: url });
  await client.connect();
  try {
    return await client.query(sql, values);
  } finally {
    await client.end();
  }
}

/** Substitutes psql-style :"name" identifiers, so the shipped SQL files are what is tested. */
export async function runSqlFile(url: string, file: string, names: Record<string, string>): Promise<void> {
  const text = await readFile(join(spikeRoot, file), "utf8");
  const sql = text.replace(/:"(\w+)"/g, (_, name: string) => {
    const value = names[name];
    if (value === undefined) throw new Error(`missing psql variable ${name}`);
    return pg.escapeIdentifier(value);
  });
  await once(url, sql);
}

export async function createTestDatabase(): Promise<TestDatabase> {
  const id = `spike_${randomBytes(5).toString("hex")}`;
  const roles = { migrator: `${id}_migrator`, runtime: `${id}_runtime`, product: `${id}_product` };
  const password = randomBytes(12).toString("hex");
  const databases = [id];
  for (const role of Object.values(roles)) {
    await once(adminUrl!, `CREATE ROLE ${role} LOGIN PASSWORD '${password}'`);
  }
  await once(adminUrl!, `CREATE DATABASE ${id}`);
  const url: TestDatabase["url"] = (role, database = id) => {
    const result = new URL(adminUrl!);
    result.pathname = `/${database}`;
    if (role !== "admin") {
      result.username = roles[role];
      result.password = password;
    }
    return result.toString();
  };
  await runSqlFile(url("admin"), "identity/sql/bootstrap.sql", roles);
  await once(url("admin"), `GRANT USAGE, CREATE ON SCHEMA public TO ${roles.product}`);
  return {
    name: id,
    roles,
    url,
    query: (role, sql, values) => once(url(role), sql, values),
    async createEmptyDatabase(suffix) {
      const name = `${id}_${suffix}`;
      await once(adminUrl!, `CREATE DATABASE ${name} OWNER ${roles.migrator}`);
      databases.push(name);
      return name;
    },
    async drop() {
      for (const name of databases) await once(adminUrl!, `DROP DATABASE IF EXISTS ${name} WITH (FORCE)`);
      for (const role of Object.values(roles)) await once(adminUrl!, `DROP ROLE IF EXISTS ${role}`);
    },
  };
}

export interface CommandResult { readonly code: number; readonly output: string }

/** Runs the real Prisma CLI, the way a Host pipeline would. */
export function prisma(args: string[], env: Record<string, string> = {}): Promise<CommandResult> {
  return new Promise((done) => {
    execFile(join(spikeRoot, "node_modules/.bin/prisma"), args,
      { cwd: spikeRoot, env: { ...process.env, PRISMA_HIDE_UPDATE_MESSAGE: "1", CI: "true", ...env }, maxBuffer: 10_000_000 },
      (error, stdout, stderr) => done({ code: error ? Number(error.code ?? 1) : 0, output: stdout + stderr }));
  });
}

export const withSchema = (url: string, schema: string) => `${url}?schema=${schema}`;

export async function deployIdentity(db: TestDatabase, config = "identity/prisma.config.ts"): Promise<CommandResult> {
  const result = await prisma(["migrate", "deploy", "--config", config],
    { DATABASE_URL: withSchema(db.url("migrator"), "identity") });
  if (result.code === 0) {
    await runSqlFile(db.url("migrator"), "identity/sql/grants.sql", { runtime: db.roles.runtime });
  }
  return result;
}

export const deployProduct = (db: TestDatabase) =>
  prisma(["migrate", "deploy", "--config", "product/prisma.config.ts"],
    { DATABASE_URL: withSchema(db.url("product"), "public") });

/** Full catalog description of one schema, including what Prisma cannot model. */
export async function fingerprint(url: string, schema: string): Promise<string[]> {
  const { rows } = await once(url, `
    SELECT format('column %s.%s %s null=%s default=%s collation=%s', c.relname, a.attname,
             format_type(a.atttypid, a.atttypmod), NOT a.attnotnull, pg_get_expr(d.adbin, d.adrelid), co.collname) AS line
      FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid
      LEFT JOIN pg_attrdef d ON d.adrelid = c.oid AND d.adnum = a.attnum
      LEFT JOIN pg_collation co ON co.oid = a.attcollation
     WHERE c.relnamespace = $1::text::regnamespace AND c.relkind IN ('r','p','v','m') AND a.attnum > 0 AND NOT a.attisdropped
    UNION ALL SELECT format('constraint %s.%s %s', conrelid::regclass, conname, pg_get_constraintdef(oid))
      FROM pg_constraint WHERE connamespace = $1::text::regnamespace
    UNION ALL SELECT format('index %s', indexdef) FROM pg_indexes WHERE schemaname = $1::text
    UNION ALL SELECT format('trigger %s %s', t.tgrelid::regclass, t.tgname) FROM pg_trigger t
      JOIN pg_class c ON c.oid = t.tgrelid WHERE c.relnamespace = $1::text::regnamespace AND NOT t.tgisinternal
    UNION ALL SELECT format('routine %s', p.oid::regprocedure) FROM pg_proc p WHERE p.pronamespace = $1::text::regnamespace
    ORDER BY 1`, [schema]);
  return rows.map((row: { line: string }) => row.line).filter((line) => !line.includes("_prisma_migrations"));
}
