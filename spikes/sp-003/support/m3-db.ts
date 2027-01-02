// A disposable database with the M2 migration, the M3 candidate and the rights of A9. Shared by SP-003 and SP-004.
import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { setTimeout as sleep } from "node:timers/promises";
import pg from "pg";

export interface M3Database { readonly admin: pg.Pool; runtime(options?: pg.PoolConfig): pg.Pool; readonly maintenance: pg.Pool; close(): Promise<void> }

export async function createM3Database(): Promise<M3Database> {
  const adminUrl = process.env["SPIKE_ADMIN_URL"];
  if (!adminUrl) throw new Error("Set SPIKE_ADMIN_URL to a disposable PostgreSQL 18 superuser URL");
  if (!["localhost", "127.0.0.1", "[::1]"].includes(new URL(adminUrl).hostname)) throw new Error("refusing to create databases on another machine");
  const name = `m3_${randomBytes(5).toString("hex")}`;
  const roles = { migrator: `${name}_migrator`, runtime: `${name}_runtime`, maintenance: `${name}_maintenance` };
  const password = randomBytes(12).toString("hex");
  const urlOf = (role?: string) => { const url = new URL(adminUrl); url.pathname = `/${name}`; if (role) { url.username = role; url.password = password; } return url.href; };
  const file = (path: string) => readFileSync(new URL(path, import.meta.url), "utf8").replace(/:"(\w+)"/g, (_, key: keyof typeof roles) => pg.escapeIdentifier(roles[key]));
  const pools: pg.Pool[] = [];
  const open = (config: pg.PoolConfig) => { const pool = new pg.Pool(config); pools.push(pool); return pool; };

  const root = new pg.Pool({ connectionString: adminUrl });
  for (const role of Object.values(roles)) await root.query(`CREATE ROLE ${role} LOGIN PASSWORD '${password}'`);
  await root.query(`CREATE DATABASE ${name}`);
  const admin = open({ connectionString: urlOf() });
  const m2 = "../../../packages/identity-prisma";
  await admin.query(file(`${m2}/sql/bootstrap.sql`));
  const migrator = new pg.Client({ connectionString: urlOf(roles.migrator) });
  await migrator.connect();
  for (const path of [`${m2}/prisma/migrations/20270101000000_registration/migration.sql`, "../sql/m3-candidate.sql", `${m2}/sql/grants.sql`, "../sql/m3-candidate-grants.sql"]) await migrator.query(file(path));
  await migrator.end();
  return {
    admin, maintenance: open({ connectionString: urlOf(roles.maintenance) }),
    runtime: (options = {}) => open({ connectionString: urlOf(roles.runtime), max: 20, ...options }),
    async close() {
      await Promise.all(pools.map((pool) => pool.ended || pool.end()));
      // end() returns before the server has closed the connections. Forcing them shut would be reported as errors.
      while ((await root.query("SELECT 1 FROM pg_stat_activity WHERE datname = $1", [name])).rowCount) await sleep(10);
      await root.query(`DROP DATABASE ${name}`);
      for (const role of Object.values(roles)) await root.query(`DROP ROLE ${role}`);
      await root.end();
    },
  };
}
