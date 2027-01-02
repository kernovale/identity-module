import { randomBytes } from "node:crypto";
import pg from "pg";
import { migrate, readSql } from "../src/migrate.js";

export type Role = "admin" | "migrator" | "runtime" | "maintenance" | "product";
/** Can be passed to test workers as JSON. */
export interface Server { readonly id: string; readonly password: string; readonly enginePath: string }

const adminUrl = (): string => {
  const url = process.env["IDENTITY_TEST_ADMIN_URL"];
  if (!url) throw new Error("set IDENTITY_TEST_ADMIN_URL to a superuser of a disposable PostgreSQL 18");
  const { hostname } = new URL(url);
  if (!["localhost", "127.0.0.1", "[::1]"].includes(hostname)) throw new Error("refusing to create roles and databases on another machine");
  return url;
};
export const roleName = (server: Server, role: Role): string => `${server.id}_${role}`;
export function urlFor(server: Server, role: Role, database: string): string {
  const url = new URL(adminUrl());
  url.pathname = `/${database}`;
  if (role !== "admin") {
    url.username = roleName(server, role);
    url.password = server.password;
  }
  return url.href;
}
export async function query<T extends pg.QueryResultRow = Record<string, unknown>>(url: string, sql: string, values: unknown[] = []): Promise<T[]> {
  // A forgotten lock must fail the test, not stop the run.
  const client = new pg.Client({ connectionString: url, lock_timeout: 10_000 });
  await client.connect();
  try {
    return (await client.query<T>(sql, values)).rows;
  } finally {
    await client.end();
  }
}
export const admin = (sql: string) => query(adminUrl(), sql);

/** An empty database with the schema and the rights that the administrator sets up. */
export async function bootstrap(server: Server, database: string): Promise<void> {
  await admin(`CREATE DATABASE ${database}`);
  await query(urlFor(server, "admin", database), await readSql("bootstrap", {
    migrator: roleName(server, "migrator"), runtime: roleName(server, "runtime"), maintenance: roleName(server, "maintenance") }));
}
export const migrateDatabase = (server: Server, database: string): Promise<void> => migrate({
  connectionString: urlFor(server, "migrator", database), runtimeRole: roleName(server, "runtime"), maintenanceRole: roleName(server, "maintenance"), enginePath: server.enginePath });

export async function createServerRoles(enginePath: string): Promise<{ server: Server; remove: () => Promise<void> }> {
  const server: Server = { id: `idtest_${randomBytes(5).toString("hex")}`, password: randomBytes(12).toString("hex"), enginePath };
  const roles = (["migrator", "runtime", "maintenance", "product"] as const).map((role) => roleName(server, role));
  const remove = async () => {
    const databases = await query<{ datname: string }>(adminUrl(), "SELECT datname FROM pg_database WHERE starts_with(datname, $1)", [server.id]);
    for (const { datname } of databases) await admin(`DROP DATABASE IF EXISTS ${datname} WITH (FORCE)`);
    for (const role of roles) await admin(`DROP ROLE IF EXISTS ${role}`);
  };
  try {
    for (const role of roles) await admin(`CREATE ROLE ${role} LOGIN PASSWORD '${server.password}'`);
    await bootstrap(server, `${server.id}_template`);
    await migrateDatabase(server, `${server.id}_template`);
  } catch (error) {
    await remove();
    throw error;
  }
  return { server, remove };
}
