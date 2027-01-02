import { spawn } from "node:child_process";
import { hash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";
import { alwaysCheckCertificate, writeSslMode } from "./tls.js";

/**
 * SHA-256 of the schema engine of Prisma 7.10.1 (engine d1b3f377ca835d73fd50954a5e22128b9ebdd6b8), as published
 * next to each binary. Neither the lockfile nor `pnpm audit` covers this download. Update with every Prisma upgrade.
 */
export const SCHEMA_ENGINES: Readonly<Record<string, string>> = {
  "darwin-arm64": "6032ea1bdbd6dc3d453c36a22838d1d3b3554053083bf7695c104e9993637ba1",
  "darwin": "1b51c5efda08cda28f52849087f145cd8456f1e5da3aaabf17361bed0ab8b0d9",
  "debian-openssl-3.0.x": "7116e00278a793ee13db6f0a732c1aaec10f795a37bc02e3a7df3b06b2f1311f",
  "linux-arm64-openssl-3.0.x": "81d8f205f0e6ed3240d0bebf2e45a85646dca2c8acb2679781832d5ace7876ce",
  "linux-musl-openssl-3.0.x": "c583d08ce5150fe39ff1d4a981c790e3eee8e1fbb432b80dba7606d74c1e56cf",
  "linux-musl-arm64-openssl-3.0.x": "cc7a3e2dd4e80c97bfe50a937ac45eba3721d89dc11d962fe2659c7c1e14cec0",
};

export interface MigrationOptions {
  /** URL of the migration role, which owns the schema. */
  readonly connectionString: string;
  readonly runtimeRole: string;
  readonly maintenanceRole: string;
  /** Path of the schema engine that `prisma version` names. Refused unless its hash is known. */
  readonly enginePath: string;
}

const packageRoot = new URL("../", import.meta.url);

/** One SQL file of this package, with psql-style :"name" identifiers filled in. */
export async function readSql(file: "bootstrap" | "grants", names: Readonly<Record<string, string>>): Promise<string> {
  const text = await readFile(new URL(`sql/${file}.sql`, packageRoot), "utf8");
  return text.replace(/:"(\w+)"/g, (_, name: string) => {
    const value = names[name];
    if (value === undefined) throw new Error(`missing role name ${name}`);
    return pg.escapeIdentifier(value);
  });
}

/**
 * The same connection for the driver and for the schema engine. The engine knows neither `verify-full` nor `sslrootcert`, and answers an unknown
 * mode by accepting any certificate or none. So everything that is not translated here is refused.
 */
export function migrationUrls(connectionString: string): { readonly driver: string; readonly engine: string } {
  const url = URL.parse(connectionString);
  if (!url || !["postgres:", "postgresql:"].includes(url.protocol)) throw new TypeError("the migration URL must be a PostgreSQL URL");
  for (const name of url.searchParams.keys()) {
    if (name !== "sslmode" && name !== "sslrootcert") throw new TypeError("the migration URL may only set sslmode and sslrootcert");
  }
  // Explicit, because the driver would also read PGSSLMODE and the engine would not.
  const mode = url.searchParams.get("sslmode") ?? (["localhost", "127.0.0.1", "[::1]"].includes(url.hostname) ? "disable" : undefined);
  const authority = url.searchParams.get("sslrootcert");
  if (mode !== "disable" && mode !== "verify-full") throw new TypeError("sslmode of the migration URL must be verify-full or disable");
  if (mode === "disable" && authority !== null) throw new TypeError("sslrootcert needs sslmode=verify-full");
  writeSslMode(url, mode);
  const driver = url.href;
  // Puts the migration history next to the tables, apart from the one of the product.
  url.search = "";
  url.searchParams.set("schema", "identity");
  url.searchParams.set("sslmode", mode === "disable" ? "disable" : "require");
  if (mode !== "disable") url.searchParams.set("sslaccept", "strict");
  if (authority !== null) url.searchParams.set("sslcert", resolve(authority));
  return { driver, engine: url.href };
}

/** Applies the pending migrations, then the rights. Run it in the deployment pipeline, never at application start. */
export async function migrate({ connectionString, runtimeRole, maintenanceRole, enginePath }: MigrationOptions): Promise<void> {
  // The engine starts in another directory.
  enginePath = resolve(enginePath);
  if (!Object.values(SCHEMA_ENGINES).includes(hash("sha256", await readFile(enginePath), "hex"))) throw new Error("the Prisma schema engine is not the pinned one");

  const { driver, engine } = migrationUrls(connectionString);
  await withClient(driver, async (client) => {
    const { rows } = await client.query<{ name: string }>("SELECT current_user AS name");
    // The owner of the tables could give itself every right again.
    if (new Set([rows[0]?.name, runtimeRole, maintenanceRole]).size !== 3) throw new Error("migration, runtime and maintenance need three different roles");
  });
  await deploy(engine, enginePath);
  // A new connection: the first one could have been closed for being idle.
  const grants = await readSql("grants", { runtime: runtimeRole, maintenance: maintenanceRole });
  await withClient(driver, (client) => client.query(grants));
}

async function withClient(connectionString: string, work: (client: pg.Client) => Promise<unknown>): Promise<void> {
  const client = new pg.Client({ connectionString, connectionTimeoutMillis: 10_000 });
  alwaysCheckCertificate(client);
  // Without a listener, a lost connection would end the process. The running query reports it as well.
  client.on("error", () => undefined);
  await client.connect();
  try {
    await work(client);
  } finally {
    await client.end();
  }
}

async function deploy(url: string, enginePath: string): Promise<void> {
  const require = createRequire(import.meta.url);
  const code = await new Promise<number | null>((done, reject) => {
    const child = spawn(process.execPath, [require.resolve("prisma/build/index.js"), "migrate", "deploy", "--config", "prisma.config.mjs"], {
      cwd: fileURLToPath(packageRoot), stdio: "inherit",
      env: { ...process.env, DATABASE_URL: url, PRISMA_SCHEMA_ENGINE_BINARY: enginePath, PRISMA_HIDE_UPDATE_MESSAGE: "1", CHECKPOINT_DISABLE: "1" },
    });
    child.once("error", reject);
    child.once("exit", done);
  });
  if (code !== 0) throw new Error("prisma migrate deploy failed; the PostgreSQL log has the cause");
}
