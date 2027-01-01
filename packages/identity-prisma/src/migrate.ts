import { spawn } from "node:child_process";
import { hash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import pg from "pg";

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

/** Applies the pending migrations, then the rights. Run it in the deployment pipeline, never at application start. */
export async function migrate({ connectionString, runtimeRole, maintenanceRole, enginePath }: MigrationOptions): Promise<void> {
  if (!Object.values(SCHEMA_ENGINES).includes(hash("sha256", await readFile(enginePath), "hex"))) throw new Error("the Prisma schema engine is not the pinned one");

  // Puts the migration history next to the tables, apart from the one of the product.
  const url = new URL(connectionString);
  url.searchParams.set("schema", "identity");
  const require = createRequire(import.meta.url);
  const code = await new Promise<number | null>((done, reject) => {
    const child = spawn(process.execPath, [require.resolve("prisma/build/index.js"), "migrate", "deploy", "--config", "prisma.config.mjs"], {
      cwd: fileURLToPath(packageRoot), stdio: "inherit",
      env: { ...process.env, DATABASE_URL: url.href, PRISMA_SCHEMA_ENGINE_BINARY: enginePath, PRISMA_HIDE_UPDATE_MESSAGE: "1", CHECKPOINT_DISABLE: "1" },
    });
    child.once("error", reject);
    child.once("exit", done);
  });
  if (code !== 0) throw new Error("prisma migrate deploy failed; the PostgreSQL log has the cause");

  const client = new pg.Client({ connectionString });
  await client.connect();
  try {
    await client.query(await readSql("grants", { runtime: runtimeRole, maintenance: maintenanceRole }));
  } finally {
    await client.end();
  }
}
