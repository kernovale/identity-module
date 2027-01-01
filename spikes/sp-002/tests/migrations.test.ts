import { cp, mkdtemp, readdir, readFile, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { randomUUID } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
  createTestDatabase, deployIdentity, deployProduct, fingerprint, prisma, spikeRoot, withSchema, type TestDatabase,
} from "../support/db.ts";

/** A temporary copy of the identity migrations plus extra ones, inside the package so imports resolve. */
async function variant(...extra: string[]): Promise<{ config: string; remove(): Promise<void> }> {
  const dir = await mkdtemp(join(spikeRoot, "generated-variant-"));
  await cp(join(spikeRoot, "identity/prisma"), join(dir, "prisma"), { recursive: true });
  for (const name of extra) await cp(join(spikeRoot, "fixtures", name), join(dir, "prisma/migrations"), { recursive: true });
  await cp(join(spikeRoot, "identity/prisma.config.ts"), join(dir, "prisma.config.ts"));
  return { config: join(dir, "prisma.config.ts"), remove: () => rm(dir, { recursive: true }) };
}

const history = async (db: TestDatabase, schema: string) =>
  (await db.query("admin", `SELECT migration_name FROM ${schema}._prisma_migrations WHERE finished_at IS NOT NULL ORDER BY 1`))
    .rows.map((row) => row.migration_name);

const NOW = new Date("2027-01-01T00:00:00Z");

describe("clean and upgrade migration", () => {
  let db: TestDatabase;
  beforeAll(async () => { db = await createTestDatabase(); });
  afterAll(() => db.drop());

  it("runs on PostgreSQL 18", async () => {
    const { rows } = await db.query("admin", "SHOW server_version_num");
    expect(Number(rows[0].server_version_num)).toBeGreaterThanOrEqual(180000);
    expect(Number(rows[0].server_version_num)).toBeLessThan(190000);
  });

  it("deploys identity next to an existing product without touching it", async () => {
    expect((await deployProduct(db)).code).toBe(0);
    const goal = randomUUID();
    await db.query("product", "INSERT INTO goals VALUES ($1, $2, 'keep me')", [goal, randomUUID()]);
    const before = await fingerprint(db.url("admin"), "public");
    expect(before.length).toBeGreaterThan(0);

    const result = await deployIdentity(db);
    expect(result.code, result.output).toBe(0);

    expect(await fingerprint(db.url("admin"), "public")).toEqual(before);
    expect((await db.query("product", "SELECT title FROM goals WHERE goal_id = $1", [goal])).rows).toEqual([{ title: "keep me" }]);
    expect(await history(db, "identity")).toEqual(["20270101000000_identity_init"]);
    expect(await history(db, "public")).toEqual(["20270101000000_product_init"]);
  });

  it("creates the 22 designed tables, the authorization gate and no triggers or routines", async () => {
    const { rows } = await db.query("admin",
      "SELECT count(*)::int AS n FROM pg_tables WHERE schemaname = 'identity' AND tablename <> '_prisma_migrations'");
    expect(rows[0].n).toBe(23);
    expect((await fingerprint(db.url("admin"), "identity")).filter((l) => /^(trigger|routine)/.test(l))).toEqual([]);
  });

  it("reports each history as up to date independently", async () => {
    for (const [config, role, schema] of [["identity", "migrator", "identity"], ["product", "product", "public"]] as const) {
      const status = await prisma(["migrate", "status", "--config", `${config}/prisma.config.ts`],
        { DATABASE_URL: withSchema(db.url(role), schema) });
      expect(status.code, status.output).toBe(0);
      expect(status.output).toContain("1 migration found");
    }
  });

  it("is a no-op when repeated", async () => {
    const before = await fingerprint(db.url("admin"), "identity");
    expect((await deployIdentity(db)).output).toContain("No pending migrations");
    expect(await fingerprint(db.url("admin"), "identity")).toEqual(before);
  });

  it("upgrades populated tables, keeps the data and leaves the product alone", async () => {
    const account = randomUUID();
    await db.query("runtime", "INSERT INTO identity.accounts (account_id, status, created_at, updated_at) VALUES ($1, 'ACTIVE', $2, $2)", [account, NOW]);
    const product = await fingerprint(db.url("admin"), "public");
    const next = await variant("upgrade");
    try {
      const result = await deployIdentity(db, next.config);
      expect(result.code, result.output).toBe(0);
    } finally {
      await next.remove();
    }
    const { rows } = await db.query("runtime", "SELECT status, locale FROM identity.accounts WHERE account_id = $1", [account]);
    expect(rows).toEqual([{ status: "ACTIVE", locale: "und" }]);
    expect(await history(db, "identity")).toEqual(["20270101000000_identity_init", "20270201000000_upgrade_probe"]);
    expect(await fingerprint(db.url("admin"), "public")).toEqual(product);
  });
});

describe("failure and concurrency", () => {
  let db: TestDatabase;
  beforeAll(async () => { db = await createTestDatabase(); });
  afterAll(() => db.drop());

  it("lets several pipelines deploy at once and applies each migration once", async () => {
    const results = await Promise.all([deployIdentity(db), deployIdentity(db), deployProduct(db)]);
    // Prisma serializes on one database-wide advisory lock. A waiter may time out
    // (P1002) but must never corrupt the history.
    for (const { code, output } of results) if (code !== 0) expect(output).toContain("P1002");
    expect((await deployIdentity(db)).code).toBe(0);
    expect((await deployProduct(db)).code).toBe(0);
    expect(await history(db, "identity")).toEqual(["20270101000000_identity_init"]);
    expect(await history(db, "public")).toEqual(["20270101000000_product_init"]);
  });

  it("rolls back a failing migration, blocks later deploys, and recovers explicitly", async () => {
    const before = await fingerprint(db.url("admin"), "identity");
    const broken = await variant("broken");
    const fixed = await variant("broken-fixed");
    const env = { DATABASE_URL: withSchema(db.url("migrator"), "identity") };
    try {
      const failed = await deployIdentity(db, broken.config);
      expect(failed.code).not.toBe(0);
      // Cost of the explicit transaction: the CLI hides the original error, which
      // is only in the PostgreSQL log.
      expect(failed.output).toContain("current transaction is aborted");
      expect(await fingerprint(db.url("admin"), "identity")).toEqual(before); // nothing half-applied
      expect((await deployIdentity(db, fixed.config)).output).toContain("P3009");
      expect((await deployProduct(db)).code).toBe(0); // the product history is not blocked
      const resolved = await prisma(["migrate", "resolve", "--rolled-back", "20270301000000_broken", "--config", fixed.config], env);
      expect(resolved.code, resolved.output).toBe(0);
      expect((await deployIdentity(db, fixed.config)).code).toBe(0);
    } finally {
      await broken.remove();
      await fixed.remove();
    }
  });
});

it("KNOWN HAZARD: without BEGIN and COMMIT a failing migration stays half applied", async () => {
  const db = await createTestDatabase();
  const broken = await variant("broken-unwrapped");
  try {
    expect((await deployIdentity(db, broken.config)).output).toContain("P3018");
    expect((await db.query("admin", "SELECT to_regclass('identity.half_applied')::text AS t")).rows[0].t).toBe("identity.half_applied");
  } finally {
    await broken.remove();
    await db.drop();
  }
});

it("every shipped migration wraps itself in one transaction", async () => {
  const root = join(spikeRoot, "identity/prisma/migrations");
  for (const name of (await readdir(root)).filter((n) => !n.endsWith(".toml"))) {
    const sql = (await readFile(join(root, name, "migration.sql"), "utf8")).replace(/^--.*$/gm, "").trim();
    expect(sql.startsWith("BEGIN;") && sql.endsWith("COMMIT;"), name).toBe(true);
    expect(sql.match(/\b(BEGIN|COMMIT|ROLLBACK)\b/g), name).toEqual(["BEGIN", "COMMIT"]);
  }
});

describe("drift and shadow database", () => {
  let db: TestDatabase;
  let shadow: string;
  let env: Record<string, string>;
  const diff = () => prisma(["migrate", "diff", "--exit-code", "--from-migrations", "identity/prisma/migrations",
    "--to-config-datasource", "--config", "identity/prisma.config.ts"], env);
  beforeAll(async () => {
    db = await createTestDatabase();
    await deployProduct(db);
    await deployIdentity(db);
    shadow = await db.createEmptyDatabase("shadow");
    env = {
      DATABASE_URL: withSchema(db.url("migrator"), "identity"),
      SHADOW_DATABASE_URL: withSchema(db.url("migrator", shadow), "identity"),
    };
  });
  afterAll(() => db.drop());

  it("replays the history in a shadow database without superuser rights or product noise", async () => {
    const result = await diff();
    expect(result.code, result.output).toBe(0);
  });

  it("keeps the committed Prisma schema equal to the SQL", async () => {
    const result = await prisma(["migrate", "diff", "--exit-code", "--from-migrations", "identity/prisma/migrations",
      "--to-schema", "identity/prisma/schema.prisma", "--config", "identity/prisma.config.ts"], env);
    expect(result.code, result.output).toBe(0);
  });

  it("detects a dropped partial unique index", async () => {
    await db.query("migrator", "DROP INDEX identity.refresh_tokens_one_current_key");
    expect((await diff()).code).toBe(2);
    await db.query("migrator", `CREATE UNIQUE INDEX refresh_tokens_one_current_key ON identity.refresh_tokens (session_id)
      WHERE consumed_at IS NULL AND revoked_at IS NULL`);
    expect((await diff()).code).toBe(0);
  });

  it("KNOWN GAP: Prisma misses a dropped CHECK, the catalog fingerprint does not", async () => {
    const clean = await createTestDatabase();
    try {
      await deployIdentity(clean);
      const expected = await fingerprint(clean.url("admin"), "identity");
      expect(await fingerprint(db.url("admin"), "identity")).toEqual(expected);
      await db.query("migrator", "ALTER TABLE identity.accounts DROP CONSTRAINT accounts_status_check");
      expect((await diff()).code).toBe(0);
      expect(await fingerprint(db.url("admin"), "identity")).not.toEqual(expected);
    } finally {
      await clean.drop();
    }
  });
});

it("KNOWN GAP: deploy accepts an edited, already applied migration without a warning", async () => {
  const db = await createTestDatabase();
  const edited = await variant();
  try {
    await deployIdentity(db);
    await writeFile(join(edited.config, "../prisma/migrations/20270101000000_identity_init/migration.sql"), "SELECT 1;");
    const result = await deployIdentity(db, edited.config);
    expect(result.code).toBe(0);
    expect(result.output).toContain("No pending migrations");
  } finally {
    await edited.remove();
    await db.drop();
  }
});
