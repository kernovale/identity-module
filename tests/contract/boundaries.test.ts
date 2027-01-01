import { execFile } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { ESLint } from "eslint";
import tseslint from "typescript-eslint";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

const root = resolve(import.meta.dirname, "../..");
const config = join(root, "dependency-cruiser.config.mjs");
const cli = join(root, "node_modules/dependency-cruiser/bin/dependency-cruiser.mjs");

describe("package boundary rules (ADR 0002)", () => {
  let work: string;
  const write = (path: string, text: string) => {
    const file = join(work, path);
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, text);
  };
  const library = (name: string) => {
    write(`node_modules/${name}/package.json`, JSON.stringify({ name, version: "1.0.0", type: "module", exports: "./index.js" }));
    write(`node_modules/${name}/index.js`, "export {};");
  };

  beforeAll(() => {
    work = mkdtempSync(join(tmpdir(), "identity-boundaries-"));
    write("package.json", JSON.stringify({ name: "fixture", private: true, type: "module" }));
    for (const name of ["@nestjs/common", "@prisma/client", "pg", "rxjs", "dev-tool", "declared"]) library(name);
    mkdirSync(join(work, "node_modules/@kernovale"));
    for (const name of ["core", "node", "prisma", "nestjs"]) {
      const dir = `packages/identity-${name}`;
      write(`${dir}/package.json`, JSON.stringify({
        name: `@kernovale/identity-${name}`, version: "0.0.0", type: "module", exports: { ".": { import: "./dist/index.js" } },
        // Adapters declare every library, so that only the rule under test can object.
        dependencies: name === "core" ? {} : { "@kernovale/identity-core": "*", "@nestjs/common": "1.0.0", "@prisma/client": "1.0.0", pg: "1.0.0", declared: "1.0.0" },
        devDependencies: { "dev-tool": "1.0.0" },
      }));
      write(`${dir}/dist/index.js`, "export {};");
      symlinkSync(join(work, dir), join(work, `node_modules/@kernovale/identity-${name}`));
    }
  });
  afterAll(() => {
    rmSync(work, { recursive: true, force: true });
  });

  /** Runs the real CLI on one file and returns its exit code and report. */
  function cruise(file: string, source: string): Promise<{ code: number; output: string }> {
    write(file, source);
    return new Promise((done) => {
      execFile(process.execPath, [cli, "--config", config, file], { cwd: work }, (error, stdout, stderr) => {
        done({ code: error ? 1 : 0, output: stdout + stderr });
      });
    });
  }

  it.each([
    ["core-imports-only-itself", "core", 'import "node:crypto";'],
    ["core-imports-only-itself", "core", 'import "@nestjs/common";', "no-undeclared"],
    ["core-imports-only-itself", "core", 'import "@kernovale/identity-node";'],
    ["adapters-do-not-import-each-other", "nestjs", 'import "@kernovale/identity-prisma";'],
    ["no-deep-imports", "node", 'import "../../identity-core/src/deep.js";', "no-relative-cross-package"],
    ["no-relative-cross-package", "node", 'import "../../identity-core/dist/index.js";'],
    ["no-undeclared", "node", 'import "rxjs";'],
    ["prisma-only-in-identity-prisma", "nestjs", 'import "@prisma/client";'],
    ["prisma-only-in-identity-prisma", "node", 'import "pg";'],
    ["nestjs-only-in-identity-nestjs", "prisma", 'import "@nestjs/common";'],
    ["no-dev-at-runtime", "node", 'import "dev-tool";'],
    ["no-circular", "core", 'import "./cycle-b.js";'],
    ["no-unresolvable", "node", 'import "./missing.js";'],
  ])("%s rejects a violation in %s: %s", async (rule, name, source, ...alsoReported) => {
    const dir = `packages/identity-${name}/src`;
    write("packages/identity-core/src/deep.ts", "export {};");
    write("packages/identity-core/src/cycle-b.ts", 'import "./cycle.js";');
    const { code, output } = await cruise(`${dir}/${rule === "no-circular" ? "cycle" : "probe"}.ts`, source);
    // Exact set: another rule firing must not hide that this one does not.
    const reported = new Set([...output.matchAll(/^\s*error ([a-z-]+):/gm)].map((m) => m[1]));
    expect([...reported].sort()).toEqual([rule, ...alsoReported].sort());
    expect(code).toBe(1);
  });

  it.each([
    ["core", "export const a = 1;"],
    ["node", 'import "@kernovale/identity-core"; import "node:crypto"; import "declared";'],
    ["prisma", 'import "@kernovale/identity-core"; import "@prisma/client";'],
    ["nestjs", 'import "@kernovale/identity-core"; import "@nestjs/common";'],
  ])("allows the intended imports of %s", async (name, source) => {
    const result = await cruise(`packages/identity-${name}/src/ok.ts`, source);
    expect(result.output).toContain("no dependency violations found");
    expect(result.code).toBe(0);
  });
});

describe("Core lint rules", () => {
  // Type information needs files on disk, and these rules do not use it.
  const eslint = new ESLint({ cwd: root, overrideConfig: [{ files: ["**/*.{ts,mts,cts}"], ...tseslint.configs.disableTypeChecked }] });
  const rules = async (path: string, source: string) =>
    (await eslint.lintText(source, { filePath: join(root, path) })).flatMap((r) => r.messages.map((m) => m.ruleId));

  it.each([
    ["process", "export const a = process.env;", "no-restricted-globals"],
    ["globalThis", "export const a = globalThis;", "no-restricted-globals"],
    ["Buffer", 'export const a = Buffer.from("");', "no-restricted-globals"],
    ["global", "export const a = global;", "no-restricted-globals"],
    ["require", 'export const a = require("x");', "no-restricted-globals"],
    ["fetch", 'export const a = fetch("x");', "no-restricted-globals"],
    ["Function", 'export const a = Function("return 1");', "no-restricted-globals"],
    ["Reflect", "export const a = Reflect.ownKeys({});", "no-restricted-globals"],
    ["new Function", 'export const a = new Function("return 1");', "no-new-func"],
    ["an ambient declaration", "declare const process: { env: object }; export const a = process.env;", "no-restricted-syntax"],
    ["dynamic import", "export const a = (name: string) => import(name);", "no-restricted-syntax"],
    ["eval", 'eval("1");', "no-eval"],
    ["any", "export const a: any = 1;", "@typescript-eslint/no-explicit-any"],
  ])("rejects %s", async (_name, source, rule) => {
    expect(await rules("packages/identity-core/src/probe.ts", source)).toContain(rule);
  });

  it("allows a branded type", async () => {
    expect(await rules("packages/identity-core/src/probe.ts", "declare const brand: unique symbol; export type A = string & { readonly [brand]: true };")).toEqual([]);
  });

  it("covers .mts files", async () => {
    expect(await rules("packages/identity-core/src/probe.mts", "export const a: any = process;"))
      .toEqual(expect.arrayContaining(["@typescript-eslint/no-explicit-any", "no-restricted-globals"]));
  });

  it.each([
    ["$queryRawUnsafe", "export const a = (tx: any) => tx.$queryRawUnsafe('x');"],
    ["$executeRawUnsafe in brackets", "export const a = (tx: any) => tx['$executeRawUnsafe']('x');"],
    ["Prisma.raw", "export const a = (Prisma: any) => Prisma.raw('x');"],
    ["$queryRaw as a plain call", "export const a = (tx: any) => tx.$queryRaw(['x']);"],
    ["Prisma.sql as a plain call", "export const a = (Prisma: any) => Prisma.sql(['x']);"],
    ["$queryRaw in a variable", "export const a = (tx: any) => { const q = tx.$queryRaw; return q(['x']); };"],
    ["new Prisma.Sql", "export const a = (Prisma: any) => new Prisma.Sql(['x'], []);"],
    ["a destructured raw query", "export const a = ({ $queryRawUnsafe }: any) => $queryRawUnsafe('x');"],
    ["an imported raw", 'import { raw } from "@prisma/client/runtime/client"; export const a = raw("x");'],
    ["a dynamic import", 'export const a = () => import("pg");'],
    ["findUnique in brackets", "export const a = (tx: any) => tx.sessions['findUnique']({});"],
    ["update through a variable", "export const a = (tx: any) => { const t = tx.sessions; return t.update({}); };"],
    ["findUnique", "export const a = (tx: any) => tx.sessions.findUnique({});"],
    ["upsert", "export const a = (tx: any) => tx.sessions.upsert({});"],
    ["update by selector", "export const a = (tx: any) => tx.sessions.update({});"],
    ["connect", "export const a = (tx: any) => tx.sessions.create({ data: { accounts: { connect: {} } } });"],
    ["$transaction", "export const a = (db: any) => db.$transaction([]);"],
  ])("rejects %s in the persistence adapter", async (_name, source) => {
    expect(await rules("packages/identity-prisma/src/probe.ts", source)).toContain("no-restricted-syntax");
  });

  it("allows $transaction in one file and pg in one other", async () => {
    const transaction = "export const a = (db: object) => (db as { $transaction(): void }).$transaction();";
    expect(await rules("packages/identity-prisma/src/transaction.ts", transaction)).toEqual([]);
    expect(await rules("packages/identity-prisma/src/transaction.ts", "export const a = (tx: any) => tx.sessions.findUnique({});")).toContain("no-restricted-syntax");
    expect(await rules("packages/identity-prisma/src/stores.ts", 'import "pg";')).toContain("no-restricted-imports");
    expect(await rules("packages/identity-prisma/src/migrate.ts", 'import "pg";')).toEqual([]);
  });

  it("does not restrict the runtime adapter", async () => {
    expect(await rules("packages/identity-node/src/probe.ts", "export const a = process.version;")).toEqual([]);
  });
});
