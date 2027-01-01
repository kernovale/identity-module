// Runs every SP-001 check against a CLEAN checkout and prints a summary.
// Usage: node spikes/sp-001/scripts/verify.mjs [--summary <file.json>]
// To test uncommitted work without touching the working tree: scripts/verify-clean.sh
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, join, resolve } from "node:path";

const spike = resolve(import.meta.dirname, "..");
const root = resolve(spike, "../..");
const names = ["core", "node", "prisma", "nestjs"];
const work = mkdtempSync(join(tmpdir(), "sp-001-"));
const results = [];
const consumerVersions = {};
const running = new Set();

function run(cwd, command, env = {}) {
  const finished = new Promise((done) => {
    const child = spawn(command, { cwd, shell: true, env: { ...process.env, CI: "true", ...env } });
    let output = "";
    child.stdout.on("data", (d) => (output += d));
    child.stderr.on("data", (d) => (output += d));
    child.on("close", (code) => done({ code, output }));
  });
  running.add(finished);
  return finished.finally(() => running.delete(finished));
}

/** Records one check. `expect` inspects {code, output}; default is exit code 0. */
async function check(name, cwd, command, expect = ({ code }) => assert.equal(code, 0), env) {
  const started = Date.now();
  const result = await run(cwd, command, env);
  let failure;
  try {
    await expect(result);
  } catch (error) {
    failure = error.message;
  }
  results.push({ name, command, exitCode: result.code, passed: !failure });
  console.log(`${failure ? "FAIL" : "ok  "} ${name} (${Date.now() - started} ms)`);
  if (failure) {
    console.log(`${failure}\n${result.output.slice(-4000)}`);
    throw new Error(`check failed: ${name}`);
  }
  return result.output;
}

function assertClean() {
  for (const base of [root, spike]) {
    const dirs = [base, ...["packages", "examples"].flatMap((d) =>
      existsSync(join(base, d)) ? readdirSync(join(base, d)).map((p) => join(base, d, p)) : [])];
    for (const dir of dirs) {
      for (const left of ["node_modules", "dist", "src/generated"]) {
        assert.ok(!existsSync(join(dir, left)), `not a clean checkout: ${join(dir, left)}`);
      }
    }
  }
}

async function pack(base, label) {
  const out = join(work, `tarballs-${label}`);
  mkdirSync(out);
  for (const name of names) {
    await check(`${label}: pack identity-${name}`, join(base, "packages", `identity-${name}`),
      `pnpm pack --pack-destination "${out}"`);
  }
  for (const file of readdirSync(out)) {
    await check(`${label}: contents of ${file}`, out, `tar -tzf ${file}`, ({ code, output }) => {
      assert.equal(code, 0);
      const entries = output.trim().split("\n");
      assert.ok(entries.includes("package/dist/index.js") && entries.includes("package/dist/index.d.ts"));
      // identity-prisma also ships its migrations and rights (M2.3).
      const sql = /^package\/(prisma\.config\.mjs|prisma\/schema\.prisma|prisma\/migrations\/.+|sql\/[a-z]+\.sql)$/;
      const extra = entries.filter((e) => !/^package\/(package\.json|README[^/]*|LICENSE[^/]*|dist\/.+)$/.test(e) && !(file.includes("identity-prisma") && sql.test(e))
        // identity-node ships the password blocklist with its license (M2.4).
        && !(label === "root" && file.includes("identity-node") && e === "package/data/blocklist.txt"));
      assert.deepEqual(extra, [], "unexpected files in tarball");
    });
    await check(`${label}: no workspace: protocol in ${file}`, out, `tar -xzOf ${file} package/package.json`,
      ({ code, output }) => {
        assert.equal(code, 0);
        assert.ok(!output.includes("workspace:"));
      });
  }
  return Object.fromEntries(readdirSync(out).map((file) => {
    const [, scope, name] = /^(\w+)-(identity-\w+)-/.exec(file);
    return [`@${scope}/${name}`, `file:${join(out, file)}`];
  }));
}

async function rootChain() {
  await check("root: frozen install", root, "pnpm install --frozen-lockfile");
  await check("root: typecheck from clean checkout", root, "pnpm typecheck");
  await check("root: build", root, "pnpm build");
  // Loads all four packages and NestJS, then refuses to start without settings (M2.5).
  await check("root: run example", root, "node examples/nestjs-api/dist/api.js", ({ code, output }) => {
    assert.equal(code, 1);
    assert.match(output, /invalid identity configuration: IDENTITY_TRUSTED_PROXIES MISSING/);
  });
  return pack(root, "root");
}

async function spikeChain() {
  await check("spike: frozen install", spike, "pnpm install --frozen-lockfile");
  await check("spike: build (includes prisma generate)", spike, "pnpm build");
  await Promise.all([
    check("spike: typecheck", spike, "pnpm typecheck"),
    check("spike: tests", spike, "pnpm test"),
    check("spike: boundaries of fixtures", spike, "pnpm boundaries"),
    check("spike: every deliberate violation is reported", spike,
      "pnpm exec depcruise --config dependency-cruiser.config.mjs --output-type json boundary-violations",
      ({ output }) => {
        // The json reporter exits 0 even with errors, so judge the report itself.
        const { violations } = JSON.parse(output).summary;
        const dir = join(spike, "boundary-violations");
        const files = readdirSync(dir, { recursive: true }).filter((f) => f.endsWith(".ts"));
        assert.ok(files.length >= 10);
        for (const file of files) {
          const rule = basename(file).split(".")[0]; // the file name states the rule it breaks; a cycle is reported once
          assert.ok(violations.some((v) => v.rule.name === rule
            && [v.from, ...(v.cycle ?? []).map((c) => c.name)].some((path) => path.endsWith(file))), `${file} not reported`);
        }
      }),
    check("spike: undeclared import fails when the workspace root lacks it", join(spike, "packages/identity-core"),
      `node --input-type=module -e "await import('@prisma/client')"`,
      ({ code, output }) => {
        assert.notEqual(code, 0);
        assert.match(output, /ERR_MODULE_NOT_FOUND/);
      }),
    // Documents a gap, not a guarantee: Node walks up to the workspace root, so
    // pnpm isolation alone cannot keep core pure. The static rules must do it.
    check("spike: known gap, root devDependencies leak into core", join(spike, "packages/identity-core"),
      `node --input-type=module -e "await import('@nestjs/common')"`),
  ]);
  return pack(spike, "spike");
}

async function staleLockfile() {
  const dir = join(work, "stale");
  mkdirSync(dir);
  for (const f of ["pnpm-lock.yaml", "pnpm-workspace.yaml"]) cpSync(join(root, f), join(dir, f));
  const manifest = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
  manifest.devDependencies.rxjs = "7.8.2";
  writeFileSync(join(dir, "package.json"), JSON.stringify(manifest));
  await check("root: frozen install rejects a stale lockfile", dir, "pnpm install --frozen-lockfile",
    ({ code, output }) => {
      assert.notEqual(code, 0);
      assert.match(output, /ERR_PNPM_OUTDATED_LOCKFILE/);
    });
}

async function consumer(manager, tarballs) {
  const dir = join(work, `consumer-${manager}`);
  cpSync(join(spike, "consumer"), dir, { recursive: true });
  const { devDependencies: v } = JSON.parse(readFileSync(join(spike, "package.json"), "utf8"));
  const pick = (...keys) => Object.fromEntries(keys.map((k) => [k, v[k]]));
  writeFileSync(join(dir, "package.json"), JSON.stringify({
    name: "sp-001-consumer", version: "0.0.0", private: true, type: "module",
    dependencies: { ...tarballs,
      ...pick("@nestjs/common", "@nestjs/core", "@nestjs/platform-express", "reflect-metadata", "rxjs") },
    devDependencies: pick("@types/node", "typescript"),
  }, null, 2));
  let install = "npm install --no-audit --no-fund";
  if (manager === "pnpm") {
    // Unpublished transitive packages must be pointed at their tarballs.
    writeFileSync(join(dir, "pnpm-workspace.yaml"), JSON.stringify({ packages: ["."], overrides: tarballs }));
    install = "pnpm install --no-frozen-lockfile";
  }
  await check(`consumer (${manager}): install tarballs`, dir, install);
  // The Prisma CLI is build-time only; its dependency tree must not reach a Host.
  await check(`consumer (${manager}): Prisma CLI tree is absent`, dir,
    `cat ${manager === "pnpm" ? "pnpm-lock.yaml" : "package-lock.json"}`, ({ code, output }) => {
      assert.equal(code, 0);
      assert.match(output, /@prisma\/client/);
      // The consumer resolves fresh, like a new Host, so record what it got.
      consumerVersions[manager] = manager === "npm"
        ? Object.entries(JSON.parse(output).packages).filter(([path]) => path)
          .map(([path, { version }]) => `${path.split("node_modules/").at(-1)}@${version}`).sort()
        : [...output.split("\nsnapshots:")[0].matchAll(/^  '?((?:@[^/\s]+\/)?[^@\s]+@[^':\s]+)/gm)].map((m) => m[1]).sort();
      assert.ok(consumerVersions[manager].length > 50, "consumer versions not recorded");
      for (const name of ["mysql2", "effect", "@prisma/config"]) {
        assert.ok(!output.includes(`node_modules/${name}"`) && !output.includes(`${name}@`), `${name} installed`);
      }
    });
  await check(`consumer (${manager}): strict typecheck and build`, dir, "node node_modules/typescript/bin/tsc");
  await check(`consumer (${manager}): run`, dir, "node dist/main.js", ({ code, output }) => {
    assert.equal(code, 0);
    assert.match(output, /consumer smoke: ok/);
  });
  writeFileSync(join(dir, "deep.ts"), 'import * as deep from "@spike/identity-core/dist/index.js";\nvoid deep;\n');
  await check(`consumer (${manager}): deep import fails to typecheck`, dir,
    "node node_modules/typescript/bin/tsc --noEmit --module NodeNext --types node deep.ts",
    ({ code, output }) => {
      assert.notEqual(code, 0);
      assert.match(output, /deep\.ts\(1,\d+\): error TS2307/);
    });
}

const { output: pnpmVersion } = await run(root, "pnpm --version");
const environment = {
  node: process.version, pnpm: pnpmVersion.trim(), platform: process.platform, arch: process.arch,
  date: new Date().toISOString(),
  // Git tree of the tested files without docs/ and evidence/, or the CI commit.
  revision: process.env.SP001_REVISION ?? process.env.GITHUB_SHA ?? "unknown",
  githubActions: process.env.GITHUB_ACTIONS === "true",
};
console.log(JSON.stringify(environment));

let failed = false;
try {
  assertClean();
  const [a, b] = await Promise.all([rootChain(), spikeChain(), staleLockfile()]);
  await check("root: boundaries of real packages", spike,
    "pnpm exec depcruise --config dependency-cruiser.config.mjs ../../packages/*/src");
  await Promise.all([consumer("pnpm", { ...a, ...b }), consumer("npm", { ...a, ...b })]);
} catch (error) {
  failed = true;
  console.error(error.message);
  await Promise.allSettled(running); // let parallel siblings stop before cleanup
} finally {
  rmSync(work, { recursive: true, force: true });
}
const at = process.argv.indexOf("--summary");
if (at > 0) writeFileSync(process.argv[at + 1], JSON.stringify({ environment, failed, results, consumerVersions }, null, 2) + "\n");
console.log(failed ? "SP-001 checks: FAILED" : `SP-001 checks: ${results.length} passed`);
process.exit(failed ? 1 : 0);
