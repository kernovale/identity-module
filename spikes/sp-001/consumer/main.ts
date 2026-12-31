// Runs outside the repository, against packed tarballs only.
import "reflect-metadata";
import assert from "node:assert/strict";
import { realpathSync } from "node:fs";
import { createRequire } from "node:module";
import type { AddressInfo } from "node:net";
import { fileURLToPath } from "node:url";
import { Module } from "@nestjs/common";
import { NestFactory } from "@nestjs/core";
import "@kernovale/identity-core";
import "@kernovale/identity-nestjs";
import "@kernovale/identity-node";
import "@kernovale/identity-prisma";
import { createIdentity } from "@spike/identity-core";
import { IdentityNestModule } from "@spike/identity-nestjs";
import { nodeDigest } from "@spike/identity-node";
import { createPrismaAccountLookup } from "@spike/identity-prisma";

const root = realpathSync(process.cwd());
for (const scope of ["@spike", "@kernovale"]) {
  for (const name of ["core", "node", "prisma", "nestjs"]) {
    const id = `${scope}/identity-${name}`;
    const file = realpathSync(fileURLToPath(import.meta.resolve(id)));
    assert.ok(file.startsWith(root), `${id} resolved outside the consumer: ${file}`);
    await assert.rejects(import(`${id}/dist/index.js`), { code: "ERR_PACKAGE_PATH_NOT_EXPORTED" });
    assert.throws(() => createRequire(import.meta.url)(id), {
      code: "ERR_PACKAGE_PATH_NOT_EXPORTED",
    });
  }
}

// Port 1 is reserved and unused: expect the driver's "cannot reach server".
const accounts = createPrismaAccountLookup("postgresql://spike@127.0.0.1:1/none");
await assert.rejects(accounts.findEmail("6f1c1c1e-7a52-4d0e-9d1b-0d9a4c2f5b11"), { code: "P1001" });
await accounts.close();

const runtime = createIdentity({
  accounts: { findEmail: async (id) => (id === "known" ? "a@example.test" : null) },
  digest: nodeDigest,
});

@Module({ imports: [IdentityNestModule.register(runtime)] })
class HostModule {}

const app = await NestFactory.create(HostModule, { logger: ["error"] });
await app.listen(0, "127.0.0.1");
const { port } = app.getHttpServer().address() as AddressInfo;
const status = async (path: string) => (await fetch(`http://127.0.0.1:${port}${path}`)).status;
assert.equal(await status("/accounts/known"), 200);
assert.equal(await status("/accounts/missing"), 404);
assert.equal(await status("/accounts/known/unmarked"), 403);
await app.close();
console.log("consumer smoke: ok");
