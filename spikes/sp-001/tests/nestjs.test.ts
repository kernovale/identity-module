import "reflect-metadata";
import type { AddressInfo } from "node:net";
import type { INestApplication } from "@nestjs/common";
import { Test } from "@nestjs/testing";
import { createIdentity } from "@spike/identity-core";
import { IdentityNestModule as BuiltModule } from "@spike/identity-nestjs";
import { nodeDigest } from "@spike/identity-node";
import { afterEach, describe, expect, it } from "vitest";
// Source import on purpose: proves the test runner's own TypeScript transform
// emits decorator metadata, not only tsc.
import { IdentityNestModule as SourceModule } from "../packages/identity-nestjs/src/index.js";

const runtime = createIdentity({
  accounts: { findEmail: async (id) => (id === "known" ? "a@example.test" : null) },
  digest: nodeDigest,
});

describe.each([
  ["source transformed by vitest", SourceModule],
  ["dist compiled by tsc", BuiltModule],
])("NestJS integration: %s", (_label, IdentityNestModule) => {
  let app: INestApplication | undefined;
  afterEach(async () => {
    await app?.close();
    app = undefined;
  });

  async function start(): Promise<string> {
    const module = await Test.createTestingModule({
      imports: [IdentityNestModule.register(runtime)],
    }).compile();
    app = module.createNestApplication({ logger: false });
    await app.listen(0, "127.0.0.1");
    const { port } = app.getHttpServer().address() as AddressInfo;
    return `http://127.0.0.1:${port}`;
  }

  it("resolves type-based and token-based injection over real HTTP", async () => {
    const response = await fetch(`${await start()}/accounts/known`);
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ emailDigest: nodeDigest.sha256Hex("a@example.test") });
  });

  it("maps a typed core rejection to 404", async () => {
    expect((await fetch(`${await start()}/accounts/missing`)).status).toBe(404);
  });

  it("denies a route without policy metadata", async () => {
    expect((await fetch(`${await start()}/accounts/known/unmarked`)).status).toBe(403);
  });
});
