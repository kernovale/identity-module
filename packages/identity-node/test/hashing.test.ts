import { argon2Sync } from "node:crypto";
import { describe, expect, it } from "vitest";
import { createPasswordHasher } from "../src/hashing.js";
import { normalized } from "./support.js";

const limits = { concurrency: 1, queueLength: 8, queueWaitMs: 2000 };
const hasher = createPasswordHasher(limits);
const password = normalized("correct horse battery");
// From the test suite of the reference implementation (phc-winner-argon2): "password" and "somesalt".
const REFERENCE = "$argon2id$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc";

describe("Argon2id", () => {
  it("is the algorithm of RFC 9106, section 5.3", () => {
    expect(argon2Sync("argon2id", { message: Buffer.alloc(32, 1), nonce: Buffer.alloc(16, 2), secret: Buffer.alloc(8, 3), associatedData: Buffer.alloc(12, 4),
      parallelism: 4, tagLength: 32, memory: 32, passes: 3 }).toString("hex")).toBe("0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659");
  });
  it("verifies a hash of the reference implementation", async () => {
    expect(await hasher.verify(REFERENCE, normalized("password"))).toBe(true);
    expect(await hasher.verify(REFERENCE, normalized("Password"))).toBe(false);
  });
  it("uses the approved parameters and a new salt each time", async () => {
    const hashes = [await hasher.hash(password), await hasher.hash(password)];
    for (const hash of hashes) {
      expect(hash).toMatch(/^\$argon2id\$v=19\$m=65536,t=3,p=4\$[A-Za-z0-9+/]{22}\$[A-Za-z0-9+/]{43}$/);
      expect(await hasher.verify(hash, password)).toBe(true);
    }
    expect(hashes[0]).not.toBe(hashes[1]);
    expect(await hasher.verify(hashes[0] ?? "", normalized("correct horse batterY"))).toBe(false);
  });
  it("counts every character, also after 72 bytes", async () => {
    const long = "é".repeat(127);
    const hash = await hasher.hash(normalized(`${long}a`));
    expect(await hasher.verify(hash, normalized(`${long}b`))).toBe(false);
  });
  it.each([
    ["another algorithm", REFERENCE.replace("argon2id", "argon2i")],
    ["another version", REFERENCE.replace("v=19", "v=16")],
    ["too much memory", REFERENCE.replace("65536", "131073")],
    ["too many passes", REFERENCE.replace("t=2", "t=5")],
    ["too many lanes", REFERENCE.replace("p=1", "p=5")],
    ["too little memory", REFERENCE.replace("65536", "7")],
    ["a leading zero", REFERENCE.replace("t=2", "t=02")],
    ["a salt that is not canonical", REFERENCE.replace("c29tZXNhbHQ", "c29tZXNhbHR")],
    ["padding", `${REFERENCE}=`],
    ["a line break at the end", `${REFERENCE}\n`],
    ["a short tag", REFERENCE.slice(0, -25)],
    ["nothing", ""],
  ])("refuses a stored hash with %s, without repeating it", async (_, hash) => {
    const error = await hasher.verify(hash, password).catch((reason: unknown) => reason);
    expect(error).toBeInstanceOf(Error);
    expect((error as Error).message).toMatch(/^(unsupported password hash|password hash parameters out of range)$/);
  });
});

describe("for login", () => {
  it("has a dummy hash with the approved parameters, another in each process, that matches nothing", async () => {
    expect(hasher.dummyHash).toMatch(/^\$argon2id\$v=19\$m=65536,t=3,p=4\$[A-Za-z0-9+/]{22}\$[A-Za-z0-9+/]{43}$/);
    expect(createPasswordHasher(limits).dummyHash).not.toBe(hasher.dummyHash);
    expect(hasher.isOutdated(hasher.dummyHash)).toBe(false);
    expect(await hasher.verify(hasher.dummyHash, password)).toBe(false);
  });
  it.each([
    ["memory", "m=65536", "m=32768"], ["passes", "t=3", "t=2"], ["lanes", "p=4", "p=1"],
    ["a shorter tag", /[A-Za-z0-9+/]{43}$/, "CTFhFdXPJO1aFaMaO6Mm5Q"], ["a shorter salt", /\$[A-Za-z0-9+/]{22}\$/, "$c29tZXNhbHQ$"],
  ])("calls a hash with other %s outdated", (_name, from, to) => {
    const changed = hasher.dummyHash.replace(from, to);
    expect(changed).not.toBe(hasher.dummyHash);
    expect(hasher.isOutdated(changed)).toBe(true);
  });
});

describe("the limit", () => {
  const busy = { name: "IdentityUnavailableError", reason: "HASHING_BUSY" };
  const settled = async (promise: Promise<unknown>) => { let done = false; void promise.then(() => { done = true; }, () => { done = true; }); await new Promise(setImmediate); return done; };

  it("refuses at once when the queue is full, and serves the others", async () => {
    const gate = createPasswordHasher({ concurrency: 1, queueLength: 2, queueWaitMs: 60_000 });
    const running = [1, 2, 3].map(() => gate.hash(password));
    const refused = gate.hash(password);
    refused.catch(() => undefined);
    expect(await settled(refused)).toBe(true);
    await expect(refused).rejects.toMatchObject(busy);
    expect(await Promise.all(running)).toHaveLength(3);
    // The places are free again.
    expect(await Promise.all([1, 2, 3].map(() => gate.hash(password)))).toHaveLength(3);
  });
  it("gives up after the longest wait", async () => {
    const gate = createPasswordHasher({ concurrency: 1, queueLength: 8, queueWaitMs: 1 });
    const results = await Promise.allSettled([1, 2, 3, 4].map(() => gate.hash(password)));
    expect(results.map(({ status }) => status)).toEqual(["fulfilled", "rejected", "rejected", "rejected"]);
    for (const result of results.slice(1)) expect(result).toMatchObject({ reason: busy });
    expect(await gate.hash(password)).toMatch(/^\$argon2id/);
  });
  it("is shared by hashing and verifying", async () => {
    const gate = createPasswordHasher({ concurrency: 1, queueLength: 0, queueWaitMs: 100 });
    const running = gate.verify(REFERENCE, normalized("password"));
    await expect(gate.hash(password)).rejects.toMatchObject(busy);
    expect(await running).toBe(true);
  });
  it("does not lose a place when a stored hash is refused", async () => {
    const gate = createPasswordHasher({ concurrency: 1, queueLength: 0, queueWaitMs: 100 });
    for (let i = 0; i < 3; i++) await expect(gate.verify("broken", password)).rejects.toThrow("unsupported");
    expect(await gate.verify(REFERENCE, normalized("password"))).toBe(true);
  });
});
