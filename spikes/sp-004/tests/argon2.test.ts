import { argon2Sync } from "node:crypto";
import * as reference from "argon2";
import { describe, expect, it, vi } from "vitest";
import { KdfGate, KdfOverloadedError } from "../src/kdf-gate.ts";
import { hashPassword, needsRehash, normalizeForLogin, parsePhc, POLICY, preparePassword, verifyPassword } from "../src/password.ts";

const PASSWORD = normalizeForLogin("correct horse battery staple")!;
const none = new Set<string>();

describe("algorithm", () => {
  it("matches the Argon2id vector in RFC 9106, section 5.3", () => {
    const tag = argon2Sync("argon2id", { message: Buffer.alloc(32, 1), nonce: Buffer.alloc(16, 2), secret: Buffer.alloc(8, 3),
      associatedData: Buffer.alloc(12, 4), parallelism: 4, tagLength: 32, memory: 32, passes: 3 });
    expect(tag.toString("hex")).toBe("0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659");
  });

  it("uses exactly the approved parameters", async () => {
    const phc = await hashPassword(PASSWORD);
    expect(phc).toMatch(/^\$argon2id\$v=19\$m=65536,t=3,p=4\$/);
    const { salt, tag } = parsePhc(phc);
    expect([salt.length, tag.length]).toEqual([16, 32]);
  });

  it("interoperates with the argon2 package in both directions", async () => {
    expect(await reference.verify(await hashPassword(PASSWORD), PASSWORD)).toBe(true);
    const theirs = await reference.hash(PASSWORD, { type: reference.argon2id, memoryCost: 65_536, timeCost: 3, parallelism: 4 });
    expect(await verifyPassword(theirs, PASSWORD)).toBe(true);
    expect(await verifyPassword(theirs, normalizeForLogin(`${PASSWORD} `)!)).toBe(false);
  });

  it("salts every hash and rejects a tampered tag", async () => {
    const [one, two] = await Promise.all([hashPassword(PASSWORD), hashPassword(PASSWORD)]);
    expect(one).not.toBe(two);
    const at = one.length - 10;
    const tampered = one.slice(0, at) + (one[at] === "A" ? "B" : "A") + one.slice(at + 1);
    expect(await verifyPassword(tampered, PASSWORD)).toBe(false);
  });

  it("asks for a rehash only when parameters differ", async () => {
    expect(needsRehash(await hashPassword(PASSWORD))).toBe(false);
    for (const change of [{ passes: 2 }, { memoryKiB: 32_768 }, { parallelism: 2 }]) {
      const old = await hashPassword(PASSWORD, { ...POLICY, ...change });
      expect(await verifyPassword(old, PASSWORD)).toBe(true);
      expect(needsRehash(old)).toBe(true);
    }
    const base = { type: reference.argon2id, memoryCost: 65_536, timeCost: 3, parallelism: 4 } as const;
    expect(needsRehash(await reference.hash(PASSWORD, { ...base, hashLength: 24 }))).toBe(true);
    expect(needsRehash(await reference.hash(PASSWORD, { ...base, salt: Buffer.alloc(12, 1) }))).toBe(true);
  });

  it.each([
    ["argon2i", "$argon2i$v=19$m=65536,t=3,p=4$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"],
    ["old version", "$argon2id$v=16$m=65536,t=3,p=4$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"],
    ["huge memory", "$argon2id$v=19$m=131073,t=3,p=4$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"],
    ["many passes", "$argon2id$v=19$m=65536,t=5,p=4$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"],
    ["many lanes", "$argon2id$v=19$m=65536,t=3,p=5$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"],
    ["non-canonical base64", "$argon2id$v=19$m=65536,t=3,p=4$AAAAAAAAAAAAAAAAAAAAAB$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"],
    ["empty", ""],
  ])("refuses a stored hash with %s before doing any work", async (_name, phc) => {
    await expect(verifyPassword(phc, PASSWORD)).rejects.toThrow();
  });
});

describe("password policy", () => {
  it.each([[14, "TOO_SHORT"], [15, true], [128, true], [129, "TOO_LONG"]] as const)("%i code points", (length, expected) => {
    for (const unit of ["a", "密", "😀"]) {
      const result = preparePassword(unit.repeat(length), none);
      expect(result.ok ? true : result.reason).toBe(expected);
    }
  });
  it("counts and hashes the NFC form, so both spellings are one password", async () => {
    const decomposed = "e\u0301".repeat(15);
    const composed = "\u00e9".repeat(15);
    const [a, b] = [preparePassword(decomposed, none), preparePassword(composed, none)];
    expect(a).toEqual(b);
    const hash = await hashPassword((a as { value: typeof PASSWORD }).value);
    expect(await verifyPassword(hash, normalizeForLogin(decomposed)!)).toBe(true);
    expect(await verifyPassword(hash, normalizeForLogin(composed)!)).toBe(true);
    expect(preparePassword("e\u0301".repeat(14), none)).toEqual({ ok: false, reason: "TOO_SHORT" });
  });
  it("keeps surrounding spaces", () => {
    expect(preparePassword(`  ${"a".repeat(13)}`, none)).toEqual({ ok: true, value: `  ${"a".repeat(13)}` });
  });
  it("rejects lone surrogates and oversized input", () => {
    expect(preparePassword(`\ud800${"a".repeat(20)}`, none)).toEqual({ ok: false, reason: "MALFORMED" });
    expect(preparePassword("a".repeat(1_000_000), none)).toEqual({ ok: false, reason: "TOO_LONG" });
  });
  it("applies the blocklist without case sensitivity", () => {
    expect(preparePassword("PasswordPassword", new Set(["passwordpassword"]))).toEqual({ ok: false, reason: "BLOCKLISTED" });
  });
});

describe("KDF gate", () => {
  const gate = () => new KdfGate({ concurrency: 2, queue: 3, maxWaitMs: 1000 });
  it("never exceeds its concurrency, and rejects beyond the queue at once", async () => {
    const g = gate();
    let active = 0;
    let peak = 0;
    const job = () => g.run(async () => { peak = Math.max(peak, ++active); await new Promise((r) => setTimeout(r, 20)); active--; });
    const results = await Promise.allSettled(Array.from({ length: 10 }, job));
    expect(peak).toBe(2);
    expect(results.filter((r) => r.status === "fulfilled")).toHaveLength(5);
    for (const r of results) if (r.status === "rejected") expect(r.reason).toBeInstanceOf(KdfOverloadedError);
    expect(g.load).toEqual({ running: 0, queued: 0 });
  });
  it("releases the slot when work fails", async () => {
    const g = gate();
    await expect(g.run(() => Promise.reject(new Error("boom")))).rejects.toThrow("boom");
    expect(g.load).toEqual({ running: 0, queued: 0 });
  });
  it("does not let the timer of a started job remove another waiter", async () => {
    vi.useFakeTimers();
    try {
      const g = new KdfGate({ concurrency: 1, queue: 2, maxWaitMs: 60 });
      const hold = (ms: number) => () => new Promise<string>((r) => setTimeout(() => r("done"), ms));
      const first = g.run(hold(20));
      const second = g.run(hold(80)); // starts at 20 ms and outlives its own wait limit
      await vi.advanceTimersByTimeAsync(45);
      const third = g.run(hold(1)); // queued at 45 ms, limit at 105 ms, starts at 100 ms
      const all = Promise.allSettled([first, second, third]);
      await vi.advanceTimersByTimeAsync(200);
      expect((await all).map((r) => r.status)).toEqual(["fulfilled", "fulfilled", "fulfilled"]);
    } finally {
      vi.useRealTimers();
    }
  });
  it.each([0, NaN, Infinity, 1.5])("refuses a wait limit of %d", (maxWaitMs) => {
    expect(() => new KdfGate({ concurrency: 1, queue: 1, maxWaitMs })).toThrow(RangeError);
  });
  it("gives up on a waiter after the limit and stays usable", async () => {
    const g = new KdfGate({ concurrency: 1, queue: 1, maxWaitMs: 20 });
    const slow = g.run(() => new Promise((r) => setTimeout(r, 80)));
    await expect(g.run(async () => "late")).rejects.toBeInstanceOf(KdfOverloadedError);
    await slow;
    await expect(g.run(async () => "next")).resolves.toBe("next");
  });
});
