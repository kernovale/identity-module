import type * as crypto from "node:crypto";
import { expect, it, vi } from "vitest";
import { createPasswordHasher } from "../src/hashing.js";
import { normalized } from "./support.js";

const control = vi.hoisted(() => ({ fail: false }));
vi.mock("node:crypto", async (original) => {
  const real = await original<typeof crypto>();
  return { ...real, argon2: (...[algorithm, parameters, done]: Parameters<typeof real.argon2>) => {
    if (control.fail) setImmediate(() => { done(new Error("out of memory"), Buffer.alloc(0)); }); else real.argon2(algorithm, parameters, done);
  } };
});
const password = normalized("correct horse battery");

it("treats a failing Argon2 as an outage, and frees the place", async () => {
  const hasher = createPasswordHasher({ concurrency: 1, queueLength: 0, queueWaitMs: 100 });
  const hash = await hasher.hash(password);
  control.fail = true;
  for (const call of [() => hasher.hash(password), () => hasher.verify(hash, password)]) await expect(call()).rejects.toMatchObject({ name: "IdentityUnavailableError", reason: "HASHING_BUSY" });
  control.fail = false;
  expect(await hasher.verify(hash, password)).toBe(true);
});
it("stops the timer of a waiter that got its place", async () => {
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
  try {
    const hasher = createPasswordHasher({ concurrency: 1, queueLength: 1, queueWaitMs: 2000 });
    const both = [hasher.hash(password), hasher.hash(password)];
    expect(vi.getTimerCount()).toBe(1);
    await both[0];
    expect(vi.getTimerCount()).toBe(0);
    await both[1];
  } finally {
    vi.useRealTimers();
  }
});
