import { randomBytes } from "node:crypto";
import type { RateLimits } from "@kernovale/identity-core";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createDatabase, type TestDatabase } from "./support.js";

let db: TestDatabase;
let replicas: RateLimits[];
beforeAll(async () => {
  db = await createDatabase();
  replicas = [db.replica().rateLimits, db.replica().rateLimits];
});
afterAll(() => db.close());
const limits = (i = 0): RateLimits => replicas[i % 2] as RateLimits;
const allowedOf = (results: readonly { allowed: boolean }[]) => results.filter((r) => r.allowed).length;
// Long enough that no test crosses the edge of a window by accident.
const fixed = { limit: 3, windowSeconds: 31_536_000 };
const sliding = { limit: 3, windowSeconds: 3600, intervalSeconds: 0 };
const age = (id: Buffer, seconds: number) => db.query("UPDATE identity.rate_limit_attempts SET attempted_at = ARRAY(SELECT t - $2 * interval '1 second' FROM unnest(attempted_at) t) WHERE identifier_digest = $1", [id, seconds]);
const times = async (id: Buffer) => (await db.query<{ attempted_at: string[] }>("SELECT attempted_at::text[] FROM identity.rate_limit_attempts WHERE identifier_digest = $1", [id]))[0]?.attempted_at ?? [];

describe("fixed window", () => {
  it("admits exactly the limit, then says how long to wait", async () => {
    const id = randomBytes(32);
    for (let i = 0; i < 3; i++) expect(await limits(i).takeFixed("A", id, fixed)).toMatchObject({ allowed: true, retryAfterSeconds: 0 });
    const refused = await limits().takeFixed("A", id, fixed);
    expect(refused.allowed).toBe(false);
    const [row] = await db.query<{ count: number; left: number }>("SELECT count, extract(epoch FROM window_end - now())::float AS left FROM identity.rate_limit_buckets WHERE identifier_digest = $1", [id]);
    expect(row?.count).toBe(3);
    expect(Math.abs(refused.retryAfterSeconds - (row?.left ?? 0))).toBeLessThan(3);
    expect(Math.abs(refused.now.getTime() - Date.now())).toBeLessThan(5000);
  });
  it("separates scopes, identifiers and windows", async () => {
    const id = randomBytes(32);
    for (let i = 0; i < 4; i++) await limits().takeFixed("A", id, fixed);
    expect(await limits().takeFixed("B", id, fixed)).toMatchObject({ allowed: true });
    expect(await limits().takeFixed("A", randomBytes(32), fixed)).toMatchObject({ allowed: true });
    await db.query("UPDATE identity.rate_limit_buckets SET window_start = window_start - interval '1 year' WHERE identifier_digest = $1 AND scope = 'A'", [id]);
    expect(await limits().takeFixed("A", id, fixed)).toMatchObject({ allowed: true });
  });
  it.each(["read committed", "repeatable read"])("is exact for 60 simultaneous requests on two replicas, with the database default %s", async (isolation) => {
    await db.query(`ALTER DATABASE ${db.name} SET default_transaction_isolation = '${isolation}'`);
    const pair = [db.replica().rateLimits, db.replica().rateLimits];
    const id = randomBytes(32);
    expect(allowedOf(await Promise.all(Array.from({ length: 60 }, (_, i) => (pair[i % 2] as RateLimits).takeFixed("A", id, { ...fixed, limit: 30 }))))).toBe(30);
    expect(allowedOf(await Promise.all(Array.from({ length: 40 }, (_, i) => (pair[i % 2] as RateLimits).takeSliding("A", id, { ...sliding, limit: 10 }))))).toBe(10);
    await db.query(`ALTER DATABASE ${db.name} RESET default_transaction_isolation`);
  });
});

describe("sliding window", () => {
  it("admits again when the oldest entry leaves the window, not at a fixed edge", async () => {
    const id = randomBytes(32);
    await limits().takeSliding("A", id, sliding);
    await age(id, 3000);
    await limits().takeSliding("A", id, sliding);
    await limits().takeSliding("A", id, sliding);
    const refused = await limits().takeSliding("A", id, sliding);
    expect(refused).toMatchObject({ allowed: false, entry: "" });
    expect(refused.retryAfterSeconds).toBeGreaterThan(590);
    expect(refused.retryAfterSeconds).toBeLessThanOrEqual(600);
    await age(id, 601);
    expect(await limits().takeSliding("A", id, sliding)).toMatchObject({ allowed: true });
    expect(await limits().takeSliding("A", id, sliding)).toMatchObject({ allowed: false });
    expect(await times(id)).toHaveLength(3);
  });
  it("keeps the interval between two entries", async () => {
    const id = randomBytes(32);
    const rule = { limit: 5, windowSeconds: 3600, intervalSeconds: 60 };
    expect(await limits().takeSliding("A", id, rule)).toMatchObject({ allowed: true });
    await age(id, 30);
    const refused = await limits().takeSliding("A", id, rule);
    expect(refused.allowed).toBe(false);
    expect(refused.retryAfterSeconds).toBeGreaterThan(25);
    expect(refused.retryAfterSeconds).toBeLessThanOrEqual(30);
    await age(id, 30);
    expect(await limits().takeSliding("A", id, rule)).toMatchObject({ allowed: true });
  });
  it("is not changed by a refusal", async () => {
    const id = randomBytes(32);
    for (let i = 0; i < 3; i++) await limits().takeSliding("A", id, sliding);
    const before = await db.query("SELECT * FROM identity.rate_limit_attempts WHERE identifier_digest = $1", [id]);
    for (let i = 0; i < 5; i++) await limits().takeSliding("A", id, sliding);
    expect(await db.query("SELECT * FROM identity.rate_limit_attempts WHERE identifier_digest = $1", [id])).toEqual(before);
  });
  it("admits one of many simultaneous requests when an interval applies", async () => {
    const id = randomBytes(32);
    const results = await Promise.all(Array.from({ length: 30 }, (_, i) => limits(i).takeSliding("A", id, { limit: 5, windowSeconds: 3600, intervalSeconds: 60 })));
    expect(allowedOf(results)).toBe(1);
  });
  it("gives back exactly the entry it took", async () => {
    const id = randomBytes(32);
    const taken = [];
    for (let i = 0; i < 3; i++) taken.push(await limits().takeSliding("A", id, sliding));
    const before = await times(id);
    await limits().giveBackSliding("A", id, taken[1]?.entry ?? "");
    expect(await times(id)).toEqual([before[0], before[2]]);
    await limits().giveBackSliding("A", id, taken[1]?.entry ?? "");
    expect(await times(id)).toHaveLength(2);
    expect(await limits().takeSliding("A", id, sliding)).toMatchObject({ allowed: true });
    expect(await limits().takeSliding("A", id, sliding)).toMatchObject({ allowed: false });
  });
  it("gives back one of two entries with the same time", async () => {
    const id = randomBytes(32);
    const { entry } = await limits().takeSliding("A", id, sliding);
    await db.query("UPDATE identity.rate_limit_attempts SET attempted_at = attempted_at || attempted_at WHERE identifier_digest = $1", [id]);
    await limits().giveBackSliding("A", id, entry);
    expect(await times(id)).toHaveLength(1);
    await limits().giveBackSliding("A", id, entry);
    expect(await times(id)).toHaveLength(0);
    expect(await limits().takeSliding("A", id, { ...sliding, intervalSeconds: 60 })).toMatchObject({ allowed: true });
  });
  it("gives back all of many simultaneous entries", async () => {
    const id = randomBytes(32);
    const taken = await Promise.all(Array.from({ length: 10 }, (_, i) => limits(i).takeSliding("A", id, { ...sliding, limit: 10 })));
    await Promise.all(taken.map(({ entry }, i) => limits(i).giveBackSliding("A", id, entry)));
    expect(await times(id)).toEqual([]);
  });
});
