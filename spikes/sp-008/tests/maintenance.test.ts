import { randomUUID } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { purge } from "../src/outbox.ts";
import { registerPending } from "../src/registration.ts";
import { cipher, createFixture, type Fixture } from "./support.ts";

let f: Fixture;
beforeAll(async () => { f = await createFixture(); });
afterAll(() => f.close());

const finished = async (status: string, age: string) => {
  const id = randomUUID();
  await f.test.query("admin", `INSERT INTO identity.outbox_messages (message_id, type, status, next_attempt_at, created_at, expires_at, completed_at)
    VALUES ($1, 'T', $2, now(), now(), now(), now() - $3::interval)`, [id, status, age]);
  return id;
};

describe("retention", () => {
  it("deletes only finished messages older than seven days, in batches", async () => {
    const old = await Promise.all(["DELIVERED", "FAILED", "EXPIRED", "CANCELLED", "DELIVERED"].map((s) => finished(s, "7 days 1 minute")));
    const recent = await finished("DELIVERED", "6 days 23 hours");
    const { messageId: open } = await registerPending(f.db, cipher, "open@example.test");
    await f.test.query("admin", "UPDATE identity.outbox_messages SET created_at = now() - interval '30 days' WHERE message_id = $1", [open]);
    expect(await purge(f.maintenance, 7, 2)).toBe(old.length);
    const { rows } = await f.test.query("admin", "SELECT message_id FROM identity.outbox_messages");
    expect(rows.map((r: { message_id: string }) => r.message_id).sort()).toEqual([recent, open].sort());
    expect(await purge(f.maintenance)).toBe(0);
  });

  it("can run twice at the same time", async () => {
    await Promise.all(Array.from({ length: 20 }, () => finished("DELIVERED", "8 days")));
    const counts = await Promise.all([purge(f.maintenance, 7, 3), purge(f.maintenance, 7, 3)]);
    expect((await f.test.query("admin", "SELECT 1 FROM identity.outbox_messages WHERE completed_at < now() - interval '7 days'")).rowCount).toBe(0);
    expect(counts[0]! + counts[1]!).toBe(20);
  });

  it.each([0, -1, 1.5, Number.NaN])("refuses a retention of %s days", async (days) => {
    await expect(purge(f.maintenance, days)).rejects.toThrow(RangeError);
  });
});

describe("rights", () => {
  const denied = { code: "P2010" };
  it("lets the maintenance role neither read payloads nor write", async () => {
    await expect(f.maintenance.$queryRaw`SELECT payload_ciphertext FROM identity.outbox_messages`).rejects.toMatchObject(denied);
    await expect(f.maintenance.$executeRaw`UPDATE identity.outbox_messages SET status = 'PENDING'`).rejects.toMatchObject(denied);
    await expect(f.maintenance.$queryRaw`SELECT 1 FROM identity.accounts`).rejects.toMatchObject(denied);
    await expect(f.maintenance.$queryRaw`SELECT message_id, status, completed_at FROM identity.outbox_messages`).resolves.toBeDefined();
  });

  it("does not let the runtime role delete messages", async () => {
    await expect(f.db.$executeRaw`DELETE FROM identity.outbox_messages`).rejects.toMatchObject(denied);
  });

  it("refuses a finished message that keeps its payload", async () => {
    const { messageId } = await registerPending(f.db, cipher, "keeps@example.test");
    await expect(f.test.query("admin", "UPDATE identity.outbox_messages SET status = 'DELIVERED', completed_at = now() WHERE message_id = $1", [messageId]))
      .rejects.toMatchObject({ code: "23514", constraint: "outbox_messages_purged_check" });
  });
});
