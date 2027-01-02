// A separate worker process, so that tests can kill it with SIGKILL.
import { createSecretKey } from "node:crypto";
import { PrismaPg } from "@prisma/adapter-pg";
import { PrismaClient } from "../../sp-002/identity/generated/client.ts";
import { SecretCipher } from "../../sp-005/src/secrets.ts";
import { httpDelivery } from "../src/http-delivery.ts";
import { claim, connectionOptions, OutboxWorker, type WorkerPolicy } from "../src/outbox.ts";

const env = (name: string): string => {
  const value = process.env[name];
  if (!value) throw new Error(`${name} is required`);
  return value;
};
const db = new PrismaClient({ adapter: new PrismaPg({ connectionString: env("WORKER_DB"), options: connectionOptions() }) });
const policy = JSON.parse(env("WORKER_POLICY")) as WorkerPolicy;
const cipher = new SecretCipher("outbox-payload", [{ id: "k1", state: "ACTIVE", key: createSecretKey(Buffer.from(env("WORKER_KEY"), "hex")) }]);

if (process.env["WORKER_MODE"] === "claim-only") {
  const claimed = await claim(db, policy);
  process.stdout.write(`claimed ${String(claimed.length)}\n`);
  setInterval(() => undefined, 1000); // Hold the lease until killed.
} else {
  const worker = new OutboxWorker(db, cipher, httpDelivery(env("WORKER_SINK")), policy);
  worker.start();
  process.stdout.write("started\n");
  process.once("SIGTERM", () => { void worker.stop().then(() => db.$disconnect()); });
}
