import process from "node:process";
import { checkConfiguration } from "@kernovale/identity-core";
import { createMailWorker, createSmtpSender } from "@kernovale/identity-node";
import { createPersistence } from "@kernovale/identity-prisma";
import { identitySettings, keys, log, refuseStart, required, smtpSettings } from "./settings.js";

async function start(): Promise<void> {
  const configuration = checkConfiguration(identitySettings());
  const mail = createSmtpSender(smtpSettings());
  const outbox = keys("IDENTITY_OUTBOX_KEYS");
  const persistence = createPersistence({ connectionString: required("IDENTITY_DATABASE_URL") });
  try {
    const worker = await createMailWorker(configuration, { queue: persistence.outbox, checks: [persistence.check], keys: outbox, mail, observe: log });
    worker.start();
    // Allow 60 seconds before the process is killed, or a mail can be sent twice.
    const stop = () => { void worker.stop().then(() => persistence.close()).then(() => { log({ code: "WORKER_STOPPED" }); }); };
    process.once("SIGTERM", stop).once("SIGINT", stop);
    log({ code: "WORKER_STARTED", fingerprint: worker.fingerprint });
  } catch (error) {
    await persistence.close();
    throw error;
  }
}
await start().catch(refuseStart);
