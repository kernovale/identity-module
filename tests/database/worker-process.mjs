// A worker as its own process, from the built packages. Settings arrive as JSON in the environment.
import { Buffer } from "node:buffer";
import console from "node:console";
import process from "node:process";
import { checkConfiguration } from "../../packages/identity-core/dist/index.js";
import { createMailWorker, createSmtpSender } from "../../packages/identity-node/dist/index.js";
import { createPersistence } from "../../packages/identity-prisma/dist/index.js";

const { connectionString, port, key, outbox } = JSON.parse(process.env.WORKER_SETTINGS);
const persistence = createPersistence({ connectionString });
const worker = await createMailWorker(checkConfiguration({ verification: { mode: "OTP" }, mfa: { mode: "DISABLED" }, accessTokens: { issuer: "https://identity.example.test", audience: "product" }, productWords: ["Kernovale"], trustedProxies: "none", outbox }), {
  queue: persistence.outbox, checks: [persistence.check], keys: [{ ...key, key: Buffer.from(key.key, "hex") }],
  mail: createSmtpSender({ host: "127.0.0.1", port, security: "NONE", sender: { name: "Kernovale", address: "no-reply@kernovale.test" } }),
  observe: ({ code }) => { console.log(code); },
});
worker.start();
process.once("SIGTERM", () => { void worker.stop().then(() => persistence.close()).then(() => { console.log("STOPPED"); }); });
console.log("STARTED");
