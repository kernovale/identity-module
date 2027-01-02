import "reflect-metadata";
import type { Server } from "node:http";
import process from "node:process";
import { NestFactory } from "@nestjs/core";
import { createIdentity } from "@kernovale/identity-core";
import { useIdentityHttp } from "@kernovale/identity-nestjs";
import { createNodeSecurity } from "@kernovale/identity-node";
import { createPersistence } from "@kernovale/identity-prisma";
import { AppModule } from "./app.module.js";
import { identitySettings, keys, log, refuseStart, required, signingKeys, webClient } from "./settings.js";

async function start(): Promise<void> {
  const input = identitySettings();
  const ring = { outbox: keys("IDENTITY_OUTBOX_KEYS"), rateLimit: keys("IDENTITY_RATE_LIMIT_KEYS"), accessToken: signingKeys("IDENTITY_ACCESS_TOKEN_KEYS"), ...(input.verification?.mode === "OTP" && { emailCode: keys("IDENTITY_EMAIL_CODE_KEYS") }) };
  // Never migrates. The README names the steps that come before.
  const persistence = createPersistence({ connectionString: required("IDENTITY_DATABASE_URL"), observe: log });
  try {
    let workerFingerprint = "";
    const identity = await createIdentity(input, (configuration) => {
      const security = createNodeSecurity(configuration, { keys: ring });
      workerFingerprint = security.workerFingerprint;
      return { ...security, unitOfWork: persistence.unitOfWork, rateLimits: persistence.rateLimits, sessionAccess: persistence.sessionAccess, refusals: persistence.refusals, checks: [...security.checks, persistence.check], observe: log };
    });
    const web = webClient();
    const app = await NestFactory.create(AppModule.create(identity, web), { abortOnError: false, logger: ["warn", "error"] });
    (app.getHttpAdapter().getInstance() as { disable(name: string): void }).disable("x-powered-by");
    // Only for browsers that call this API directly. Never "*". The module checks the origin itself as well.
    if (web?.profile === "BROWSER_COOKIE") {
      app.enableCors({ origin: [...web.allowedOrigins], credentials: true, methods: ["GET", "POST"], allowedHeaders: ["Content-Type", "Authorization", "X-Identity-CSRF"], exposedHeaders: ["Retry-After"] });
    }
    // CORS and security headers of the product come before this line, body parsers after it.
    useIdentityHttp(app);
    await app.listen(Number(required("PORT")), required("HOST"));
    // No new requests, finish the running ones, then close the database.
    const stop = () => {
      // Node.js would wait forever for a client that sent half a request. A registration with a slow database can need several seconds.
      // Allow 20 seconds before the process is killed.
      setTimeout(() => { (app.getHttpServer() as Server).closeAllConnections(); }, 15_000).unref();
      void app.close().then(() => persistence.close()).then(() => { log({ code: "API_STOPPED" }); });
    };
    process.once("SIGTERM", stop).once("SIGINT", stop);
    log({ code: "API_STARTED", port: Number(new URL(await app.getUrl()).port), fingerprint: identity.fingerprint, workerFingerprint });
  } catch (error) {
    await persistence.close();
    throw error;
  }
}
await start().catch(refuseStart);
