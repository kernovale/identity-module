import { Buffer } from "node:buffer";
import type { IncomingMessage, ServerResponse } from "node:http";
import { Inject, type INestApplication, type OnApplicationBootstrap } from "@nestjs/common";
import { HttpAdapterHost } from "@nestjs/core";
import { setContext } from "./context.js";
import { OPTIONS, PATH, type IdentityHttpOptions } from "./options.js";
import { answerProblem, Refusal } from "./problems.js";
import { createClientAddress } from "./proxies.js";

/** Everything else under the path is denied before its body is read. */
const ROUTES: readonly string[] = ["/auth/register", "/auth/email-verification/resend", "/auth/email-verification/confirm"];
/** The longest valid request needs about 14 KiB: 2,048 characters of password and 254 of address, each escaped as 6 bytes. */
const BODY_LIMIT = 16_384;
/** What a client may still send after a refusal. Ending at once could lose the answer. */
const REST_LIMIT = 1_048_576;
const JSON_TYPE = /^application\/json[ \t]*(?:;[ \t]*charset=(?:utf-8|"utf-8")[ \t]*)?$/i;

type Incoming = IncomingMessage & { body?: unknown };

/** Undefined when it is longer than the limit. The rest is then read and thrown away. */
function readBody(request: IncomingMessage): Promise<Buffer | undefined> {
  return new Promise((done, fail) => {
    const chunks: Buffer[] = [];
    let size = 0;
    request.on("data", (chunk: Buffer) => {
      size += chunk.length;
      if (size <= BODY_LIMIT) chunks.push(chunk);
      else { chunks.length = 0; done(undefined); }
    });
    request.on("end", () => { done(Buffer.concat(chunks)); });
    request.on("error", fail);
  });
}

function parse(body: Buffer): unknown {
  try {
    return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(body));
  } catch {
    // Without the cause: its message repeats the input, which can be a password.
    throw new Refusal("VALIDATION_FAILED", { errors: [{ field: "body", reason: "MALFORMED" }] });
  }
}

export class IdentityHttp implements OnApplicationBootstrap {
  readonly #options: IdentityHttpOptions;
  readonly #path: string;
  readonly #host: HttpAdapterHost;
  readonly #clientAddress: (request: IncomingMessage) => string | undefined;
  #installed = false;

  constructor(@Inject(OPTIONS) options: IdentityHttpOptions, @Inject(PATH) path: string, @Inject(HttpAdapterHost) host: HttpAdapterHost) {
    this.#options = options;
    this.#path = path;
    this.#host = host;
    this.#clientAddress = createClientAddress(options.identity.configuration.trustedProxies);
  }

  install(app: INestApplication): void {
    if (this.#installed) throw new Error("useIdentityHttp was already called");
    this.#installed = true;
    app.use(this.#path, (request: Incoming, response: ServerResponse, next: () => void) => {
      this.#receive(request, response).then((accepted) => { if (accepted) next(); }).catch(next);
    });
  }

  /** Refuses the start instead of serving routes without the checks below. */
  onApplicationBootstrap(): void {
    const adapter = this.#host.httpAdapter as HttpAdapterHost["httpAdapter"] | undefined;
    // An application context for a command or a worker serves nothing.
    if (!adapter) return;
    if (!this.#installed) throw new Error("call useIdentityHttp(app) before the application starts");
    const { router } = adapter.getInstance<{ router?: { stack?: readonly { route?: { path?: unknown } }[] } }>();
    const served = new Set(router?.stack?.map(({ route }) => route?.path));
    if (adapter.getType() !== "express" || !ROUTES.every((route) => served.has(this.#path + route))) {
      throw new Error(`the identity routes are not served at ${this.#path}. They need Express, and a global prefix must exclude them`);
    }
  }

  /** True when the controllers may go on. */
  async #receive(request: Incoming, response: ServerResponse): Promise<boolean> {
    // Something of the Host answered already and still went on.
    if (response.headersSent) return false;
    response.setHeader("Cache-Control", "no-store");
    response.setHeader("X-Content-Type-Options", "nosniff");
    try {
      const address = this.#clientAddress(request);
      // Undefined when the client is gone already, or on a Unix socket, which has no address to count.
      if (address === undefined) { response.destroy(); return false; }
      setContext(request, address);
      if (request.method !== "POST" || !ROUTES.includes((request.url ?? "").replace(/\?.*$/s, ""))) throw new Refusal("RESOURCE_NOT_FOUND");
      if (!JSON_TYPE.test(request.headers["content-type"] ?? "") || (request.headers["content-encoding"] ?? "identity") !== "identity") {
        throw new Refusal("VALIDATION_FAILED", { status: 415 });
      }
      // Our limits would not hold, and waiting for the body would never end.
      if (request.readableDidRead) throw new Error("something read the body first. Call useIdentityHttp before any body parser");
      const body = await readBody(request);
      if (body === undefined) throw new Refusal("VALIDATION_FAILED", { status: 413 });
      // Later parsers see that the body was read and leave it alone.
      request.body = parse(body);
    } catch (error) {
      // The client went away while it was sending.
      if (!request.complete && request.destroyed) return false;
      answerProblem(error, request, response, this.#options.observe);
      let rest = 0;
      request.on("data", (chunk: Buffer) => { rest += chunk.length; if (rest > REST_LIMIT) request.destroy(); });
      return false;
    }
    return true;
  }
}

/**
 * Puts the checks of the identity routes in front of everything that reads a body. Call it once after
 * `NestFactory.create`, after CORS and security headers, and before any body parser.
 */
export function useIdentityHttp(app: INestApplication): void {
  app.get(IdentityHttp).install(app);
}
