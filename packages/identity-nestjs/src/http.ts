import { Buffer } from "node:buffer";
import type { IncomingMessage, ServerResponse } from "node:http";
import { Inject, type INestApplication, type OnApplicationBootstrap } from "@nestjs/common";
import { HttpAdapterHost } from "@nestjs/core";
import type { CsrfProtectedOperation, RequestContext, VerifiedPrincipal } from "@kernovale/identity-core";
import { contextOf, hasContext, setContext, setRoute, traceIdOf } from "./context.js";
import { OPTIONS, PATH, type IdentityHttpOptions } from "./options.js";
import { answerProblem, prepareProblem, Refusal, report, traceOf, type Problem } from "./problems.js";
import { createClientAddress } from "./proxies.js";
import { askHost, bearerOf, checkTransport, passesCsrf, routesOf, type Route, type TransportProfile } from "./transport.js";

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

/** Waits for the end, because an answer before it can get lost. */
function discardBody(request: IncomingMessage): Promise<void> {
  return new Promise((done, fail) => {
    let size = 0;
    request.on("data", (chunk: Buffer) => { size += chunk.length; if (size > REST_LIMIT) request.destroy(); });
    request.on("end", done);
    request.on("close", () => { fail(new Error("the request did not end")); });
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

/** No body at all, which is something else than an empty one. */
const hasBody = ({ headers }: IncomingMessage) => headers["transfer-encoding"] !== undefined || Number(headers["content-length"] ?? 0) > 0;
const SAFE: readonly unknown[] = ["GET", "HEAD", "OPTIONS"];

/** One mount: a path with one transport profile. */
export class IdentityHttp implements OnApplicationBootstrap {
  readonly #options: IdentityHttpOptions;
  readonly #path: string;
  readonly #host: HttpAdapterHost;
  readonly #clientAddress: (request: IncomingMessage) => string | undefined;
  readonly #routes: readonly Route[];
  readonly #received = new WeakSet<IncomingMessage>();
  #installed = false;

  constructor(@Inject(OPTIONS) options: IdentityHttpOptions, @Inject(PATH) path: string, @Inject(HttpAdapterHost) host: HttpAdapterHost) {
    checkTransport(options.transport);
    this.#options = options;
    this.#routes = routesOf(options.transport.profile);
    this.#path = path;
    this.#host = host;
    this.#clientAddress = createClientAddress(options.identity.configuration.trustedProxies);
  }

  get profile(): TransportProfile { return this.#options.transport.profile; }
  get path(): string { return this.#path; }
  get identity(): IdentityHttpOptions["identity"] { return this.#options.identity; }
  /** True for a request under the path of this mount. */
  received(request: IncomingMessage): boolean { return this.#received.has(request); }

  /** SES-001, for the routes of this mount and of the product. Throws every refusal. */
  async authenticate(request: IncomingMessage): Promise<VerifiedPrincipal> {
    const { identity, transport } = this.#options;
    const inBff = transport.profile === "WEB_BFF";
    if (inBff && !SAFE.includes(request.method)) this.#requireCsrf(request, "PRODUCT");
    const token = inBff ? await askHost(() => transport.sessions.accessToken(request, this.#contextFor(request))) : bearerOf(request);
    const result = await identity.sessions.authenticate(token ?? "");
    if (result.ok) return result.value;
    // The browser of a BFF has nothing that it could refresh.
    throw new Refusal(inBff ? "SESSION_INVALID" : result.error.code);
  }

  /** For a route of the product: everything but sending the answer. */
  refuse(error: unknown, request: IncomingMessage, response: ServerResponse): Problem {
    return prepareProblem(error, request, response, this.#options.observe);
  }

  /** Never throws, because the product has done its work. */
  async recordActivity(principal: VerifiedPrincipal, request: IncomingMessage): Promise<void> {
    try {
      await this.#options.identity.sessions.recordActivity(principal);
    } catch (error) {
      report(this.#options.observe, { code: "ACTIVITY_NOT_RECORDED", traceId: traceIdOf(request), ...traceOf(error) });
    }
  }

  /** The routes of the product do not pass `#receive`. */
  #contextFor(request: IncomingMessage): RequestContext {
    if (hasContext(request)) return contextOf(request);
    const ipAddress = this.#clientAddress(request);
    if (ipAddress === undefined) throw new Error("a request without a client address");
    // Kept, so that the answer and the events carry the same trace ID.
    setContext(request, ipAddress);
    return contextOf(request);
  }

  #requireCsrf(request: IncomingMessage, operation: CsrfProtectedOperation): void {
    const { identity, transport } = this.#options;
    if (transport.profile === "NATIVE_TOKEN" ? request.headers.origin === undefined : passesCsrf(request, transport.allowedOrigins)) return;
    identity.audit.countCsrfRejection(operation);
    throw new Refusal("CSRF_REJECTED");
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
    if (adapter.getType() !== "express" || !this.#routes.every(({ path }) => served.has(this.#path + path))) {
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
      this.#received.add(request);
      const path = (request.url ?? "").replace(/\?.*$/s, "");
      const route = this.#routes.find((item) => item.path === path && item.method === request.method);
      if (!route) throw new Refusal("RESOURCE_NOT_FOUND");
      setRoute(request, route);
      // Before the body: a form of a foreign page would otherwise get 415 and never be counted. No browser belongs to a native mount.
      if (this.profile === "NATIVE_TOKEN") this.#requireCsrf(request, "NATIVE");
      else if (route.csrf) this.#requireCsrf(request, route.csrf);
      if (route.body === "NONE") {
        // A parser of the Host would read it before anyone is signed in and answer its errors itself.
        if (hasBody(request) && !request.readableEnded) await discardBody(request);
        return true;
      }
      if (route.body === "OPTIONAL" && !hasBody(request)) { request.body = {}; return true; }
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
  const mounts = app.get<IdentityHttp, IdentityHttp>(IdentityHttp, { strict: false, each: true });
  const paths = mounts.map(({ path }) => `${path.toLowerCase()}/`);
  if (paths.some((path, at) => paths.some((other, index) => index !== at && other.startsWith(path)))) throw new Error("no identity path may lie inside another");
  if (new Set(mounts.map(({ profile }) => profile)).size < mounts.length) throw new Error("every identity mount needs its own transport profile");
  if (new Set(mounts.map(({ identity }) => identity)).size > 1) throw new Error("every identity mount needs the same identity");
  for (const mount of mounts) mount.install(app);
}
