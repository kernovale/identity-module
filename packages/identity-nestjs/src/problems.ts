import type { IncomingMessage, ServerResponse } from "node:http";
import { Catch, HttpException, Inject, type ArgumentsHost, type ExceptionFilter } from "@nestjs/common";
import { IdentityUnavailableError, type ValidationIssue } from "@kernovale/identity-core";
import { routeOf, traceIdOf } from "./context.js";
import { OPTIONS, type ErrorTrace, type IdentityHttpEvent, type IdentityHttpOptions } from "./options.js";
import { HostSessionsError } from "./transport.js";

/** `field` is never a name that the client made up, and no value is ever repeated. */
export interface FieldError {
  readonly field: "body" | "email" | "password" | "newPassword" | "proofToken" | "code" | "verificationAction" | "deviceName" | "deviceToken" | "refreshToken" | "limit" | "cursor";
  readonly reason: "REQUIRED" | "UNKNOWN_FIELD" | ValidationIssue["reason"];
}

/** The part of the error catalog (API-003) that is in use. */
const CATALOG = {
  VALIDATION_FAILED: [400, "Validation failed"],
  AUTHENTICATION_FAILED: [400, "Authentication failed"],
  INVALID_CHALLENGE: [400, "Invalid challenge"],
  ACCESS_TOKEN_EXPIRED: [401, "Access token expired"],
  SESSION_INVALID: [401, "Session invalid"],
  CSRF_REJECTED: [403, "Request rejected"],
  PERMISSION_DENIED: [403, "Permission denied"],
  RESOURCE_NOT_FOUND: [404, "Resource not found"],
  RATE_LIMIT_EXCEEDED: [429, "Too many requests"],
  INTERNAL_ERROR: [500, "Internal error"],
  IDENTITY_UNAVAILABLE: [503, "Service unavailable"],
} as const satisfies Record<string, readonly [number, string]>;
export type ProblemCode = keyof typeof CATALOG;

/** RFC 9457. */
export interface Problem {
  readonly type: string;
  readonly title: string;
  readonly status: number;
  readonly code: ProblemCode;
  readonly traceId: string;
  readonly retrySafe?: boolean;
  readonly errors?: readonly FieldError[];
}

/** An expected refusal on its way to the client. */
export class Refusal extends Error {
  override readonly name = "Refusal";
  constructor(readonly code: ProblemCode, readonly details: { readonly status?: 413 | 415; readonly errors?: readonly FieldError[]; readonly retryAfterSeconds?: number } = {}) { super(code); }
}

/** What `AccessGuard` throws on a route of the product, so that the exception filter of the Host answers it. `getResponse()` is the problem. */
export class IdentityAccessException extends HttpException {
  constructor(problem: Problem) { super(problem, problem.status); }
}

/** What a guard of the Host may answer here. Anything else from there is a mistake in its setup. */
const FROM_HOST: Readonly<Record<number, ProblemCode>> = { 403: "PERMISSION_DENIED", 429: "RATE_LIMIT_EXCEEDED", 503: "IDENTITY_UNAVAILABLE" };

const retrySafe = new WeakSet<IdentityUnavailableError>();
/** C4 of M3. Only for an error of the refresh itself: nothing was committed, so the same token still works. */
export function markRetry(error: unknown): void {
  if (error instanceof IdentityUnavailableError && error.reason !== "OUTCOME_UNKNOWN") retrySafe.add(error);
}

export function traceOf(error: unknown): ErrorTrace {
  const known: (Error & { readonly code?: unknown }) | undefined = error instanceof Error ? error : undefined;
  // Only the form of a SQLSTATE or a Node.js code, because anything can be in this field.
  const errorCode = typeof known?.code === "string" && /^(?:[0-9A-Z]{5}|E[A-Z_]{3,60})$/.test(known.code) ? known.code : undefined;
  return { error: known?.name ?? typeof error, ...(errorCode !== undefined && { errorCode }),
    frames: (known?.stack ?? "").split("\n").map((line) => line.trim()).filter((line) => /^at .+:\d+:\d+\)?$/.test(line)) };
}

function toRefusal(error: unknown, traceId: string): { readonly refusal: Refusal; readonly event?: IdentityHttpEvent } {
  if (error instanceof Refusal) return { refusal: error };
  if (error instanceof IdentityUnavailableError) return { refusal: new Refusal("IDENTITY_UNAVAILABLE"), event: { code: "IDENTITY_UNAVAILABLE", traceId, reason: error.reason } };
  if (error instanceof HostSessionsError) return { refusal: new Refusal("IDENTITY_UNAVAILABLE"), event: { code: "IDENTITY_UNAVAILABLE", traceId, reason: "HOST", ...traceOf(error.cause) } };
  const code = error instanceof HttpException ? FROM_HOST[error.getStatus()] : undefined;
  if (code === "IDENTITY_UNAVAILABLE") return { refusal: new Refusal(code), event: { code, traceId, reason: "HOST" } };
  if (code) return { refusal: new Refusal(code) };
  return { refusal: new Refusal("INTERNAL_ERROR"), event: { code: "INTERNAL_ERROR", traceId, ...traceOf(error) } };
}

/** A failing observer must not take the process down. */
export function report(observe: IdentityHttpOptions["observe"], event: IdentityHttpEvent): void {
  void Promise.resolve().then(() => observe(event)).catch(() => undefined);
}

/** Sets the headers and reports the event. The caller sends the problem. */
export function prepareProblem(error: unknown, request: IncomingMessage, response: ServerResponse, observe: IdentityHttpOptions["observe"]): Problem {
  const traceId = traceIdOf(request);
  const { refusal: { code, details }, event } = toRefusal(error, traceId);
  if (event) report(observe, event);
  const [standard, title] = CATALOG[code];
  const status = details.status ?? standard;
  if (!response.headersSent) {
    if (details.retryAfterSeconds !== undefined) response.setHeader("Retry-After", String(details.retryAfterSeconds));
    if (status === 401) response.setHeader("WWW-Authenticate", "Bearer");
    response.setHeader("Cache-Control", "no-store");
    response.setHeader("Content-Type", "application/problem+json");
  }
  return { type: `urn:kernovale:identity:error:${code.toLowerCase().replaceAll("_", "-")}`, title, status, code, traceId,
    ...(status === 503 && routeOf(request)?.tellsRetry && { retrySafe: retrySafe.has(error as IdentityUnavailableError) }), ...(details.errors && { errors: details.errors }) };
}

/** Called from the middleware and from the filter, so that every refusal looks the same. */
export function answerProblem(error: unknown, request: IncomingMessage, response: ServerResponse, observe: IdentityHttpOptions["observe"]): void {
  const problem = prepareProblem(error, request, response, observe);
  if (response.headersSent) return;
  response.statusCode = problem.status;
  response.end(JSON.stringify(problem));
}

@Catch()
export class ProblemFilter implements ExceptionFilter {
  readonly #options: IdentityHttpOptions;
  constructor(@Inject(OPTIONS) options: IdentityHttpOptions) { this.#options = options; }
  catch(error: unknown, host: ArgumentsHost): void {
    const http = host.switchToHttp();
    answerProblem(error, http.getRequest<IncomingMessage>(), http.getResponse<ServerResponse>(), this.#options.observe);
  }
}
