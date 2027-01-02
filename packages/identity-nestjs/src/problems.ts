import type { IncomingMessage, ServerResponse } from "node:http";
import { Catch, HttpException, Inject, type ArgumentsHost, type ExceptionFilter } from "@nestjs/common";
import { IdentityUnavailableError, type ValidationIssue } from "@kernovale/identity-core";
import { traceIdOf } from "./context.js";
import { OPTIONS, type IdentityHttpEvent, type IdentityHttpOptions } from "./options.js";

/** `field` is never a name that the client made up, and no value is ever repeated. */
export interface FieldError {
  readonly field: "body" | "email" | "password" | "newPassword" | "proofToken" | "code" | "verificationAction" | "deviceName" | "limit" | "cursor";
  readonly reason: "REQUIRED" | "UNKNOWN_FIELD" | ValidationIssue["reason"];
}

/** The part of the error catalog (API-003) that M2 uses. */
const CATALOG = {
  VALIDATION_FAILED: [400, "Validation failed"],
  AUTHENTICATION_FAILED: [400, "Authentication failed"],
  INVALID_CHALLENGE: [400, "Invalid challenge"],
  PERMISSION_DENIED: [403, "Permission denied"],
  RESOURCE_NOT_FOUND: [404, "Resource not found"],
  RATE_LIMIT_EXCEEDED: [429, "Too many requests"],
  INTERNAL_ERROR: [500, "Internal error"],
  IDENTITY_UNAVAILABLE: [503, "Service unavailable"],
} as const satisfies Record<string, readonly [number, string]>;
export type ProblemCode = keyof typeof CATALOG;

/** An expected refusal on its way to the client. */
export class Refusal extends Error {
  override readonly name = "Refusal";
  constructor(readonly code: ProblemCode, readonly details: { readonly status?: 413 | 415; readonly errors?: readonly FieldError[]; readonly retryAfterSeconds?: number } = {}) { super(code); }
}

/** What a guard of the Host may answer here. Anything else from there is a mistake in its setup. */
const FROM_HOST: Readonly<Record<number, ProblemCode>> = { 403: "PERMISSION_DENIED", 429: "RATE_LIMIT_EXCEEDED", 503: "IDENTITY_UNAVAILABLE" };

function toRefusal(error: unknown, traceId: string): { readonly refusal: Refusal; readonly event?: IdentityHttpEvent } {
  if (error instanceof Refusal) return { refusal: error };
  if (error instanceof IdentityUnavailableError) return { refusal: new Refusal("IDENTITY_UNAVAILABLE"), event: { code: "IDENTITY_UNAVAILABLE", traceId, reason: error.reason } };
  const code = error instanceof HttpException ? FROM_HOST[error.getStatus()] : undefined;
  if (code === "IDENTITY_UNAVAILABLE") return { refusal: new Refusal(code), event: { code, traceId, reason: "HOST" } };
  if (code) return { refusal: new Refusal(code) };
  const known: (Error & { readonly code?: unknown }) | undefined = error instanceof Error ? error : undefined;
  // Only the form of a SQLSTATE or a Node.js code, because anything can be in this field.
  const errorCode = typeof known?.code === "string" && /^(?:[0-9A-Z]{5}|E[A-Z_]{3,60})$/.test(known.code) ? known.code : undefined;
  return { refusal: new Refusal("INTERNAL_ERROR"), event: { code: "INTERNAL_ERROR", traceId, error: known?.name ?? typeof error, ...(errorCode !== undefined && { errorCode }),
    frames: (known?.stack ?? "").split("\n").map((line) => line.trim()).filter((line) => /^at .+:\d+:\d+\)?$/.test(line)) } };
}

/** RFC 9457. Called from the middleware and from the filter, so that every refusal looks the same. */
export function answerProblem(error: unknown, request: IncomingMessage, response: ServerResponse, observe: IdentityHttpOptions["observe"]): void {
  const traceId = traceIdOf(request);
  const { refusal: { code, details }, event } = toRefusal(error, traceId);
  const [standard, title] = CATALOG[code];
  const status = details.status ?? standard;
  if (!response.headersSent) {
    if (details.retryAfterSeconds !== undefined) response.setHeader("Retry-After", String(details.retryAfterSeconds));
    response.statusCode = status;
    response.setHeader("Content-Type", "application/problem+json");
    response.end(JSON.stringify({ type: `urn:kernovale:identity:error:${code.toLowerCase().replaceAll("_", "-")}`, title, status, code, traceId, ...(details.errors && { errors: details.errors }) }));
  }
  // A failing observer must not take the process down.
  if (event) void Promise.resolve().then(() => observe(event)).catch(() => undefined);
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
