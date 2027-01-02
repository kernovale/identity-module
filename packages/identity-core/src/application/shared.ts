import type { ValidationIssue } from "../contracts/errors.js";
import { fail } from "../contracts/result.js";
import type { LimitDecision, SecurityEvent, Transaction } from "../ports/persistence.js";
import type { IdentityPorts } from "../ports/runtime.js";
import type { AccessTokenSubject } from "../ports/security.js";

export interface RequestContext {
  /** Of the client, after trusted proxies were evaluated. */
  readonly ipAddress: string;
  /** Up to 64 letters, digits, dots, hyphens or underscores. Anything else is dropped. */
  readonly traceId?: string;
}

export const after = (from: Date, seconds: number) => new Date(from.getTime() + seconds * 1000);
export const invalid = (...issues: ValidationIssue[]) => fail({ code: "VALIDATION_FAILED" as const, issues });
export const limited = (decision: LimitDecision) => fail({ code: "RATE_LIMIT_EXCEEDED" as const, retryAfterSeconds: decision.retryAfterSeconds });

/** Often comes from a request header. Anything the database could refuse would end the transaction it is written in. */
export const traceIdOf = (context: RequestContext): string | null =>
  context.traceId !== undefined && /^[A-Za-z0-9._-]{1,64}$/.test(context.traceId) ? context.traceId : null;

type EventDetails = Partial<Pick<SecurityEvent, "outcome" | "reason" | "sessionId">>;
export async function record(ports: IdentityPorts, tx: Transaction, type: SecurityEvent["type"], accountId: string, occurredAt: Date, context: RequestContext, more: EventDetails = {}): Promise<void> {
  await recordAll(ports, tx, type, accountId, occurredAt, context, [more]);
}
/** One event for each entry of `details`. */
export async function recordAll(ports: IdentityPorts, tx: Transaction, type: SecurityEvent["type"], accountId: string, occurredAt: Date, context: RequestContext, details: readonly EventDetails[]): Promise<void> {
  await tx.events.append(details.map((more) => ({ eventId: ports.runtime.uuid(), type, outcome: "SUCCESS", accountId, occurredAt, traceId: traceIdOf(context), ...more })));
}

const wholeSecond = (time: Date) => Math.floor(time.getTime() / 1000);
/** Times of an access token, in whole seconds. Undefined in the last second before the absolute deadline, which no token may outlive. */
export function accessTimes(now: Date, lifetimeSeconds: number, absoluteExpiresAt: Date): { readonly issued: number; readonly expires: number } | undefined {
  const issued = wholeSecond(now);
  const expires = Math.min(issued + lifetimeSeconds, wholeSecond(absoluteExpiresAt));
  return expires > issued ? { issued, expires } : undefined;
}
/** Call it last in a transaction: when it fails, nothing commits. */
export const issueAccess = async (ports: IdentityPorts, subject: AccessTokenSubject, { issued, expires }: { readonly issued: number; readonly expires: number }) => ({
  accessToken: await ports.accessTokens.issue(subject, new Date(issued * 1000), new Date(expires * 1000)), accessTokenExpiresInSeconds: expires - issued });

/** Commits before the business transaction (SEC-001). */
export function takePerIp(ports: IdentityPorts, scope: string, context: RequestContext, limit: number, windowSeconds: number): Promise<LimitDecision> {
  const network = ports.addresses.clientNetwork(context.ipAddress);
  // The adapter always knows its peer, so this is a wiring mistake and not bad input.
  if (network === undefined) throw new TypeError("the request context needs the client IP address");
  return ports.rateLimits.takeFixed(scope, ports.pseudonyms.digest(scope, network), { limit, windowSeconds });
}

/** Takes at least this long, also when the work fails, so that the time does not show what the work was. Longer work is not hidden. */
export async function atLeast<T>(ports: IdentityPorts, milliseconds: number, work: () => Promise<T>): Promise<T> {
  const minimum = ports.runtime.delay(milliseconds);
  try {
    return await work();
  } finally {
    await minimum;
  }
}
