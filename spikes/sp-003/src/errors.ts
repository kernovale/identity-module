// EXPERIMENTAL. Maps database failures to safe outcomes, never exposing SQL.
import { Prisma } from "../../sp-002/identity/generated/client.ts";

export type FailureKind = "EMAIL_CLAIMED" | "CONFLICT" | "RETRY" | "UNAVAILABLE" | "OUTCOME_UNKNOWN" | "BUG";

/** Constraint names that carry a business meaning. Everything else is a generic conflict. */
const EMAIL_CONSTRAINTS = new Set(["account_email_claims_pkey"]);

/** The connection failed after COMMIT was sent. The transaction may have committed: never retry blindly. */
export class OutcomeUnknownError extends Error {
  override readonly name = "OutcomeUnknownError";
}

/** The adapter lets some pg and socket failures through as plain errors. */
const PLAIN_CONNECTION_ERROR = /timeout exceeded when trying to connect|Connection terminated|connection error and is not queryable|Client has encountered a connection error|Client was closed/i;
const SOCKET_CODES = new Set(["ECONNREFUSED", "ECONNRESET", "EPIPE", "ETIMEDOUT", "ENOTFOUND", "EAI_AGAIN", "EHOSTUNREACH"]);

interface DriverCause {
  readonly originalCode?: string;
  readonly kind?: string;
  readonly constraint?: { readonly index?: string; readonly fields?: readonly string[] };
}

function driverCause(error: Prisma.PrismaClientKnownRequestError): DriverCause {
  const meta = error.meta as { driverAdapterError?: { cause?: DriverCause } } | undefined;
  return meta?.driverAdapterError?.cause ?? {};
}

export function sqlState(error: unknown): string | undefined {
  if (error instanceof Prisma.PrismaClientKnownRequestError) return driverCause(error).originalCode;
  return undefined;
}

export function classify(error: unknown): FailureKind {
  if (error instanceof Prisma.PrismaClientInitializationError) return "UNAVAILABLE";
  if (error instanceof OutcomeUnknownError) return "OUTCOME_UNKNOWN";
  if (!(error instanceof Prisma.PrismaClientKnownRequestError)) {
    if (!(error instanceof Error)) return "BUG";
    const code = (error as { code?: unknown }).code;
    return PLAIN_CONNECTION_ERROR.test(error.message) || (typeof code === "string" && SOCKET_CODES.has(code)) ? "UNAVAILABLE" : "BUG";
  }
  const cause = driverCause(error);
  const state = cause.originalCode;
  if (error.code === "P2002" || state === "23505") {
    const name = cause.constraint?.index;
    const fields = cause.constraint?.fields ?? [];
    const isEmail = name ? EMAIL_CONSTRAINTS.has(name) : fields.length === 1 && fields[0] === "normalized_email";
    return isEmail ? "EMAIL_CLAIMED" : "CONFLICT";
  }
  if (state?.startsWith("23") || error.code === "P2003" || error.code === "P2004") return "CONFLICT";
  // Deadlock, serialization failure, lock timeout: nothing was committed, safe to retry.
  if (error.code === "P2034" || state === "40P01" || state === "40001" || state === "55P03") return "RETRY";
  if (["P1000", "P1001", "P1002", "P1003", "P1008", "P1010", "P1011", "P1017", "P2024", "P2028", "P2037"].includes(error.code)) return "UNAVAILABLE";
  // Connection, resources, operator intervention or timeout, bad credentials, no database, read-only server.
  if (state !== undefined && (/^(08|28|53|57)/.test(state) || state === "3D000" || state === "25006")) return "UNAVAILABLE";
  return "BUG";
}
