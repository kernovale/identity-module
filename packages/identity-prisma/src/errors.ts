import { Prisma } from "./generated/client.js";

/** What a failed statement means for the transaction (SP-003). FOREIGN did not come from the database. */
export type Failure = "RETRY" | "UNAVAILABLE" | "DATABASE" | "FOREIGN";

/** An unexpected database error, reduced to fixed codes. The original can quote addresses and hashes, so it is not attached. */
export class IdentityDatabaseError extends Error {
  override readonly name = "IdentityDatabaseError";
  constructor(readonly code: string, readonly constraint: string | undefined) {
    super(`database error ${code}${constraint === undefined ? "" : ` on ${constraint}`}`);
  }
}

/** The adapter lets some pg and socket failures through as plain errors. */
const PLAIN_CONNECTION_ERROR = /timeout exceeded when trying to connect|Query read timeout|Connection terminated|connection error and is not queryable|Client has encountered a connection error|Client was closed|Cannot use a pool after calling end/i;
const SOCKET_CODES = new Set(["ECONNREFUSED", "ECONNRESET", "EPIPE", "ETIMEDOUT", "ENOTFOUND", "EAI_AGAIN", "EHOSTUNREACH", "ENETUNREACH"]);
const UNAVAILABLE_CODES = new Set(["P1000", "P1001", "P1002", "P1003", "P1008", "P1010", "P1011", "P1017", "P2024", "P2028", "P2037"]);
/** Driver errors without a SQLSTATE. */
const UNAVAILABLE_KINDS = new Set(["DatabaseNotReachable", "DatabaseDoesNotExist", "DatabaseAccessDenied", "AuthenticationFailed", "TlsConnectionError", "ConnectionClosed", "SocketTimeout", "TooManyConnections"]);

interface DriverCause {
  readonly originalCode?: string;
  readonly originalMessage?: string;
  readonly kind?: string;
  readonly constraint?: { readonly index?: string; readonly fields?: readonly string[] };
}
const isDriverError = (error: unknown): error is Error & { readonly cause?: DriverCause } => error instanceof Error && error.name === "DriverAdapterError";

function causeOf(error: unknown): DriverCause {
  if (isDriverError(error)) return error.cause ?? {};
  if (!(error instanceof Prisma.PrismaClientKnownRequestError)) return {};
  const meta = error.meta as { readonly driverAdapterError?: { readonly cause?: DriverCause } } | undefined;
  return meta?.driverAdapterError?.cause ?? {};
}
const codeOf = (error: unknown): string | undefined => {
  const code = (error as { readonly code?: unknown }).code;
  return typeof code === "string" ? code : undefined;
};

export function classify(error: unknown): Failure {
  if (error instanceof Prisma.PrismaClientInitializationError) return "UNAVAILABLE";
  const known = error instanceof Prisma.PrismaClientKnownRequestError;
  if (known || isDriverError(error)) {
    const { originalCode: state, kind } = causeOf(error);
    const code = known ? error.code : undefined;
    // Deadlock, serialization failure, lock timeout: nothing was committed.
    if (code === "P2034" || kind === "TransactionWriteConflict" || ["40P01", "40001", "55P03"].includes(state ?? "")) return "RETRY";
    if (code !== undefined && UNAVAILABLE_CODES.has(code)) return "UNAVAILABLE";
    if (kind !== undefined && UNAVAILABLE_KINDS.has(kind)) return "UNAVAILABLE";
    // Connection, credentials, resources, operator or timeout; no database; database closed for maintenance; read-only server; ended while idle in a transaction.
    return state !== undefined && (/^(08|28|53|57)/.test(state) || ["3D000", "55000", "25006", "25P03", "25P04"].includes(state)) ? "UNAVAILABLE" : "DATABASE";
  }
  if (error instanceof Prisma.PrismaClientUnknownRequestError || error instanceof Prisma.PrismaClientRustPanicError || error instanceof Prisma.PrismaClientValidationError) return "DATABASE";
  if (error instanceof Error && (PLAIN_CONNECTION_ERROR.test(error.message) || SOCKET_CODES.has(codeOf(error) ?? ""))) return "UNAVAILABLE";
  return "FOREIGN";
}

/** True when somebody else holds the email address already. */
export function isEmailClaimConflict(error: unknown): boolean {
  if (!(error instanceof Prisma.PrismaClientKnownRequestError)) return false;
  const { originalCode, constraint } = causeOf(error);
  if (error.code !== "P2002" && originalCode !== "23505") return false;
  return constraint?.index === "account_email_claims_pkey" || (constraint?.fields?.length === 1 && constraint.fields[0] === "normalized_email");
}

export function sanitized(error: unknown): IdentityDatabaseError {
  const { originalCode, originalMessage, constraint } = causeOf(error);
  // The driver names only unique constraints itself. Nothing else of the message is kept.
  const name = constraint?.index ?? /constraint "([a-z_]+)"/.exec(originalMessage ?? "")?.[1];
  return new IdentityDatabaseError(originalCode ?? codeOf(error) ?? (error instanceof Error ? error.name : "UNKNOWN"), name);
}
