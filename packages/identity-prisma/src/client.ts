import { PrismaPg } from "@prisma/adapter-pg";
import { PrismaClient } from "./generated/client.js";

export interface DatabaseOptions {
  /** PostgreSQL URL of the primary. For another machine, use TLS with `sslmode=verify-full`. */
  readonly connectionString: string;
  /** Per process. Default 10. */
  readonly maxConnections?: number;
}

/**
 * SP-008: a client that stalls inside a transaction keeps its row locks until PostgreSQL ends the session,
 * so every connection limits that time, the wait for a lock, and the life of a dead connection.
 */
const SESSION = "-c idle_in_transaction_session_timeout=5000 -c lock_timeout=3000 -c tcp_keepalives_idle=30 -c tcp_keepalives_interval=10 -c tcp_keepalives_count=3";

export function connect({ connectionString, maxConnections = 10 }: DatabaseOptions): PrismaClient {
  // None of these messages may repeat the URL, which contains a password.
  const url = URL.parse(connectionString);
  if (!url || !["postgres:", "postgresql:"].includes(url.protocol)) throw new TypeError("connectionString must be a PostgreSQL URL");
  // The driver would prefer these to the settings above.
  for (const name of ["options", "lock_timeout", "idle_in_transaction_session_timeout"]) {
    if (url.searchParams.has(name)) throw new TypeError(`connectionString must not set "${name}"`);
  }
  if (!Number.isSafeInteger(maxConnections) || maxConnections < 1 || maxConnections > 100) throw new RangeError("maxConnections must be from 1 to 100");
  return new PrismaClient({
    adapter: new PrismaPg({ connectionString, max: maxConnections, connectionTimeoutMillis: 3000, options: SESSION }),
    // The other formats quote the arguments of a query.
    errorFormat: "minimal",
  });
}
