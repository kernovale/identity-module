import type { Socket } from "node:net";
import { PrismaPg } from "@prisma/adapter-pg";
import pg from "pg";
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

/** Longer than the wait for a lock, so that PostgreSQL normally answers first. */
const ANSWER_MILLISECONDS = 5000;

/**
 * When packets disappear without a reset, for example in a failover, no answer and no error ever arrives.
 * `query_timeout` ends the wait, but leaves the connection in the pool, where it blocks the next request.
 */
class Client extends pg.Client {
  constructor(config?: string | pg.ClientConfig) {
    super(config);
    const { connection } = this as unknown as { readonly connection: { readonly stream: Socket } };
    const query = this.query.bind(this) as (...args: unknown[]) => unknown;
    // All forms of `query` stay as they are. Only the promise that Prisma uses is watched.
    this.query = ((...args: unknown[]) => {
      const result = query(...args);
      if (result instanceof Promise) result.catch((error: unknown) => { if (error instanceof Error && error.message === "Query read timeout") connection.stream.destroy(); });
      return result;
    }) as typeof this.query;
  }
}

export function connect({ connectionString, maxConnections = 10 }: DatabaseOptions): PrismaClient {
  // None of these messages may repeat the URL, which contains a password.
  const url = URL.parse(connectionString);
  if (!url || !["postgres:", "postgresql:"].includes(url.protocol)) throw new TypeError("connectionString must be a PostgreSQL URL");
  // The driver would prefer these to the settings above.
  for (const name of ["options", "lock_timeout", "idle_in_transaction_session_timeout", "query_timeout", "connectionTimeoutMillis"]) {
    if (url.searchParams.has(name)) throw new TypeError(`connectionString must not set "${name}"`);
  }
  if (!Number.isSafeInteger(maxConnections) || maxConnections < 1 || maxConnections > 100) throw new RangeError("maxConnections must be from 1 to 100");
  return new PrismaClient({
    adapter: new PrismaPg(new pg.Pool({ Client, connectionString, max: maxConnections, connectionTimeoutMillis: 3000, query_timeout: ANSWER_MILLISECONDS, keepAlive: true, options: SESSION }), { disposeExternalPool: true }),
    // The other formats quote the arguments of a query.
    errorFormat: "minimal",
  });
}
