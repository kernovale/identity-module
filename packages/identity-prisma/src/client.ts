import { PrismaPg } from "@prisma/adapter-pg";
import pg from "pg";
import { PrismaClient } from "./generated/client.js";
import { alwaysCheckCertificate, connectionOf, writeSslMode } from "./tls.js";

export interface DatabaseOptions {
  /** PostgreSQL URL of the primary. For another machine, `sslmode` is required: `verify-full`, or `disable` as a deliberate choice. */
  readonly connectionString: string;
  /** Per process. Default 10. */
  readonly maxConnections?: number;
}

/**
 * SP-008: a client that stalls inside a transaction keeps its row locks until PostgreSQL ends the session,
 * so every connection limits that time, the wait for a lock, and the life of a dead connection.
 *
 * Prisma drops the zone of every time it reads and writes, so a server with another zone would shift them all by hours.
 */
const SESSION = "-c TimeZone=UTC -c DateStyle=ISO -c idle_in_transaction_session_timeout=5000 -c lock_timeout=3000 -c tcp_keepalives_idle=30 -c tcp_keepalives_interval=10 -c tcp_keepalives_count=3";

/** Longer than the wait for a lock, so that PostgreSQL normally answers first. */
const ANSWER_MILLISECONDS = 5000;

/**
 * When packets disappear without a reset, for example in a failover, no answer and no error ever arrives.
 * `query_timeout` ends the wait, but leaves the connection in the pool, where it blocks the next request.
 */
class Client extends pg.Client {
  constructor(config?: string | pg.ClientConfig) {
    super(config);
    alwaysCheckCertificate(this);
    const connection = connectionOf(this);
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
  // The driver would encode such a text again and then read other parameter names than the checks below.
  if (/\s|%(?![0-9a-f]{2})/i.test(connectionString)) throw new TypeError("connectionString must encode spaces and percent signs");
  // The driver would prefer these to the settings above.
  for (const name of ["options", "lock_timeout", "idle_in_transaction_session_timeout", "query_timeout", "connectionTimeoutMillis", "ssl", "sslnegotiation"]) {
    if (url.searchParams.has(name)) throw new TypeError(`connectionString must not set "${name}"`);
  }
  // The same rule as for the migration. Without it, a forgotten parameter sends addresses and password hashes in clear text.
  // Like the driver: `host` replaces the host of the URL, a path is a local socket, and the last value counts.
  const last = (name: string) => url.searchParams.getAll(name).at(-1);
  const host = last("host") ?? url.hostname;
  const mode = last("sslmode") ?? (["localhost", "127.0.0.1", "[::1]", "::1"].includes(host) || host.startsWith("/") ? "disable" : undefined);
  if (mode !== "verify-full" && mode !== "disable") throw new TypeError("sslmode of connectionString must be verify-full or disable");
  // The driver would ignore them without a word, although they ask for an encrypted connection.
  if (mode === "disable" && ["sslrootcert", "sslcert", "sslkey"].some((name) => url.searchParams.has(name))) throw new TypeError("sslrootcert, sslcert and sslkey of connectionString need sslmode=verify-full");
  writeSslMode(url, mode);
  if (!Number.isSafeInteger(maxConnections) || maxConnections < 1 || maxConnections > 100) throw new RangeError("maxConnections must be from 1 to 100");
  return new PrismaClient({
    adapter: new PrismaPg(new pg.Pool({ Client, connectionString: url.href, max: maxConnections, connectionTimeoutMillis: 3000, query_timeout: ANSWER_MILLISECONDS, keepAlive: true, options: SESSION }), { disposeExternalPool: true }),
    // The other formats quote the arguments of a query.
    errorFormat: "minimal",
  });
}
