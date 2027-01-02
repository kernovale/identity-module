import type { Socket } from "node:net";

/** The parts of the driver's connection that its types leave out. Tests cover both. */
export const connectionOf = (client: object) => (client as { readonly connection: { readonly stream: Socket; readonly ssl?: boolean | { rejectUnauthorized?: boolean } } }).connection;

/** NODE_TLS_REJECT_UNAUTHORIZED=0 would switch the check off, also for verify-full. The driver drops an `ssl` option that stands next to a URL. */
export function alwaysCheckCertificate(client: object): void {
  const { ssl } = connectionOf(client);
  if (ssl === true) throw new Error("the driver ignores the certificate settings");
  if (ssl) ssl.rejectUnauthorized = true;
}

/** Written out, because the driver would otherwise read PGSSLMODE, and without TLS fail because of PGSSLNEGOTIATION=direct. */
export function writeSslMode(url: URL, mode: "verify-full" | "disable"): void {
  url.searchParams.set("sslmode", mode);
  if (mode === "disable") url.searchParams.set("sslnegotiation", "postgres");
}
