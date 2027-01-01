import type { IncomingMessage } from "node:http";
import { BlockList, isIP } from "node:net";
import { IdentityConfigurationError, type IdentityConfiguration } from "@kernovale/identity-core";

const family = (address: string) => (isIP(address) === 6 ? "ipv6" : "ipv4");
/** IPv4 clients written as IPv6. An entry that touches this range could trust every IPv4 client. */
const MAPPED = new BlockList();
MAPPED.addSubnet("::ffff:0:0", 96, "ipv6");
/** Shortest prefixes. The largest private networks, 10.0.0.0/8 and fc00::/7, still fit. */
const SHORTEST = { ipv4: 8, ipv6: 7 };

/** False for anything that is not an address or a network, and for networks that hold a large part of the internet. */
function add(list: BlockList, entry: string): boolean {
  const [, address = "", length] = /^([0-9a-f.:]+)(?:\/(\d{1,3}))?$/i.exec(entry) ?? [];
  if (isIP(address) === 0) return false;
  const type = family(address);
  const bits = type === "ipv4" ? 32 : 128;
  const prefix = length === undefined ? bits : Number(length);
  if (prefix < SHORTEST[type] || prefix > bits) return false;
  if (type === "ipv6") {
    const alone = new BlockList();
    alone.addSubnet(address, prefix, type);
    if (MAPPED.check(address, type) || alone.check("::ffff:0:0", type)) return false;
  }
  list.addSubnet(address, prefix, type);
  return true;
}

/** Some proxies add the port of the client. */
function readAddress(hop: string): string | undefined {
  const address = /^\[([0-9a-f.:]+)\](?::\d{1,5})?$/i.exec(hop)?.[1] ?? /^([0-9.]+):\d{1,5}$/.exec(hop)?.[1] ?? hop;
  return isIP(address) === 0 || address.includes("%") ? undefined : address;
}

/**
 * The client as the limits count it. Only trusted proxies may name another address, in `X-Forwarded-For`.
 * Read from the right: everything left of the first address that is not ours was written by the client.
 */
export function createClientAddress(trustedProxies: IdentityConfiguration["trustedProxies"]): (request: IncomingMessage) => string | undefined {
  const trusted = new BlockList();
  if (trustedProxies !== "none" && !trustedProxies.every((entry) => add(trusted, entry))) {
    throw new IdentityConfigurationError([{ path: "trustedProxies", reason: "INVALID" }]);
  }
  const isTrusted = (address: string) => trusted.check(address, family(address));
  return (request) => {
    const peer = request.socket.remoteAddress;
    if (peer === undefined || !isTrusted(peer)) return peer;
    let client = peer;
    for (const hop of [request.headers["x-forwarded-for"] ?? []].flat().join(",").split(",").reverse()) {
      const address = readAddress(hop.trim());
      // Unreadable: count it for the proxy. Guessing could let a client choose its own address.
      if (address === undefined) return client;
      client = address;
      if (!isTrusted(address)) return client;
    }
    return client;
  };
}
