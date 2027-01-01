import { isIP } from "node:net";
import { domainToASCII } from "node:url";
import type { AddressStandards } from "@kernovale/identity-core";

/** The eight groups of a valid IPv6 address, as numbers. */
function groups(address: string): number[] {
  // The URL parser writes every form the same way, also one that ends in an IPv4 address.
  const [head = "", tail] = new URL(`http://[${address}]/`).hostname.slice(1, -1).split("::");
  const read = (part: string) => (part === "" ? [] : part.split(":").map((group) => Number.parseInt(group, 16)));
  const [first, last] = [read(head), read(tail ?? "")];
  return tail === undefined ? first : [...first, ...Array<number>(8 - first.length - last.length).fill(0), ...last];
}

export const addresses: AddressStandards = {
  domainToAscii: (domain) => domainToASCII(domain) || undefined,
  clientNetwork(ipAddress) {
    const version = isIP(ipAddress);
    if (version === 0) return undefined;
    if (version === 4) return ipAddress;
    const all = groups(ipAddress.replace(/%.*$/, ""));
    const [high = 0, low = 0] = all.slice(6);
    // An IPv4 client on a dual-stack socket. As IPv6, all of them would share one network.
    if (all.slice(0, 5).every((group) => group === 0) && all[5] === 0xffff) return [high >> 8, high & 255, low >> 8, low & 255].join(".");
    return `${all.slice(0, 4).map((group) => group.toString(16)).join(":")}::/64`;
  },
};
