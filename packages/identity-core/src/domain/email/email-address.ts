/** IDNA. Undefined when the domain is invalid. */
export interface DomainStandard { domainToAscii(domain: string): string | undefined }

export interface EmailAddress {
  /** As entered, for display. */
  readonly original: string;
  /** Registry key: ASCII, upper case. No dot or plus folding. */
  readonly normalized: string;
  /** Local part as entered, because some providers distinguish its case, and the ASCII domain. */
  readonly deliverable: string;
}

const LOCAL_PART = /^[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*$/;
// Ends in a label that is not all digits, so an IP address never passes.
const DOMAIN = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?!\d+$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

/** ACC-001. Undefined when the input is not an address we accept. */
export function parseEmailAddress(input: string, standards: DomainStandard): EmailAddress | undefined {
  if (input.length > 254) return undefined;
  const at = input.lastIndexOf("@");
  const local = input.slice(0, at);
  const domain = input.slice(at + 1);
  // Checked before IDNA, whose URL variant also decodes "%61" and accepts separators.
  if (at < 1 || local.length > 64 || !LOCAL_PART.test(local) || /[^A-Za-z0-9.\-\u0080-\u{10ffff}]/u.test(domain) || /\p{Surrogate}/u.test(domain)) return undefined;
  const ascii = standards.domainToAscii(domain)?.toLowerCase();
  if (ascii === undefined || ascii.length > 253 || !DOMAIN.test(ascii)) return undefined;
  const deliverable = `${local}@${ascii}`;
  return deliverable.length > 254 ? undefined : { original: input, normalized: deliverable.toUpperCase(), deliverable };
}

/** Rebuilds the delivery address from what is stored. */
export const deliverableFrom = (stored: Pick<EmailAddress, "original" | "normalized">): string =>
  stored.original.slice(0, stored.original.lastIndexOf("@")) + stored.normalized.slice(stored.normalized.lastIndexOf("@")).toLowerCase();
