/** Length-prefixed, so that no two different lists of parts share an encoding. */
export const encode = (...parts: readonly string[]): Buffer => Buffer.concat(parts.flatMap((part) => {
  // UTF-8 maps every lone surrogate to the same bytes. Core refuses such input, so this is a programming error.
  if (/\p{Surrogate}/u.test(part)) throw new RangeError("malformed string");
  const bytes = Buffer.from(part, "utf8");
  const size = Buffer.alloc(4);
  size.writeUInt32BE(bytes.length);
  return [size, bytes];
}));

/** Starts every authenticated context: module and format version. */
export const CONTEXT = ["kernovale-identity", "v1"] as const;
