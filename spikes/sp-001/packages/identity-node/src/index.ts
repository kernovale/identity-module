// EXPERIMENTAL fixture for SP-001.
import { createHash } from "node:crypto";
import type { Digest } from "@spike/identity-core";

export const nodeDigest: Digest = {
  sha256Hex: (value) => createHash("sha256").update(value, "utf8").digest("hex"),
};
