import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
import type { MailContent, MessageSealer, SealedMessage } from "@kernovale/identity-core";
import { CONTEXT, encode } from "./encoding.js";
import type { Keyring } from "./keys.js";

/** Every payload has this size, so that its length says nothing about the type or the address. */
export const PAYLOAD_BYTES = 2048;
/** As it is stored, in JSON. Leaves room for the proof, the longest address and the rest of the envelope. */
const LONGEST_CONFIRMATION_PAGE = 1400;
export const fitsInMessage = (confirmationPage: string): boolean => Buffer.byteLength(JSON.stringify(confirmationPage)) - 2 <= LONGEST_CONFIRMATION_PAGE;

/** The key is unknown or revoked here. */
export class PayloadKeyMissingError extends Error { override readonly name = "PayloadKeyMissingError"; }
/** Wrong key bytes or a changed payload. AES-GCM cannot tell which. */
export class PayloadUnreadableError extends Error { override readonly name = "PayloadUnreadableError"; }
/** Written by a newer version of this package. */
export class PayloadVersionError extends Error { override readonly name = "PayloadVersionError"; }
/** Authentic, but it says something else than its row. */
export class PayloadMismatchError extends Error { override readonly name = "PayloadMismatchError"; }

interface Envelope { readonly v: number; readonly correlationId: string | null; readonly expiresAt: string; readonly content: MailContent }

const context = (ring: Keyring, keyId: string, messageId: string) => encode(...CONTEXT, ring.purpose, keyId, messageId);

/** AES-256-GCM, bound to purpose, key and message. */
export const createMessageSealer = (ring: Keyring): MessageSealer => ({
  seal({ messageId, correlationId, expiresAt }, content) {
    // Type, proof and expiry are repeated inside, so that changing the row cannot revive or relabel a message.
    const envelope = Buffer.from(JSON.stringify({ v: 1, correlationId, expiresAt: expiresAt.toISOString(), content } satisfies Envelope), "utf8");
    if (envelope.length > PAYLOAD_BYTES) throw new Error("the message is too long");
    // JSON ignores trailing spaces.
    const plain = Buffer.concat([envelope, Buffer.alloc(PAYLOAD_BYTES - envelope.length, " ")]);
    const { id, key } = ring.active;
    const nonce = randomBytes(12);
    const cipher = createCipheriv("aes-256-gcm", key, nonce, { authTagLength: 16 });
    cipher.setAAD(context(ring, id, messageId));
    const ciphertext = Buffer.concat([cipher.update(plain), cipher.final()]);
    return { messageId, type: content.type, correlationId, expiresAt, ciphertext, keyId: id, nonce, tag: cipher.getAuthTag() };
  },
});

export function openMessage(ring: Keyring, message: SealedMessage): MailContent {
  const key = ring.find(message.keyId);
  if (!key) throw new PayloadKeyMissingError();
  let plain: Buffer;
  try {
    const decipher = createDecipheriv("aes-256-gcm", key, message.nonce, { authTagLength: 16 });
    decipher.setAAD(context(ring, message.keyId, message.messageId));
    decipher.setAuthTag(message.tag);
    plain = Buffer.concat([decipher.update(message.ciphertext), decipher.final()]);
  } catch {
    throw new PayloadUnreadableError();
  }
  const envelope = JSON.parse(plain.toString("utf8")) as Envelope;
  if (envelope.v !== 1) throw new PayloadVersionError();
  const { content, correlationId, expiresAt } = envelope;
  if (content.type !== message.type || correlationId !== message.correlationId || Date.parse(expiresAt) !== message.expiresAt.getTime()) throw new PayloadMismatchError();
  return content;
}
