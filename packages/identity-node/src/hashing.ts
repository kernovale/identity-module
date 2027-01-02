import { argon2, randomBytes, timingSafeEqual } from "node:crypto";
import { IdentityUnavailableError, type IdentityConfiguration, type NormalizedPassword, type PasswordHasher } from "@kernovale/identity-core";

/** PWD-001. Do not weaken without an approved change. */
const POLICY = { memoryKiB: 65_536, passes: 3, lanes: 4, saltBytes: 16, tagBytes: 32 } as const;
/** What a stored hash may cost, so that a manipulated row cannot exhaust the server. Raise with the policy. */
const MOST = { memoryKiB: 131_072, passes: 4, lanes: 4 } as const;

interface Parameters { readonly memoryKiB: number; readonly passes: number; readonly lanes: number }

const derive = (password: string, salt: Uint8Array, { memoryKiB, passes, lanes }: Parameters, tagLength: number): Promise<Buffer> =>
  new Promise((resolve, reject) => {
    argon2("argon2id", { message: Buffer.from(password, "utf8"), nonce: salt, parallelism: lanes, tagLength, memory: memoryKiB, passes }, (error, tag) => {
      // The input is checked, so what fails here is memory.
      if (error) reject(new IdentityUnavailableError("HASHING_BUSY", { cause: error }));
      else resolve(tag);
    });
  });

const base64 = (bytes: Uint8Array) => Buffer.from(bytes).toString("base64").replace(/=+$/, "");
const PHC = /^\$argon2id\$v=19\$m=([1-9]\d{0,6}),t=([1-9]\d?),p=([1-9]\d?)\$([A-Za-z0-9+/]{11,86})\$([A-Za-z0-9+/]{22,86})$/;

const phc = (salt: Uint8Array, tag: Uint8Array) =>
  `$argon2id$v=19$m=${String(POLICY.memoryKiB)},t=${String(POLICY.passes)},p=${String(POLICY.lanes)}$${base64(salt)}$${base64(tag)}`;

/** Accepts only canonical Argon2id version 1.3. The messages do not repeat the hash. */
function parse(hash: string): { readonly parameters: Parameters; readonly salt: Buffer; readonly tag: Buffer } {
  const [, m, t, p, salt = "", tag = ""] = PHC.exec(hash) ?? [];
  const parameters = { memoryKiB: Number(m), passes: Number(t), lanes: Number(p) };
  const parsed = { parameters, salt: Buffer.from(salt, "base64"), tag: Buffer.from(tag, "base64") };
  if (salt === "" || base64(parsed.salt) !== salt || base64(parsed.tag) !== tag) throw new Error("unsupported password hash");
  if (parameters.memoryKiB > MOST.memoryKiB || parameters.passes > MOST.passes || parameters.lanes > MOST.lanes || parameters.memoryKiB < 8 * parameters.lanes) {
    throw new Error("password hash parameters out of range");
  }
  return parsed;
}

/** A fixed number at a time, a short queue, and a limited wait. One hash takes 64 MiB and four threads of work. */
class Gate {
  #running = 0;
  readonly #queue: { start(): void; readonly timer: NodeJS.Timeout }[] = [];
  constructor(readonly limits: IdentityConfiguration["hashing"]) {}

  async run<T>(work: () => Promise<T>): Promise<T> {
    if (this.#running < this.limits.concurrency) this.#running++;
    else await this.#wait(); // whoever finishes hands over its place
    try {
      return await work();
    } finally {
      const next = this.#queue.shift();
      if (next) { clearTimeout(next.timer); next.start(); } else this.#running--;
    }
  }

  #wait(): Promise<void> {
    return new Promise((start, reject) => {
      if (this.#queue.length >= this.limits.queueLength) { reject(new IdentityUnavailableError("HASHING_BUSY")); return; }
      const waiter = { start, timer: setTimeout(() => {
        this.#queue.splice(this.#queue.indexOf(waiter), 1);
        reject(new IdentityUnavailableError("HASHING_BUSY"));
      }, this.limits.queueWaitMs) };
      this.#queue.push(waiter);
    });
  }
}

/** Argon2id of Node.js. The limits hold for this object, so a process should create only one. */
export function createPasswordHasher(limits: IdentityConfiguration["hashing"]): PasswordHasher {
  const gate = new Gate(limits);
  return {
    hash: (password: NormalizedPassword) => gate.run(async () => {
      const salt = randomBytes(POLICY.saltBytes);
      return phc(salt, await derive(password, salt, POLICY, POLICY.tagBytes));
    }),
    async verify(hash: string, password: NormalizedPassword) {
      const { parameters, salt, tag } = parse(hash);
      return gate.run(async () => timingSafeEqual(await derive(password, salt, parameters, tag.length), tag));
    },
    // Random bytes instead of a real result, so no password is known to match.
    dummyHash: phc(randomBytes(POLICY.saltBytes), randomBytes(POLICY.tagBytes)),
    isOutdated(hash) {
      // Before POLICY changes: during a rolling update, a process with the old one would replace newer hashes with its own.
      const { parameters, salt, tag } = parse(hash);
      return parameters.memoryKiB !== POLICY.memoryKiB || parameters.passes !== POLICY.passes || parameters.lanes !== POLICY.lanes
        || salt.length !== POLICY.saltBytes || tag.length !== POLICY.tagBytes;
    },
  };
}
