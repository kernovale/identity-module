// EXPERIMENTAL. Bounds password hashing per process: fixed concurrency, finite queue.
export class KdfOverloadedError extends Error {
  override readonly name = "KdfOverloadedError";
}

interface Waiter { start(): void; reject(error: Error): void; timer: NodeJS.Timeout }

export class KdfGate {
  #running = 0;
  readonly #queue: Waiter[] = [];
  readonly #limits: { readonly concurrency: number; readonly queue: number; readonly maxWaitMs: number };

  constructor(limits: { readonly concurrency: number; readonly queue: number; readonly maxWaitMs: number }) {
    if (!Number.isInteger(limits.concurrency) || limits.concurrency < 1 || !Number.isInteger(limits.queue) || limits.queue < 0 || !Number.isInteger(limits.maxWaitMs) || limits.maxWaitMs < 1 || limits.maxWaitMs > 60_000) {
      throw new RangeError("invalid KDF limits");
    }
    this.#limits = limits;
  }

  get load(): { readonly running: number; readonly queued: number } {
    return { running: this.#running, queued: this.#queue.length };
  }

  async run<T>(work: () => Promise<T>): Promise<T> {
    if (this.#running < this.#limits.concurrency) this.#running++;
    else await this.#wait(); // the finishing job hands its slot over
    try {
      return await work();
    } finally {
      const next = this.#queue.shift();
      if (next) { clearTimeout(next.timer); next.start(); } else this.#running--;
    }
  }

  #wait(): Promise<void> {
    if (this.#queue.length >= this.#limits.queue) return Promise.reject(new KdfOverloadedError("queue full"));
    return new Promise((start, reject) => {
      const waiter: Waiter = { start, reject, timer: setTimeout(() => {
        this.#queue.splice(this.#queue.indexOf(waiter), 1);
        reject(new KdfOverloadedError("waited too long"));
      }, this.#limits.maxWaitMs) };
      this.#queue.push(waiter);
    });
  }
}
