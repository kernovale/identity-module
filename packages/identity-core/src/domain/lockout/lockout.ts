/** PWD-002 and M3 decision A3. One counter per account, and one for each familiar device. */
export interface FailureCounter {
  /** At most four. The fifth locks and empties the list, so the next lock needs five new failures. */
  readonly recentFailures: readonly Date[];
  /** Index of the last lock, 0 for none. Only a completed login clears it. */
  readonly level: number;
  readonly lockedUntil: Date | null;
}

const MINUTE = 60_000;
const WINDOW = 15 * MINUTE;
const FAILURES_TO_LOCK = 5;
const LOCK_MINUTES = [1, 2, 4, 8, 15] as const;

export const NO_FAILURES: FailureCounter = { recentFailures: [], level: 0, lockedUntil: null };
export const isLocked = (counter: FailureCounter, now: Date): boolean => counter.lockedUntil !== null && counter.lockedUntil > now;

/** Not for a locked counter: attempts during a lock must not make it longer. */
export function withFailure(counter: FailureCounter, now: Date): FailureCounter {
  const recentFailures = [...counter.recentFailures.filter((time) => time.getTime() > now.getTime() - WINDOW), now];
  if (recentFailures.length < FAILURES_TO_LOCK) return { recentFailures, level: counter.level, lockedUntil: null };
  const level = Math.min(counter.level + 1, LOCK_MINUTES.length);
  return { recentFailures: [], level, lockedUntil: new Date(now.getTime() + (LOCK_MINUTES[level - 1] ?? 15) * MINUTE) };
}
