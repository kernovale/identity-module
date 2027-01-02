import { describe, expect, it } from "vitest";
import { isLocked, NO_FAILURES, withFailure, type FailureCounter } from "../src/domain/lockout/lockout.js";

const START = new Date("2027-01-01T00:00:00Z");
const at = (seconds: number) => new Date(START.getTime() + seconds * 1000);
const fail = (counter: FailureCounter, ...seconds: number[]) => seconds.reduce((current, second) => withFailure(current, at(second)), counter);

describe("PWD-002 lockout", () => {
  it("locks at the fifth failure, not the fourth", () => {
    const four = fail(NO_FAILURES, 0, 1, 2, 3);
    expect([four.recentFailures.length, four.lockedUntil]).toEqual([4, null]);
    expect(fail(four, 4)).toEqual({ recentFailures: [], level: 1, lockedUntil: at(64) });
  });

  it.each([[899.999, true], [900, false]])("a failure after %d seconds still counts the first one: %s", (last, locks) => {
    expect(fail(NO_FAILURES, 0, 1, 2, 3, last).lockedUntil !== null).toBe(locks);
  });

  it("uses a sliding window, not one that starts with the first failure", () => {
    // Four in the last minute of one quarter of an hour and one in the first minute of the next.
    expect(fail(NO_FAILURES, 850, 860, 870, 880, 910).lockedUntil).not.toBeNull();
  });

  it("never stores more than four times", () => {
    let counter = NO_FAILURES;
    for (let second = 0; second < 4000; second += 100) {
      if (!isLocked(counter, at(second))) counter = withFailure(counter, at(second));
      expect(counter.recentFailures.length).toBeLessThanOrEqual(4);
    }
  });

  it("locks for 1, 2, 4, 8 and then always 15 minutes, with five new failures each time", () => {
    let counter = NO_FAILURES;
    let second = 0;
    const minutes: number[] = [];
    for (let lock = 0; lock < 7; lock++) {
      for (let i = 0; i < 5; i++) {
        expect(isLocked(counter, at(second))).toBe(false);
        counter = withFailure(counter, at(second));
      }
      minutes.push(((counter.lockedUntil?.getTime() ?? 0) - at(second).getTime()) / 60_000);
      second = ((counter.lockedUntil?.getTime() ?? 0) - START.getTime()) / 1000;
    }
    expect(minutes).toEqual([1, 2, 4, 8, 15, 15, 15]);
  });

  it("is open again exactly when the lock ends, and keeps its level", () => {
    const locked = fail(NO_FAILURES, 0, 0, 0, 0, 0);
    expect([isLocked(locked, at(59.999)), isLocked(locked, at(60))]).toEqual([true, false]);
    expect(fail(locked, 86_400)).toEqual({ recentFailures: [at(86_400)], level: 1, lockedUntil: null });
  });
});
