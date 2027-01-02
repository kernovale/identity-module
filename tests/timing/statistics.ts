export const quantile = (values: readonly number[], q: number) => [...values].sort((a, b) => a - b)[Math.floor(q * (values.length - 1))] ?? NaN;
/** Chance that one answer of `a` took longer than one of `b`. 0.5 means that a single answer tells nothing. */
export const separation = (a: readonly number[], b: readonly number[]) => a.reduce((sum, x) => sum + b.reduce((n, y) => n + (x > y ? 1 : x === y ? 0.5 : 0), 0), 0) / (a.length * b.length);
