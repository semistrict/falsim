/**
 * Type-safe duration literals and structured duration helpers.
 *
 * Accepts:
 * - Template literal strings: `"500us"`, `"2ms"`, `"30s"`, `"5m"`, `"24h"`, `"7d"`, `"2w"`, or compound `"1h30m"`
 * - Structured objects: `{ ns?: number; us?: number; ms?: number; s?: number }`
 * - Plain numbers (interpreted according to the helper's default unit)
 */

export type DurationUnit = "ns" | "us" | "ms" | "s" | "m" | "h" | "d" | "w";

/** Compile-time validated duration string (e.g. `"500us"`, `"2ms"`, `"30s"`, `"7d"`). */
export type DurationString = `${number}${DurationUnit}`;

export interface DurationObject {
  ns?: number;
  us?: number;
  ms?: number;
  s?: number;
}

export type Duration = DurationString | DurationObject | number;

const UNIT_TO_NS: Record<DurationUnit, number> = {
  ns: 1,
  us: 1_000,
  ms: 1_000_000,
  s: 1_000_000_000,
  m: 60 * 1_000_000_000,
  h: 3600 * 1_000_000_000,
  d: 86_400 * 1_000_000_000,
  w: 7 * 86_400 * 1_000_000_000,
};

const DURATION_TOKEN_RE = /(\d+(?:\.\d+)?)(ns|us|ms|s|m|h|d|w)/gi;

/**
 * Parses a duration string (e.g. `"250us"`, `"1.5s"`, `"1h30m"`) into
 * integer nanoseconds.
 */
export function parseDurationStringToNs(value: string): number {
  const s = value.trim();
  if (!s) {
    throw new RangeError("duration cannot be empty");
  }
  let pos = 0;
  let totalNs = 0;
  for (const match of s.matchAll(DURATION_TOKEN_RE)) {
    if (match.index !== pos) {
      throw new RangeError(
        `invalid duration ${JSON.stringify(value)} (examples: '500us', '20ms', '30s', '7d')`,
      );
    }
    const amount = Number(match[1]);
    const unit = match[2].toLowerCase() as DurationUnit;
    totalNs += amount * UNIT_TO_NS[unit];
    pos = match.index + match[0].length;
  }
  if (pos !== s.length || !Number.isFinite(totalNs)) {
    throw new RangeError(
      `invalid duration ${JSON.stringify(value)} (examples: '500us', '20ms', '30s', '7d')`,
    );
  }
  return Math.round(totalNs);
}

/** Converts a `Duration` to integer nanoseconds (bare numbers default to `defaultUnit`). */
export function durationToNs(
  value: Duration | string,
  defaultUnit: DurationUnit = "ms",
): number {
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new RangeError(`invalid duration number: ${value}`);
    }
    return Math.round(value * UNIT_TO_NS[defaultUnit]);
  }
  if (typeof value === "string") {
    return parseDurationStringToNs(value);
  }
  let total = 0;
  if (value.ns !== undefined) total += value.ns;
  if (value.us !== undefined) total += value.us * 1_000;
  if (value.ms !== undefined) total += value.ms * 1_000_000;
  if (value.s !== undefined) total += value.s * 1_000_000_000;
  return Math.round(total);
}

/** Converts a `Duration` to integer milliseconds (bare numbers are milliseconds). */
export function durationToMs(value: Duration | string): number {
  if (typeof value === "number") return Math.trunc(value);
  return Math.round(durationToNs(value, "ms") / 1_000_000);
}

/** Converts a `Duration` to integer microseconds (bare numbers are microseconds). */
export function durationToUs(value: Duration | string): number {
  if (typeof value === "number") return Math.trunc(value);
  return Math.round(durationToNs(value, "us") / 1_000);
}

/** Converts a `Duration` to positive integer seconds (bare numbers are seconds). */
export function durationToPositiveSecs(value: Duration | string): number {
  const secs =
    typeof value === "number"
      ? Math.trunc(value)
      : Math.round(durationToNs(value, "s") / 1_000_000_000);
  if (!Number.isFinite(secs) || secs <= 0) {
    throw new RangeError(`duration must be greater than zero: ${JSON.stringify(value)}`);
  }
  return secs;
}
