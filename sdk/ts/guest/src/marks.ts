/**
 * Assertions, test marks, and schedule points written to `/dev/falsim`
 * (or `/falsim/mark` inside nested VMs).
 *
 * Outside Falsim neither device exists and every call is a fast no-op,
 * so calls can stay in production code.
 */

import fs from "node:fs";
import { hasStaticSymbol } from "./cov.js";
import type { SymbolDef } from "./symbols.js";

/** Candidate mark device paths in priority order (node first, then nested VM). */
export const MARK_DEVICES = ["/dev/falsim", "/falsim/mark"] as const;

export const MARK_PREFIX = "falsim-sdk 1";

/** Maximum payload bytes per mark before the trailing newline (device cap is 4096). */
export const MARK_LINE_MAX = 4000;

export const PASS = "pass" as const;
export const FAIL = "fail" as const;
export const SKIP = "skip" as const;

export type TestResult = typeof PASS | typeof FAIL | typeof SKIP;

const EMPTY_BUF = Buffer.alloc(0);

let markFd: number | null = null;
let markOpened = false;
const sentKeys = new Set<string>();
let deviceOverride: readonly string[] | null = null;

function openFlags(): number {
  const cloexec = (fs.constants as Record<string, number>).O_CLOEXEC ?? 0;
  return fs.constants.O_WRONLY | fs.constants.O_APPEND | cloexec;
}

function getDeviceFd(): number | null {
  if (markOpened) {
    return markFd;
  }
  markOpened = true;
  const candidates = deviceOverride ?? MARK_DEVICES;
  const flags = openFlags();
  for (const devPath of candidates) {
    try {
      markFd = fs.openSync(devPath, flags);
      break;
    } catch {
      markFd = null;
    }
  }
  return markFd;
}

/**
 * Truncates a UTF-8 buffer to at most `maxBytes` without splitting a
 * multi-byte UTF-8 sequence.
 */
function truncateUtf8(raw: Buffer, maxBytes: number): Buffer {
  if (raw.length <= maxBytes) {
    return raw;
  }
  let end = maxBytes;
  while (end > 0 && (raw[end] & 0xc0) === 0x80) {
    end -= 1;
  }
  return raw.subarray(0, end);
}

function say(words: string): void {
  const fd = getDeviceFd();
  if (fd === null) {
    return;
  }
  const sanitized = `${MARK_PREFIX} ${words}`.replace(/[\r\n]/g, " ");
  const encoded = truncateUtf8(Buffer.from(sanitized, "utf8"), MARK_LINE_MAX);
  const line = Buffer.allocUnsafe(encoded.length + 1);
  encoded.copy(line, 0);
  line[encoded.length] = 0x0a; // '\n'
  try {
    fs.writeSync(fd, line, 0, line.length);
  } catch {
    // Ignore device write errors so production code never crashes.
  }
}

function sayOnce(key: string, makeWords: () => string): void {
  if (getDeviceFd() === null) {
    return;
  }
  if (sentKeys.has(key)) {
    return;
  }
  sentKeys.add(key);
  say(makeWords());
}

function withMessage(words: string, message?: string): string {
  return message ? `${words} ${message}` : words;
}

/**
 * Asserts that `cond` holds every time the program reaches this site.
 * Returns `cond`. Writes pass once and fail once per id and process.
 */
export function always(cond: boolean, id: string, message?: string): boolean {
  if (cond) {
    sayOnce(`always pass ${id}`, () => `always pass ${id}`);
  } else {
    sayOnce(`always fail ${id}`, () => withMessage(`always fail ${id}`, message));
  }
  return cond;
}

/**
 * Records that some run should make `cond` true at this site.
 * Never fails a run on its own. Returns `cond`.
 */
export function sometimes(cond: boolean, id: string): boolean {
  const words = `sometimes ${cond ? "hit" : "miss"} ${id}`;
  sayOnce(words, () => words);
  return cond;
}

/**
 * Marks a branch that no run should ever execute.
 */
export function unreachable(id: string, message?: string): void {
  sayOnce(`unreachable ${id}`, () => withMessage(`unreachable ${id}`, message));
}

function markSymbolToken(sym: SymbolDef): string {
  return hasStaticSymbol(sym.id) ? `#${sym.id}` : sym.name;
}

/** Asserts `cond` addressed by canonical `SymbolDef`. */
export function alwaysId(cond: boolean, sym: SymbolDef, message?: string): boolean {
  return always(cond, markSymbolToken(sym), message);
}

/** Records a `sometimes` check addressed by canonical `SymbolDef`. */
export function sometimesId(cond: boolean, sym: SymbolDef): boolean {
  return sometimes(cond, markSymbolToken(sym));
}

/** Marks an unreachable branch addressed by canonical `SymbolDef`. */
export function unreachableId(sym: SymbolDef, message?: string): void {
  unreachable(markSymbolToken(sym), message);
}

/**
 * Inserts a schedule point: a zero-byte write to `/dev/falsim` where
 * `falsim check` can switch threads without recording a mark line.
 */
export function point(): void {
  const fd = getDeviceFd();
  if (fd === null) {
    return;
  }
  try {
    fs.writeSync(fd, EMPTY_BUF, 0, 0);
  } catch {
    // Ignore device write errors.
  }
}

/**
 * Marks the start of a named test (the name may contain spaces).
 */
export function testBegin(name: string): void {
  say(`test-begin ${name}`);
}

/**
 * Marks the end of a named test with its outcome (`"pass"`, `"fail"`, or `"skip"`).
 */
export function testEnd(name: string, result: TestResult): void {
  say(`test-end ${result} ${name}`);
}

/**
 * Wraps an async or sync test body with `testBegin(name)` and `testEnd(name, ...)`.
 */
export async function guestTest<T>(name: string, fn: () => Promise<T> | T): Promise<T> {
  testBegin(name);
  try {
    const out = await fn();
    testEnd(name, PASS);
    return out;
  } catch (err) {
    testEnd(name, FAIL);
    throw err;
  }
}

/** Returns whether `/dev/falsim` (or a test mark device) is active in this process. */
export function isMarkDeviceActive(): boolean {
  return getDeviceFd() !== null;
}

/**
 * Internal helper for unit tests to reset cached device state and optionally
 * redirect mark writes to custom paths.
 */
export function _setMarkDevicesForTest(paths: readonly string[] | null): void {
  if (markFd !== null) {
    try {
      fs.closeSync(markFd);
    } catch {
      // Ignore close errors in tests.
    }
  }
  markFd = null;
  markOpened = false;
  sentKeys.clear();
  deviceOverride = paths;
}
