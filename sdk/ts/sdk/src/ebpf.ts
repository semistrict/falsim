/**
 * First-class declarative eBPF tracing & invariant detection DSL for Falsim.
 *
 * Designed in the style of Drizzle ORM: declare typed counters and state slots,
 * compose kernel hooks with `.where(...)` and `.do(...)`, and combine filters
 * using `eq`, `ne`, `lt`, `lte`, `gt`, `gte`, `and`, `or`, and `not`.
 *
 * Compiles purely on the host in Rust (zero `clang`, zero LLVM, zero guest
 * loader boilerplate) and auto-attaches inside `falsim-init` before the guest
 * workload starts.
 *
 * Import flat Drizzle-style builders from `"falsim/ebpf"` (or use `defineEbpf`
 * / `ebpf` from `"falsim"`):
 *
 * ```ts
 * import {
 *   and, counter, defineEbpf, eq, fail, fentry, fexit, gt,
 *   pid, probe, probeMax, proc, retval, stateSet,
 * } from "falsim/ebpf";
 * ```
 */

import fs from "node:fs";
import path from "node:path";

import { hostPath } from "./paths.js";
import type { PathInput } from "./types.js";

declare const EBPF_SCOPE: unique symbol;
const EBPF_FIELD = Symbol("falsim.ebpf.field");
const COUNTER_COLUMN_BRAND = Symbol.for("falsim.ebpf.counterColumn");

export type EbpfScope = "any" | "fexit";

type ScopeOf<T> = [T] extends [number | undefined]
  ? "any"
  : T extends { readonly [EBPF_SCOPE]?: infer S }
    ? "fexit" extends Exclude<S, undefined>
      ? "fexit"
      : "any"
    : "any";

type MergeScope<A extends EbpfScope, B extends EbpfScope> = "fexit" extends A | B ? "fexit" : "any";

type TupleScope<T extends readonly unknown[]> =
  "fexit" extends ScopeOf<T[number]> ? "fexit" : "any";

export type EbpfBinOp = "add" | "sub" | "mul" | "bit_and" | "bit_or" | "shl" | "shr";
export type EbpfCmpOp = "eq" | "ne" | "lt" | "le" | "gt" | "ge";

export type EbpfExpr<TScope extends EbpfScope = EbpfScope> = (
  | { kind: "int"; value: number }
  | { kind: "retval" }
  | { kind: "arg"; index: number }
  | { kind: "counter"; name: string }
  | { kind: "pid" }
  | { kind: "tid" }
  | { kind: "bin"; op: EbpfBinOp; lhs: EbpfExpr<EbpfScope>; rhs: EbpfExpr<EbpfScope> }
) & { readonly [EBPF_SCOPE]?: TScope };

export type EbpfExprInput<TScope extends EbpfScope = EbpfScope> = EbpfExpr<TScope> | number;

export type EbpfCond<TScope extends EbpfScope = EbpfScope> = (
  | { kind: "true" }
  | { kind: "false" }
  | { kind: "proc_eq"; name: string }
  | { kind: "proc_ne"; name: string }
  | { kind: "comm_eq"; name: string }
  | { kind: "comm_ne"; name: string }
  | { kind: "cmp"; op: EbpfCmpOp; lhs: EbpfExpr<EbpfScope>; rhs: EbpfExpr<EbpfScope> }
  | { kind: "and"; conds: EbpfCond<EbpfScope>[] }
  | { kind: "or"; conds: EbpfCond<EbpfScope>[] }
  | { kind: "not"; cond: EbpfCond<EbpfScope> }
) & { readonly [EBPF_SCOPE]?: TScope };

export type EbpfStmt<TScope extends EbpfScope = EbpfScope> = (
  | { kind: "probe"; name?: string }
  | { kind: "probe_max"; name: string; value: EbpfExpr<EbpfScope> }
  | { kind: "state_set"; slot: number; value: EbpfExpr<EbpfScope> }
  | { kind: "state_clear"; slot: number }
  | { kind: "fail"; id: string; msg: string; args?: EbpfExpr<EbpfScope>[] }
  | { kind: "point" }
  | { kind: "inc"; counter: string; delta: number }
  | { kind: "dec"; counter: string; delta: number }
  | { kind: "dec_saturating"; counter: string }
  | { kind: "set"; counter: string; value: EbpfExpr<EbpfScope> }
  | {
      kind: "when";
      cond: EbpfCond<EbpfScope>;
      then_ops: EbpfStmt<EbpfScope>[];
      else_ops?: EbpfStmt<EbpfScope>[];
    }
  | { kind: "return" }
) & { readonly [EBPF_SCOPE]?: TScope };

export type EbpfAttach =
  | { kind: "fentry"; func: string }
  | { kind: "fexit"; func: string }
  | { kind: "raw_tp"; name: string }
  | { kind: "uprobe"; path?: string; symbol: string }
  | { kind: "uretprobe"; path?: string; symbol: string };

export interface EbpfHook {
  attach: EbpfAttach;
  filter?: EbpfCond<EbpfScope>;
  ops?: EbpfStmt<EbpfScope>[];
}

export interface EbpfProgramSpec {
  kind: "program";
  name?: string;
  track_procs?: string[];
  hooks: EbpfHook[];
}

export interface EbpfObjectSpec {
  kind: "object";
  name?: string;
  track_procs?: string[];
  /** Standard RFC 4648 base64-encoded ELF64 `.bpf.o` bytes. */
  bytes: string;
}

export interface EbpfRustSourceSpec {
  kind: "rust_source";
  name?: string;
  track_procs?: string[];
  /** Self-contained `no_std` Aya Rust module source compiled by Falsim. */
  source: string;
}

export type EbpfSpec = EbpfProgramSpec | EbpfObjectSpec | EbpfRustSourceSpec;

/** Single eBPF spec, hook, or list accepted by Cluster/Node/Workload APIs. */
export type EbpfSpecItem = EbpfSpec | EbpfHook;
export type EbpfInput = EbpfSpecItem | readonly EbpfSpecItem[];

/** Typed process field reference for `eq(proc, "name")` and `ne(proc, "name")`. */
export interface EbpfProcField {
  readonly [EBPF_FIELD]: "proc";
}

/** Typed thread `comm` field reference for `eq(comm, "name")` and `ne(comm, "name")`. */
export interface EbpfCommField {
  readonly [EBPF_FIELD]: "comm";
}

/**
 * Unbound counter column placeholder created by `counter()` for use inside
 * `defineEbpf({ counters: { ... } }, (c) => [...])`.
 */
export interface EbpfCounterColumn {
  readonly [COUNTER_COLUMN_BRAND]: true;
  readonly name?: string;
}

/**
 * Typed reference to a named 64-bit `.data` counter.
 *
 * Pass directly into expressions (`gt(hits, 0)`, `probeMax("max", hits)`,
 * `stateSet(24, hits)`, `fail(..., hits)`) or call `.inc()`, `.dec()`,
 * `.decSaturating()`, and `.set(...)` inside hook bodies.
 */
export interface EbpfCounterRef {
  readonly kind: "counter";
  readonly name: string;
  readonly [EBPF_SCOPE]?: "any";
  inc(delta?: number): EbpfStmt<"any">;
  dec(delta?: number): EbpfStmt<"any">;
  decSaturating(): EbpfStmt<"any">;
  set<TVal extends EbpfExprInput>(value: TVal): EbpfStmt<ScopeOf<TVal>>;
}

/** Typed reference to a semantic state slot (`0..31`) created by `stateSlot(n)`. */
export interface EbpfStateSlotRef {
  readonly slot: number;
  set<TVal extends EbpfExprInput>(value: TVal): EbpfStmt<ScopeOf<TVal>>;
  clear(): EbpfStmt<"any">;
}

export type EbpfCounterSchema = Record<string, EbpfCounterColumn | EbpfCounterRef>;

export type EbpfBoundCounters<TSchema extends EbpfCounterSchema> = {
  readonly [K in keyof TSchema]: EbpfCounterRef;
};

export interface EbpfStateSlotSchema {
  readonly [key: string]: EbpfStateSlotRef | number;
}

export type EbpfBoundStateSlots<TSchema extends EbpfStateSlotSchema> = {
  readonly [K in keyof TSchema]: EbpfStateSlotRef;
};

export interface EbpfHookOptions<TScope extends EbpfScope = EbpfScope> {
  /** Optional entry predicate evaluated before running `ops`. */
  where?: EbpfCond<TScope>;
  when?: EbpfCond<TScope>;
  filter?: EbpfCond<TScope>;
  ops?: readonly EbpfStmt<TScope>[];
}

/** Fluent Drizzle-style hook builder returned by `fentry`, `fexit`, `rawTp`, `uprobe`, and `uretprobe`. */
export interface EbpfHookBuilder<TScope extends EbpfScope> extends EbpfHook {
  where(cond: EbpfCond<TScope> | undefined): EbpfHookBuilder<TScope>;
  do(...ops: readonly EbpfStmt<TScope>[]): EbpfHook;
  do(ops: readonly EbpfStmt<TScope>[]): EbpfHook;
}

/** Fluent conditional builder returned by `when(cond)`. */
export interface EbpfWhenBuilder<TCondScope extends EbpfScope> {
  do<TOps extends readonly EbpfStmt[]>(
    ...ops: TOps
  ): EbpfWhenDoStmt<MergeScope<TCondScope, TupleScope<TOps>>>;
  do<TOps extends readonly EbpfStmt[]>(
    ops: TOps,
  ): EbpfWhenDoStmt<MergeScope<TCondScope, TupleScope<TOps>>>;
}

/** Chainable `when(cond).do(...)` statement that optionally accepts `.else(...)`. */
export type EbpfWhenDoStmt<TScope extends EbpfScope> = EbpfStmt<TScope> & {
  else<TElse extends readonly EbpfStmt[]>(
    ...ops: TElse
  ): EbpfStmt<MergeScope<TScope, TupleScope<TElse>>>;
  else<TElse extends readonly EbpfStmt[]>(
    ops: TElse,
  ): EbpfStmt<MergeScope<TScope, TupleScope<TElse>>>;
};

export interface EbpfProgramOptions {
  name?: string;
  /** One process basename or list of basenames tracked via `raw_tp/sched_process_exec`. */
  trackProc?: string | readonly string[];
  trackProcs?: readonly string[];
  hooks: readonly EbpfHook[];
}

export interface EbpfSchemaOptions<
  TCounters extends EbpfCounterSchema = EbpfCounterSchema,
  TSlots extends EbpfStateSlotSchema = EbpfStateSlotSchema,
> {
  name?: string;
  trackProc?: string | readonly string[];
  trackProcs?: readonly string[];
  counters?: TCounters;
  slots?: TSlots;
}

export interface EbpfSchemaContext<
  TCounters extends EbpfCounterSchema,
  TSlots extends EbpfStateSlotSchema,
> {
  readonly counters: EbpfBoundCounters<TCounters>;
  readonly slots: EbpfBoundStateSlots<TSlots>;
}

// ---------------------------------------------------------------------------
// Built-in kernel column/field references
// ---------------------------------------------------------------------------

const PROC_FIELD = Object.freeze({ [EBPF_FIELD]: "proc" } as EbpfProcField);
const COMM_FIELD = Object.freeze({ [EBPF_FIELD]: "comm" } as EbpfCommField);

/** Tracked process basename reference (`eq(proc, "cladefsd")`, `ne(proc, "cladefsd")`). */
export const proc: EbpfProcField = PROC_FIELD;

/** Current kernel thread `comm` reference (`eq(comm, "tokio-runtime-w")`). */
export const comm: EbpfCommField = COMM_FIELD;

/**
 * Function return value in an `fexit` hook.
 *
 * Statically typed as `EbpfExpr<"fexit">` so TypeScript rejects using `retval`
 * inside `fentry(...)` or `rawTp(...)` hooks at compile time.
 */
export const retval: EbpfExpr<"fexit"> = Object.freeze({ kind: "retval" } as EbpfExpr<"fexit">);

/** Current process TGID (`bpf_get_current_pid_tgid() >> 32`). */
export const pid: EbpfExpr<"any"> = Object.freeze({ kind: "pid" } as EbpfExpr<"any">);

/** Current kernel thread ID (`bpf_get_current_pid_tgid() & 0xffff_ffff`). */
export const tid: EbpfExpr<"any"> = Object.freeze({ kind: "tid" } as EbpfExpr<"any">);

/** Hook context argument slot `ctx[index]` (`0..=5`). */
export function arg(index: 0 | 1 | 2 | 3 | 4 | 5 | number): EbpfExpr<"any"> {
  return { kind: "arg", index: Math.trunc(index) };
}

/** Explicit signed 64-bit integer constant expression. */
export function int(value: number): EbpfExpr<"any"> {
  if (!Number.isFinite(value)) {
    throw new RangeError(`eBPF integer expression must be finite, got ${value}`);
  }
  return { kind: "int", value: Math.trunc(value) };
}

// ---------------------------------------------------------------------------
// Internal normalization to pure wire-format JSON objects
// ---------------------------------------------------------------------------

function normalizeCounterName(name: string): string {
  const cleaned = name.startsWith("@") ? name.slice(1) : name;
  if (!cleaned) {
    throw new RangeError("eBPF counter name must not be empty");
  }
  return cleaned;
}

function toWireExpr(input: EbpfExprInput): EbpfExpr<EbpfScope> {
  if (typeof input === "number") {
    return int(input);
  }
  switch (input.kind) {
    case "int":
      return { kind: "int", value: Math.trunc(input.value) };
    case "retval":
      return { kind: "retval" };
    case "arg":
      return { kind: "arg", index: Math.trunc(input.index) };
    case "counter":
      return { kind: "counter", name: normalizeCounterName(input.name) };
    case "pid":
      return { kind: "pid" };
    case "tid":
      return { kind: "tid" };
    case "bin":
      return {
        kind: "bin",
        op: input.op,
        lhs: toWireExpr(input.lhs),
        rhs: toWireExpr(input.rhs),
      };
  }
}

function toWireCond(cond: EbpfCond): EbpfCond<EbpfScope> {
  switch (cond.kind) {
    case "true":
      return { kind: "true" };
    case "false":
      return { kind: "false" };
    case "proc_eq":
      return { kind: "proc_eq", name: cond.name };
    case "proc_ne":
      return { kind: "proc_ne", name: cond.name };
    case "comm_eq":
      return { kind: "comm_eq", name: cond.name };
    case "comm_ne":
      return { kind: "comm_ne", name: cond.name };
    case "cmp":
      return {
        kind: "cmp",
        op: cond.op,
        lhs: toWireExpr(cond.lhs),
        rhs: toWireExpr(cond.rhs),
      };
    case "and":
      return { kind: "and", conds: cond.conds.map(toWireCond) };
    case "or":
      return { kind: "or", conds: cond.conds.map(toWireCond) };
    case "not":
      return { kind: "not", cond: toWireCond(cond.cond) };
  }
}

function defaultProbeName(attach: EbpfAttach): string {
  switch (attach.kind) {
    case "fentry":
    case "fexit":
      return attach.func;
    case "raw_tp":
      return attach.name;
    case "uprobe":
    case "uretprobe":
      return attach.symbol;
  }
}

function toWireStmt(stmt: EbpfStmt): EbpfStmt<EbpfScope> {
  return toWireStmtWithDefault(stmt);
}

function toWireStmtWithDefault(stmt: EbpfStmt, defaultProbe?: string): EbpfStmt<EbpfScope> {
  switch (stmt.kind) {
    case "probe":
      return {
        kind: "probe",
        name: stmt.name || defaultProbe || "",
      };
    case "probe_max":
      return { kind: "probe_max", name: stmt.name, value: toWireExpr(stmt.value) };
    case "state_set":
      return { kind: "state_set", slot: Math.trunc(stmt.slot), value: toWireExpr(stmt.value) };
    case "state_clear":
      return { kind: "state_clear", slot: Math.trunc(stmt.slot) };
    case "fail": {
      const out: EbpfStmt<EbpfScope> = { kind: "fail", id: stmt.id, msg: stmt.msg };
      if (stmt.args && stmt.args.length > 0) {
        out.args = stmt.args.map(toWireExpr);
      }
      return out;
    }
    case "point":
      return { kind: "point" };
    case "inc":
      return {
        kind: "inc",
        counter: normalizeCounterName(stmt.counter),
        delta: Math.trunc(stmt.delta),
      };
    case "dec":
      return {
        kind: "dec",
        counter: normalizeCounterName(stmt.counter),
        delta: Math.trunc(stmt.delta),
      };
    case "dec_saturating":
      return { kind: "dec_saturating", counter: normalizeCounterName(stmt.counter) };
    case "set":
      return {
        kind: "set",
        counter: normalizeCounterName(stmt.counter),
        value: toWireExpr(stmt.value),
      };
    case "when": {
      const out: EbpfStmt<EbpfScope> = {
        kind: "when",
        cond: toWireCond(stmt.cond),
        then_ops: stmt.then_ops.map((s) => toWireStmtWithDefault(s, defaultProbe)),
      };
      if (stmt.else_ops && stmt.else_ops.length > 0) {
        out.else_ops = stmt.else_ops.map((s) => toWireStmtWithDefault(s, defaultProbe));
      }
      return out;
    }
    case "return":
      return { kind: "return" };
  }
}

function toWireAttach(attach: EbpfAttach): EbpfAttach {
  if (attach.kind === "uprobe" || attach.kind === "uretprobe") {
    return { kind: attach.kind, path: attach.path ?? "", symbol: attach.symbol };
  }
  return { ...attach };
}

function toWireHook(hook: EbpfHook): EbpfHook {
  const defaultName = defaultProbeName(hook.attach);
  // Omitted `ops` defaults to probing the trapped function/symbol name;
  // an explicit empty `ops: []` stays inert.
  const ops =
    hook.ops === undefined
      ? [{ kind: "probe" as const, name: defaultName }]
      : hook.ops.map((s) => toWireStmtWithDefault(s, defaultName));
  const out: EbpfHook = {
    attach: toWireAttach(hook.attach),
    ops,
  };
  if (hook.filter !== undefined) {
    out.filter = toWireCond(hook.filter);
  }
  return out;
}

function flattenOps<TScope extends EbpfScope>(
  args: readonly (EbpfStmt<TScope> | readonly EbpfStmt<TScope>[])[],
): EbpfStmt<TScope>[] {
  if (args.length === 1 && Array.isArray(args[0])) {
    return [...(args[0] as readonly EbpfStmt<TScope>[])];
  }
  return args as EbpfStmt<TScope>[];
}

// ---------------------------------------------------------------------------
// Typed counter & state slot schema helpers
// ---------------------------------------------------------------------------

function makeCounterRef(rawName: string): EbpfCounterRef {
  const name = normalizeCounterName(rawName);
  const ref = { kind: "counter" as const, name };
  Object.defineProperties(ref, {
    inc: {
      value: (delta = 1): EbpfStmt<"any"> => ({
        kind: "inc",
        counter: name,
        delta: Math.trunc(delta),
      }),
    },
    dec: {
      value: (delta = 1): EbpfStmt<"any"> => ({
        kind: "dec",
        counter: name,
        delta: Math.trunc(delta),
      }),
    },
    decSaturating: {
      value: (): EbpfStmt<"any"> => ({ kind: "dec_saturating", counter: name }),
    },
    set: {
      value: <TVal extends EbpfExprInput>(value: TVal): EbpfStmt<ScopeOf<TVal>> =>
        ({ kind: "set", counter: name, value: toWireExpr(value) }) as EbpfStmt<ScopeOf<TVal>>,
    },
  });
  return ref as EbpfCounterRef;
}

/**
 * Declares a typed 64-bit `.data` counter reference.
 *
 * - Standalone: `const hits = counter("fsync_hits");` -> pass `hits` into
 *   `gt(hits, 0)` / `probeMax("...", hits)` and call `hits.inc()` in hook ops.
 * - Inside `defineEbpf({ counters: { fsyncHits: counter() } }, ...)`: omits
 *   the explicit name and inherits the schema property key automatically.
 */
export function counter(): EbpfCounterColumn;
export function counter(name: string): EbpfCounterRef;
export function counter(name?: string): EbpfCounterColumn | EbpfCounterRef {
  if (name === undefined) {
    return Object.freeze({ [COUNTER_COLUMN_BRAND]: true } as EbpfCounterColumn);
  }
  return makeCounterRef(name);
}

/** Declares a typed semantic state slot (`0..31`) with `.set(expr)` and `.clear()`. */
export function stateSlot(slot: number): EbpfStateSlotRef {
  const idx = Math.trunc(slot);
  return Object.freeze({
    slot: idx,
    set<TVal extends EbpfExprInput>(value: TVal): EbpfStmt<ScopeOf<TVal>> {
      return { kind: "state_set", slot: idx, value: toWireExpr(value) } as EbpfStmt<ScopeOf<TVal>>;
    },
    clear(): EbpfStmt<"any"> {
      return { kind: "state_clear", slot: idx };
    },
  });
}

// ---------------------------------------------------------------------------
// Drizzle-style filter & arithmetic operators
// ---------------------------------------------------------------------------

export function eq(field: EbpfProcField, name: string): EbpfCond<"any">;
export function eq(field: EbpfCommField, name: string): EbpfCond<"any">;
export function eq<TLhs extends EbpfExprInput, TRhs extends EbpfExprInput>(
  lhs: TLhs,
  rhs: TRhs,
): EbpfCond<MergeScope<ScopeOf<TLhs>, ScopeOf<TRhs>>>;
export function eq(
  lhs: EbpfProcField | EbpfCommField | EbpfExprInput,
  rhs: string | EbpfExprInput,
): EbpfCond<EbpfScope> {
  if (lhs === PROC_FIELD) {
    return { kind: "proc_eq", name: String(rhs) };
  }
  if (lhs === COMM_FIELD) {
    return { kind: "comm_eq", name: String(rhs) };
  }
  return {
    kind: "cmp",
    op: "eq",
    lhs: toWireExpr(lhs as EbpfExprInput),
    rhs: toWireExpr(rhs as EbpfExprInput),
  };
}

export function ne(field: EbpfProcField, name: string): EbpfCond<"any">;
export function ne(field: EbpfCommField, name: string): EbpfCond<"any">;
export function ne<TLhs extends EbpfExprInput, TRhs extends EbpfExprInput>(
  lhs: TLhs,
  rhs: TRhs,
): EbpfCond<MergeScope<ScopeOf<TLhs>, ScopeOf<TRhs>>>;
export function ne(
  lhs: EbpfProcField | EbpfCommField | EbpfExprInput,
  rhs: string | EbpfExprInput,
): EbpfCond<EbpfScope> {
  if (lhs === PROC_FIELD) {
    return { kind: "proc_ne", name: String(rhs) };
  }
  if (lhs === COMM_FIELD) {
    return { kind: "comm_ne", name: String(rhs) };
  }
  return {
    kind: "cmp",
    op: "ne",
    lhs: toWireExpr(lhs as EbpfExprInput),
    rhs: toWireExpr(rhs as EbpfExprInput),
  };
}

export function lt<TLhs extends EbpfExprInput, TRhs extends EbpfExprInput>(
  lhs: TLhs,
  rhs: TRhs,
): EbpfCond<MergeScope<ScopeOf<TLhs>, ScopeOf<TRhs>>> {
  return {
    kind: "cmp",
    op: "lt",
    lhs: toWireExpr(lhs),
    rhs: toWireExpr(rhs),
  } as EbpfCond<MergeScope<ScopeOf<TLhs>, ScopeOf<TRhs>>>;
}

export function lte<TLhs extends EbpfExprInput, TRhs extends EbpfExprInput>(
  lhs: TLhs,
  rhs: TRhs,
): EbpfCond<MergeScope<ScopeOf<TLhs>, ScopeOf<TRhs>>> {
  return {
    kind: "cmp",
    op: "le",
    lhs: toWireExpr(lhs),
    rhs: toWireExpr(rhs),
  } as EbpfCond<MergeScope<ScopeOf<TLhs>, ScopeOf<TRhs>>>;
}

export function gt<TLhs extends EbpfExprInput, TRhs extends EbpfExprInput>(
  lhs: TLhs,
  rhs: TRhs,
): EbpfCond<MergeScope<ScopeOf<TLhs>, ScopeOf<TRhs>>> {
  return {
    kind: "cmp",
    op: "gt",
    lhs: toWireExpr(lhs),
    rhs: toWireExpr(rhs),
  } as EbpfCond<MergeScope<ScopeOf<TLhs>, ScopeOf<TRhs>>>;
}

export function gte<TLhs extends EbpfExprInput, TRhs extends EbpfExprInput>(
  lhs: TLhs,
  rhs: TRhs,
): EbpfCond<MergeScope<ScopeOf<TLhs>, ScopeOf<TRhs>>> {
  return {
    kind: "cmp",
    op: "ge",
    lhs: toWireExpr(lhs),
    rhs: toWireExpr(rhs),
  } as EbpfCond<MergeScope<ScopeOf<TLhs>, ScopeOf<TRhs>>>;
}

/** Short-circuit conjunction (skips `undefined` entries, matching Drizzle's `and(...)`). */
export function and<TConds extends readonly (EbpfCond | undefined)[]>(
  ...conds: TConds
): EbpfCond<TupleScope<TConds>> {
  const present = conds.filter((c): c is EbpfCond => c !== undefined).map(toWireCond);
  if (present.length === 0) return { kind: "true" } as EbpfCond<TupleScope<TConds>>;
  if (present.length === 1) return present[0] as EbpfCond<TupleScope<TConds>>;
  return { kind: "and", conds: present } as EbpfCond<TupleScope<TConds>>;
}

/** Short-circuit disjunction (skips `undefined` entries, matching Drizzle's `or(...)`). */
export function or<TConds extends readonly (EbpfCond | undefined)[]>(
  ...conds: TConds
): EbpfCond<TupleScope<TConds>> {
  const present = conds.filter((c): c is EbpfCond => c !== undefined).map(toWireCond);
  if (present.length === 0) return { kind: "false" } as EbpfCond<TupleScope<TConds>>;
  if (present.length === 1) return present[0] as EbpfCond<TupleScope<TConds>>;
  return { kind: "or", conds: present } as EbpfCond<TupleScope<TConds>>;
}

export function not<TCond extends EbpfCond>(cond: TCond): EbpfCond<ScopeOf<TCond>> {
  return { kind: "not", cond: toWireCond(cond) } as EbpfCond<ScopeOf<TCond>>;
}

function makeBin<TLhs extends EbpfExprInput, TRhs extends EbpfExprInput>(
  op: EbpfBinOp,
  lhs: TLhs,
  rhs: TRhs,
): EbpfExpr<MergeScope<ScopeOf<TLhs>, ScopeOf<TRhs>>> {
  return {
    kind: "bin",
    op,
    lhs: toWireExpr(lhs),
    rhs: toWireExpr(rhs),
  } as EbpfExpr<MergeScope<ScopeOf<TLhs>, ScopeOf<TRhs>>>;
}

export function add<TLhs extends EbpfExprInput, TRhs extends EbpfExprInput>(
  lhs: TLhs,
  rhs: TRhs,
): EbpfExpr<MergeScope<ScopeOf<TLhs>, ScopeOf<TRhs>>> {
  return makeBin("add", lhs, rhs);
}

export function sub<TLhs extends EbpfExprInput, TRhs extends EbpfExprInput>(
  lhs: TLhs,
  rhs: TRhs,
): EbpfExpr<MergeScope<ScopeOf<TLhs>, ScopeOf<TRhs>>> {
  return makeBin("sub", lhs, rhs);
}

export function mul<TLhs extends EbpfExprInput, TRhs extends EbpfExprInput>(
  lhs: TLhs,
  rhs: TRhs,
): EbpfExpr<MergeScope<ScopeOf<TLhs>, ScopeOf<TRhs>>> {
  return makeBin("mul", lhs, rhs);
}

export function bitAnd<TLhs extends EbpfExprInput, TRhs extends EbpfExprInput>(
  lhs: TLhs,
  rhs: TRhs,
): EbpfExpr<MergeScope<ScopeOf<TLhs>, ScopeOf<TRhs>>> {
  return makeBin("bit_and", lhs, rhs);
}

export function bitOr<TLhs extends EbpfExprInput, TRhs extends EbpfExprInput>(
  lhs: TLhs,
  rhs: TRhs,
): EbpfExpr<MergeScope<ScopeOf<TLhs>, ScopeOf<TRhs>>> {
  return makeBin("bit_or", lhs, rhs);
}

export function shl<TLhs extends EbpfExprInput, TRhs extends EbpfExprInput>(
  lhs: TLhs,
  rhs: TRhs,
): EbpfExpr<MergeScope<ScopeOf<TLhs>, ScopeOf<TRhs>>> {
  return makeBin("shl", lhs, rhs);
}

export function shr<TLhs extends EbpfExprInput, TRhs extends EbpfExprInput>(
  lhs: TLhs,
  rhs: TRhs,
): EbpfExpr<MergeScope<ScopeOf<TLhs>, ScopeOf<TRhs>>> {
  return makeBin("shr", lhs, rhs);
}

// ---------------------------------------------------------------------------
// Actions / statements
// ---------------------------------------------------------------------------

/**
 * Records a named probe hit (`bpf_falsim_probe`). When `name` is omitted,
 * defaults to the hook's full trapped function, symbol, or tracepoint name.
 */
export function probe(name = ""): EbpfStmt<"any"> {
  return { kind: "probe", name };
}

export function probeMax<TVal extends EbpfExprInput>(
  name: string,
  value: TVal,
): EbpfStmt<ScopeOf<TVal>> {
  return { kind: "probe_max", name, value: toWireExpr(value) } as EbpfStmt<ScopeOf<TVal>>;
}

export function stateSet<TVal extends EbpfExprInput>(
  slot: number,
  value: TVal,
): EbpfStmt<ScopeOf<TVal>> {
  return { kind: "state_set", slot: Math.trunc(slot), value: toWireExpr(value) } as EbpfStmt<
    ScopeOf<TVal>
  >;
}

export function stateClear(slot: number): EbpfStmt<"any"> {
  return { kind: "state_clear", slot: Math.trunc(slot) };
}

export function fail<TArgs extends readonly EbpfExprInput[]>(
  id: string,
  msg = "",
  ...args: TArgs
): EbpfStmt<TupleScope<TArgs>> {
  const out: EbpfStmt<EbpfScope> = { kind: "fail", id, msg };
  if (args.length > 0) {
    out.args = args.map(toWireExpr);
  }
  return out as EbpfStmt<TupleScope<TArgs>>;
}

export function point(): EbpfStmt<"any"> {
  return { kind: "point" };
}

export function ret(): EbpfStmt<"any"> {
  return { kind: "return" };
}

function makeWhenDoStmt<TScope extends EbpfScope>(
  cond: EbpfCond<EbpfScope>,
  thenOps: readonly EbpfStmt<EbpfScope>[],
): EbpfWhenDoStmt<TScope> {
  const stmt: Record<string, unknown> = {
    kind: "when",
    cond: toWireCond(cond),
    then_ops: thenOps.map(toWireStmt),
  };
  Object.defineProperty(stmt, "else", {
    value: (...elseArgs: readonly (EbpfStmt | readonly EbpfStmt[])[]): EbpfStmt => {
      const elseOps = flattenOps(elseArgs).map(toWireStmt);
      return {
        kind: "when",
        cond: toWireCond(cond),
        then_ops: thenOps.map(toWireStmt),
        ...(elseOps.length > 0 ? { else_ops: elseOps } : {}),
      };
    },
  });
  return stmt as EbpfWhenDoStmt<TScope>;
}

/**
 * Conditional statement builder.
 *
 * Supports both fluent chaining:
 *   `when(gt(mmuInval, 0)).do(probe("collision")).else(probe("clean"))`
 * and direct array form:
 *   `when(gt(mmuInval, 0), [probe("collision")], [probe("clean")])`
 */
export function when<TCond extends EbpfCond>(cond: TCond): EbpfWhenBuilder<ScopeOf<TCond>>;
export function when<
  TCond extends EbpfCond,
  TThen extends readonly EbpfStmt[],
  TElse extends readonly EbpfStmt[] = [],
>(
  cond: TCond,
  thenOps: TThen,
  elseOps?: TElse,
): EbpfStmt<MergeScope<ScopeOf<TCond>, MergeScope<TupleScope<TThen>, TupleScope<TElse>>>>;
export function when(
  cond: EbpfCond,
  thenOps?: readonly EbpfStmt[],
  elseOps?: readonly EbpfStmt[],
): EbpfWhenBuilder<"any"> | EbpfWhenBuilder<"fexit"> | EbpfStmt<EbpfScope> {
  if (thenOps !== undefined) {
    const out: EbpfStmt<EbpfScope> = {
      kind: "when",
      cond: toWireCond(cond),
      then_ops: thenOps.map(toWireStmt),
    };
    if (elseOps && elseOps.length > 0) {
      out.else_ops = elseOps.map(toWireStmt);
    }
    return out;
  }
  return {
    do(...args: readonly (EbpfStmt | readonly EbpfStmt[])[]) {
      return makeWhenDoStmt(cond, flattenOps(args));
    },
  } as EbpfWhenBuilder<"any">;
}

// ---------------------------------------------------------------------------
// Fluent hook builders (`fentry`, `fexit`, `rawTp`, `uprobe`, `uretprobe`)
// ---------------------------------------------------------------------------

function makeHookBuilder<TScope extends EbpfScope>(
  attach: EbpfAttach,
  filter?: EbpfCond<TScope>,
): EbpfHookBuilder<TScope> {
  const defaultName = defaultProbeName(attach);
  const base: EbpfHook = {
    attach: { ...attach },
    ops: [{ kind: "probe", name: defaultName }],
  };
  if (filter !== undefined) {
    base.filter = toWireCond(filter);
  }
  Object.defineProperties(base, {
    where: {
      value: (cond: EbpfCond<TScope> | undefined): EbpfHookBuilder<TScope> => {
        if (cond === undefined) return makeHookBuilder(attach, filter);
        const merged =
          filter === undefined
            ? toWireCond(cond)
            : ({ kind: "and", conds: [toWireCond(filter), toWireCond(cond)] } as EbpfCond<TScope>);
        return makeHookBuilder(attach, merged as EbpfCond<TScope>);
      },
    },
    do: {
      value: (...args: readonly (EbpfStmt<TScope> | readonly EbpfStmt<TScope>[])[]): EbpfHook => {
        // Explicit `.do([])` stays inert (`ops: []`); use bare `uprobe(...)` or
        // `.do(probe())` to record the default trapped function name.
        const ops = flattenOps(args).map((s) => toWireStmtWithDefault(s, defaultName));
        const hook: EbpfHook = { attach: { ...attach }, ops };
        if (filter !== undefined) {
          hook.filter = toWireCond(filter);
        }
        return hook;
      },
    },
  });
  return base as EbpfHookBuilder<TScope>;
}

function buildDirectHook<TScope extends EbpfScope>(
  attach: EbpfAttach,
  bodyOrOpts: readonly EbpfStmt<TScope>[] | EbpfHookOptions<TScope>,
): EbpfHook {
  const defaultName = defaultProbeName(attach);
  if (Array.isArray(bodyOrOpts)) {
    const ops = bodyOrOpts.map((s) => toWireStmtWithDefault(s, defaultName));
    return { attach: { ...attach }, ops };
  }
  const opts = bodyOrOpts as EbpfHookOptions<TScope>;
  const ops =
    opts.ops === undefined
      ? [{ kind: "probe" as const, name: defaultName }]
      : opts.ops.map((s) => toWireStmtWithDefault(s, defaultName));
  const hook: EbpfHook = { attach: { ...attach }, ops };
  const filter = opts.where ?? opts.when ?? opts.filter;
  if (filter !== undefined) {
    hook.filter = toWireCond(filter);
  }
  return hook;
}

/**
 * Function entry trampoline (`fentry/<func>`).
 *
 * Chain `.where(...)` and `.do(...)` (Drizzle style). TypeScript statically
 * rejects `retval` in `fentry` hooks.
 */
export function fentry(func: string): EbpfHookBuilder<"any">;
export function fentry(
  func: string,
  bodyOrOpts: readonly EbpfStmt<"any">[] | EbpfHookOptions<"any">,
): EbpfHook;
export function fentry(
  func: string,
  bodyOrOpts?: readonly EbpfStmt<"any">[] | EbpfHookOptions<"any">,
): EbpfHookBuilder<"any"> | EbpfHook {
  const attach: EbpfAttach = { kind: "fentry", func };
  return bodyOrOpts === undefined
    ? makeHookBuilder<"any">(attach)
    : buildDirectHook(attach, bodyOrOpts);
}

/**
 * Function exit trampoline (`fexit/<func>`), unlocking `retval` (resolved
 * dynamically from kernel BTF at load time).
 */
export function fexit(func: string): EbpfHookBuilder<EbpfScope>;
export function fexit(
  func: string,
  bodyOrOpts: readonly EbpfStmt<EbpfScope>[] | EbpfHookOptions<EbpfScope>,
): EbpfHook;
export function fexit(
  func: string,
  bodyOrOpts?: readonly EbpfStmt<EbpfScope>[] | EbpfHookOptions<EbpfScope>,
): EbpfHookBuilder<EbpfScope> | EbpfHook {
  const attach: EbpfAttach = { kind: "fexit", func };
  return bodyOrOpts === undefined
    ? makeHookBuilder<EbpfScope>(attach)
    : buildDirectHook(attach, bodyOrOpts);
}

/**
 * Raw kernel tracepoint (`raw_tp/<name>`). TypeScript statically rejects
 * `retval` in `rawTp` hooks.
 */
export function rawTp(name: string): EbpfHookBuilder<"any">;
export function rawTp(
  name: string,
  bodyOrOpts: readonly EbpfStmt<"any">[] | EbpfHookOptions<"any">,
): EbpfHook;
export function rawTp(
  name: string,
  bodyOrOpts?: readonly EbpfStmt<"any">[] | EbpfHookOptions<"any">,
): EbpfHookBuilder<"any"> | EbpfHook {
  const attach: EbpfAttach = { kind: "raw_tp", name };
  return bodyOrOpts === undefined
    ? makeHookBuilder<"any">(attach)
    : buildDirectHook(attach, bodyOrOpts);
}

/**
 * Userspace function entry probe (`uprobe/<path>:<symbol>`).
 *
 * Omit `path` (`uprobe("runtime.gcStart*")`) to target the node's own spawned
 * executable automatically, or pass an explicit binary/library path
 * (`uprobe("/usr/lib/libsqlite3.so.0", "sqlite3_step")`).
 *
 * `symbol` may be an exact ELF `.symtab`/`.dynsym` symbol name, a Go
 * `.gopclntab` function name, a wildcard glob pattern (`*`, `?`, e.g.
 * `sqlite3Pager*` or `*.(*WAL).*`), or a `0x`-prefixed file offset.
 * When used directly without `.do(...)`, records a probe named after the
 * trapped symbol (or each matched symbol's own resolved name for globs).
 * Glob patterns fail closed on zero matches or more than 128 matches.
 */
export function uprobe(symbol: string): EbpfHookBuilder<"any">;
export function uprobe(
  symbol: string,
  bodyOrOpts: readonly EbpfStmt<"any">[] | EbpfHookOptions<"any">,
): EbpfHook;
export function uprobe(path: string, symbol: string): EbpfHookBuilder<"any">;
export function uprobe(
  path: string,
  symbol: string,
  bodyOrOpts: readonly EbpfStmt<"any">[] | EbpfHookOptions<"any">,
): EbpfHook;
export function uprobe(
  pathOrSymbol: string,
  symbolOrBody?: string | readonly EbpfStmt<"any">[] | EbpfHookOptions<"any">,
  bodyOrOpts?: readonly EbpfStmt<"any">[] | EbpfHookOptions<"any">,
): EbpfHookBuilder<"any"> | EbpfHook {
  const hasExplicitPath = typeof symbolOrBody === "string";
  const attach: EbpfAttach = {
    kind: "uprobe",
    path: hasExplicitPath ? pathOrSymbol : "",
    symbol: hasExplicitPath ? symbolOrBody : pathOrSymbol,
  };
  const body = hasExplicitPath ? bodyOrOpts : symbolOrBody;
  return body === undefined ? makeHookBuilder<"any">(attach) : buildDirectHook(attach, body);
}

/**
 * Userspace function return probe (`uretprobe/<path>:<symbol>`).
 *
 * Omit `path` (`uretprobe("my_fn")`) to target the node's own spawned
 * executable, or pass an explicit binary/library path. Supports exact symbols,
 * wildcard globs (`*`, `?`), and `0x` file offsets. Avoid on Go binaries where
 * goroutine stack growth conflicts with return trampolines; prefer `uprobe(...)`.
 */
export function uretprobe(symbol: string): EbpfHookBuilder<"any">;
export function uretprobe(
  symbol: string,
  bodyOrOpts: readonly EbpfStmt<"any">[] | EbpfHookOptions<"any">,
): EbpfHook;
export function uretprobe(path: string, symbol: string): EbpfHookBuilder<"any">;
export function uretprobe(
  path: string,
  symbol: string,
  bodyOrOpts: readonly EbpfStmt<"any">[] | EbpfHookOptions<"any">,
): EbpfHook;
export function uretprobe(
  pathOrSymbol: string,
  symbolOrBody?: string | readonly EbpfStmt<"any">[] | EbpfHookOptions<"any">,
  bodyOrOpts?: readonly EbpfStmt<"any">[] | EbpfHookOptions<"any">,
): EbpfHookBuilder<"any"> | EbpfHook {
  const hasExplicitPath = typeof symbolOrBody === "string";
  const attach: EbpfAttach = {
    kind: "uretprobe",
    path: hasExplicitPath ? pathOrSymbol : "",
    symbol: hasExplicitPath ? symbolOrBody : pathOrSymbol,
  };
  const body = hasExplicitPath ? bodyOrOpts : symbolOrBody;
  return body === undefined ? makeHookBuilder<"any">(attach) : buildDirectHook(attach, body);
}

/**
 * Shorthand program attaching a userspace entry `uprobe` to each symbol or
 * wildcard glob pattern in `symbols`.
 *
 * Pass `uprobes(symbols, opts?)` to target the node's own spawned executable,
 * or `uprobes(binaryPath, symbols, opts?)` to target an explicit binary or
 * shared library path. Each probe defaults its name to the full trapped (or
 * glob-resolved) symbol name.
 */
export function uprobes(symbols: readonly string[], opts?: EbpfTrackProcOptions): EbpfProgramSpec;
export function uprobes(
  binaryPath: string,
  symbols: readonly string[],
  opts?: EbpfTrackProcOptions,
): EbpfProgramSpec;
export function uprobes(
  pathOrSymbols: string | readonly string[],
  symbolsOrOpts?: readonly string[] | EbpfTrackProcOptions,
  maybeOpts?: EbpfTrackProcOptions,
): EbpfProgramSpec {
  if (typeof pathOrSymbols === "string") {
    const symbols = symbolsOrOpts as readonly string[];
    const opts = maybeOpts ?? {};
    return defineEbpf({
      ...opts,
      hooks: symbols.map((sym) => uprobe(pathOrSymbols, sym)),
    });
  }
  const opts = (symbolsOrOpts as EbpfTrackProcOptions | undefined) ?? {};
  return defineEbpf({
    ...opts,
    hooks: pathOrSymbols.map((sym) => uprobe(sym)),
  });
}

// ---------------------------------------------------------------------------
// Program definition (`defineEbpf`) & raw `.bpf.o` escape hatch
// ---------------------------------------------------------------------------

function normalizeTrackProcs(
  trackProc?: string | readonly string[],
  trackProcs?: readonly string[],
): string[] {
  const procs: string[] = [];
  if (typeof trackProc === "string") {
    procs.push(trackProc);
  } else if (Array.isArray(trackProc)) {
    procs.push(...trackProc);
  }
  if (trackProcs) {
    for (const p of trackProcs) {
      if (!procs.includes(p)) procs.push(p);
    }
  }
  return procs;
}

/**
 * Declares a typed eBPF program compiled purely on the host in Rust.
 *
 * Supports two forms:
 * 1. Direct hooks: `defineEbpf({ name, trackProc, hooks: [fentry(...).where(...).do(...)] })`
 * 2. Schema + callback (Drizzle table style):
 *    `defineEbpf({ name, counters: { hits: counter() }, slots: { io: 24 } }, ({ counters, slots }) => [...])`
 */
export function defineEbpf(opts: EbpfProgramOptions): EbpfProgramSpec;
export function defineEbpf<
  TCounters extends EbpfCounterSchema = Record<never, never>,
  TSlots extends EbpfStateSlotSchema = Record<never, never>,
>(
  schema: EbpfSchemaOptions<TCounters, TSlots>,
  buildHooks: (ctx: EbpfSchemaContext<TCounters, TSlots>) => readonly EbpfHook[],
): EbpfProgramSpec;
export function defineEbpf<TCounters extends EbpfCounterSchema, TSlots extends EbpfStateSlotSchema>(
  optsOrSchema: EbpfProgramOptions | EbpfSchemaOptions<TCounters, TSlots>,
  buildHooks?: (ctx: EbpfSchemaContext<TCounters, TSlots>) => readonly EbpfHook[],
): EbpfProgramSpec {
  const procs = normalizeTrackProcs(optsOrSchema.trackProc, optsOrSchema.trackProcs);
  let hooks: readonly EbpfHook[];

  if (typeof buildHooks === "function") {
    const schema = optsOrSchema as EbpfSchemaOptions<TCounters, TSlots>;
    const boundCounters: Record<string, EbpfCounterRef> = {};
    if (schema.counters) {
      for (const [key, def] of Object.entries(schema.counters)) {
        if ("kind" in def && def.kind === "counter") {
          boundCounters[key] = def;
        } else {
          boundCounters[key] = makeCounterRef(def.name ?? key);
        }
      }
    }
    const boundSlots: Record<string, EbpfStateSlotRef> = {};
    if (schema.slots) {
      for (const [key, def] of Object.entries(schema.slots)) {
        boundSlots[key] = typeof def === "number" ? stateSlot(def) : def;
      }
    }
    hooks = buildHooks({
      counters: boundCounters as EbpfBoundCounters<TCounters>,
      slots: boundSlots as EbpfBoundStateSlots<TSlots>,
    });
  } else {
    hooks = (optsOrSchema as EbpfProgramOptions).hooks;
  }

  const spec: EbpfProgramSpec = {
    kind: "program",
    hooks: hooks.map(toWireHook),
  };
  if (optsOrSchema.name !== undefined) spec.name = optsOrSchema.name;
  if (procs.length > 0) spec.track_procs = procs;
  return spec;
}

export interface EbpfTrackProcOptions {
  name?: string;
  trackProc?: string | readonly string[];
  trackProcs?: readonly string[];
}

/** Escape hatch: wraps precompiled `.bpf.o` ELF64 bytes (`Uint8Array` / `Buffer` / base64). */
export function ebpfObject(
  bytes: Uint8Array | Buffer | string,
  opts: EbpfTrackProcOptions = {},
): EbpfObjectSpec {
  const encoded =
    typeof bytes === "string"
      ? bytes
      : Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString("base64");
  const procs = normalizeTrackProcs(opts.trackProc, opts.trackProcs);
  const spec: EbpfObjectSpec = { kind: "object", bytes: encoded };
  if (opts.name !== undefined) spec.name = opts.name;
  if (procs.length > 0) spec.track_procs = procs;
  return spec;
}

/** Escape hatch: reads a precompiled `.bpf.o` ELF64 object file from disk. */
export function ebpfObjectFile(
  filePath: PathInput,
  opts: EbpfTrackProcOptions = {},
): EbpfObjectSpec {
  const resolved = hostPath(filePath, true);
  const bytes = fs.readFileSync(resolved);
  return ebpfObject(bytes, {
    ...opts,
    name: opts.name ?? path.basename(resolved),
  });
}

/** Declares a self-contained Aya Rust eBPF module compiled by Falsim on the host or Hotbed L0. */
export function ebpfRustSource(
  source: string,
  opts: EbpfTrackProcOptions = {},
): EbpfRustSourceSpec {
  const procs = normalizeTrackProcs(opts.trackProc, opts.trackProcs);
  const spec: EbpfRustSourceSpec = { kind: "rust_source", source };
  if (opts.name !== undefined) spec.name = opts.name;
  if (procs.length > 0) spec.track_procs = procs;
  return spec;
}

/** Reads a self-contained Aya Rust eBPF source file from disk. */
export function ebpfRustFile(
  filePath: PathInput,
  opts: EbpfTrackProcOptions = {},
): EbpfRustSourceSpec {
  const resolved = hostPath(filePath, true);
  const source = fs.readFileSync(resolved, "utf8");
  return ebpfRustSource(source, {
    ...opts,
    name: opts.name ?? path.basename(resolved),
  });
}

function isEbpfHook(item: unknown): item is EbpfHook {
  if (typeof item !== "object" || item === null || !("attach" in item)) {
    return false;
  }
  const rec = item as { ops?: unknown };
  return rec.ops === undefined || Array.isArray(rec.ops);
}

/** Normalizes any `EbpfInput` (programs, raw objects, or bare hooks) into wire-ready `EbpfSpec[]`. */
export function normalizeEbpfSpecs(input: EbpfInput | undefined): EbpfSpec[] {
  if (input === undefined) return [];
  const list = Array.isArray(input) ? input : [input];
  const out: EbpfSpec[] = [];
  const bareHooks: EbpfHook[] = [];

  const flushBareHooks = (): void => {
    if (bareHooks.length > 0) {
      out.push({ kind: "program", hooks: bareHooks.splice(0).map(toWireHook) });
    }
  };

  for (const item of list) {
    if (isEbpfHook(item)) {
      bareHooks.push(item);
    } else if (item && typeof item === "object" && "kind" in item) {
      flushBareHooks();
      const rec = item as EbpfSpec;
      if (rec.kind === "program") {
        out.push({
          kind: "program",
          ...(rec.name !== undefined ? { name: rec.name } : {}),
          ...(rec.track_procs && rec.track_procs.length > 0
            ? { track_procs: [...rec.track_procs] }
            : {}),
          hooks: rec.hooks.map(toWireHook),
        });
      } else if (rec.kind === "object") {
        out.push({
          kind: "object",
          ...(rec.name !== undefined ? { name: rec.name } : {}),
          ...(rec.track_procs && rec.track_procs.length > 0
            ? { track_procs: [...rec.track_procs] }
            : {}),
          bytes: String(rec.bytes),
        });
      } else if (rec.kind === "rust_source") {
        out.push({
          kind: "rust_source",
          ...(rec.name !== undefined ? { name: rec.name } : {}),
          ...(rec.track_procs && rec.track_procs.length > 0
            ? { track_procs: [...rec.track_procs] }
            : {}),
          source: String(rec.source),
        });
      } else {
        throw new RangeError(`unsupported eBPF spec kind: ${JSON.stringify(item)}`);
      }
    } else {
      throw new RangeError(`invalid eBPF spec entry: ${JSON.stringify(item)}`);
    }
  }
  flushBareHooks();
  return out;
}

/** Convenience namespace exposing the typed eBPF DSL when importing from `"falsim"`. */
export const ebpf = {
  define: defineEbpf,
  program: defineEbpf,
  object: ebpfObject,
  objectFile: ebpfObjectFile,
  rustSource: ebpfRustSource,
  rustFile: ebpfRustFile,
  counter,
  stateSlot,
  fentry,
  fexit,
  rawTp,
  uprobe,
  uretprobe,
  uprobes,
  proc,
  comm,
  retval,
  pid,
  tid,
  arg,
  int,
  eq,
  ne,
  lt,
  lte,
  gt,
  gte,
  and,
  or,
  not,
  add,
  sub,
  mul,
  bitAnd,
  bitOr,
  shl,
  shr,
  probe,
  probeMax,
  stateSet,
  stateClear,
  fail,
  point,
  when,
  ret,
} as const;
