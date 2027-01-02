/**
 * First-class simulation objects (`Probe`, `Buggify`, `Assertion`, `Signal`,
 * `ObsKey`, `ResponseSite`) backed by transparent lazy batch registration
 * against `POST http://falsim/symbols`.
 *
 * Constructing any object queues its name in a module-level pending list.
 * Before the first hit, activation, assertion, or control call (`meta()`,
 * `sim.*`, `Signal.send()`, `ObsKey.observe()`, `ResponseSite`), all
 * outstanding objects are registered in one batch `POST http://falsim/symbols`
 * call and bound to their host-assigned canonical IDs automatically, so no
 * registration calls, symbol tables, or numeric IDs are needed in user code.
 *
 * Strictly zero third-party runtime dependencies.
 */

import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import {
  DEFAULT_CONTROL_URL,
  GuestClient,
  _setBeforeMetaHook,
  type ControlCallOptions,
  type GuestSimClient,
  type ResponseContext,
  sim as defaultSim,
} from "./control.js";
import {
  buggify,
  buggifyId,
  isCoverageActive,
  probe,
  probeId,
  probeMax,
  probeMaxId,
  probeMin,
  probeMinId,
} from "./cov.js";
import {
  always,
  alwaysId,
  isMarkDeviceActive,
  sometimes,
  sometimesId,
  unreachable,
  unreachableId,
} from "./marks.js";

interface SymbolSlot {
  readonly name: string;
  id: number | null;
}

const slotsByName = new Map<string, SymbolSlot>();
const pendingSlots: SymbolSlot[] = [];
let syncUnavailable = false;
let syncControlUrlOverride: string | null = null;
const registerSyncScriptPath = fileURLToPath(new URL("./registerSync.js", import.meta.url));

function internSlot(name: string): SymbolSlot {
  if (!name || name.includes("\0") || name.includes("\n") || name.includes("\r")) {
    throw new RangeError(
      `symbol name ${JSON.stringify(name)} must be non-empty without NUL, CR, or LF`,
    );
  }
  if (slotsByName.has(name)) {
    throw new RangeError(
      `duplicate symbol ${JSON.stringify(name)}; reuse the existing handle instead`,
    );
  }
  const slot: SymbolSlot = { name, id: null };
  slotsByName.set(name, slot);
  pendingSlots.push(slot);
  return slot;
}

/**
 * Flushes all currently pending simulation objects in one async
 * `POST http://falsim/symbols` batch call.
 *
 * Stage-then-commit: if the HTTP call fails, pending objects remain queued and
 * the error is thrown.
 */
async function flushPendingSymbolsAsync(opts: ControlCallOptions = {}): Promise<void> {
  if (pendingSlots.length === 0) {
    return;
  }
  const batch = pendingSlots.slice();
  const names = batch.map((s) => s.name);
  const client = new GuestClient(opts.baseUrl ?? syncControlUrlOverride ?? DEFAULT_CONTROL_URL);
  const ids = await client.registerSymbols(names, { timeoutMs: opts.timeoutMs });
  for (let i = 0; i < batch.length; i += 1) {
    batch[i].id = ids[i];
  }
  // Remove committed slots from the front of pendingSlots (preserving any slots
  // constructed concurrently while the request was in flight).
  pendingSlots.splice(0, batch.length);
  syncUnavailable = false;
}

/**
 * Synchronously registers all currently pending simulation objects in one batch
 * `POST http://falsim/symbols` call before the first hit, activation, or
 * assertion when no earlier async control call has already registered them.
 *
 * Outside Falsim (neither `/dev/falsim-cov` nor `/dev/falsim` open), or if
 * `http://falsim` is unreachable (e.g. standalone `falsim check`), this is a
 * fast no-op and objects fall back transparently to their string names.
 */
function ensureRegisteredSync(): void {
  if (pendingSlots.length === 0 || syncUnavailable) {
    return;
  }
  if (syncControlUrlOverride === null && !isCoverageActive() && !isMarkDeviceActive()) {
    return;
  }
  const batch = pendingSlots.slice();
  const names = batch.map((s) => s.name);
  const baseUrl = syncControlUrlOverride ?? DEFAULT_CONTROL_URL;
  try {
    const stdout = execFileSync(process.execPath, [registerSyncScriptPath, baseUrl], {
      input: JSON.stringify(names),
      encoding: "utf8",
      stdio: ["pipe", "pipe", "ignore"],
      timeout: 5_000,
    });
    const ids = JSON.parse(stdout) as unknown;
    if (
      !Array.isArray(ids) ||
      ids.length !== batch.length ||
      ids.some((v) => typeof v !== "number" || !Number.isInteger(v) || v < 0)
    ) {
      syncUnavailable = true;
      return;
    }
    for (let i = 0; i < batch.length; i += 1) {
      batch[i].id = ids[i] as number;
    }
    pendingSlots.splice(0, batch.length);
  } catch {
    syncUnavailable = true;
  }
}

_setBeforeMetaHook((opts) => flushPendingSymbolsAsync(opts));

/** Returns whether any objects are awaiting `POST http://falsim/symbols`. */
export function hasPendingSymbols(): boolean {
  return pendingSlots.length > 0;
}

/** Internal test helper to reset the process-wide symbol object registry. */
export function _resetRegisteredSymbolsForTest(): void {
  slotsByName.clear();
  pendingSlots.length = 0;
  syncUnavailable = false;
  syncControlUrlOverride = null;
}

/** Internal test helper to point synchronous first-hit registration at a local test server. */
export function _setSyncControlUrlForTest(url: string | null): void {
  syncControlUrlOverride = url;
  syncUnavailable = false;
}

/** First-class coverage probe object (`hit()`, `max(v)`, `min(v)`). */
export class Probe {
  readonly #slot: SymbolSlot;

  constructor(name: string) {
    this.#slot = internSlot(name);
  }

  get name(): string {
    return this.#slot.name;
  }

  /** Counts one hit of this probe (zero VM exits once registered). */
  hit(): void {
    if (this.#slot.id === null) {
      ensureRegisteredSync();
    }
    const id = this.#slot.id;
    if (id !== null) {
      probeId({ id, name: this.#slot.name });
    } else {
      probe(this.#slot.name);
    }
  }

  /** Tracks the maximum unsigned 64-bit value reached at this probe. */
  max(value: number | bigint): void {
    if (this.#slot.id === null) {
      ensureRegisteredSync();
    }
    const id = this.#slot.id;
    if (id !== null) {
      probeMaxId({ id, name: this.#slot.name }, value);
    } else {
      probeMax(this.#slot.name, value);
    }
  }

  /** Tracks the minimum unsigned 64-bit value reached at this probe. */
  min(value: number | bigint): void {
    if (this.#slot.id === null) {
      ensureRegisteredSync();
    }
    const id = this.#slot.id;
    if (id !== null) {
      probeMinId({ id, name: this.#slot.name }, value);
    } else {
      probeMin(this.#slot.name, value);
    }
  }
}

/** First-class deterministic BUGGIFY fault-injection site object. */
export class Buggify {
  readonly #slot: SymbolSlot;
  readonly #defaultProbability: number | undefined;

  constructor(name: string, defaultProbability?: number) {
    this.#slot = internSlot(name);
    this.#defaultProbability = defaultProbability;
  }

  get name(): string {
    return this.#slot.name;
  }

  /** Returns whether this BUGGIFY site fires here (zero VM exits once registered). */
  fire(probability?: number): boolean {
    if (this.#slot.id === null) {
      ensureRegisteredSync();
    }
    const p = probability ?? this.#defaultProbability;
    const id = this.#slot.id;
    if (id !== null) {
      return buggifyId({ id, name: this.#slot.name }, p);
    }
    return buggify(this.#slot.name, p);
  }
}

/** First-class assertion mark object (`always`, `sometimes`, `unreachable`). */
export class Assertion {
  readonly #slot: SymbolSlot;

  constructor(name: string) {
    this.#slot = internSlot(name);
  }

  get name(): string {
    return this.#slot.name;
  }

  always(cond: boolean, message?: string): boolean {
    if (this.#slot.id === null) {
      ensureRegisteredSync();
    }
    const id = this.#slot.id;
    if (id !== null) {
      return alwaysId(cond, { id, name: this.#slot.name }, message);
    }
    return always(cond, this.#slot.name, message);
  }

  sometimes(cond: boolean): boolean {
    if (this.#slot.id === null) {
      ensureRegisteredSync();
    }
    const id = this.#slot.id;
    if (id !== null) {
      return sometimesId(cond, { id, name: this.#slot.name });
    }
    return sometimes(cond, this.#slot.name);
  }

  unreachable(message?: string): void {
    if (this.#slot.id === null) {
      ensureRegisteredSync();
    }
    const id = this.#slot.id;
    if (id !== null) {
      unreachableId({ id, name: this.#slot.name }, message);
    } else {
      unreachable(this.#slot.name, message);
    }
  }
}

/** First-class guest signal object (`send(payload)` via `POST /signal/id/<id>`). */
export class Signal {
  readonly #slot: SymbolSlot;

  constructor(name: string) {
    this.#slot = internSlot(name);
  }

  get name(): string {
    return this.#slot.name;
  }

  async send(payload?: unknown, opts: ControlCallOptions = {}): Promise<Record<string, unknown>> {
    if (this.#slot.id === null) {
      await flushPendingSymbolsAsync(opts);
    }
    const client = new GuestClient(opts.baseUrl ?? DEFAULT_CONTROL_URL);
    return client.signalId({ id: this.#slot.id!, name: this.#slot.name }, payload, {
      timeoutMs: opts.timeoutMs,
    });
  }
}

/** First-class LTL observation key object (`observe(value)` via `POST /sim/observe`). */
export class ObsKey {
  readonly #slot: SymbolSlot;

  constructor(name: string) {
    this.#slot = internSlot(name);
  }

  get name(): string {
    return this.#slot.name;
  }

  async observe(
    value: unknown,
    opts: { node?: string; id?: string; client?: GuestSimClient } = {},
  ): Promise<Record<string, unknown>> {
    const client = opts.client ?? defaultSim;
    if (this.#slot.id === null) {
      await flushPendingSymbolsAsync({ baseUrl: client.baseUrl });
    }
    return client.observeId({ id: this.#slot.id!, name: this.#slot.name }, value, {
      node: opts.node,
      id: opts.id,
    });
  }
}

/** First-class response-intervention site object (`arm(...)`, `point(...)`). */
export class ResponseSite {
  readonly #slot: SymbolSlot;

  constructor(name: string) {
    this.#slot = internSlot(name);
  }

  get name(): string {
    return this.#slot.name;
  }

  async arm(
    node: string,
    filter: ResponseContext = {},
    client: GuestSimClient = defaultSim,
  ): Promise<number> {
    if (this.#slot.id === null) {
      await flushPendingSymbolsAsync({ baseUrl: client.baseUrl });
    }
    return client.armResponseId(node, { id: this.#slot.id!, name: this.#slot.name }, filter);
  }

  async point(
    context: ResponseContext = {},
    client: GuestSimClient = defaultSim,
  ): Promise<boolean> {
    if (this.#slot.id === null) {
      await flushPendingSymbolsAsync({ baseUrl: client.baseUrl });
    }
    return client.responsePointId({ id: this.#slot.id!, name: this.#slot.name }, context);
  }
}
