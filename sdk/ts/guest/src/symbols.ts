/**
 * Up-front canonical symbol declarations (`SymbolDef`, `defineSymbols`) shared
 * between host workload definitions (`defineWorkload({ symbols })`) and guest
 * code (`probeId`, `probeMaxId`, `buggifyId`, `alwaysId`, `signalId`,
 * `observeId`).
 *
 * Strictly zero third-party runtime dependencies.
 */

/** One up-front canonical symbol with a dense numeric ID (`0..1023`) and name. */
export interface SymbolDef<TName extends string = string> {
  readonly id: number;
  readonly name: TName;
}

/** Collection of declared symbols with an ordered `names` list for the host spec. */
export type SymbolTableDef<TMap extends Record<string, string> = Record<string, string>> = {
  readonly [K in keyof TMap]: SymbolDef<TMap[K]>;
} & {
  readonly names: readonly string[];
};

/** Input accepted anywhere a host workload or cluster takes an up-front symbol list. */
export type SymbolsInput = readonly string[] | { readonly names: readonly string[] };

/**
 * Normalizes a `SymbolsInput` (`string[]` or a `defineSymbols(...)` table)
 * into a deduplicated array of symbol names in exact ID order.
 */
export function normalizeSymbols(input?: SymbolsInput): string[] {
  if (!input) {
    return [];
  }
  const raw = Array.isArray(input) ? input : (input as { readonly names: readonly string[] }).names;
  const out: string[] = [];
  const seen = new Set<string>();
  for (const item of raw) {
    const name = String(item);
    if (!name || name.includes("\0")) {
      throw new Error(`symbols: ${JSON.stringify(name)} must be non-empty without NUL`);
    }
    if (seen.has(name)) {
      throw new Error(`symbols: duplicate symbol ${JSON.stringify(name)}`);
    }
    seen.add(name);
    out.push(name);
  }
  return out;
}

/**
 * Declares an up-front canonical symbol table with dense numeric IDs (`0, 1, ...`)
 * matching the host's `symbols` table 1-to-1.
 *
 * Example:
 * ```ts
 * export const SYM = defineSymbols({
 *   bootOk: "boot-ok",
 *   sentClogged: "sent-clogged",
 * } as const);
 * // SYM.bootOk === { id: 0, name: "boot-ok" }
 * // SYM.names === ["boot-ok", "sent-clogged"]
 * ```
 */
export function defineSymbols<const TMap extends Record<string, string>>(
  entries: TMap,
): SymbolTableDef<TMap> {
  const names: string[] = [];
  const seen = new Set<string>();
  const out: Record<string, unknown> = {};
  for (const [key, name] of Object.entries(entries)) {
    if (key === "names") {
      throw new Error('defineSymbols: key "names" is reserved');
    }
    if (!name || name.includes("\0")) {
      throw new Error(
        `defineSymbols: symbol ${JSON.stringify(name)} must be non-empty without NUL`,
      );
    }
    if (seen.has(name)) {
      throw new Error(`defineSymbols: duplicate symbol ${JSON.stringify(name)}`);
    }
    const id = names.length;
    seen.add(name);
    names.push(name);
    out[key] = Object.freeze({ id, name });
  }
  Object.defineProperty(out, "names", {
    value: Object.freeze(names),
    enumerable: false,
    writable: false,
    configurable: false,
  });
  return Object.freeze(out) as SymbolTableDef<TMap>;
}
