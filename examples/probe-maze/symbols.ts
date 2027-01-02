import { defineSymbols, type SymbolDef } from "falsim/guest";

export const MAX_STREAK = 40;

const streakEntries: Record<string, string> = { round: "round" };
for (let i = 1; i <= MAX_STREAK; i += 1) {
  streakEntries[`streak${i}`] = `streak-${i}`;
}

export const SYM = defineSymbols(streakEntries);

export function streakSymbol(level: number): SymbolDef | undefined {
  return SYM[`streak${level}`];
}
