import { defineSymbols } from "falsim/guest";

export const SYM = defineSymbols({
  scenarioDiskStall: "scenario.disk_stall",
  scenarioDiskIoError: "scenario.disk_io_error",
  scenarioCrashRecovery: "scenario.crash_recovery",
  writeBlocksWhileDiskStalled: "write-blocks-while-disk-stalled",
  unstallCompletesBeforeAutoExpiry: "unstall-completes-before-auto-expiry",
  eioSurfacedAs500: "eio-surfaced-as-500",
  clearDiskErrorHealsBeforeAutoExpiry: "clear-disk-error-heals-before-auto-expiry",
} as const);
