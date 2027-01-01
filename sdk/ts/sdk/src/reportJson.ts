// Keep unsigned evidence lossless without changing the types of unrelated
// fields such as seeds. A genuine guest string must remain distinguishable.
class ReportU64 {
  readonly u64: string;

  constructor(source: string) {
    this.u64 = source;
  }

  toJSON() {
    const raw = (JSON as unknown as { rawJSON?: (s: string) => unknown }).rawJSON;
    if (!raw) throw new Error("Writing 64-bit evidence requires JSON.rawJSON");
    return raw(this.u64);
  }
}

// UI jobs travel through another JSON transport, so keep the tagged form
// there. SDK exports instead write the exact numeric token back to disk.
export function parseReportJson(raw: string, ui = false): unknown {
  const large = new WeakMap<object, Map<string, string | undefined>>();
  return JSON.parse(raw, function (this: object, key, value, context?: { source?: string }) {
    if (typeof value === "number" && Number.isInteger(value) && !Number.isSafeInteger(value)) {
      const fields = large.get(this) ?? new Map<string, string | undefined>();
      fields.set(key, context?.source);
      large.set(this, fields);
      // Existing signal cursors are decimal strings.
      if (key === "seq" && context?.source) return context.source;
    }
    if (
      (key === "filter" && "driver_boot" in this) ||
      (key === "context" && "boot" in this && "seq" in this)
    ) {
      for (const [field, source] of large.get(value) ?? []) {
        if (!source || !/^\d+$/.test(source)) {
          throw new Error("Cannot decode 64-bit intervention evidence on this JavaScript runtime");
        }
        value[field] = ui ? { u64: source } : new ReportU64(source);
      }
    }
    return value;
  });
}
