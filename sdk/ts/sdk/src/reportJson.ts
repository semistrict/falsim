// Keep numeric evidence lossless and distinguish it from guest strings.
function evidenceNumber(source: string, ui: boolean) {
  const tag = /^\d+$/.test(source) ? "u64" : /^-\d+$/.test(source) ? "i64" : "number";
  const tagged = { [tag]: source };
  if (ui) return tagged;
  return Object.defineProperty(tagged, "toJSON", {
    value() {
      const raw = (JSON as unknown as { rawJSON?: (s: string) => unknown }).rawJSON;
      if (!raw) throw new Error("Writing numeric evidence requires JSON.rawJSON");
      return raw(source);
    },
  });
}

// UI jobs travel through another JSON transport, so keep the tagged form
// there. SDK exports instead write the exact numeric token back to disk.
export function parseReportJson(raw: string, ui = false): unknown {
  const large = new WeakMap<object, Map<string, string | undefined>>();
  // Audit programs and results can contain JSON at arbitrary depth. Walk
  // only their subtrees so legacy numeric report fields retain their types.
  function preserve(value: unknown) {
    if (value === null || typeof value !== "object") return;
    const object = value as Record<string, unknown>;
    for (const child of Object.values(object)) preserve(child);
    for (const [field, source] of large.get(object) ?? []) {
      if (!source) throw new Error("Cannot decode integer evidence on this JavaScript runtime");
      object[field] = evidenceNumber(source, ui);
    }
  }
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
      preserve(value);
    }
    if (
      key === "variants" &&
      "request_hash" in this &&
      "observation" in this &&
      Array.isArray(value)
    ) {
      for (const variant of value) {
        preserve(variant?.operations);
        preserve(variant?.result);
      }
    }
    return value;
  });
}
