import * as React from "react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { formatNs } from "@/lib/utils";

function resolveNode(nodeNames: string[], val: unknown): string {
  if (typeof val === "string") return val;
  if (typeof val === "number" && Number.isInteger(val) && nodeNames[val]) {
    return nodeNames[val]!;
  }
  return String(val ?? "?");
}

function summarizeNetEvent(
  ev: Record<string, unknown>,
  nodeNames: string[],
): { kind: string; isFault: boolean; detail: string; ns: number } {
  const ns = Number(ev.ns ?? ev.at_ns ?? ev.cluster_ns ?? 0);
  if (typeof ev.formatted === "string" || typeof ev.text === "string") {
    const detail = String(ev.formatted ?? ev.text);
    const isFault = /partition|crash|restart|clog|pause|clock|disk|drop|heal|fault/i.test(detail);
    return {
      kind: String(ev.type ?? ev.kind ?? (isFault ? "fault" : "net")),
      isFault,
      detail,
      ns,
    };
  }

  let rawKind = ev.type ?? ev.kind;
  let payload: Record<string, unknown> = ev;

  // Handle nested serde enum shapes like { ns, kind: { FrameTx: { ... } } } or { ns, type: "fault", fault: { ... } }
  if (rawKind && typeof rawKind === "object" && !Array.isArray(rawKind)) {
    const entries = Object.entries(rawKind as Record<string, unknown>);
    if (entries.length === 1) {
      rawKind = entries[0]![0];
      if (entries[0]![1] && typeof entries[0]![1] === "object") {
        payload = entries[0]![1] as Record<string, unknown>;
      }
    }
  } else if (rawKind === "fault" && ev.fault && typeof ev.fault === "object") {
    const faultObj = ev.fault as Record<string, unknown>;
    if (typeof faultObj.kind === "string" || typeof faultObj.type === "string") {
      rawKind = faultObj.kind ?? faultObj.type;
      payload = faultObj;
    } else {
      const entries = Object.entries(faultObj);
      if (entries.length === 1) {
        rawKind = entries[0]![0];
        if (entries[0]![1] && typeof entries[0]![1] === "object") {
          payload = entries[0]![1] as Record<string, unknown>;
        }
      }
    }
  }

  const kindStr = String(rawKind ?? "event");
  const lower = kindStr.toLowerCase();
  const isFault =
    /partition|crash|restart|clog|pause|resume|clock|disk|drop|heal|nemesis|buggify|fault/.test(
      lower,
    );

  const src = payload.src ?? payload.from;
  const dst = payload.dst ?? payload.to;
  const node = payload.node;
  const len = payload.len ?? payload.bytes ?? payload.size;
  const summary = typeof payload.summary === "string" ? payload.summary : "";

  let detail = "";
  if (src != null && dst != null) {
    const srcName = resolveNode(nodeNames, src);
    const dstName = resolveNode(nodeNames, dst);
    detail = `${srcName} -> ${dstName}`;
    if (len != null) detail += ` (${len} B)`;
    if (summary) detail += ` ${summary}`;
    if (payload.reason) detail += ` [${String(payload.reason)}]`;
  } else if (src != null && payload.dst_mac != null) {
    const srcName = resolveNode(nodeNames, src);
    detail = `${srcName} -> ${String(payload.dst_mac)}`;
    if (len != null) detail += ` (${len} B)`;
    if (summary) detail += ` ${summary}`;
  } else if (Array.isArray(payload.groups)) {
    const groups = (payload.groups as unknown[][]).map(
      (g) => `[${g.map((id) => resolveNode(nodeNames, id)).join(", ")}]`,
    );
    detail = `partition ${groups.join(" | ")}`;
  } else if (node != null) {
    detail = `node ${resolveNode(nodeNames, node)}`;
    if (payload.boot_count != null) detail += ` (boot #${String(payload.boot_count)})`;
    if (payload.delta_ns != null) detail += ` delta=${formatNs(Number(payload.delta_ns))}`;
    if (payload.drift_ppm != null) detail += ` drift=${String(payload.drift_ppm)} ppm`;
    if (payload.until_ns != null) detail += ` until ${formatNs(Number(payload.until_ns))}`;
    if (payload.reason) detail += ` (${String(payload.reason)})`;
  } else if (summary) {
    detail = summary;
  } else {
    const rest = Object.fromEntries(
      Object.entries(payload).filter(([k]) => k !== "ns" && k !== "kind" && k !== "type"),
    );
    detail = Object.keys(rest).length > 0 ? JSON.stringify(rest) : kindStr;
  }

  return { kind: kindStr, isFault, detail, ns };
}

export function NetEventTable({
  events,
  nodeNames,
  onUseTimestampMs,
}: {
  events: Array<Record<string, unknown>>;
  nodeNames: string[];
  onUseTimestampMs?: (ms: number) => void;
}) {
  const [showRaw, setShowRaw] = React.useState(false);

  if (events.length === 0) {
    return (
      <div className="rounded-md border border-border bg-[#08090d] p-6 text-center font-mono text-xs text-muted-foreground">
        No network or fault events match this filter.
      </div>
    );
  }

  return (
    <div className="space-y-2">
      <div className="flex items-center justify-between font-mono text-[10px] text-muted-foreground">
        <span>
          Showing {Math.min(events.length, 500)} of {events.length} events
        </span>
        <Button size="xs" variant="ghost" onClick={() => setShowRaw((v) => !v)}>
          {showRaw ? "Formatted Table" : "Raw JSON"}
        </Button>
      </div>

      {showRaw ? (
        <pre className="h-96 overflow-auto rounded-md border border-border bg-[#08090d] p-3 font-mono text-[11px] text-slate-300">
          {JSON.stringify(events.slice(0, 300), null, 2)}
        </pre>
      ) : (
        <div className="h-96 overflow-auto rounded-md border border-border bg-[#08090d]">
          <table className="w-full text-left font-mono text-[11px]">
            <thead className="sticky top-0 border-b border-border bg-[#0e1118] text-[10px] uppercase text-muted-foreground">
              <tr>
                <th className="px-3 py-2 w-28">Virtual Time</th>
                <th className="px-3 py-2 w-36">Event</th>
                <th className="px-3 py-2">Details</th>
                {onUseTimestampMs ? <th className="px-3 py-2 w-24 text-right">Time-Travel</th> : null}
              </tr>
            </thead>
            <tbody className="divide-y divide-border/50">
              {events.slice(0, 500).map((ev, idx) => {
                const parsed = summarizeNetEvent(ev, nodeNames);
                const badgeVariant = parsed.isFault
                  ? "fail"
                  : parsed.kind.toLowerCase() === "tx"
                    ? "info"
                    : "secondary";
                const ms = Math.max(0, Math.round(parsed.ns / 1_000_000));
                return (
                  <tr
                    key={idx}
                    className={parsed.isFault ? "bg-red-500/8" : "hover:bg-secondary/30"}
                  >
                    <td className="px-3 py-1.5 whitespace-nowrap tabular-nums text-sky-300">
                      {parsed.ns ? formatNs(parsed.ns) : `#${idx + 1}`}
                    </td>
                    <td className="px-3 py-1.5 whitespace-nowrap">
                      <Badge variant={badgeVariant}>{parsed.kind}</Badge>
                    </td>
                    <td className="px-3 py-1.5 break-words text-slate-200">{parsed.detail}</td>
                    {onUseTimestampMs ? (
                      <td className="px-3 py-1.5 whitespace-nowrap text-right">
                        {parsed.ns > 0 ? (
                          <button
                            type="button"
                            onClick={() => onUseTimestampMs(ms)}
                            title={`Use ${ms} ms in Fork & Time-Travel Inspect`}
                            className="rounded border border-border/80 bg-[#0d1018] px-1.5 py-0.5 font-mono text-[10px] text-sky-300 hover:border-sky-400/60 hover:bg-sky-500/10 cursor-pointer"
                          >
                            @{ms}ms
                          </button>
                        ) : null}
                      </td>
                    ) : null}
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
