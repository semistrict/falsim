import * as React from "react";
import { Search, X } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";

interface RawProcess {
  pid?: number;
  ppid?: number;
  parent?: number;
  comm?: string;
  argv?: string[];
  cmdline?: string;
  execd?: boolean;
  alive?: boolean;
  state?: string;
  exit_status?: number | null;
}

export function ProcessTable({ data }: { data: Record<string, unknown> | null }) {
  const [hideKernel, setHideKernel] = React.useState(true);
  const [showRaw, setShowRaw] = React.useState(false);
  const [query, setQuery] = React.useState("");

  if (!data) {
    return (
      <div className="rounded-md border border-border bg-[#08090d] p-5 text-center font-mono text-xs text-muted-foreground">
        No process snapshot loaded yet.
      </div>
    );
  }

  const rawList: RawProcess[] = Array.isArray(data.processes)
    ? (data.processes as RawProcess[])
    : Array.isArray(data)
      ? (data as RawProcess[])
      : [];

  const nonKernel = hideKernel
    ? rawList.filter((p) => {
        const hasArgv = Array.isArray(p.argv) && p.argv.length > 0;
        const hasCmd = Boolean(p.cmdline?.trim() || p.comm?.trim());
        return hasArgv || hasCmd;
      })
    : rawList;

  const trimmedQuery = query.trim().toLowerCase();
  const filtered = trimmedQuery
    ? nonKernel.filter((p) => {
        const cmd =
          Array.isArray(p.argv) && p.argv.length > 0
            ? p.argv.join(" ")
            : p.cmdline || p.comm || "(kernel thread)";
        return (
          cmd.toLowerCase().includes(trimmedQuery) ||
          String(p.pid ?? "").includes(trimmedQuery) ||
          String(p.ppid ?? p.parent ?? "").includes(trimmedQuery)
        );
      })
    : nonKernel;

  return (
    <div className="space-y-2.5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-3">
          <Switch
            checked={hideKernel}
            onCheckedChange={setHideKernel}
            label={`Hide empty/kernel threads (${rawList.length - nonKernel.length} hidden)`}
          />
          <div className="relative w-48">
            <Search className="pointer-events-none absolute left-2 top-2 h-3.5 w-3.5 text-muted-foreground" />
            <Input
              className="h-7 pl-7 pr-7 text-[11px]"
              placeholder="Filter PID or cmd..."
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
            {query ? (
              <button
                type="button"
                aria-label="Clear process filter"
                onClick={() => setQuery("")}
                className="absolute right-1.5 top-1.5 rounded p-0.5 text-muted-foreground hover:text-foreground cursor-pointer"
              >
                <X className="h-3 w-3" />
              </button>
            ) : null}
          </div>
        </div>
        <Button size="xs" variant="ghost" onClick={() => setShowRaw((v) => !v)}>
          {showRaw ? "Table View" : "Raw JSON"}
        </Button>
      </div>

      {showRaw ? (
        <pre className="h-72 overflow-auto rounded-md border border-border bg-[#08090d] p-3 font-mono text-[11px] text-slate-300">
          {JSON.stringify(data, null, 2)}
        </pre>
      ) : filtered.length === 0 ? (
        <div className="rounded-md border border-border bg-[#08090d] p-5 text-center font-mono text-xs text-muted-foreground">
          No matching processes ({rawList.length} total).
        </div>
      ) : (
        <div className="h-72 overflow-auto rounded-md border border-border bg-[#08090d]">
          <table className="w-full text-left font-mono text-[11px]">
            <thead className="sticky top-0 border-b border-border bg-[#0e1118] text-[10px] uppercase text-muted-foreground">
              <tr>
                <th className="px-3 py-1.5 w-16">PID</th>
                <th className="px-3 py-1.5 w-16">PPID</th>
                <th className="px-3 py-1.5 w-24">State</th>
                <th className="px-3 py-1.5">Command / Argv</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border/50">
              {filtered.map((p, idx) => {
                const cmd =
                  Array.isArray(p.argv) && p.argv.length > 0
                    ? p.argv.join(" ")
                    : p.cmdline || p.comm || "(kernel thread)";
                const stateLabel =
                  p.state ??
                  (p.alive === false
                    ? "exited"
                    : p.execd === false
                      ? "forked"
                      : "running");
                return (
                  <tr key={`${p.pid ?? idx}-${idx}`} className="hover:bg-secondary/35">
                    <td className="px-3 py-1.5 tabular-nums font-semibold text-[#ff7847]">
                      {p.pid ?? "-"}
                    </td>
                    <td className="px-3 py-1.5 tabular-nums text-muted-foreground">
                      {p.ppid ?? p.parent ?? "-"}
                    </td>
                    <td className="px-3 py-1.5">
                      <Badge
                        variant={
                          stateLabel === "exited"
                            ? "outline"
                            : stateLabel === "forked"
                              ? "info"
                              : "pass"
                        }
                      >
                        {stateLabel}
                      </Badge>
                    </td>
                    <td className="px-3 py-1.5 break-words text-slate-200">{cmd}</td>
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
