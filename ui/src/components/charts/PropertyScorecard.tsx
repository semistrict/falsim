import * as React from "react";
import { Badge } from "@/components/ui/badge";
import type { PropertySummary } from "@/lib/types";

export type PropertyStatus = "FAIL" | "INCONCLUSIVE" | "UNMET" | "PASS";

export function classifyProperty(p: PropertySummary): PropertyStatus {
  const kind = p.kind.toLowerCase();
  if (kind === "always" || kind === "always_or_unreachable") {
    if (p.false_hits > 0) return "FAIL";
    if (kind === "always" && p.must_hit && p.hits === 0) return "UNMET";
    return "PASS";
  }
  if (kind === "unreachable") {
    return p.hits > 0 ? "FAIL" : "PASS";
  }
  if (kind === "sometimes" || kind === "reachable") {
    return p.true_hits === 0 ? "UNMET" : "PASS";
  }
  if (kind === "ltl") {
    if (p.false_hits > 0) return "FAIL";
    if ((p.inconclusive_hits ?? 0) > 0 && p.true_hits === 0) return "INCONCLUSIVE";
    return p.must_hit && p.hits === 0 ? "UNMET" : "PASS";
  }
  return p.false_hits > 0 ? "FAIL" : "PASS";
}

export function PropertyScorecard({
  properties,
}: {
  properties: Record<string, PropertySummary>;
}) {
  const [filter, setFilter] = React.useState<"ALL" | PropertyStatus>("ALL");

  const rows = Object.entries(properties)
    .map(([id, prop]) => ({ id, prop, status: classifyProperty(prop) }))
    .sort((a, b) => {
      const rank = { FAIL: 0, INCONCLUSIVE: 1, UNMET: 2, PASS: 3 };
      return rank[a.status] - rank[b.status] || a.id.localeCompare(b.id);
    });

  const failCount = rows.filter((r) => r.status === "FAIL").length;
  const inconclusiveCount = rows.filter((r) => r.status === "INCONCLUSIVE").length;
  const unmetCount = rows.filter((r) => r.status === "UNMET").length;
  const passCount = rows.filter((r) => r.status === "PASS").length;
  const filtered = filter === "ALL" ? rows : rows.filter((r) => r.status === filter);

  if (rows.length === 0) {
    return (
      <div className="rounded-md border border-border bg-[#090b10] p-5 text-center font-mono text-xs text-muted-foreground">
        No Antithesis or Falsim properties reported in this campaign.
      </div>
    );
  }

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        {(
          [
            { key: "ALL", label: `ALL (${rows.length})` },
            { key: "FAIL", label: `FAIL (${failCount})` },
            { key: "INCONCLUSIVE", label: `INCONCLUSIVE (${inconclusiveCount})` },
            { key: "UNMET", label: `UNMET (${unmetCount})` },
            { key: "PASS", label: `PASS (${passCount})` },
          ] as const
        ).map((btn) => (
          <button
            key={btn.key}
            type="button"
            onClick={() => setFilter(btn.key)}
            className={`rounded border px-2.5 py-1 font-mono text-[11px] font-semibold transition-colors cursor-pointer ${
              filter === btn.key
                ? "border-primary/60 bg-primary/15 text-foreground"
                : "border-border bg-[#0c0e14] text-muted-foreground hover:text-foreground"
            }`}
          >
            {btn.label}
          </button>
        ))}
      </div>

      <div className="overflow-x-auto rounded-md border border-border bg-[#090b10]">
        <table className="w-full text-left font-mono text-[11px]">
          <thead className="border-b border-border bg-[#0e1118] text-[10px] uppercase text-muted-foreground">
            <tr>
              <th className="whitespace-nowrap px-2.5 py-2">Status</th>
              <th className="whitespace-nowrap px-2.5 py-2">Kind</th>
              <th className="whitespace-nowrap px-2.5 py-2">Property ID</th>
              <th className="whitespace-nowrap px-2.5 py-2">Catalog</th>
              <th className="whitespace-nowrap px-2.5 py-2 text-right">True / Hits</th>
              <th className="whitespace-nowrap px-2.5 py-2 text-right">False</th>
              <th
                className="whitespace-nowrap px-2.5 py-2 text-right"
                title="Branches: True / Hit / False"
              >
                Branches (T/H/F)
              </th>
            </tr>
          </thead>
          <tbody className="divide-y divide-border/60">
            {filtered.length === 0 ? (
              <tr>
                <td colSpan={7} className="px-3 py-5 text-center text-muted-foreground">
                  No {filter} properties in this campaign.
                </td>
              </tr>
            ) : null}
            {filtered.map(({ id, prop, status }) => (
              <tr key={id} className="hover:bg-secondary/35">
                <td className="whitespace-nowrap px-2.5 py-2">
                  <Badge
                    variant={
                      status === "FAIL" ? "fail" : status === "PASS" ? "pass" : "warn"
                    }
                  >
                    {status}
                  </Badge>
                </td>
                <td className="whitespace-nowrap px-2.5 py-2 text-muted-foreground">{prop.kind}</td>
                <td className="px-2.5 py-2 font-semibold text-foreground break-words">{id}</td>
                <td className="whitespace-nowrap px-2.5 py-2 text-muted-foreground">
                  {prop.registered ? "reg" : "dyn"}
                  {prop.must_hit ? " | must_hit" : ""}
                </td>
                <td className="whitespace-nowrap px-2.5 py-2 text-right tabular-nums text-emerald-300">
                  {prop.true_hits} / {prop.hits}
                </td>
                <td
                  className={`whitespace-nowrap px-2.5 py-2 text-right tabular-nums ${
                    prop.false_hits > 0 ? "text-red-400 font-bold" : "text-muted-foreground"
                  }`}
                >
                  {prop.false_hits}
                </td>
                <td className="whitespace-nowrap px-2.5 py-2 text-right tabular-nums text-muted-foreground">
                  {prop.branches_true} / {prop.branches_hit} / {prop.branches_false}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
