import type { ClusterManifest } from "./types";
import { formatNs } from "./utils";

export interface SessionJournalEntry {
  id: string;
  atNs: number;
  wallAt: number;
  actor: "human" | "agent/sdk";
  summary: string;
  sdkLine?: string;
  delayedFault?: [number, Record<string, unknown>];
}

export function exportJournalAsPythonSdk(
  entries: SessionJournalEntry[],
  specPath?: string,
): string {
  const lines: string[] = [
    "import asyncio",
    "from falsum import Cluster",
    "",
    "async def main() -> None:",
    `    async with Cluster.from_spec(${JSON.stringify(specPath || "<spec.json>")}) as c:`,
  ];
  const calls = entries.map((e) => e.sdkLine).filter(Boolean) as string[];
  if (calls.length === 0) {
    lines.push("        await c.advance(ms=500)");
  } else {
    for (const call of calls) {
      lines.push(`        ${call}`);
    }
  }
  lines.push("        result = await c.finish()");
  lines.push('        print(result.id, result.verdict)');
  lines.push("");
  lines.push('if __name__ == "__main__":');
  lines.push("    asyncio.run(main())");
  return lines.join("\n");
}

export function exportJournalAsDelayedFaults(entries: SessionJournalEntry[]): string {
  const faults = entries
    .map((e) => e.delayedFault)
    .filter((f): f is [number, Record<string, unknown>] => Boolean(f));
  return JSON.stringify(faults, null, 2);
}

export interface ForensicsCliContext {
  clusterId: string;
  tab: string;
  node: string;
  logStream: string;
  logStep: string;
  netNode: string;
  netFaultsOnly: boolean;
  netDropsOnly: boolean;
  netFromMs: string;
  netToMs: string;
  pcapNode: string;
  pcapFromMs: string;
  pcapToMs: string;
  eventsFromStep: string;
  eventsToStep: string;
  fsPath: string;
  fsStep: string;
  catPath: string;
  inspectAtMs: string;
  inspectNode: string;
  inspectPort: string;
}

export function buildForensicsCliCommand(ctx: ForensicsCliContext): string {
  const id = ctx.clusterId;
  switch (ctx.tab) {
    case "logs": {
      const parts = ["falsum", "cluster", "logs", id, "--node", ctx.node];
      if (ctx.logStream && ctx.logStream !== "output") {
        parts.push("--stream", ctx.logStream);
      }
      if (ctx.logStep.trim()) {
        parts.push("--step", ctx.logStep.trim());
      }
      return parts.join(" ");
    }
    case "net": {
      const parts = ["falsum", "cluster", "net", id];
      if (ctx.netNode && ctx.netNode !== "all") parts.push("--node", ctx.netNode);
      if (ctx.netFaultsOnly) parts.push("--faults");
      if (ctx.netDropsOnly) parts.push("--drops");
      if (ctx.netFromMs.trim()) parts.push("--from-ms", ctx.netFromMs.trim());
      if (ctx.netToMs.trim()) parts.push("--to-ms", ctx.netToMs.trim());
      return parts.join(" ");
    }
    case "pcap": {
      const parts = ["falsum", "cluster", "pcap", id, "-o", `${id.slice(0, 12)}.pcap`];
      if (ctx.pcapNode && ctx.pcapNode !== "all") parts.push("--node", ctx.pcapNode);
      if (ctx.pcapFromMs.trim()) parts.push("--from-ms", ctx.pcapFromMs.trim());
      if (ctx.pcapToMs.trim()) parts.push("--to-ms", ctx.pcapToMs.trim());
      return parts.join(" ");
    }
    case "events": {
      const parts = ["falsum", "events", id, "--node", ctx.node];
      if (ctx.eventsFromStep.trim()) parts.push("--from", ctx.eventsFromStep.trim());
      if (ctx.eventsToStep.trim()) parts.push("--to", ctx.eventsToStep.trim());
      return parts.join(" ");
    }
    case "fs": {
      if (ctx.catPath.trim()) {
        const parts = ["falsum", "cat", id, "--node", ctx.node, ctx.catPath.trim()];
        if (ctx.fsStep.trim()) parts.push("--step", ctx.fsStep.trim());
        return parts.join(" ");
      }
      const parts = ["falsum", "files", id, "--node", ctx.node, ctx.fsPath.trim() || "/"];
      if (ctx.fsStep.trim()) parts.push("--step", ctx.fsStep.trim());
      return parts.join(" ");
    }
    case "inspect": {
      const parts = [
        "falsum",
        "cluster",
        "inspect",
        id,
        "--at-ms",
        ctx.inspectAtMs.trim() || "0",
        "--forward",
        `${ctx.inspectNode || ctx.node}:${ctx.inspectPort.trim() || "8080"}`,
      ];
      return parts.join(" ");
    }
    default:
      return `falsum cluster show ${id}`;
  }
}

export function buildAgentHandoffMarkdown(
  manifest: ClusterManifest,
  ctx: ForensicsCliContext,
  pageUrl: string,
): string {
  const lines: string[] = [
    `# Falsum Forensics Handoff: ${manifest.name} (\`${manifest.id}\`)`,
    "",
    `- **Verdict**: ${manifest.verdict?.state ?? "unknown"}`,
    `- **Virtual time**: ${formatNs(manifest.outcome?.cluster_ns ?? 0)} | **Nodes**: ${manifest.nodes.map((n) => n.name).join(", ")}`,
    `- **Seed / Schedule**: ${manifest.seed} / ${manifest.schedule}${manifest.explore_branch ? ` (explore branch seed=${manifest.explore_branch.seed}, sched=${manifest.explore_branch.schedule}, depth=${manifest.explore_branch.depth})` : ""}`,
    `- **UI deep link**: ${pageUrl}`,
  ];
  const reasons = manifest.verdict?.reasons ?? [];
  if (reasons.length > 0) {
    lines.push("- **Failure reasons**:");
    for (const r of reasons) {
      lines.push(`  - ${r}`);
    }
  }
  lines.push("");
  lines.push("## Focused CLI Commands");
  lines.push(`- Current view (\`${ctx.tab}\`): \`${buildForensicsCliCommand(ctx)}\``);
  lines.push(`- Replay check: \`falsum cluster replay ${manifest.id} --machine every\``);
  lines.push(`- Cluster summary: \`falsum cluster show ${manifest.id}\``);
  return lines.join("\n");
}
