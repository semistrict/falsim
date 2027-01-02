import type { ClusterManifest } from "./types.ts";
import { formatNs } from "./utils.ts";

export interface SessionJournalEntry {
  id: string;
  atNs: number;
  wallAt: number;
  actor: "human" | "agent/sdk";
  summary: string;
  sdkLine?: string;
  delayedFault?: [number, Record<string, unknown>];
}

export function exportJournalAsTypeScriptSdk(
  entries: SessionJournalEntry[],
  specPath?: string,
): string {
  const target = specPath?.trim() || "<spec.json>";
  const isCompose = /\.(?:ya?ml)$/i.test(target);
  const lines: string[] = isCompose
    ? [
        'import { Cluster } from "falsim";',
        "",
        "await using c = new Cluster();",
        `await c.loadCompose(${JSON.stringify(target)});`,
        "await c.start();",
      ]
    : [
        'import fs from "node:fs";',
        'import path from "node:path";',
        'import { Cluster, type ClusterSpecFile } from "falsim";',
        "",
        `const specPath = ${JSON.stringify(target)};`,
        'const spec = JSON.parse(fs.readFileSync(specPath, "utf8")) as ClusterSpecFile;',
        "await using c = new Cluster();",
        "c.applySpec(spec, { baseDir: path.dirname(path.resolve(specPath)) });",
        "await c.start();",
      ];
  const calls = entries.map((e) => e.sdkLine).filter(Boolean) as string[];
  if (calls.length === 0) {
    lines.push("await c.advance({ ms: 500 });");
  } else {
    for (const call of calls) {
      lines.push(`${call};`);
    }
  }
  lines.push("const result = await c.finish();");
  lines.push("console.log(result.id, result.verdict);");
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
      const parts = ["falsim", "log", id];
      if (ctx.node) parts.push("--node", ctx.node);
      if (ctx.logStep.trim()) {
        parts.push("--step", ctx.logStep.trim());
      }
      return parts.join(" ");
    }
    case "net": {
      const parts = ["falsim", "net", id];
      if (ctx.netNode && ctx.netNode !== "all") parts.push("--node", ctx.netNode);
      if (ctx.netFaultsOnly) parts.push("--faults");
      if (ctx.netDropsOnly) parts.push("--drops");
      if (ctx.netFromMs.trim()) parts.push("--from-ms", ctx.netFromMs.trim());
      if (ctx.netToMs.trim()) parts.push("--to-ms", ctx.netToMs.trim());
      return parts.join(" ");
    }
    case "pcap": {
      const parts = ["falsim", "pcap", id, "-o", `${id.slice(0, 12)}.pcap`];
      if (ctx.pcapNode && ctx.pcapNode !== "all") parts.push("--node", ctx.pcapNode);
      if (ctx.pcapFromMs.trim()) parts.push("--from-ms", ctx.pcapFromMs.trim());
      if (ctx.pcapToMs.trim()) parts.push("--to-ms", ctx.pcapToMs.trim());
      return parts.join(" ");
    }
    case "events": {
      const parts = ["falsim", "events", id, "--node", ctx.node];
      if (ctx.eventsFromStep.trim()) parts.push("--from", ctx.eventsFromStep.trim());
      if (ctx.eventsToStep.trim()) parts.push("--to", ctx.eventsToStep.trim());
      return parts.join(" ");
    }
    case "fs": {
      const file = ctx.catPath.trim();
      const step = ctx.fsStep.trim() || "<step>";
      return [
        "falsim",
        file ? "cat" : "files",
        id,
        step,
        file || ctx.fsPath.trim() || "/",
        "--node",
        ctx.node,
      ].join(" ");
    }
    case "inspect": {
      const parts = [
        "falsim",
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
      return `falsim show ${id}`;
  }
}

export function buildAgentHandoffMarkdown(
  manifest: ClusterManifest,
  ctx: ForensicsCliContext,
  pageUrl: string,
): string {
  const lines: string[] = [
    `# Falsim Forensics Handoff: ${manifest.name} (\`${manifest.id}\`)`,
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
  lines.push(`- Replay check: \`falsim replay ${manifest.id} --machine every\``);
  lines.push(`- Cluster summary: \`falsim show ${manifest.id}\``);
  return lines.join("\n");
}
