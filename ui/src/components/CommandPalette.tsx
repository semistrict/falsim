import { desktop } from "@/lib/desktop";
import * as React from "react";
import { useNavigate } from "@tanstack/react-router";
import {
  Compass,
  Cpu,
  History,
  Layers,
  Radio,
  Search,
  Sparkles,
} from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Dialog, DialogContent } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { formatNs, shortHash } from "@/lib/utils";
import type { CampaignJob, ClusterManifest } from "@/lib/types";
import { listCampaignsFn, listClustersFn } from "@/server/functions";

interface PaletteItem {
  id: string;
  group: "Navigate" | "Recorded Clusters" | "Campaigns";
  title: string;
  subtitle: string;
  badge?: { text: string; variant: "pass" | "fail" | "warn" | "info" | "outline" };
  icon: React.ComponentType<{ className?: string }>;
  onSelect: () => void;
}

export function CommandPalette({
  open,
  onOpenChange,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  const navigate = useNavigate();
  const [query, setQuery] = React.useState("");
  const [activeIdx, setActiveIdx] = React.useState(0);
  const [clusters, setClusters] = React.useState<ClusterManifest[]>([]);
  const [campaigns, setCampaigns] = React.useState<CampaignJob[]>([]);
  const inputRef = React.useRef<HTMLInputElement>(null);

  React.useEffect(() => {
    if (!open) return;
    setQuery("");
    setActiveIdx(0);
    setTimeout(() => inputRef.current?.focus(), 20);
    void Promise.all([
      listClustersFn().catch(() => [] as ClusterManifest[]),
      listCampaignsFn().catch(() => [] as CampaignJob[]),
    ]).then(([cl, cp]) => {
      setClusters(cl.slice(0, 10));
      setCampaigns(cp.slice(0, 6));
    });
  }, [open]);

  const go = (to: string, params?: Record<string, string>) => {
    onOpenChange(false);
    if (params) {
      void navigate({ to: to as "/forensics/$clusterId", params: params as { clusterId: string } });
    } else {
      void navigate({ to: to as "/" });
    }
  };

  const items: PaletteItem[] = [
    {
      id: "nav-host",
      group: "Navigate",
      title: "Host & Environment",
      subtitle: "Doctor diagnostics, HVF/KVM status, disk GC & cluster prune",
      icon: Cpu,
      onSelect: () => go("/"),
    },
    {
      id: "nav-studio",
      group: "Navigate",
      title: "Cluster setup",
      subtitle: "Write cluster specs in JSON, import Docker Compose, pull OCI images",
      icon: Layers,
      onSelect: () => go("/studio"),
    },
    {
      id: "nav-live",
      group: "Navigate",
      title: "Live Interactive Cluster",
      subtitle: "Step virtual time, inject faults, RAM checkpoint & rewind",
      icon: Radio,
      onSelect: () => go("/live"),
    },
    {
      id: "nav-explore",
      group: "Navigate",
      title: "Guided Exploration Campaigns",
      subtitle: "Antithesis guidance, property scorecard, delta minimization",
      icon: Compass,
      onSelect: () => go("/explore"),
    },
    {
      id: "nav-forensics",
      group: "Navigate",
      title: "Time-Travel Forensics",
      subtitle: "Recorded clusters, bit-for-bit replay, PCAP, fork, diff & blame",
      icon: History,
      onSelect: () => go("/forensics"),
    },
    ...clusters.map((c): PaletteItem => ({
      id: `cluster-${c.id}`,
      group: "Recorded Clusters",
      title: `${c.name} (${shortHash(c.id, 10)})`,
      subtitle: `${c.nodes.map((n) => n.name).join(", ")} | VT ${formatNs(c.outcome?.cluster_ns)} | seed=${c.seed}`,
      badge: {
        text: c.verdict?.state ?? "unknown",
        variant:
          c.verdict?.state === "passed"
            ? "pass"
            : c.verdict?.state === "failed"
              ? "fail"
              : "warn",
      },
      icon: History,
      onSelect: () => go("/forensics/$clusterId", { clusterId: c.id }),
    })),
    ...campaigns.map((cp): PaletteItem => ({
      id: `campaign-${cp.id}`,
      group: "Campaigns",
      title: cp.label,
      subtitle: `${cp.config.mode} | ${cp.report ? `${cp.report.total_branches} branches, ${cp.report.failed} failed` : cp.status}`,
      badge: {
        text: cp.status === "running" ? "running" : (cp.report?.verdict ?? cp.status),
        variant:
          cp.status === "running"
            ? "info"
            : cp.report?.failed || cp.status === "failed"
              ? "fail"
              : "pass",
      },
      icon: Sparkles,
      onSelect: () => go("/explore"),
    })),
  ];

  const q = query.trim().toLowerCase();
  const filtered = q
    ? items.filter(
        (it) =>
          it.title.toLowerCase().includes(q) ||
          it.subtitle.toLowerCase().includes(q) ||
          it.group.toLowerCase().includes(q),
      )
    : items;

  const clampedIdx = filtered.length === 0 ? 0 : Math.min(activeIdx, filtered.length - 1);

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent
        title="Quick Jump & Workbench Command Palette"
        description="Jump to any page, recent recorded cluster, or exploration campaign."
        className="w-[min(92vw,600px)] p-4"
      >
        <div className="space-y-3">
          <div className="relative">
            <Search className="pointer-events-none absolute left-2.5 top-2.5 h-3.5 w-3.5 text-muted-foreground" />
            <Input
              ref={inputRef}
              className="h-9 pl-8 text-xs"
              placeholder="Type a page, cluster name, hash, or campaign..."
              value={query}
              onChange={(e) => {
                setQuery(e.target.value);
                setActiveIdx(0);
              }}
              onKeyDown={(e) => {
                if (e.key === "ArrowDown") {
                  e.preventDefault();
                  setActiveIdx((i) => Math.min(Math.max(0, filtered.length - 1), i + 1));
                } else if (e.key === "ArrowUp") {
                  e.preventDefault();
                  setActiveIdx((i) => Math.max(0, i - 1));
                } else if (e.key === "Enter" && filtered[clampedIdx]) {
                  e.preventDefault();
                  filtered[clampedIdx]!.onSelect();
                }
              }}
            />
          </div>

          <div className="max-h-80 overflow-auto space-y-1">
            {filtered.length === 0 ? (
              <div className="p-6 text-center font-mono text-xs text-muted-foreground">
                No matching pages, clusters, or campaigns.
              </div>
            ) : (
              filtered.map((item, idx) => {
                const Icon = item.icon;
                const prevGroup = idx > 0 ? filtered[idx - 1]!.group : null;
                const showGroup = item.group !== prevGroup;
                const active = idx === clampedIdx;
                return (
                  <React.Fragment key={item.id}>
                    {showGroup ? (
                      <div className="px-2 pt-2 pb-1 font-mono text-[10px] font-semibold uppercase tracking-wider text-muted-foreground">
                        {item.group}
                      </div>
                    ) : null}
                    <button
                      type="button"
                      onMouseEnter={() => setActiveIdx(idx)}
                      onClick={() => item.onSelect()}
                      className={`flex w-full items-center gap-2.5 rounded-md border px-2.5 py-2 text-left transition-colors cursor-pointer ${
                        active
                          ? "border-primary/45 bg-primary/12 text-foreground"
                          : "border-transparent bg-[#0b0d13] text-muted-foreground hover:bg-secondary/60"
                      }`}
                    >
                      <Icon
                        className={`h-4 w-4 shrink-0 ${
                          active ? "text-[#ff7040]" : "text-muted-foreground"
                        }`}
                      />
                      <div className="min-w-0 flex-1">
                        <div className="flex items-center gap-2">
                          <span className="truncate font-mono text-xs font-semibold text-foreground">
                            {item.title}
                          </span>
                          {item.badge ? (
                            <Badge variant={item.badge.variant}>{item.badge.text}</Badge>
                          ) : null}
                        </div>
                        <div className="truncate font-mono text-[10px] text-muted-foreground">
                          {item.subtitle}
                        </div>
                      </div>
                    </button>
                  </React.Fragment>
                );
              })
            )}
          </div>

          <div className="flex items-center justify-between border-t border-border pt-2 font-mono text-[10px] text-muted-foreground">
            <span>Up/Down to navigate · Enter to open · Esc to close</span>
            <span>{desktop ? "⌘ K" : "Cmd+K / Ctrl+K"}</span>
          </div>
        </div>
      </DialogContent>
    </Dialog>
  );
}
