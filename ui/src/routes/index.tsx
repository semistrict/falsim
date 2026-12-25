import * as React from "react";
import { createFileRoute, Link } from "@tanstack/react-router";
import {
  AlertTriangle,
  CheckCircle2,
  Compass,
  HardDrive,
  Layers,
  Package,
  Radio,
  RefreshCw,
  Server,
  Trash2,
  XCircle,
} from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button, buttonVariants } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Dialog, DialogContent } from "@/components/ui/dialog";
import { FieldLabel, Input, Select } from "@/components/ui/input";
import {
  formatBytes,
  formatMs,
  formatNs,
  formatTimestamp,
  pluralize,
  shortHash,
} from "@/lib/utils";
import type { CampaignJob, ClusterManifest, HostEnvironment } from "@/lib/types";
import {
  getHostEnvironmentFn,
  listCampaignsFn,
  listClustersFn,
  pruneClustersFn,
  runGcFn,
} from "@/server/functions";

export const Route = createFileRoute("/")({
  component: HostOverviewPage,
});

interface PruneCandidate {
  id: string;
  name?: string;
  verdict?: string;
  bytes?: number;
  size_bytes?: number;
}

interface PruneReport {
  dry_run?: boolean;
  removed?: PruneCandidate[];
  kept?: number;
  freed_bytes?: number;
  total_bytes?: number;
}

function DiagnosticText({ text }: { text: string }) {
  const parts = text.split(/(`[^`]+`|https?:\/\/[^\s)]+)/g);
  return (
    <>
      {parts.map((part, idx) => {
        if (part.startsWith("`") && part.endsWith("`") && part.length > 2) {
          return (
            <code
              key={idx}
              className="rounded border border-border/70 bg-secondary/80 px-1 py-0.5 text-[10px] text-foreground"
            >
              {part.slice(1, -1)}
            </code>
          );
        }
        if (/^https?:\/\//.test(part)) {
          return (
            <a
              key={idx}
              href={part}
              target="_blank"
              rel="noreferrer"
              className="text-sky-400 underline-offset-2 hover:underline break-all"
            >
              {part}
            </a>
          );
        }
        return <React.Fragment key={idx}>{part}</React.Fragment>;
      })}
    </>
  );
}

function HostOverviewPage() {
  const [env, setEnv] = React.useState<HostEnvironment | null>(null);
  const [clusters, setClusters] = React.useState<ClusterManifest[]>([]);
  const [campaigns, setCampaigns] = React.useState<CampaignJob[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState<string | null>(null);

  const [gcBusy, setGcBusy] = React.useState(false);
  const [gcResult, setGcResult] = React.useState<{ ok: boolean; output: string } | null>(null);

  const [pruneKeep, setPruneKeep] = React.useState("10");
  const [pruneVerdict, setPruneVerdict] = React.useState("all");
  const [pruneName, setPruneName] = React.useState("");
  const [pruneBusy, setPruneBusy] = React.useState(false);
  const [pruneReport, setPruneReport] = React.useState<PruneReport | null>(null);
  const [pruneError, setPruneError] = React.useState<string | null>(null);
  const [confirmPruneOpen, setConfirmPruneOpen] = React.useState(false);

  const refresh = React.useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [hostRes, clusterRes, campRes] = await Promise.all([
        getHostEnvironmentFn(),
        listClustersFn().catch(() => [] as ClusterManifest[]),
        listCampaignsFn().catch(() => [] as CampaignJob[]),
      ]);
      setEnv(hostRes);
      setClusters(clusterRes);
      setCampaigns(campRes);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void refresh();
  }, [refresh]);

  const handleGc = async () => {
    setGcBusy(true);
    setGcResult(null);
    try {
      const res = await runGcFn();
      setGcResult(res);
      await refresh();
    } catch (err) {
      setGcResult({ ok: false, output: err instanceof Error ? err.message : String(err) });
    } finally {
      setGcBusy(false);
    }
  };

  const handlePrune = async (dryRun: boolean) => {
    setPruneBusy(true);
    setPruneError(null);
    try {
      const res = (await pruneClustersFn({
        data: {
          keep: pruneKeep.trim() ? Number(pruneKeep) : null,
          verdict: pruneVerdict,
          name: pruneName.trim() || null,
          dryRun,
        },
      })) as PruneReport;
      setPruneReport(res);
      if (!dryRun) {
        setConfirmPruneOpen(false);
        await refresh();
      }
    } catch (err) {
      setPruneError(err instanceof Error ? err.message : String(err));
    } finally {
      setPruneBusy(false);
    }
  };

  const diskSegments = env
    ? [
        { label: "Page Store", bytes: env.disk.storeBytes, color: "bg-[#ff5627]" },
        { label: "Clusters", bytes: env.disk.clustersBytes, color: "bg-sky-500" },
        { label: "Images", bytes: env.disk.imagesBytes, color: "bg-emerald-500" },
        { label: "Warm Roots", bytes: env.disk.warmRootsBytes, color: "bg-amber-400" },
        { label: "Runs", bytes: env.disk.runsBytes, color: "bg-indigo-400" },
        { label: "OCI Meta", bytes: env.disk.ociCacheBytes, color: "bg-slate-400" },
      ]
    : [];

  const pruneItems = pruneReport?.removed ?? [];
  const pruneTotalBytes =
    pruneReport?.freed_bytes ??
    pruneReport?.total_bytes ??
    pruneItems.reduce((acc, item) => acc + (item.bytes ?? item.size_bytes ?? 0), 0);

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <h1 className="text-xl font-bold tracking-tight">Host &amp; Environment</h1>
            {env ? (
              <Badge variant={env.canRecord ? "pass" : "fail"}>
                {env.canRecord ? "READY TO RECORD" : "HOST BLOCKED"}
              </Badge>
            ) : null}
            {env?.grpcOk ? <Badge variant="info">gRPC {env.grpcAddress}</Badge> : null}
          </div>
          <p className="mt-1 font-mono text-xs text-muted-foreground">
            {env
              ? `${env.version} | home ${env.falsumHome}`
              : "Inspecting hypervisor, guest images, and store..."}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Link to="/studio" className={buttonVariants({ variant: "secondary", size: "sm" })}>
            <Layers className="h-3.5 w-3.5" />
            New Cluster Spec
          </Link>
          <Link to="/live" className={buttonVariants({ variant: "secondary", size: "sm" })}>
            <Radio className="h-3.5 w-3.5" />
            Live Controller
          </Link>
          <Link to="/explore" className={buttonVariants({ variant: "default", size: "sm" })}>
            <Compass className="h-3.5 w-3.5" />
            Launch Exploration
          </Link>
          <Button variant="outline" size="sm" onClick={() => void refresh()} disabled={loading}>
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
            Refresh
          </Button>
        </div>
      </div>

      {error ? (
        <div className="rounded-md border border-red-500/40 bg-red-500/10 p-3 font-mono text-xs text-red-300">
          {error}
        </div>
      ) : null}

      {/* Top KPI Strip */}
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-5">
        <Card>
          <CardContent className="p-3.5">
            <div className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
              Hypervisor
            </div>
            <div className="mt-1 font-mono text-sm font-semibold text-foreground">
              {env?.findings
                .find((f) => f.topic === "hvf" || f.topic === "kvm")
                ?.topic.toUpperCase() ?? "-"}
            </div>
            <div
              className="mt-0.5 truncate font-mono text-[10px] text-muted-foreground"
              title={
                env?.findings.find((f) => f.topic === "hvf" || f.topic === "kvm")?.text ??
                "checking"
              }
            >
              {env?.findings.find((f) => f.topic === "hvf" || f.topic === "kvm")?.text ??
                "checking"}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-3.5">
            <div className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
              Recorded Clusters
            </div>
            <div className="mt-1 font-mono text-lg font-bold tabular-nums">
              {env?.clusterCount ?? clusters.length}
            </div>
            <div className="font-mono text-[10px] text-muted-foreground">
              {pluralize(env?.standaloneRunCount ?? 0, "standalone run")}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-3.5">
            <div className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
              Exploration Campaigns
            </div>
            <div className="mt-1 font-mono text-lg font-bold tabular-nums">{campaigns.length}</div>
            <div className="font-mono text-[10px] text-muted-foreground">
              {campaigns.filter((c) => c.status === "running").length} running
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-3.5">
            <div className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
              Cached OCI Images
            </div>
            <div className="mt-1 font-mono text-lg font-bold tabular-nums">
              {env?.ociImages.length ?? 0}
            </div>
            <div className="font-mono text-[10px] text-muted-foreground">
              {formatBytes(env?.disk.imagesBytes)} EROFS cache
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-3.5">
            <div className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
              Home Store Footprint
            </div>
            <div className="mt-1 font-mono text-lg font-bold tabular-nums">
              {formatBytes(env?.disk.totalBytes)}
            </div>
            <div
              className="truncate font-mono text-[10px] text-muted-foreground"
              title={`${formatBytes(env?.disk.storeBytes)} pages + ${formatBytes(env?.disk.clustersBytes)} clusters`}
            >
              {formatBytes(env?.disk.storeBytes)} pages + {formatBytes(env?.disk.clustersBytes)} clusters
            </div>
          </CardContent>
        </Card>
      </div>

      {/* Main 2-column grid */}
      <div className="grid grid-cols-1 gap-5 xl:grid-cols-12">
        {/* Doctor Diagnostics */}
        <Card className="xl:col-span-7">
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Server className="h-3.5 w-3.5 text-[#ff632e]" />
              Host Doctor Diagnostics
            </CardTitle>
            <span
              className="font-mono text-[10px] text-muted-foreground truncate max-w-[320px]"
              title={env?.falsumBin}
            >
              {env?.falsumBin}
            </span>
          </CardHeader>
          <CardContent className="space-y-2 p-3">
            {env?.findings.map((f) => (
              <div
                key={`${f.topic}-${f.text.slice(0, 24)}`}
                className="flex items-start gap-2.5 rounded-md border border-border/70 bg-[#0b0d13] px-3 py-2"
              >
                {f.level === "ok" ? (
                  <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
                ) : f.level === "warn" ? (
                  <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
                ) : (
                  <XCircle className="mt-0.5 h-4 w-4 shrink-0 text-red-400" />
                )}
                <div className="min-w-0 flex-1">
                  <div className="flex items-center gap-2">
                    <span className="font-mono text-xs font-semibold uppercase text-foreground">
                      {f.topic}
                    </span>
                    <Badge variant={f.level === "ok" ? "pass" : f.level === "warn" ? "warn" : "fail"}>
                      {f.level}
                    </Badge>
                  </div>
                  <p className="mt-0.5 break-words font-mono text-[11px] leading-relaxed text-muted-foreground">
                    <DiagnosticText text={f.text} />
                  </p>
                </div>
              </div>
            ))}
            {env ? (
              <div className="mt-3 grid grid-cols-1 gap-2 rounded-md border border-border/60 bg-[#0b0d13] p-3 font-mono text-[11px] text-muted-foreground">
                <div className="break-words">
                  <span className="text-slate-400">FALSUM_KERNEL:</span>{" "}
                  <span className="text-foreground">{env.kernelPath ?? "(unset)"}</span>
                </div>
                <div className="break-words">
                  <span className="text-slate-400">FALSUM_INITRD:</span>{" "}
                  <span className="text-foreground">{env.initrdPath ?? "(unset)"}</span>
                </div>
              </div>
            ) : null}
          </CardContent>
        </Card>

        {/* Disk Usage + GC + Prune */}
        <Card className="xl:col-span-5">
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <HardDrive className="h-3.5 w-3.5 text-[#ff632e]" />
              Store Usage, GC &amp; Cluster Prune
            </CardTitle>
            <Button
              size="xs"
              variant="secondary"
              onClick={() => void handleGc()}
              disabled={gcBusy}
            >
              <Trash2 className="h-3 w-3" />
              {gcBusy ? "Running GC..." : "Run GC"}
            </Button>
          </CardHeader>
          <CardContent className="space-y-4">
            {/* Stacked Bar */}
            <div>
              <div className="flex h-3 w-full overflow-hidden rounded-full bg-[#151925]">
                {diskSegments.map((seg) => {
                  const pct =
                    env && env.disk.totalBytes > 0
                      ? (seg.bytes / env.disk.totalBytes) * 100
                      : 0;
                  if (pct <= 0.4) return null;
                  return (
                    <div
                      key={seg.label}
                      className={seg.color}
                      style={{ width: `${pct}%` }}
                      title={`${seg.label}: ${formatBytes(seg.bytes)}`}
                    />
                  );
                })}
              </div>
              <div className="mt-2.5 grid grid-cols-2 gap-1.5 font-mono text-[11px]">
                {diskSegments.map((seg) => (
                  <div
                    key={seg.label}
                    className="flex items-center justify-between rounded bg-[#0c0e14] px-2 py-1"
                  >
                    <span className="flex items-center gap-1.5 text-muted-foreground">
                      <span className={`h-2 w-2 rounded-full ${seg.color}`} />
                      {seg.label}
                    </span>
                    <span className="tabular-nums text-foreground">{formatBytes(seg.bytes)}</span>
                  </div>
                ))}
              </div>
            </div>

            {gcResult ? (
              <pre
                className={`max-h-28 overflow-auto rounded border p-2 font-mono text-[11px] whitespace-pre-wrap ${
                  gcResult.ok
                    ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                    : "border-red-500/30 bg-red-500/10 text-red-300"
                }`}
              >
                {gcResult.output}
              </pre>
            ) : null}

            {/* Cluster Prune Controls */}
            <div className="border-t border-border pt-3 space-y-2.5">
              <div className="font-mono text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">
                Prune Recorded Clusters
              </div>
              <div className="grid grid-cols-3 gap-2">
                <div>
                  <FieldLabel>Keep newest N</FieldLabel>
                  <Input
                    type="number"
                    min={0}
                    value={pruneKeep}
                    onChange={(e) => setPruneKeep(e.target.value)}
                  />
                </div>
                <div>
                  <FieldLabel>Verdict filter</FieldLabel>
                  <Select value={pruneVerdict} onChange={(e) => setPruneVerdict(e.target.value)}>
                    <option value="all">all</option>
                    <option value="passed">passed</option>
                    <option value="failed">failed</option>
                    <option value="unfinished">unfinished</option>
                  </Select>
                </div>
                <div>
                  <FieldLabel>Name filter</FieldLabel>
                  <Input
                    placeholder="optional"
                    value={pruneName}
                    onChange={(e) => setPruneName(e.target.value)}
                  />
                </div>
              </div>
              <div className="flex items-center gap-2">
                <Button
                  size="sm"
                  variant="outline"
                  onClick={() => void handlePrune(true)}
                  disabled={pruneBusy}
                >
                  Dry Run Prune
                </Button>
                <Button
                  size="sm"
                  variant="destructive"
                  onClick={() => setConfirmPruneOpen(true)}
                  disabled={pruneBusy}
                >
                  Apply Prune
                </Button>
              </div>

              {pruneError ? (
                <div className="rounded border border-red-500/35 bg-red-500/10 p-2 font-mono text-[11px] text-red-300">
                  {pruneError}
                </div>
              ) : null}

              {pruneReport ? (
                <div className="rounded-md border border-border bg-[#0b0d13] p-2.5 space-y-2 font-mono text-[11px]">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-foreground">
                      {pruneReport.dry_run ? "Dry Run Preview" : "Prune Completed"}
                    </span>
                    <Badge variant={pruneItems.length > 0 ? "warn" : "pass"}>
                      {pluralize(pruneItems.length, "cluster")} ({formatBytes(pruneTotalBytes)})
                    </Badge>
                  </div>
                  {pruneItems.length === 0 ? (
                    <div className="text-muted-foreground">
                      No recorded clusters matched the current prune filters.
                    </div>
                  ) : (
                    <div className="max-h-36 overflow-auto rounded border border-border/60">
                      <table className="w-full text-left text-[10px]">
                        <thead className="border-b border-border bg-[#10131b] uppercase text-muted-foreground">
                          <tr>
                            <th className="px-2 py-1">Cluster</th>
                            <th className="px-2 py-1">ID</th>
                            <th className="px-2 py-1 text-right">Size</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-border/50">
                          {pruneItems.map((item) => (
                            <tr key={item.id}>
                              <td className="px-2 py-1 text-foreground">{item.name ?? "-"}</td>
                              <td className="px-2 py-1 text-muted-foreground">
                                {shortHash(item.id, 12)}
                              </td>
                              <td className="px-2 py-1 text-right tabular-nums text-amber-300">
                                {formatBytes(item.bytes ?? item.size_bytes ?? 0)}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>
              ) : null}
            </div>
          </CardContent>
        </Card>
      </div>

      {/* Bottom 2-column grid: Recent Clusters & Cached OCI Images */}
      <div className="grid grid-cols-1 gap-5 xl:grid-cols-12">
        <Card className="xl:col-span-7">
          <CardHeader>
            <CardTitle>Recent Recorded Clusters</CardTitle>
            <Link to="/forensics" className="font-mono text-[11px] text-[#ff7040] hover:underline">
              Open Forensics Workbench -&gt;
            </Link>
          </CardHeader>
          <CardContent className="p-0">
            {clusters.length === 0 ? (
              <div className="p-6 text-center font-mono text-xs text-muted-foreground">
                No recorded cluster runs yet. Start one in Specs &amp; OCI or Live Cluster.
              </div>
            ) : (
              <div className="divide-y divide-border/70">
                {clusters.slice(0, 8).map((c) => (
                  <Link
                    key={c.id}
                    to="/forensics/$clusterId"
                    params={{ clusterId: c.id }}
                    className="flex items-center justify-between gap-3 px-4 py-2.5 hover:bg-accent/50 transition-colors"
                  >
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        <span className="font-mono text-xs font-semibold text-foreground">
                          {c.name}
                        </span>
                        <Badge
                          variant={
                            c.verdict?.state === "passed"
                              ? "pass"
                              : c.verdict?.state === "failed"
                                ? "fail"
                                : "warn"
                          }
                        >
                          {c.verdict?.state ?? "unknown"}
                        </Badge>
                        <span className="font-mono text-[10px] text-muted-foreground">
                          {shortHash(c.id, 12)}
                        </span>
                      </div>
                      <div className="mt-0.5 font-mono text-[10px] text-muted-foreground">
                        {pluralize(c.nodes.length, "node")} | seed={c.seed} sched={c.schedule} |{" "}
                        {formatTimestamp(c.created)}
                      </div>
                    </div>
                    <div className="text-right font-mono text-[11px] tabular-nums">
                      <div className="text-foreground">{formatNs(c.outcome?.cluster_ns)} VT</div>
                      <div className="text-[10px] text-muted-foreground">
                        {formatMs(c.outcome?.wall_ms)} wall
                      </div>
                    </div>
                  </Link>
                ))}
              </div>
            )}
          </CardContent>
        </Card>

        <Card className="xl:col-span-5">
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Package className="h-3.5 w-3.5 text-[#ff632e]" />
              Cached OCI Images
            </CardTitle>
            <Link to="/studio" className="font-mono text-[11px] text-[#ff7040] hover:underline">
              Pull OCI Images -&gt;
            </Link>
          </CardHeader>
          <CardContent className="p-0">
            {!env || env.ociImages.length === 0 ? (
              <div className="p-6 text-center font-mono text-xs text-muted-foreground">
                No cached OCI images yet. Pull alpine or valkey in Specs &amp; OCI.
              </div>
            ) : (
              <div className="divide-y divide-border/70">
                {env.ociImages.slice(0, 8).map((img) => (
                  <div key={`${img.reference}-${img.digest}`} className="px-4 py-2.5">
                    <div className="flex items-center justify-between gap-2">
                      <span className="truncate font-mono text-xs font-semibold text-foreground">
                        {img.reference}
                      </span>
                      <span className="font-mono text-[10px] text-muted-foreground tabular-nums">
                        {formatBytes(img.erofsBytes)}
                      </span>
                    </div>
                    <div className="mt-0.5 truncate font-mono text-[10px] text-muted-foreground">
                      {shortHash(img.digest, 24)} | {img.platform}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </CardContent>
        </Card>
      </div>

      {/* Destructive Prune Confirmation Modal */}
      <Dialog open={confirmPruneOpen} onOpenChange={setConfirmPruneOpen}>
        <DialogContent
          title="Confirm Cluster Prune"
          description="This permanently removes matching recorded cluster runs from the local store."
        >
          <div className="space-y-4 font-mono text-xs">
            <div className="rounded-md border border-border bg-[#0b0d13] p-3 space-y-1 text-muted-foreground">
              <div>Keep newest: <span className="text-foreground">{pruneKeep || "none"}</span></div>
              <div>Verdict filter: <span className="text-foreground">{pruneVerdict}</span></div>
              <div>Name filter: <span className="text-foreground">{pruneName || "(any)"}</span></div>
            </div>
            <div className="flex justify-end gap-2">
              <Button variant="outline" size="sm" onClick={() => setConfirmPruneOpen(false)}>
                Cancel
              </Button>
              <Button
                variant="destructive"
                size="sm"
                disabled={pruneBusy}
                onClick={() => void handlePrune(false)}
              >
                {pruneBusy ? "Pruning..." : "Permanently Prune"}
              </Button>
            </div>
          </div>
        </DialogContent>
      </Dialog>
    </div>
  );
}
