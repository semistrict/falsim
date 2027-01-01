import * as React from "react";
import { createFileRoute, Link, useSearch } from "@tanstack/react-router";
import {
  Activity,
  AlertTriangle,
  Check,
  Compass,
  Copy,
  ExternalLink,
  FileJson,
  Flame,
  Play,
  RefreshCw,
  RotateCcw,
  ShieldCheck,
  Sliders,
  Square,
  Trash2,
  TrendingUp,
} from "lucide-react";
import { CoverageChart } from "@/components/charts/CoverageChart";
import { PropertyScorecard } from "@/components/charts/PropertyScorecard";
import { Badge } from "@/components/ui/badge";
import { Button, buttonVariants } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { FieldLabel, Input, Select } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { formatMs, formatNs, notifyStatusChanged, pluralize, shortHash } from "@/lib/utils";
import type { CampaignJob, ExploreConfig, FailureGroup, WorkspaceSpecEntry } from "@/lib/types";
import {
  cancelCampaignFn,
  deleteCampaignFn,
  importCampaignReportFn,
  listCampaignsFn,
  listWorkspaceSpecsFn,
  minimizeReproducerFn,
  readSpecFileFn,
  replayReproducerFn,
  startCampaignFn,
} from "@/server/functions";

export const Route = createFileRoute("/explore")({
  validateSearch: (search: Record<string, unknown>): { specPath?: string; campaign?: string } => ({
    specPath: typeof search.specPath === "string" ? search.specPath : undefined,
    campaign: typeof search.campaign === "string" ? search.campaign : undefined,
  }),
  component: ExploreCampaignsPage,
});

function ReplayEvidence({
  recorded_run_id: id,
  verification: check,
}: Pick<FailureGroup, "recorded_run_id" | "verification">) {
  let result = "Unverified (no verification result in report)";
  switch (check?.status) {
    case "verified":
      result = check.keyframes_compared > 0
        ? `Verified (${pluralize(check.keyframes_compared, "keyframe", "keyframes")} compared)`
        : "Unverified (no machine keyframes compared)";
      break;
    case "diverged":
      result = [
        `Diverged (${pluralize(check.keyframes_compared, "keyframe", "keyframes")} compared)`,
        ...check.node_diffs,
        check.net_diff,
        check.machine_diff,
      ].filter(Boolean).join("\n");
      break;
    case "did_not_reproduce":
      result = "Failure did not reproduce while recording";
      break;
    case "error":
      result = `Verification error: ${check.message}`;
      break;
    case "unverified":
      result = `Unverified (${check.reason})`;
  }
  return (
    <div className="flex flex-wrap items-start justify-between gap-2 border-t border-border pt-2">
      <span className="min-w-0 flex-1 whitespace-pre-wrap break-words font-mono text-xs">
        Replay: {result}
      </span>
      {id ? (
        <Link
          to="/forensics/$clusterId"
          params={{ clusterId: id }}
          className={buttonVariants({ variant: "default", size: "xs" })}
        >
          Inspect Recorded Run {shortHash(id, 10)} -&gt;
        </Link>
      ) : null}
    </div>
  );
}

const DEFAULT_CONFIG: ExploreConfig = {
  label: "antithesis-fault-lab",
  specPath: "",
  mode: "guided",
  branches: 12,
  timeBudgetSecs: 60,
  jobs: 2,
  seed: 42,
  warmMs: 50,
  warmUntilSignal: "setup_complete",
  quiesceMs: 1000,
  warmCache: true,
  sampleMs: 25,
  edgeBuckets: "presence",
  sancov: "default",
  nemesis: true,
  buggify: true,
  jitterMs: 3,
  diskFaults: {
    read_latency_us: 0,
    write_latency_us: 0,
    flush_latency_us: 0,
    jitter_us: 0,
    partial_flush_on_crash_ppm: 150000,
    torn_write_on_crash_ppm: 50000,
    io_error_ppm: 0,
  },
  edgePausePpm: 0,
  edgePauseMode: "adaptive",
  strictProperties: true,
  all: true,
  maxFailureGroups: 8,
  abortOnSystematicFailure: false,
  recordFailure: true,
  recordMaxGroups: 4,
  minimize: true,
  minimizeMaxTrials: 24,
  minimizeBudgetSecs: 25,
  exportRepro: true,
  exportReportHtml: true,
  maxVirtualMs: null,
  memMib: null,
  cores: null,
  wallTimeoutSecs: 30,
};

function ExploreCampaignsPage() {
  const search = useSearch({ from: "/explore" });
  const [specs, setSpecs] = React.useState<WorkspaceSpecEntry[]>([]);
  const [campaigns, setCampaigns] = React.useState<CampaignJob[]>([]);
  const [selectedId, setSelectedId] = React.useState<string | null>(null);
  const [config, setConfig] = React.useState<ExploreConfig>(DEFAULT_CONFIG);
  const [launching, setLaunching] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  const [copiedKey, setCopiedKey] = React.useState<string | null>(null);
  const [showRawDiv, setShowRawDiv] = React.useState(false);
  const [showRawReproRes, setShowRawReproRes] = React.useState(false);
  const [confirmDeleteId, setConfirmDeleteId] = React.useState<string | null>(null);
  const [showImportBar, setShowImportBar] = React.useState(false);
  const [importPath, setImportPath] = React.useState("");
  const [importBusy, setImportBusy] = React.useState(false);
  const [specRecovery, setSpecRecovery] = React.useState(false);
  const [specHasDisk, setSpecHasDisk] = React.useState<boolean | null>(null);
  const liveLogRef = React.useRef<HTMLPreElement>(null);

  // Reproducer replay/minimize actions
  const [reproActionBusy, setReproActionBusy] = React.useState<string | null>(null);
  const [reproActionResult, setReproActionResult] = React.useState<Record<string, unknown> | null>(
    null,
  );
  const [reproJsonText, setReproJsonText] = React.useState<string | null>(null);

  const loadCampaigns = React.useCallback(async () => {
    try {
      const list = await listCampaignsFn();
      setCampaigns(list);
      setSelectedId((prev) => {
        if (search.campaign && list.some((c) => c.id === search.campaign) && !prev) {
          return search.campaign;
        }
        if (prev && list.some((c) => c.id === prev)) return prev;
        return list[0]?.id ?? null;
      });
    } catch {
      // Ignore transient poll errors.
    }
  }, [search.campaign]);

  React.useEffect(() => {
    if (search.campaign) {
      setSelectedId(search.campaign);
    }
  }, [search.campaign]);

  React.useEffect(() => {
    setSpecRecovery(false);
    const p = config.specPath?.trim();
    if (!p || !p.endsWith(".json")) {
      setSpecHasDisk(null);
      return;
    }
    let cancelled = false;
    void readSpecFileFn({ data: { path: p, hydratePreset: false } })
      .then((res) => {
        if (cancelled) return;
        const parsed = JSON.parse(res.content) as {
          faults?: Array<{ kind: string }>;
          nodes?: Array<{ disk_mib?: number | null; disk_image?: string | null }>;
        };
        const hasDisk = Boolean(
          Array.isArray(parsed.nodes) &&
            parsed.nodes.some((n) => (Number(n.disk_mib) || 0) > 0 || Boolean(n.disk_image)),
        );
        setSpecRecovery(Boolean(parsed.faults?.some((f) => f.kind === "recover")));
        setSpecHasDisk(hasDisk);
        if (!hasDisk) {
          setConfig((prev) => {
            if (
              prev.diskFaults.partial_flush_on_crash_ppm === 0 &&
              prev.diskFaults.torn_write_on_crash_ppm === 0 &&
              prev.diskFaults.io_error_ppm === 0
            ) {
              return prev;
            }
            return {
              ...prev,
              diskFaults: {
                ...prev.diskFaults,
                partial_flush_on_crash_ppm: 0,
                torn_write_on_crash_ppm: 0,
                io_error_ppm: 0,
              },
            };
          });
        }
      })
      .catch(() => {
        if (!cancelled) setSpecHasDisk(null);
      });
    return () => {
      cancelled = true;
    };
  }, [config.specPath]);

  React.useEffect(() => {
    void loadCampaigns();
    void listWorkspaceSpecsFn().then((list) => {
      setSpecs(list);
      const fromUrl = search.specPath;
      const defaultSpec =
        (fromUrl ? list.find((s) => s.path === fromUrl)?.path ?? fromUrl : null) ??
        list.find((s) => s.name === "antithesis-fault-lab.json")?.path ??
        list[0]?.path ??
        "";
      setConfig((prev) => ({
        ...prev,
        specPath: prev.specPath || defaultSpec,
        label: fromUrl
          ? fromUrl.split("/").pop()?.replace(/\.[^.]+$/, "") ?? prev.label
          : prev.label,
      }));
    });
  }, [loadCampaigns, search.specPath]);

  const hasRunning = campaigns.some((c) => c.status === "running");

  React.useEffect(() => {
    if (!hasRunning) return;
    const id = setInterval(() => {
      void loadCampaigns();
    }, 1000);
    return () => clearInterval(id);
  }, [hasRunning, loadCampaigns]);

  const selected = campaigns.find((c) => c.id === selectedId) ?? campaigns[0] ?? null;
  const report = selected?.report ?? null;

  React.useEffect(() => {
    if (selected?.status === "running" && liveLogRef.current) {
      liveLogRef.current.scrollTop = liveLogRef.current.scrollHeight;
    }
  }, [selected?.status, selected?.progressLines.length]);

  const copyText = (key: string, text: string) => {
    void navigator.clipboard?.writeText(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey((curr) => (curr === key ? null : curr)), 1500);
  };

  const handleLaunch = async () => {
    setLaunching(true);
    setError(null);
    setReproActionResult(null);
    setReproJsonText(null);
    try {
      const job = await startCampaignFn({ data: specRecovery ? { ...config, quiesceMs: 0 } : config });
      setCampaigns((prev) => [job, ...prev]);
      setSelectedId(job.id);
      notifyStatusChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLaunching(false);
    }
  };

  const handleCancel = async (id: string) => {
    try {
      await cancelCampaignFn({ data: { id } });
      await loadCampaigns();
      notifyStatusChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleDelete = async (id: string) => {
    try {
      await deleteCampaignFn({ data: { id } });
      await loadCampaigns();
      notifyStatusChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleImportCliReport = async () => {
    if (!importPath.trim()) return;
    setImportBusy(true);
    setError(null);
    try {
      const imported = await importCampaignReportFn({
        data: { reportPath: importPath.trim() },
      });
      setImportPath("");
      setShowImportBar(false);
      await loadCampaigns();
      setSelectedId(imported.id);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setImportBusy(false);
    }
  };

  const reproPath =
    report?.minimized_failure?.reproducer_path ?? report?.reproducer_path ?? null;

  const handleReplayRepro = async (record: boolean) => {
    if (!reproPath) return;
    setReproActionBusy(record ? "Replaying & Recording Reproducer..." : "Replaying Reproducer...");
    setReproActionResult(null);
    setShowRawReproRes(false);
    try {
      const res = await replayReproducerFn({ data: { path: reproPath, record } });
      setReproActionResult(res);
    } catch (err) {
      setReproActionResult({ error: err instanceof Error ? err.message : String(err) });
    } finally {
      setReproActionBusy(null);
    }
  };

  const handleMinimizeRepro = async () => {
    if (!reproPath) return;
    setReproActionBusy("Running post-hoc delta minimization...");
    setReproActionResult(null);
    setShowRawReproRes(false);
    try {
      const res = await minimizeReproducerFn({
        data: { path: reproPath, maxTrials: 32, record: true },
      });
      setReproActionResult(res);
    } catch (err) {
      setReproActionResult({ error: err instanceof Error ? err.message : String(err) });
    } finally {
      setReproActionBusy(null);
    }
  };

  const handleToggleReproJson = async () => {
    if (reproJsonText !== null) {
      setReproJsonText(null);
      return;
    }
    if (!reproPath) return;
    try {
      const resp = await fetch(`/api/artifact?path=${encodeURIComponent(reproPath)}`);
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      setReproJsonText(await resp.text());
    } catch (err) {
      setReproJsonText(err instanceof Error ? err.message : String(err));
    }
  };

  const phaseTotalMs = report
    ? Math.max(
        1,
        (report.boot_ms ?? 0) +
          (report.elapsed_ms ?? 0) +
          (report.minimize_ms ?? 0) +
          (report.record_ms ?? 0),
      )
    : 1;

  const lp = selected?.liveProgress;
  const liveTotal = lp?.total ?? null;
  const livePct = lp && liveTotal ? Math.min(100, Math.round((lp.completed / liveTotal) * 100)) : 0;

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-3 sm:flex-nowrap">
        <div className="min-w-0 flex-1">
          <h1 className="text-xl font-bold tracking-tight">Guided Exploration Campaigns</h1>
          <p className="mt-1 font-mono text-xs text-muted-foreground">
            Run warm-root coverage-guided or flat campaigns with nemesis, disk faults, EPS-lite edge pausing, Antithesis guidance, property scorecards, and delta minimization.
          </p>
        </div>
        <Button variant="outline" size="sm" className="shrink-0" onClick={() => void loadCampaigns()}>
          <RefreshCw className="h-3.5 w-3.5" />
          Refresh Campaigns
        </Button>
      </div>

      {error ? (
        <div className="rounded-md border border-red-500/40 bg-red-500/10 px-3 py-2 font-mono text-xs text-red-300">
          {error}
        </div>
      ) : null}

      <div className="grid grid-cols-1 gap-5 xl:grid-cols-12">
        {/* Left: Campaign Launcher + Campaign History */}
        <div className="space-y-4 xl:col-span-4">
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Sliders className="h-3.5 w-3.5 text-[#ff632e]" />
                Configure Exploration Campaign
              </CardTitle>
            </CardHeader>
            <CardContent className="space-y-3 p-3.5">
              {/* Quick Campaign Recipes */}
              <div className="space-y-1">
                <div className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
                  Quick Recipes
                </div>
                <div className="flex flex-wrap gap-1.5">
                  <button
                    type="button"
                    onClick={() =>
                      setConfig((prev) => ({
                        ...prev,
                        mode: "guided",
                        branches: 4,
                        timeBudgetSecs: 30,
                        edgePausePpm: 0,
                        minimize: true,
                        minimizeMaxTrials: 12,
                      }))
                    }
                    className="rounded border border-border bg-[#0b0d13] px-2 py-1 font-mono text-[10px] text-slate-300 hover:border-primary/50 hover:text-foreground cursor-pointer"
                  >
                    Quick Smoke (4 br)
                  </button>
                  <button
                    type="button"
                    onClick={() =>
                      setConfig((prev) => ({
                        ...prev,
                        mode: "guided",
                        branches: 12,
                        timeBudgetSecs: 60,
                        nemesis: true,
                        buggify: true,
                        edgePausePpm: 0,
                        minimize: true,
                        minimizeMaxTrials: 24,
                      }))
                    }
                    className="rounded border border-border bg-[#0b0d13] px-2 py-1 font-mono text-[10px] text-slate-300 hover:border-primary/50 hover:text-foreground cursor-pointer"
                  >
                    Guided Hunt (12 br)
                  </button>
                  <button
                    type="button"
                    onClick={() =>
                      setConfig((prev) => ({
                        ...prev,
                        mode: "guided",
                        branches: 16,
                        timeBudgetSecs: 90,
                        nemesis: true,
                        buggify: true,
                        edgePausePpm: 50000,
                        edgePauseMode: "adaptive",
                        strictProperties: true,
                        minimize: true,
                      }))
                    }
                    className="rounded border border-border bg-[#0b0d13] px-2 py-1 font-mono text-[10px] text-sky-300 hover:border-sky-400/60 hover:bg-sky-500/10 cursor-pointer"
                  >
                    EPS-Lite Stress
                  </button>
                </div>
              </div>

              <div>
                <FieldLabel>Campaign Label</FieldLabel>
                <Input
                  value={config.label ?? ""}
                  onChange={(e) => setConfig({ ...config, label: e.target.value })}
                />
              </div>

              <div>
                <FieldLabel>Spec or Compose File</FieldLabel>
                <Select
                  value={config.specPath ?? ""}
                  onChange={(e) => {
                    const p = e.target.value;
                    const found = specs.find((s) => s.path === p);
                    setConfig({
                      ...config,
                      specPath: p,
                      label: found ? found.name.replace(/\.[^.]+$/, "") : config.label,
                    });
                  }}
                >
                  {specs.map((s) => (
                    <option key={s.path} value={s.path}>
                      [{s.source}] {s.name}
                    </option>
                  ))}
                  {config.specPath && !specs.some((s) => s.path === config.specPath) ? (
                    <option value={config.specPath}>{config.specPath}</option>
                  ) : null}
                </Select>
              </div>

              <div className="grid grid-cols-3 gap-2">
                <div>
                  <FieldLabel>Mode</FieldLabel>
                  <Select
                    value={config.mode}
                    onChange={(e) =>
                      setConfig({ ...config, mode: e.target.value as "guided" | "flat" })
                    }
                  >
                    <option value="guided">guided</option>
                    <option value="flat">flat</option>
                  </Select>
                </div>
                <div>
                  <FieldLabel>Branches</FieldLabel>
                  <Input
                    type="number"
                    min={1}
                    value={config.branches ?? ""}
                    onChange={(e) =>
                      setConfig({ ...config, branches: Math.max(1, Number(e.target.value) || 1) })
                    }
                  />
                </div>
                <div>
                  <FieldLabel>Seed</FieldLabel>
                  <Input
                    type="number"
                    value={config.seed}
                    onChange={(e) => setConfig({ ...config, seed: Number(e.target.value) || 0 })}
                  />
                </div>
              </div>

              <div className="grid grid-cols-3 items-end gap-2">
                <div>
                  <FieldLabel>Time Budget (s)</FieldLabel>
                  <Input
                    type="number"
                    value={config.timeBudgetSecs ?? ""}
                    onChange={(e) =>
                      setConfig({
                        ...config,
                        timeBudgetSecs: e.target.value ? Number(e.target.value) : null,
                      })
                    }
                  />
                </div>
                <div>
                  <FieldLabel>Jobs (-j)</FieldLabel>
                  <Input
                    type="number"
                    value={config.jobs ?? ""}
                    onChange={(e) =>
                      setConfig({
                        ...config,
                        jobs: e.target.value ? Number(e.target.value) : null,
                      })
                    }
                  />
                </div>
                <div>
                  <FieldLabel>{specRecovery ? "Recovery set by spec" : "Quiesce (ms)"}</FieldLabel>
                  <Input
                    type="number"
                    disabled={specRecovery}
                    value={specRecovery ? 0 : config.quiesceMs}
                    onChange={(e) =>
                      setConfig({ ...config, quiesceMs: Number(e.target.value) || 0 })
                    }
                  />
                </div>
              </div>

              <div className="grid grid-cols-2 gap-2">
                <div>
                  <FieldLabel>Warm Until Signal</FieldLabel>
                  <Input
                    placeholder="e.g. setup_complete"
                    value={config.warmUntilSignal ?? ""}
                    onChange={(e) => setConfig({ ...config, warmUntilSignal: e.target.value })}
                  />
                </div>
                <div>
                  <FieldLabel>Warm ms (fallback)</FieldLabel>
                  <Input
                    type="number"
                    disabled={Boolean(config.warmUntilSignal?.trim())}
                    value={config.warmMs}
                    onChange={(e) => setConfig({ ...config, warmMs: Number(e.target.value) || 0 })}
                  />
                </div>
              </div>

              {/* Faults & EPS-lite */}
              <div className="rounded-md border border-border bg-[#0b0d13] p-2.5 space-y-2.5">
                <div className="flex items-center justify-between gap-2">
                  <div className="font-mono text-[10px] font-semibold uppercase tracking-wider text-muted-foreground">
                    Faults &amp; EPS-Lite Edge Pausing
                  </div>
                  {specHasDisk === false ? (
                    <Badge variant="outline">Diskless spec: disk faults off</Badge>
                  ) : null}
                </div>
                <div className="flex flex-wrap gap-3">
                  <Switch
                    checked={config.nemesis}
                    onCheckedChange={(v) => setConfig({ ...config, nemesis: v })}
                    label="Nemesis"
                  />
                  <Switch
                    checked={config.buggify}
                    onCheckedChange={(v) => setConfig({ ...config, buggify: v })}
                    label="Buggify"
                  />
                  <Switch
                    checked={config.strictProperties}
                    onCheckedChange={(v) => setConfig({ ...config, strictProperties: v })}
                    label="Strict Props"
                  />
                </div>
                <div className="grid grid-cols-2 items-end gap-2 2xl:grid-cols-3">
                  <div>
                    <FieldLabel>Edge Pause ppm</FieldLabel>
                    <Input
                      type="number"
                      value={config.edgePausePpm}
                      onChange={(e) =>
                        setConfig({ ...config, edgePausePpm: Number(e.target.value) || 0 })
                      }
                    />
                  </div>
                  <div>
                    <FieldLabel>EPS Mode</FieldLabel>
                    <Select
                      value={config.edgePauseMode}
                      onChange={(e) =>
                        setConfig({
                          ...config,
                          edgePauseMode: e.target.value as "uniform" | "adaptive",
                        })
                      }
                    >
                      <option value="adaptive">adaptive</option>
                      <option value="uniform">uniform</option>
                    </Select>
                  </div>
                  <div className="col-span-2 2xl:col-span-1">
                    <FieldLabel>Jitter (ms)</FieldLabel>
                    <Input
                      type="number"
                      value={config.jitterMs ?? ""}
                      onChange={(e) =>
                        setConfig({
                          ...config,
                          jitterMs: e.target.value ? Number(e.target.value) : null,
                        })
                      }
                    />
                  </div>
                </div>
                <div className="grid grid-cols-2 items-end gap-2 2xl:grid-cols-3">
                  <div>
                    <FieldLabel>Partial Flush</FieldLabel>
                    <Input
                      type="number"
                      title="Partial flush on crash (ppm)"
                      value={config.diskFaults.partial_flush_on_crash_ppm}
                      onChange={(e) =>
                        setConfig({
                          ...config,
                          diskFaults: {
                            ...config.diskFaults,
                            partial_flush_on_crash_ppm: Number(e.target.value) || 0,
                          },
                        })
                      }
                    />
                  </div>
                  <div>
                    <FieldLabel>Torn Write</FieldLabel>
                    <Input
                      type="number"
                      title="Torn write on crash (ppm)"
                      value={config.diskFaults.torn_write_on_crash_ppm}
                      onChange={(e) =>
                        setConfig({
                          ...config,
                          diskFaults: {
                            ...config.diskFaults,
                            torn_write_on_crash_ppm: Number(e.target.value) || 0,
                          },
                        })
                      }
                    />
                  </div>
                  <div className="col-span-2 2xl:col-span-1">
                    <FieldLabel>Disk EIO ppm</FieldLabel>
                    <Input
                      type="number"
                      title="Disk I/O error rate (ppm)"
                      value={config.diskFaults.io_error_ppm}
                      onChange={(e) =>
                        setConfig({
                          ...config,
                          diskFaults: {
                            ...config.diskFaults,
                            io_error_ppm: Number(e.target.value) || 0,
                          },
                        })
                      }
                    />
                  </div>
                </div>
              </div>

              {/* Minimization & Recording */}
              <div className="rounded-md border border-border bg-[#0b0d13] p-2.5 space-y-2.5">
                <div className="font-mono text-[10px] font-semibold uppercase tracking-wider text-muted-foreground">
                  Minimization, Recording &amp; Artifacts
                </div>
                <div className="flex flex-wrap gap-3">
                  <Switch
                    checked={config.all}
                    onCheckedChange={(v) => setConfig({ ...config, all: v })}
                    label="All Branches"
                  />
                  <Switch
                    checked={config.recordFailure}
                    onCheckedChange={(v) => setConfig({ ...config, recordFailure: v })}
                    label="Record and Verify Failures"
                  />
                  <Switch
                    checked={config.minimize}
                    onCheckedChange={(v) => setConfig({ ...config, minimize: v })}
                    label="Minimize"
                  />
                  <Switch
                    checked={config.exportRepro}
                    onCheckedChange={(v) => setConfig({ ...config, exportRepro: v })}
                    label="Export repro.json"
                  />
                  <Switch
                    checked={config.exportReportHtml}
                    onCheckedChange={(v) => setConfig({ ...config, exportReportHtml: v })}
                    label="HTML Scorecard"
                  />
                  <Switch
                    checked={config.abortOnSystematicFailure}
                    onCheckedChange={(v) =>
                      setConfig({ ...config, abortOnSystematicFailure: v })
                    }
                    label="Abort Systematic"
                  />
                </div>
                <div className="grid grid-cols-2 items-end gap-2 2xl:grid-cols-3">
                  <div>
                    <FieldLabel>Min Trials</FieldLabel>
                    <Input
                      type="number"
                      value={config.minimizeMaxTrials ?? ""}
                      onChange={(e) =>
                        setConfig({
                          ...config,
                          minimizeMaxTrials: e.target.value ? Number(e.target.value) : null,
                        })
                      }
                    />
                  </div>
                  <div>
                    <FieldLabel>Min Budget (s)</FieldLabel>
                    <Input
                      type="number"
                      value={config.minimizeBudgetSecs ?? ""}
                      onChange={(e) =>
                        setConfig({
                          ...config,
                          minimizeBudgetSecs: e.target.value ? Number(e.target.value) : null,
                        })
                      }
                    />
                  </div>
                  <div className="col-span-2 2xl:col-span-1">
                    <FieldLabel>Record Groups</FieldLabel>
                    <Input
                      type="number"
                      value={config.recordMaxGroups ?? ""}
                      onChange={(e) =>
                        setConfig({
                          ...config,
                          recordMaxGroups: e.target.value ? Number(e.target.value) : null,
                        })
                      }
                    />
                  </div>
                </div>
              </div>

              <Button
                className="w-full"
                onClick={() => void handleLaunch()}
                disabled={launching || !config.specPath}
              >
                <Play className="h-3.5 w-3.5" />
                {launching ? "Starting Campaign..." : "Start Exploration Campaign"}
              </Button>
            </CardContent>
          </Card>

          {/* Campaign History */}
          <Card>
            <CardHeader>
              <CardTitle>Campaign History ({campaigns.length})</CardTitle>
              <Button
                size="xs"
                variant="outline"
                onClick={() => setShowImportBar((v) => !v)}
              >
                <FileJson className="h-3 w-3" />
                {showImportBar ? "Close" : "Import CLI JSON"}
              </Button>
            </CardHeader>
            {showImportBar ? (
              <div className="border-b border-border bg-[#0b0d13] p-2.5 flex items-center gap-1.5">
                <Input
                  className="h-7 flex-1 text-[11px]"
                  placeholder="/path/to/explore-report.json"
                  value={importPath}
                  onChange={(e) => setImportPath(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" && importPath.trim() && !importBusy) {
                      void handleImportCliReport();
                    }
                  }}
                />
                <Button
                  size="xs"
                  disabled={importBusy || !importPath.trim()}
                  onClick={() => void handleImportCliReport()}
                >
                  {importBusy ? "Importing..." : "Import"}
                </Button>
              </div>
            ) : null}
            <CardContent className="max-h-72 overflow-auto p-2 space-y-1">
              {campaigns.length === 0 ? (
                <div className="p-4 text-center font-mono text-xs text-muted-foreground">
                  No campaigns launched yet.
                </div>
              ) : (
                campaigns.map((c) => (
                  <div
                    key={c.id}
                    className={`flex items-center justify-between gap-2 rounded-md border px-2.5 py-2 transition-colors ${
                      selected?.id === c.id
                        ? "border-primary/50 bg-primary/10"
                        : "border-transparent bg-[#0c0e14] hover:border-border"
                    }`}
                  >
                    <button
                      type="button"
                      onClick={() => {
                        setSelectedId(c.id);
                        setReproActionResult(null);
                        setReproJsonText(null);
                      }}
                      className="min-w-0 flex-1 text-left cursor-pointer"
                    >
                      <div className="flex items-center gap-1.5">
                        <span className="truncate font-mono text-xs font-semibold text-foreground">
                          {c.label}
                        </span>
                        {c.source && c.source !== "ui" ? (
                          <Badge variant={c.source === "cli" ? "info" : "secondary"}>
                            {c.source.toUpperCase()}
                          </Badge>
                        ) : null}
                        <Badge
                          variant={
                            c.status === "running"
                              ? "info"
                              : c.report?.verdict === "failed" ||
                                  c.report?.failed ||
                                  c.report?.properties_failed ||
                                  c.status === "failed"
                                ? "fail"
                                : c.status === "cancelled"
                                  ? "warn"
                                  : "pass"
                          }
                        >
                          {c.status === "running"
                            ? "RUNNING"
                            : c.report
                              ? `${c.report.verdict ?? (c.report.failed ? "failed" : "passed")}`
                              : c.status}
                        </Badge>
                      </div>
                      <div className="mt-0.5 font-mono text-[10px] text-muted-foreground">
                        {c.config.mode} |{" "}
                        {c.report
                          ? `${c.report.total_branches} br, ${c.report.failed} fail`
                          : c.liveProgress
                            ? `${c.liveProgress.completed}${c.liveProgress.total == null ? "" : `/${c.liveProgress.total}`} br`
                            : c.id}
                      </div>
                    </button>
                    {confirmDeleteId === c.id ? (
                      <div className="flex shrink-0 items-center gap-1">
                        <Button
                          size="xs"
                          variant="destructive"
                          className="h-6 px-1.5 text-[10px]"
                          onClick={() => {
                            setConfirmDeleteId(null);
                            void handleDelete(c.id);
                          }}
                        >
                          Delete
                        </Button>
                        <Button
                          size="xs"
                          variant="ghost"
                          className="h-6 px-1.5 text-[10px]"
                          onClick={() => setConfirmDeleteId(null)}
                        >
                          No
                        </Button>
                      </div>
                    ) : (
                      <Button
                        size="icon"
                        variant="ghost"
                        className="h-7 w-7 shrink-0"
                        aria-label={`Delete campaign ${c.label}`}
                        onClick={() => setConfirmDeleteId(c.id)}
                      >
                        <Trash2 className="h-3.5 w-3.5 text-muted-foreground hover:text-red-400" />
                      </Button>
                    )}
                  </div>
                ))
              )}
            </CardContent>
          </Card>
        </div>

        {/* Right: Live Monitor & Full Campaign Report */}
        <div className="space-y-4 xl:col-span-8">
          {!selected ? (
            <Card>
              <CardContent className="p-12 text-center space-y-2">
                <Compass className="mx-auto h-8 w-8 text-[#ff632e]" />
                <h2 className="text-sm font-semibold">Launch an Exploration Campaign</h2>
                <p className="font-mono text-xs text-muted-foreground">
                  Pick a cluster spec on the left (such as antithesis-fault-lab.json) and start a guided campaign to inspect live branch progress, coverage growth, Antithesis guidance, property scorecards, failure groups, and minimized reproducers.
                </p>
              </CardContent>
            </Card>
          ) : (
            <div className="space-y-4">
              {/* Campaign Summary Header */}
              <Card className="border-primary/35">
                <CardHeader>
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-sm font-bold text-foreground">
                      {selected.label}
                    </span>
                    {selected.source && selected.source !== "ui" ? (
                      <Badge variant={selected.source === "cli" ? "info" : "secondary"}>
                        {selected.source.toUpperCase()}
                      </Badge>
                    ) : null}
                    <Badge
                      variant={
                        selected.status === "running"
                          ? "info"
                          : report?.verdict === "failed" ||
                              report?.failed ||
                              report?.properties_failed ||
                              selected.status === "failed"
                            ? "fail"
                            : "pass"
                      }
                    >
                      {selected.status === "running"
                        ? (lp?.phase ?? "running").toUpperCase()
                        : (report?.verdict ?? selected.status).toUpperCase()}
                    </Badge>
                    <Badge variant="outline">{selected.config.mode}</Badge>
                    {report?.warm_cache_hit ? <Badge variant="pass">WARM CACHE HIT</Badge> : null}
                    {report?.edge_pauses ? (
                      <Badge variant="info">{report.edge_pauses.toLocaleString()} edge pauses</Badge>
                    ) : null}
                  </div>
                  <div className="flex items-center gap-2">
                    {selected.status === "running" ? (
                      <Button
                        size="xs"
                        variant="destructive"
                        onClick={() => void handleCancel(selected.id)}
                      >
                        <Square className="h-3 w-3" />
                        Cancel Campaign
                      </Button>
                    ) : null}
                    {report?.report_html_path ? (
                      <a
                        href={`/api/artifact?path=${encodeURIComponent(report.report_html_path)}`}
                        target="_blank"
                        rel="noreferrer"
                        className={buttonVariants({ variant: "secondary", size: "xs" })}
                      >
                        <ExternalLink className="h-3 w-3" />
                        HTML Scorecard
                      </a>
                    ) : null}
                  </div>
                </CardHeader>
                <CardContent className="space-y-3 p-4">
                  <div className="flex items-center gap-2 rounded bg-[#0b0d13] px-2.5 py-1.5">
                    <code
                      className="min-w-0 flex-1 truncate font-mono text-[10px] text-muted-foreground"
                      title={selected.commandPreview}
                    >
                      $ {selected.commandPreview}
                    </code>
                    <Button
                      size="xs"
                      variant="ghost"
                      className="h-6 px-2 shrink-0"
                      onClick={() => copyText("cmd", selected.commandPreview)}
                    >
                      {copiedKey === "cmd" ? (
                        <Check className="h-3 w-3 text-emerald-400" />
                      ) : (
                        <Copy className="h-3 w-3" />
                      )}
                      {copiedKey === "cmd" ? "Copied" : "Copy"}
                    </Button>
                  </div>

                  {selected.error ? (
                    <pre className="max-h-40 overflow-auto rounded border border-red-500/40 bg-red-500/10 p-2.5 font-mono text-[11px] text-red-300 whitespace-pre-wrap">
                      {selected.error}
                    </pre>
                  ) : null}

                  {selected.status === "running" ? (
                    <div className="space-y-3">
                      <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-xs">
                        <div className="flex items-center gap-3">
                          <span className="text-sky-300 font-semibold">
                            Phase: {lp?.phase ?? "warming"}
                          </span>
                          <span className="tabular-nums text-foreground">
                            {lp?.completed ?? 0}
                            {liveTotal == null ? " branches, until the time budget ends" : ` / ${liveTotal} branches (${livePct}%)`}
                          </span>
                          <span className="tabular-nums text-emerald-400">
                            {lp?.passed ?? 0} pass
                          </span>
                          <span className="tabular-nums text-red-400">
                            {lp?.failed ?? 0} fail
                          </span>
                          {lp && lp.latestFeatures > 0 ? (
                            <span className="tabular-nums text-[#ff7847]">
                              {lp.latestFeatures} features
                            </span>
                          ) : null}
                        </div>
                        <span className="tabular-nums text-muted-foreground">
                          {formatMs(Date.now() - selected.startedAt)} elapsed
                        </span>
                      </div>
                      <div className="h-2 w-full overflow-hidden rounded-full bg-[#151925]">
                        <div
                          className="h-full falsim-glow-bar transition-all duration-300"
                          style={{ width: `${Math.max(4, livePct)}%` }}
                        />
                      </div>
                      <pre
                        ref={liveLogRef}
                        className="h-56 overflow-auto rounded-md border border-border bg-[#08090d] p-3 font-mono text-[11px] text-slate-300"
                      >
                        {selected.progressLines.join("\n")}
                      </pre>
                    </div>
                  ) : null}

                  {report ? (
                    <>
                      {/* KPI Strip */}
                      <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-3 2xl:grid-cols-6">
                        <div className="rounded border border-border bg-[#0b0d13] p-2.5">
                          <div className="font-mono text-[10px] text-muted-foreground">BRANCHES</div>
                          <div className="font-mono text-base font-bold tabular-nums">
                            {report.total_branches}
                          </div>
                          <div className="font-mono text-[10px] text-muted-foreground">
                            {report.branches_per_sec.toFixed(2)}/s | {report.workers}w
                          </div>
                        </div>
                        <div className="rounded border border-border bg-[#0b0d13] p-2.5">
                          <div className="font-mono text-[10px] text-muted-foreground">PASS / FAIL</div>
                          <div className="font-mono text-base font-bold tabular-nums">
                            <span className="text-emerald-400">{report.passed}</span>
                            <span className="text-muted-foreground"> / </span>
                            <span className={report.failed > 0 ? "text-red-400" : "text-slate-400"}>
                              {report.failed}
                            </span>
                          </div>
                          <div className="font-mono text-[10px] text-muted-foreground">
                            {pluralize(report.failure_groups?.length ?? 0, "failure group")}
                          </div>
                        </div>
                        <div className="rounded border border-border bg-[#0b0d13] p-2.5">
                          <div className="font-mono text-[10px] text-muted-foreground">COVERAGE</div>
                          <div className="font-mono text-base font-bold tabular-nums text-[#ff7847]">
                            {report.features.toLocaleString()}
                          </div>
                          <div className="font-mono text-[10px] text-muted-foreground">
                            {report.points.toLocaleString()} pts | {report.corpus_size} corpus
                          </div>
                        </div>
                        <div className="rounded border border-border bg-[#0b0d13] p-2.5">
                          <div className="font-mono text-[10px] text-muted-foreground">WARM / REWIND</div>
                          <div
                            className="truncate font-mono text-sm font-bold tabular-nums"
                            title={
                              report.warm_until_signal
                                ? `sig:${report.warm_until_signal}`
                                : `${report.warm_ms}ms`
                            }
                          >
                            {report.warm_until_signal
                              ? `sig:${report.warm_until_signal}`
                              : `${report.warm_ms}ms`}
                          </div>
                          <div className="font-mono text-[10px] text-muted-foreground">
                            {report.warm_ms}ms VT | rewind {report.avg_rewind_ms.toFixed(1)}ms
                          </div>
                        </div>
                        <div className="rounded border border-border bg-[#0b0d13] p-2.5">
                          <div className="font-mono text-[10px] text-muted-foreground">EDGE PAUSES</div>
                          <div className="font-mono text-base font-bold tabular-nums text-sky-300">
                            {(report.edge_pauses ?? 0).toLocaleString()}
                          </div>
                          <div className="font-mono text-[10px] text-muted-foreground">
                            {selected.config.edgePauseMode}
                          </div>
                        </div>
                        <div className="rounded border border-border bg-[#0b0d13] p-2.5">
                          <div className="font-mono text-[10px] text-muted-foreground">PROPERTIES</div>
                          <div className="font-mono text-base font-bold tabular-nums">
                            {Object.keys(report.properties ?? {}).length}
                          </div>
                          <div className="font-mono text-[10px] text-amber-300">
                            {report.unmet_properties?.length ?? 0} unmet
                          </div>
                        </div>
                      </div>

                      {/* Phase Timing Breakdown Bar */}
                      <div className="space-y-1.5">
                        <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-[10px] text-muted-foreground">
                          <span>PHASE TIMINGS</span>
                          <div className="flex flex-wrap gap-3 tabular-nums">
                            <span>boot {formatMs(report.boot_ms)}</span>
                            <span>explore {formatMs(report.elapsed_ms)}</span>
                            <span>minimize {formatMs(report.minimize_ms ?? 0)}</span>
                            <span>record {formatMs(report.record_ms ?? 0)}</span>
                          </div>
                        </div>
                        <div className="flex h-2 w-full overflow-hidden rounded-full bg-[#151925]">
                          <div
                            className="bg-sky-500"
                            style={{ width: `${((report.boot_ms ?? 0) / phaseTotalMs) * 100}%` }}
                            title="Warm Boot"
                          />
                          <div
                            className="bg-[#ff5627]"
                            style={{ width: `${((report.elapsed_ms ?? 0) / phaseTotalMs) * 100}%` }}
                            title="Explore"
                          />
                          <div
                            className="bg-amber-400"
                            style={{
                              width: `${((report.minimize_ms ?? 0) / phaseTotalMs) * 100}%`,
                            }}
                            title="Minimize"
                          />
                          <div
                            className="bg-emerald-500"
                            style={{ width: `${((report.record_ms ?? 0) / phaseTotalMs) * 100}%` }}
                            title="Record Keyframes"
                          />
                        </div>
                      </div>
                    </>
                  ) : null}
                </CardContent>
              </Card>

              {/* Detailed Campaign Report Tabs */}
              {report ? (
                <Card>
                  <CardContent className="p-4">
                    <Tabs defaultValue="scorecard">
                      <TabsList className="max-w-full overflow-x-auto">
                        <TabsTrigger value="scorecard" className="px-2 text-[11px] 2xl:text-xs">
                          <ShieldCheck className="h-3.5 w-3.5" />
                          Scorecard ({Object.keys(report.properties ?? {}).length})
                        </TabsTrigger>
                        <TabsTrigger value="coverage" className="px-2 text-[11px] 2xl:text-xs">
                          <TrendingUp className="h-3.5 w-3.5" />
                          Coverage
                        </TabsTrigger>
                        <TabsTrigger value="failures" className="px-2 text-[11px] 2xl:text-xs">
                          <Flame className="h-3.5 w-3.5" />
                          Failures ({report.failure_groups?.length ?? 0})
                        </TabsTrigger>
                        <TabsTrigger value="minimization" className="px-2 text-[11px] 2xl:text-xs">
                          <FileJson className="h-3.5 w-3.5" />
                          Minimization
                        </TabsTrigger>
                        <TabsTrigger value="logs" className="px-2 text-[11px] 2xl:text-xs">
                          <Activity className="h-3.5 w-3.5" />
                          Worker Log
                        </TabsTrigger>
                      </TabsList>

                      {/* Property Scorecard */}
                      <TabsContent value="scorecard" className="space-y-3">
                        {report.interrupted_audits?.map((audit, i) => (
                          <div key={`interrupted-audit-${i}`}>
                            Time budget interrupted audit {audit.observation} · {audit.variant} on node {audit.node}
                          </div>
                        ))}
                        {report.interrupted_interventions?.map((gate, i) => (
                          <div key={i} className="break-all font-mono text-xs text-amber-400">
                            Time budget interrupted {gate.node} · {gate.site} · {JSON.stringify(gate.hit?.context ?? gate.filter)}
                          </div>
                        ))}
                        {report.outcomes.map((branch, i) => branch.lineage[0]?.audits?.map((audit, j) => (
                          <div key={j} className="rounded-md border p-3 break-all font-mono text-xs">
                            <strong>Branch {i} · Audit {audit.observation} on node {audit.node} at {audit.at_ns} ns</strong>
                            {audit.rejection && <div>{audit.rejection}</div>}
                            {audit.variants.map((v) => (
                              <div key={v.name} className={v.result ? "" : "text-amber-400"}>
                                {v.name} · {v.steps} steps · {v.elapsed_ns} ns · {v.result ? <>{v.result.evidence} = {JSON.stringify(v.result.value)}</> : (v.error ?? "Not run")}
                              </div>
                            ))}
                          </div>
                        )))}
                        {report.outcomes.map((branch, i) => branch.interventions?.map((gate, j) => (
                          <div key={j} className="break-all font-mono text-xs">
                            Branch {i} · {gate.node} · {gate.site} · {gate.hit ? <>boot {gate.hit.boot} #{gate.hit.seq} at {gate.hit.at_ns} ns</> : "Never matched"}
                            {" · "}{JSON.stringify(gate.hit?.context ?? gate.filter)}
                            {gate.hit && <> · {gate.decision ? JSON.stringify(gate.decision) : "Never resolved"}</>}
                          </div>
                        )))}
                        {report.alternatives?.map((point) => (
                          <div key={point.checkpoint} className="rounded-md border p-3 font-mono text-xs">
                            <strong>Alternatives on node {point.node} at {point.at_ns} ns · {point.checkpoint.slice(0, 12)}</strong>
                            {point.choices.map((choice, i) => (
                              <div key={i} className={point.missing.includes(i) ? "text-amber-400" : ""}>
                                #{i} {JSON.stringify(choice.value)} · {point.missing.includes(i) ? "Missing" : <>{choice.passed} passed / {choice.failed} failed</>}
                              </div>
                            ))}
                          </div>
                        ))}
                        {report.unmet_properties && report.unmet_properties.length > 0 ? (
                          <div className="rounded-md border border-amber-500/40 bg-amber-500/10 p-3 font-mono text-xs text-amber-200 space-y-1">
                            <div className="flex items-center gap-1.5 font-semibold">
                              <AlertTriangle className="h-3.5 w-3.5" />
                              Unmet Properties ({report.unmet_properties.length})
                            </div>
                            {report.unmet_properties.map((u) => (
                              <div key={u} className="text-[11px]">
                                - {u}
                              </div>
                            ))}
                          </div>
                        ) : null}
                        <PropertyScorecard properties={report.properties ?? {}} />
                      </TabsContent>

                      {/* Coverage & Guidance */}
                      <TabsContent value="coverage" className="space-y-4">
                        <CoverageChart growth={report.growth ?? []} />

                        {/* Antithesis Guidance Hill-Climbing */}
                        <div className="space-y-2">
                          <h3 className="font-mono text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                            Antithesis Guidance Hill-Climbing (
                            {Object.keys(report.guidance ?? {}).length})
                          </h3>
                          {report.guidance && Object.keys(report.guidance).length > 0 ? (
                            <div className="grid grid-cols-1 gap-2.5 md:grid-cols-2">
                              {Object.entries(report.guidance).map(([gid, g]) => (
                                <div
                                  key={gid}
                                  className="rounded-md border border-border bg-[#0b0d13] p-3 font-mono"
                                >
                                  <div className="flex items-center justify-between gap-2">
                                    <span className="text-xs font-semibold text-foreground">
                                      {gid}
                                    </span>
                                    <Badge variant={g.maximize ? "default" : "info"}>
                                      {g.kind} ({g.maximize ? "max" : "min"})
                                    </Badge>
                                  </div>
                                  <div className="mt-2 flex items-baseline justify-between">
                                    <span className="text-lg font-bold tabular-nums text-[#ff7847]">
                                      {Number(g.best_value).toFixed(3)}
                                    </span>
                                    <span className="text-[10px] text-muted-foreground">
                                      {pluralize(g.hits, "observation")}
                                    </span>
                                  </div>
                                </div>
                              ))}
                            </div>
                          ) : (
                            <div className="rounded border border-border bg-[#0b0d13] p-4 font-mono text-xs text-muted-foreground">
                              No Antithesis guidance assertions emitted in this campaign.
                            </div>
                          )}
                        </div>

                        {/* Additional Coverage Dimensions */}
                        <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-5 font-mono text-[11px]">
                          <div className="rounded border border-border bg-[#0b0d13] p-2.5">
                            <div className="text-[10px] text-muted-foreground">PROBE ORDERS</div>
                            <div className="text-sm font-bold">{report.probe_orders ?? 0}</div>
                          </div>
                          <div className="rounded border border-border bg-[#0b0d13] p-2.5">
                            <div className="text-[10px] text-muted-foreground">CROSS-NODE PAIRS</div>
                            <div className="text-sm font-bold">{report.cross_node_pairs ?? 0}</div>
                          </div>
                          <div className="rounded border border-border bg-[#0b0d13] p-2.5">
                            <div className="text-[10px] text-muted-foreground">SWITCH SIGS</div>
                            <div className="text-sm font-bold">{report.switch_features ?? 0}</div>
                          </div>
                          <div className="rounded border border-border bg-[#0b0d13] p-2.5">
                            <div className="text-[10px] text-muted-foreground">SYSCALL FEATURES</div>
                            <div className="text-sm font-bold">{report.syscall_features ?? 0}</div>
                          </div>
                          <div className="rounded border border-border bg-[#0b0d13] p-2.5">
                            <div className="text-[10px] text-muted-foreground">PROBES HIT</div>
                            <div className="text-sm font-bold">{report.probes?.length ?? 0}</div>
                          </div>
                        </div>
                      </TabsContent>

                      {/* Failure Groups */}
                      <TabsContent value="failures" className="space-y-3">
                        {!report.failure_groups || report.failure_groups.length === 0 ? (
                          <div className="rounded-md border border-emerald-500/30 bg-emerald-500/10 p-5 text-center font-mono text-xs text-emerald-300">
                            Zero guest failures discovered across{" "}
                            {pluralize(report.total_branches, "explored branch", "explored branches")}.
                          </div>
                        ) : (
                          report.failure_groups.map((grp, idx) => (
                            <div
                              key={`${grp.signature}-${idx}`}
                              className="rounded-md border border-red-500/35 bg-[#0e0b0d] p-3.5 space-y-2"
                            >
                              <div className="flex flex-wrap items-center justify-between gap-2">
                                <div className="flex flex-wrap items-center gap-2">
                                  <Badge variant="fail">GROUP #{idx + 1}</Badge>
                                  <Badge variant="outline">
                                    {pluralize(grp.count, "branch", "branches")}
                                  </Badge>
                                  <span className="font-mono text-[11px] text-muted-foreground tabular-nums">
                                    seed={grp.first_seed} sched={grp.first_schedule} depth=
                                    {grp.first_depth} @ {formatNs(grp.first_cluster_ns)}
                                  </span>
                                </div>
                              </div>
                              <div className="font-mono text-xs font-semibold text-red-200 break-words">
                                {grp.signature}
                              </div>
                              {grp.failure_reasons?.length > 0 ? (
                                <ul className="space-y-0.5 font-mono text-[11px] text-red-300/90">
                                  {grp.failure_reasons.map((r, ri) => (
                                    <li key={ri}>- {r}</li>
                                  ))}
                                </ul>
                              ) : null}
                              <ReplayEvidence {...grp} />
                              {grp.additional_verifications?.map((entry, i) => (
                                <ReplayEvidence key={i} {...entry} />
                              ))}
                            </div>
                          ))
                        )}
                      </TabsContent>

                      {/* Minimization, Divergence Diff & Reproducer */}
                      <TabsContent value="minimization" className="space-y-4">
                        {report.minimized_failure ? (
                          <div className="space-y-3">
                            <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4 font-mono">
                              <div className="rounded border border-border bg-[#0b0d13] p-2.5">
                                <div className="text-[10px] text-muted-foreground">LINEAGE STEPS</div>
                                <div className="text-sm font-bold">
                                  {report.minimized_failure.original_steps} -&gt;{" "}
                                  <span className="text-emerald-400">
                                    {report.minimized_failure.minimized_steps}
                                  </span>
                                </div>
                              </div>
                              <div className="rounded border border-border bg-[#0b0d13] p-2.5">
                                <div className="text-[10px] text-muted-foreground">MUTATIONS</div>
                                <div className="text-sm font-bold">
                                  {report.minimized_failure.materialized_mutations ??
                                    report.minimized_failure.original_mutations}{" "}
                                  -&gt;{" "}
                                  <span className="text-emerald-400">
                                    {report.minimized_failure.minimized_mutations}
                                  </span>
                                </div>
                              </div>
                              <div className="rounded border border-border bg-[#0b0d13] p-2.5">
                                <div className="text-[10px] text-muted-foreground">TRIALS</div>
                                <div className="text-sm font-bold">
                                  {report.minimized_failure.trials}
                                </div>
                              </div>
                              <div className="rounded border border-border bg-[#0b0d13] p-2.5">
                                <div className="text-[10px] text-muted-foreground">MINIMIZE WALL</div>
                                <div className="text-sm font-bold">
                                  {formatMs(report.minimized_failure.elapsed_ms)}
                                </div>
                              </div>
                            </div>

                            {/* Formatted Divergence Diff Card */}
                            {report.minimized_failure.divergence ? (
                              <div className="rounded-md border border-primary/35 bg-[#0b0d13] p-3.5 space-y-3">
                                <div className="flex flex-wrap items-center justify-between gap-2">
                                  <div className="flex items-center gap-2">
                                    <span className="font-mono text-xs font-semibold text-foreground">
                                      Passing vs Failing Divergence Diff
                                    </span>
                                    <Badge variant="default">
                                      earliest:{" "}
                                      {report.minimized_failure.divergence.earliest_kind ?? "none"} @{" "}
                                      {formatNs(report.minimized_failure.divergence.earliest_ns)}
                                    </Badge>
                                  </div>
                                  <Button
                                    size="xs"
                                    variant="ghost"
                                    onClick={() => setShowRawDiv((v) => !v)}
                                  >
                                    {showRawDiv ? "Formatted View" : "Raw JSON"}
                                  </Button>
                                </div>

                                {showRawDiv ? (
                                  <pre className="max-h-56 overflow-auto rounded bg-black/50 p-2.5 font-mono text-[11px] text-slate-200">
                                    {JSON.stringify(report.minimized_failure.divergence, null, 2)}
                                  </pre>
                                ) : (
                                  <div className="space-y-2.5 font-mono text-[11px]">
                                    <div className="flex flex-wrap gap-4 text-muted-foreground">
                                      <span>
                                        Fork VT:{" "}
                                        <strong className="text-foreground">
                                          {formatNs(report.minimized_failure.divergence.fork_at_ns)}
                                        </strong>
                                      </span>
                                      <span>
                                        Divergent edges:{" "}
                                        <strong className="text-foreground">
                                          {report.minimized_failure.divergence.divergent_edges ?? 0}
                                        </strong>
                                      </span>
                                    </div>

                                    {report.minimized_failure.divergence.first_net_event ? (
                                      <div className="grid grid-cols-1 gap-2 md:grid-cols-2">
                                        <div className="rounded border border-emerald-500/25 bg-emerald-500/5 p-2">
                                          <div className="text-[10px] uppercase text-emerald-400 mb-1">
                                            First Net Event (Passing)
                                          </div>
                                          <div className="break-words text-slate-200">
                                            {String(
                                              report.minimized_failure.divergence.first_net_event
                                                .passing ?? "(none)",
                                            )}
                                          </div>
                                        </div>
                                        <div className="rounded border border-red-500/25 bg-red-500/5 p-2">
                                          <div className="text-[10px] uppercase text-red-400 mb-1">
                                            First Net Event (Failing)
                                          </div>
                                          <div className="break-words text-slate-200">
                                            {String(
                                              report.minimized_failure.divergence.first_net_event
                                                .failing ?? "(none)",
                                            )}
                                          </div>
                                        </div>
                                      </div>
                                    ) : null}

                                    {report.minimized_failure.divergence.first_log ? (
                                      <div className="grid grid-cols-1 gap-2 md:grid-cols-2">
                                        <div className="rounded border border-emerald-500/25 bg-emerald-500/5 p-2">
                                          <div className="text-[10px] uppercase text-emerald-400 mb-1">
                                            First Log Divergence (Passing)
                                          </div>
                                          <div className="break-words text-slate-200">
                                            {String(
                                              report.minimized_failure.divergence.first_log
                                                .passing ?? "(none)",
                                            )}
                                          </div>
                                        </div>
                                        <div className="rounded border border-red-500/25 bg-red-500/5 p-2">
                                          <div className="text-[10px] uppercase text-red-400 mb-1">
                                            First Log Divergence (Failing)
                                          </div>
                                          <div className="break-words text-slate-200">
                                            {String(
                                              report.minimized_failure.divergence.first_log
                                                .failing ?? "(none)",
                                            )}
                                          </div>
                                        </div>
                                      </div>
                                    ) : null}
                                  </div>
                                )}
                              </div>
                            ) : null}
                          </div>
                        ) : (
                          <div className="rounded border border-border bg-[#0b0d13] p-4 font-mono text-xs text-muted-foreground">
                            No minimized failure attached (either zero failures or Minimize was off).
                          </div>
                        )}

                        {/* Reproducer Artifact Actions */}
                        {reproPath ? (
                          <div className="rounded-md border border-border bg-[#0b0d13] p-3.5 space-y-3">
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <div>
                                <div className="font-mono text-xs font-semibold text-foreground">
                                  Standalone Reproducer Artifact (repro.json)
                                </div>
                                <div className="font-mono text-[10px] text-muted-foreground break-all">
                                  {reproPath}
                                </div>
                              </div>
                              <div className="flex flex-wrap gap-2">
                                <Button
                                  size="xs"
                                  onClick={() => void handleReplayRepro(false)}
                                  disabled={Boolean(reproActionBusy)}
                                >
                                  <RotateCcw className="h-3 w-3" />
                                  Replay Repro
                                </Button>
                                <Button
                                  size="xs"
                                  variant="secondary"
                                  onClick={() => void handleReplayRepro(true)}
                                  disabled={Boolean(reproActionBusy)}
                                >
                                  Replay &amp; Record
                                </Button>
                                <Button
                                  size="xs"
                                  variant="outline"
                                  onClick={() => void handleMinimizeRepro()}
                                  disabled={Boolean(reproActionBusy)}
                                >
                                  Minimize Post-Hoc
                                </Button>
                                <Button
                                  size="xs"
                                  variant="ghost"
                                  onClick={() => void handleToggleReproJson()}
                                >
                                  {reproJsonText !== null ? "Hide JSON" : "View JSON"}
                                </Button>
                              </div>
                            </div>

                            {reproActionBusy ? (
                              <div className="font-mono text-xs text-amber-300">
                                {reproActionBusy}
                              </div>
                            ) : null}

                            {reproActionResult ? (
                              <div className="rounded border border-border bg-black/40 p-3 space-y-2 font-mono text-[11px]">
                                <div className="flex flex-wrap items-center justify-between gap-2">
                                  <div className="flex items-center gap-2">
                                    <Badge
                                      variant={
                                        reproActionResult.reproduced === true
                                          ? "pass"
                                          : reproActionResult.error
                                            ? "fail"
                                            : "info"
                                      }
                                    >
                                      {reproActionResult.reproduced === true
                                        ? "REPRODUCED DETERMINISTICALLY"
                                        : reproActionResult.error
                                          ? "ERROR"
                                          : "COMPLETED"}
                                    </Badge>
                                    {reproActionResult.elapsed_ms != null ? (
                                      <span className="text-muted-foreground">
                                        {formatMs(Number(reproActionResult.elapsed_ms))}
                                      </span>
                                    ) : null}
                                  </div>
                                  <div className="flex items-center gap-2">
                                    {reproActionResult.recorded_run_id ? (
                                      <Link
                                        to="/forensics/$clusterId"
                                        params={{
                                          clusterId: String(reproActionResult.recorded_run_id),
                                        }}
                                        className={buttonVariants({
                                          variant: "default",
                                          size: "xs",
                                        })}
                                      >
                                        Inspect Recorded Run -&gt;
                                      </Link>
                                    ) : null}
                                    <Button
                                      size="xs"
                                      variant="ghost"
                                      onClick={() => setShowRawReproRes((v) => !v)}
                                    >
                                      {showRawReproRes ? "Summary" : "Raw JSON"}
                                    </Button>
                                  </div>
                                </div>
                                {showRawReproRes || reproActionResult.error ? (
                                  <pre className="max-h-56 overflow-auto rounded bg-black/50 p-2 text-[10px] text-emerald-200">
                                    {JSON.stringify(reproActionResult, null, 2)}
                                  </pre>
                                ) : (
                                  <div className="text-slate-300">
                                    {reproActionResult.failure_signature
                                      ? `Signature: ${String(reproActionResult.failure_signature)}`
                                      : (() => {
                                          const ns = Number(
                                            reproActionResult.cluster_ns ??
                                              ((reproActionResult.outcome ??
                                                reproActionResult.replayed ??
                                                {}) as Record<string, unknown>).cluster_ns ??
                                              0,
                                          );
                                          const wall = Number(
                                            reproActionResult.wall_ms ??
                                              reproActionResult.elapsed_ms ??
                                              0,
                                          );
                                          const reasons = Array.isArray(
                                            reproActionResult.failure_reasons,
                                          )
                                            ? (reproActionResult.failure_reasons as string[]).join(
                                                "; ",
                                              )
                                            : "";
                                          const parts = [
                                            ns > 0 ? `VT ${formatNs(ns)}` : null,
                                            wall > 0 ? `wall ${formatMs(wall)}` : null,
                                            reasons || null,
                                          ].filter(Boolean);
                                          return parts.length > 0
                                            ? parts.join(" | ")
                                            : "Reproducer replay matched expected failure signature.";
                                        })()}
                                  </div>
                                )}
                              </div>
                            ) : null}

                            {reproJsonText !== null ? (
                              <div className="space-y-1.5">
                                <div className="flex justify-end">
                                  <Button
                                    size="xs"
                                    variant="ghost"
                                    onClick={() => copyText("repro", reproJsonText)}
                                  >
                                    {copiedKey === "repro" ? (
                                      <Check className="h-3 w-3 text-emerald-400" />
                                    ) : (
                                      <Copy className="h-3 w-3" />
                                    )}
                                    {copiedKey === "repro" ? "Copied JSON" : "Copy JSON"}
                                  </Button>
                                </div>
                                <pre className="max-h-56 overflow-auto rounded border border-border bg-black/50 p-2.5 font-mono text-[10px] text-slate-300">
                                  {reproJsonText}
                                </pre>
                              </div>
                            ) : null}
                          </div>
                        ) : null}
                      </TabsContent>

                      {/* Worker Log */}
                      <TabsContent value="logs">
                        <pre className="h-64 overflow-auto rounded-md border border-border bg-[#08090d] p-3 font-mono text-[11px] text-slate-300">
                          {selected.progressLines.join("\n")}
                        </pre>
                      </TabsContent>
                    </Tabs>
                  </CardContent>
                </Card>
              ) : null}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
