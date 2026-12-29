import * as React from "react";
import { createFileRoute, Link, useNavigate, useSearch } from "@tanstack/react-router";
import {
  ChevronDown,
  ChevronRight,
  Compass,
  Download,
  FileCode2,
  FileText,
  FileUp,
  Layers,
  Play,
  Plus,
  Radio,
  Save,
  ShieldAlert,
  Trash2,
  X,
} from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button, buttonVariants } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { FieldLabel, Input, Select, Textarea } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import {
  formatBytes,
  formatMs,
  formatNs,
  notifyStatusChanged,
  pluralize,
  shortHash,
} from "@/lib/utils";
import type {
  ClusterSpecFile,
  NemesisSpecFile,
  NodeSpecFile,
  OciCachedImage,
  WorkspaceSpecEntry,
} from "@/lib/types";
import {
  fromComposeFn,
  listOciCacheFn,
  listWorkspaceSpecsFn,
  pullImagesFn,
  readSpecFileFn,
  runSpecOnceFn,
  saveSpecFileFn,
  startLiveClusterFn,
} from "@/server/functions";

export const Route = createFileRoute("/studio")({
  validateSearch: (search: Record<string, unknown>): { specPath?: string } => ({
    specPath: typeof search.specPath === "string" ? search.specPath : undefined,
  }),
  component: SpecsAndOciStudioPage,
});

const EMPTY_SPEC: ClusterSpecFile = {
  name: "my-cluster",
  mem_mib: 128,
  cores: 1,
  stop_when: "driver",
  max_virtual_ms: 10000,
  network: {
    subnet: "10.0.0.0/24",
    latency_ms: 2,
    jitter_ms: 0,
    drop_ppm: 0,
  },
  nodes: [
    {
      name: "n1",
      ip: "10.0.0.1",
      role: "service",
      zone: "az-a",
      mem_mib: 128,
      cores: 1,
      disk_mib: 16,
      disk_mount: "/data",
      command: ["/bin/sh", "-c", "echo N1_READY && sleep 30"],
      env: [],
      files: [],
    },
    {
      name: "driver",
      ip: "10.0.0.2",
      role: "driver",
      zone: "az-b",
      mem_mib: 128,
      cores: 1,
      command: ["/bin/sh", "-c", "ping -c 1 10.0.0.1 && echo DRIVER_OK"],
      env: [],
      files: [],
    },
  ],
};

const DEFAULT_NEMESIS: NemesisSpecFile = {
  tick_ms: 150,
  partition_prob_ppm: 200000,
  heal_prob_ppm: 250000,
  crash_prob_ppm: 100000,
  restart_prob_ppm: 300000,
  max_crashed: 1,
  clog_prob_ppm: 100000,
  pause_prob_ppm: 80000,
  protect_nodes: [],
};

function JsonCommandInput({
  value,
  onCommit,
}: {
  value: string[];
  onCommit: (next: string[]) => void;
}) {
  const serialized = JSON.stringify(value);
  const [draft, setDraft] = React.useState(serialized);
  const [invalid, setInvalid] = React.useState(false);

  React.useEffect(() => {
    setDraft(serialized);
    setInvalid(false);
  }, [serialized]);

  return (
    <div>
      <Input
        value={draft}
        className={invalid ? "border-amber-500/70 focus-visible:ring-amber-400" : undefined}
        onChange={(e) => {
          const text = e.target.value;
          setDraft(text);
          try {
            const parsed = JSON.parse(text) as unknown;
            if (Array.isArray(parsed) && parsed.every((x) => typeof x === "string")) {
              setInvalid(false);
              onCommit(parsed);
            } else {
              setInvalid(true);
            }
          } catch {
            setInvalid(true);
          }
        }}
        onBlur={() => {
          if (invalid) {
            setDraft(serialized);
            setInvalid(false);
          }
        }}
      />
      {invalid ? (
        <div className="mt-1 font-mono text-[10px] text-amber-300">
          Must be a JSON array of strings (reverts on blur if invalid).
        </div>
      ) : null}
    </div>
  );
}

function SpecsAndOciStudioPage() {
  const navigate = useNavigate();
  const search = useSearch({ from: "/studio" });
  const [specs, setSpecs] = React.useState<WorkspaceSpecEntry[]>([]);
  const [ociImages, setOciImages] = React.useState<OciCachedImage[]>([]);

  const [activePath, setActivePath] = React.useState<string>("");
  const [hostSpecPath, setHostSpecPath] = React.useState<string>(search.specPath ?? "");
  const [specJson, setSpecJson] = React.useState<string>(() => JSON.stringify(EMPTY_SPEC, null, 2));
  const [savedSnapshot, setSavedSnapshot] = React.useState<string>(() =>
    JSON.stringify(EMPTY_SPEC, null, 2),
  );
  const [saveFilename, setSaveFilename] = React.useState("my-cluster.json");
  const [statusMsg, setStatusMsg] = React.useState<{ kind: "ok" | "err"; text: string } | null>(
    null,
  );
  const [expandedFilesNode, setExpandedFilesNode] = React.useState<Record<number, boolean>>({});
  const [expandedMountsNode, setExpandedMountsNode] = React.useState<Record<number, boolean>>({});
  const [showRunRaw, setShowRunRaw] = React.useState(false);

  // Compose import state
  const [composePath, setComposePath] = React.useState(
    "ui/presets/alpine-compose-lab.compose.yml",
  );
  const [composeYaml, setComposeYaml] = React.useState("");
  const [composeOutName, setComposeOutName] = React.useState("");
  const [composeBusy, setComposeBusy] = React.useState(false);

  // OCI Pull state
  const [pullInput, setPullInput] = React.useState("alpine:3.21");
  const [pullBusy, setPullBusy] = React.useState(false);
  const [pullOutput, setPullOutput] = React.useState<string | null>(null);

  // Single Run options
  const [runSeed, setRunSeed] = React.useState("0");
  const [runSchedule, setRunSchedule] = React.useState("0");
  const [runNemesis, setRunNemesis] = React.useState(false);
  const [runBuggify, setRunBuggify] = React.useState(false);
  const [runKeyframes, setRunKeyframes] = React.useState(true);
  const [runForkWorkers, setRunForkWorkers] = React.useState("");
  const [runForkCacheDir, setRunForkCacheDir] = React.useState("");
  const [runForkCacheKey, setRunForkCacheKey] = React.useState("");
  const [runNoCache, setRunNoCache] = React.useState(false);
  const [runNoLeafCache, setRunNoLeafCache] = React.useState(false);
  const [runFreshSeed, setRunFreshSeed] = React.useState("");
  const [runBusy, setRunBusy] = React.useState(false);
  const [runResult, setRunResult] = React.useState<Record<string, unknown> | null>(null);

  const [liveBusy, setLiveBusy] = React.useState(false);

  const refreshLists = React.useCallback(async () => {
    const [sp, imgs] = await Promise.all([
      listWorkspaceSpecsFn().catch(() => [] as WorkspaceSpecEntry[]),
      listOciCacheFn().catch(() => [] as OciCachedImage[]),
    ]);
    setSpecs(sp);
    setOciImages(imgs);
  }, []);

  const handleOpenHostPath = React.useCallback(async (rawPath: string) => {
    const trimmed = rawPath.trim();
    if (!trimmed) return;
    setStatusMsg(null);
    try {
      const lower = trimmed.toLowerCase();
      const base = trimmed.split("/").pop() || "cluster.json";
      if (lower.endsWith(".yml") || lower.endsWith(".yaml")) {
        setComposePath(trimmed);
        const f = await readSpecFileFn({ data: { path: trimmed, hydratePreset: false } });
        setComposeYaml(f.content);
        const conv = await fromComposeFn({ data: { path: f.path } });
        const nextJson = JSON.stringify(conv.spec, null, 2);
        setSpecJson(nextJson);
        setSavedSnapshot(nextJson);
        setActivePath(f.path);
        setSaveFilename(base.replace(/\.ya?ml$/i, ".json"));
        setStatusMsg({ kind: "ok", text: `Opened and converted Compose file ${f.path}` });
      } else {
        const f = await readSpecFileFn({ data: { path: trimmed, hydratePreset: true } });
        setSpecJson(f.content);
        setSavedSnapshot(f.content);
        setActivePath(f.path);
        setSaveFilename(base);
        setStatusMsg({ kind: "ok", text: `Opened host spec ${f.path}` });
      }
    } catch (err) {
      setStatusMsg({ kind: "err", text: err instanceof Error ? err.message : String(err) });
    }
  }, []);

  React.useEffect(() => {
    void refreshLists();
  }, [refreshLists]);

  React.useEffect(() => {
    if (search.specPath) {
      setHostSpecPath(search.specPath);
      void handleOpenHostPath(search.specPath);
    }
  }, [search.specPath, handleOpenHostPath]);

  const parsedResult = (() => {
    try {
      const obj = JSON.parse(specJson) as ClusterSpecFile;
      return { spec: obj, error: null as string | null };
    } catch (err) {
      return {
        spec: null as ClusterSpecFile | null,
        error: err instanceof Error ? err.message : String(err),
      };
    }
  })();
  const parsedSpec = parsedResult.spec;
  const parseError = parsedResult.error;

  const updateSpec = (mutator: (draft: ClusterSpecFile) => void) => {
    if (!parsedSpec) return;
    const clone = structuredClone(parsedSpec);
    mutator(clone);
    setSpecJson(JSON.stringify(clone, null, 2));
  };

  const handleLoadSpec = async (entry: WorkspaceSpecEntry) => {
    setStatusMsg(null);
    try {
      if (entry.kind === "compose") {
        setComposePath(entry.path);
        const f = await readSpecFileFn({ data: { path: entry.path, hydratePreset: false } });
        setComposeYaml(f.content);
        const conv = await fromComposeFn({ data: { path: entry.path } });
        const nextJson = JSON.stringify(conv.spec, null, 2);
        setSpecJson(nextJson);
        setSavedSnapshot(nextJson);
        setActivePath(entry.path);
        setSaveFilename(entry.name.replace(/\.ya?ml$/, ".json"));
        setStatusMsg({
          kind: "ok",
          text: `Converted Docker Compose ${entry.name} into Falsim cluster spec`,
        });
      } else {
        const f = await readSpecFileFn({ data: { path: entry.path, hydratePreset: true } });
        setSpecJson(f.content);
        setSavedSnapshot(f.content);
        setActivePath(f.path);
        setSaveFilename(entry.name);
        setStatusMsg({ kind: "ok", text: `Loaded ${entry.name}` });
      }
    } catch (err) {
      setStatusMsg({ kind: "err", text: err instanceof Error ? err.message : String(err) });
    }
  };

  const handleConvertCompose = async () => {
    setComposeBusy(true);
    setStatusMsg(null);
    try {
      const res = await fromComposeFn({
        data: {
          path: composeYaml.trim() ? undefined : composePath.trim(),
          composeYaml: composeYaml.trim() || undefined,
          outFilename: composeOutName.trim() || undefined,
        },
      });
      setSpecJson(JSON.stringify(res.spec, null, 2));
      if (res.out_path) {
        setActivePath(res.out_path);
        await refreshLists();
      } else if (!composeYaml.trim()) {
        setActivePath(composePath.trim());
      }
      setStatusMsg({
        kind: "ok",
        text: res.out_path
          ? `Converted Compose and saved to ${res.out_path}`
          : "Converted Compose YAML into JSON spec editor",
      });
    } catch (err) {
      setStatusMsg({ kind: "err", text: err instanceof Error ? err.message : String(err) });
    } finally {
      setComposeBusy(false);
    }
  };

  const handleSave = async () => {
    setStatusMsg(null);
    try {
      JSON.parse(specJson);
      const saved = await saveSpecFileFn({
        data: { filename: saveFilename || "cluster.json", content: specJson },
      });
      setActivePath(saved.path);
      setSavedSnapshot(specJson);
      await refreshLists();
      setStatusMsg({ kind: "ok", text: `Saved spec to ${saved.path}` });
    } catch (err) {
      setStatusMsg({ kind: "err", text: err instanceof Error ? err.message : String(err) });
    }
  };

  const handlePullImages = async (useActiveSpec: boolean) => {
    setPullBusy(true);
    setPullOutput(null);
    setStatusMsg(null);
    try {
      let req: { specPath?: string; images?: string[] };
      if (useActiveSpec) {
        if (!activePath) {
          const saved = await saveSpecFileFn({
            data: { filename: saveFilename || "cluster.json", content: specJson },
          });
          setActivePath(saved.path);
          req = { specPath: saved.path };
        } else {
          req = { specPath: activePath };
        }
      } else {
        const imgs = pullInput
          .split(/[\s,]+/)
          .map((s) => s.trim())
          .filter(Boolean);
        req = { images: imgs };
      }
      const res = await pullImagesFn({ data: req });
      setPullOutput(JSON.stringify(res, null, 2));
      await refreshLists();
      setStatusMsg({ kind: "ok", text: `Pulled ${pluralize(res.images?.length ?? 0, "OCI image")}` });
    } catch (err) {
      setStatusMsg({ kind: "err", text: err instanceof Error ? err.message : String(err) });
    } finally {
      setPullBusy(false);
    }
  };

  const handleRunOnce = async () => {
    setRunBusy(true);
    setRunResult(null);
    setShowRunRaw(false);
    setStatusMsg(null);
    try {
      const parsedForkWorkers = Number(runForkWorkers);
      const trimmedFreshSeed = runFreshSeed.trim();
      let validatedFreshSeed: number | null = null;
      if (trimmedFreshSeed) {
        if (!/^\d+$/.test(trimmedFreshSeed)) {
          throw new Error(`Invalid Fresh Seed "${trimmedFreshSeed}": expected a non-negative integer`);
        }
        const parsedFreshSeed = Number(trimmedFreshSeed);
        if (!Number.isSafeInteger(parsedFreshSeed)) {
          throw new Error(`Invalid Fresh Seed "${trimmedFreshSeed}": exceeds safe integer range`);
        }
        validatedFreshSeed = parsedFreshSeed;
      }
      const res = await runSpecOnceFn({
        data: {
          inlineSpecJson: specJson,
          seed: Number(runSeed) || 0,
          schedule: Number(runSchedule) || 0,
          nemesis: runNemesis,
          buggify: runBuggify,
          keyframes: runKeyframes,
          forkWorkers:
            runForkWorkers.trim() && Number.isFinite(parsedForkWorkers) && parsedForkWorkers > 0
              ? Math.trunc(parsedForkWorkers)
              : null,
          forkCacheDir: runForkCacheDir.trim() || null,
          forkCacheKey: runForkCacheKey.trim() || null,
          noCache: runNoCache,
          noLeafCache: runNoLeafCache,
          freshSeed: validatedFreshSeed,
        },
      });
      setRunResult(res);
      const branches = Array.isArray(res.branches)
        ? (res.branches as Array<Record<string, unknown>>)
        : [];
      if (branches.length > 0) {
        const misses = Array.isArray(res.cache_misses) ? res.cache_misses.length : 0;
        setStatusMsg({
          kind: res.verdict === "passed" ? "ok" : "err",
          text: `Fork run ${String(res.verdict ?? "")} (${String(res.passed_leaves ?? 0)}/${String(res.total_leaves ?? branches.length)} leaves passed, cached=${String(res.cached_leaves ?? 0)}, executed=${String(res.executed_leaves ?? 0)}, cache_misses=${String(misses)})`,
        });
      } else {
        setStatusMsg({
          kind: res.verdict === "passed" ? "ok" : "err",
          text: `Recorded cluster run ${String(res.id ?? "")} (${String(res.verdict ?? "")})`,
        });
      }
    } catch (err) {
      setStatusMsg({ kind: "err", text: err instanceof Error ? err.message : String(err) });
    } finally {
      setRunBusy(false);
    }
  };

  const handleStartLive = async () => {
    setLiveBusy(true);
    setStatusMsg(null);
    try {
      await startLiveClusterFn({
        data: {
          specJson,
          seed: Number(runSeed) || 0,
          schedule: Number(runSchedule) || 0,
          nemesis: runNemesis,
          buggify: runBuggify,
          keyframes: runKeyframes,
        },
      });
      notifyStatusChanged();
      await navigate({ to: "/live" });
    } catch (err) {
      setStatusMsg({ kind: "err", text: err instanceof Error ? err.message : String(err) });
    } finally {
      setLiveBusy(false);
    }
  };

  const handleSendToExplore = async () => {
    try {
      const saved = await saveSpecFileFn({
        data: { filename: saveFilename || "explore-spec.json", content: specJson },
      });
      setActivePath(saved.path);
      await navigate({ to: "/explore", search: { specPath: saved.path } });
    } catch (err) {
      setStatusMsg({ kind: "err", text: err instanceof Error ? err.message : String(err) });
    }
  };

  const addNode = () => {
    updateSpec((draft) => {
      const idx = draft.nodes.length + 1;
      draft.nodes.push({
        name: `n${idx}`,
        ip: `10.0.0.${idx}`,
        role: "service",
        mem_mib: draft.mem_mib ?? 128,
        cores: draft.cores ?? 1,
        command: ["/bin/sh", "-c", "sleep 30"],
        env: [],
        files: [],
      });
    });
  };

  const updateNode = (index: number, patch: Partial<NodeSpecFile>) => {
    updateSpec((draft) => {
      draft.nodes[index] = { ...draft.nodes[index]!, ...patch };
    });
  };

  const removeNode = (index: number) => {
    updateSpec((draft) => {
      draft.nodes.splice(index, 1);
    });
  };

  const runOutcome = (runResult?.outcome ?? null) as Record<string, unknown> | null;
  const runForkLeaves = React.useMemo(() => {
    const rawBranches = runResult?.branches;
    if (!Array.isArray(rawBranches) || rawBranches.length === 0) {
      return [] as Array<{
        label: string;
        verdict: string;
        clusterId: string | null;
        wallMs: number;
        error: string | null;
      }>;
    }
    const out: Array<{
      label: string;
      verdict: string;
      clusterId: string | null;
      wallMs: number;
      error: string | null;
    }> = [];
    const walk = (nodes: unknown[]) => {
      for (const item of nodes) {
        if (!item || typeof item !== "object") continue;
        const b = item as Record<string, unknown>;
        if (Array.isArray(b.children) && b.children.length > 0) {
          walk(b.children);
          continue;
        }
        const label =
          typeof b.branch === "string"
            ? b.branch
            : b.branch && typeof b.branch === "object" && "title" in b.branch
              ? String((b.branch as { title: unknown }).title)
              : JSON.stringify(b.branch ?? b.index ?? "");
        out.push({
          label,
          verdict: String(b.verdict ?? ""),
          clusterId: typeof b.cluster_id === "string" && b.cluster_id ? b.cluster_id : null,
          wallMs: Number(b.wall_ms ?? 0),
          error: typeof b.error === "string" && b.error ? b.error : null,
        });
      }
    };
    walk(rawBranches);
    return out;
  }, [runResult]);
  const inspectClusterId =
    typeof runResult?.id === "string" && runResult.id
      ? runResult.id
      : (runForkLeaves.find((l) => l.verdict !== "passed" && l.clusterId)?.clusterId ??
        runForkLeaves.find((l) => l.clusterId)?.clusterId ??
        null);

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0 flex-1">
          <h1 className="text-xl font-bold tracking-tight">Specs, Compose &amp; OCI Images</h1>
          <p className="mt-1 font-mono text-xs text-muted-foreground">
            Author deterministic cluster specs, convert Docker Compose files, pull OCI images, or launch runs right away.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button size="sm" variant="secondary" onClick={() => void handleSave()}>
            <Save className="h-3.5 w-3.5" />
            Save Spec
          </Button>
          <Button
            size="sm"
            variant="secondary"
            onClick={() => void handleRunOnce()}
            disabled={runBusy || Boolean(parseError)}
          >
            <Play className="h-3.5 w-3.5" />
            {runBusy ? "Running..." : "Run Once (Record)"}
          </Button>
          <Button
            size="sm"
            variant="success"
            onClick={() => void handleStartLive()}
            disabled={liveBusy || Boolean(parseError)}
          >
            <Radio className="h-3.5 w-3.5" />
            {liveBusy ? "Booting Live..." : "Start Live Session"}
          </Button>
          <Button
            size="sm"
            onClick={() => void handleSendToExplore()}
            disabled={Boolean(parseError)}
          >
            <Compass className="h-3.5 w-3.5" />
            Open in Explore
          </Button>
        </div>
      </div>

      {statusMsg ? (
        <div
          className={`flex items-start justify-between gap-3 rounded-md border px-3 py-2 font-mono text-xs ${
            statusMsg.kind === "ok"
              ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-300"
              : "border-red-500/35 bg-red-500/10 text-red-300"
          }`}
        >
          <span className="min-w-0 flex-1 break-words">{statusMsg.text}</span>
          <button
            type="button"
            aria-label="Dismiss status message"
            onClick={() => setStatusMsg(null)}
            className="shrink-0 rounded p-0.5 opacity-70 hover:opacity-100 cursor-pointer"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      ) : null}

      {runResult ? (
        <Card className="border-emerald-500/35">
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              {runForkLeaves.length > 0 ? "Fork Tree Completed" : "Baseline Run Recorded"}
              <Badge variant={runResult.verdict === "passed" ? "pass" : "fail"}>
                {String(runResult.verdict)}
              </Badge>
            </CardTitle>
            <div className="flex items-center gap-2">
              <Button size="xs" variant="ghost" onClick={() => setShowRunRaw((v) => !v)}>
                {showRunRaw ? "Hide JSON" : "Raw JSON"}
              </Button>
              {inspectClusterId ? (
                <Link
                  to="/forensics/$clusterId"
                  params={{ clusterId: inspectClusterId }}
                  className={buttonVariants({ variant: "default", size: "xs" })}
                >
                  Inspect Run {shortHash(inspectClusterId, 12)} -&gt;
                </Link>
              ) : null}
            </div>
          </CardHeader>
          <CardContent className="p-3.5 space-y-2.5">
            {runForkLeaves.length > 0 ? (
              <div className="space-y-2">
                <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4 font-mono text-[11px]">
                  <div className="rounded border border-border bg-[#0b0d13] p-2">
                    <div className="text-[10px] text-muted-foreground">LEAVES</div>
                    <div className="font-semibold text-foreground">
                      {String(runResult.passed_leaves ?? 0)} / {String(runResult.total_leaves ?? runForkLeaves.length)} passed
                    </div>
                  </div>
                  <div className="rounded border border-border bg-[#0b0d13] p-2">
                    <div className="text-[10px] text-muted-foreground">WALL TIME</div>
                    <div className="font-semibold tabular-nums">
                      {formatMs(Number(runResult.wall_ms ?? 0))}
                    </div>
                  </div>
                  <div className="rounded border border-border bg-[#0b0d13] p-2">
                    <div className="text-[10px] text-muted-foreground">CACHE HIT</div>
                    <div className="font-semibold text-foreground">
                      {runResult.cache_hit ? "yes" : "no"}
                    </div>
                  </div>
                  <div className="rounded border border-border bg-[#0b0d13] p-2">
                    <div className="text-[10px] text-muted-foreground">FAILED LEAVES</div>
                    <div className="font-semibold text-foreground">
                      {String(runResult.failed_leaves ?? 0)}
                    </div>
                  </div>
                </div>
                <div className="space-y-1 font-mono text-[11px]">
                  {runForkLeaves.map((leaf, idx) => (
                    <div
                      key={`${leaf.clusterId ?? idx}-${leaf.label}`}
                      className="flex flex-wrap items-center justify-between gap-2 rounded border border-border bg-[#0b0d13] px-2.5 py-1.5"
                    >
                      <div className="flex min-w-0 items-center gap-2">
                        <Badge variant={leaf.verdict === "passed" ? "pass" : "fail"}>
                          {leaf.verdict}
                        </Badge>
                        <span className="truncate text-foreground" title={leaf.label}>
                          {leaf.label}
                        </span>
                        <span className="text-muted-foreground">
                          ({formatMs(leaf.wallMs)})
                        </span>
                        {leaf.error ? (
                          <span className="truncate text-red-300" title={leaf.error}>
                            {leaf.error}
                          </span>
                        ) : null}
                      </div>
                      {leaf.clusterId ? (
                        <Link
                          to="/forensics/$clusterId"
                          params={{ clusterId: leaf.clusterId }}
                          className={buttonVariants({ variant: "secondary", size: "xs" })}
                        >
                          Inspect {shortHash(leaf.clusterId, 10)} -&gt;
                        </Link>
                      ) : null}
                    </div>
                  ))}
                </div>
              </div>
            ) : (
            <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-5 font-mono text-[11px]">
              <div className="rounded border border-border bg-[#0b0d13] p-2">
                <div className="text-[10px] text-muted-foreground">CLUSTER ID</div>
                <div className="font-semibold text-foreground">
                  {shortHash(String(runResult.id ?? ""), 16)}
                </div>
              </div>
              <div className="rounded border border-border bg-[#0b0d13] p-2">
                <div className="text-[10px] text-muted-foreground">VIRTUAL TIME</div>
                <div className="font-semibold tabular-nums text-[#ff7847]">
                  {formatNs(Number(runOutcome?.cluster_ns ?? 0))}
                </div>
              </div>
              <div className="rounded border border-border bg-[#0b0d13] p-2">
                <div className="text-[10px] text-muted-foreground">WALL TIME</div>
                <div className="font-semibold tabular-nums">
                  {formatMs(Number(runOutcome?.wall_ms ?? 0))}
                </div>
              </div>
              <div className="rounded border border-border bg-[#0b0d13] p-2">
                <div className="text-[10px] text-muted-foreground">FRAMES DELIV / DROP</div>
                <div className="font-semibold tabular-nums">
                  {String(runOutcome?.delivered_frames ?? 0)} / {String(runOutcome?.dropped_frames ?? 0)}
                </div>
              </div>
              <div className="rounded border border-border bg-[#0b0d13] p-2">
                <div className="text-[10px] text-muted-foreground">TRACE HASH</div>
                <div className="font-semibold text-slate-300">
                  {shortHash(String(runResult.trace_hash ?? ""), 12)}
                </div>
              </div>
            </div>
            )}
            {showRunRaw ? (
              <pre className="max-h-48 overflow-auto rounded bg-[#0b0d13] p-2.5 font-mono text-[11px] text-slate-300">
                {JSON.stringify(runResult, null, 2)}
              </pre>
            ) : null}
          </CardContent>
        </Card>
      ) : null}

      <div className="grid grid-cols-1 gap-5 xl:grid-cols-12">
        {/* Left column: Library + Compose + OCI Pull */}
        <div className="space-y-4 xl:col-span-4">
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Layers className="h-3.5 w-3.5 text-[#ff632e]" />
                Presets &amp; Saved Specs ({specs.length})
              </CardTitle>
            </CardHeader>
            <CardContent className="p-2.5 space-y-2">
              <div className="flex items-center gap-1.5 border-b border-border/70 pb-2">
                <Input
                  className="h-7 flex-1 text-[11px]"
                  placeholder="Open host path (/tmp/.../spec.json)"
                  value={hostSpecPath}
                  onChange={(e) => setHostSpecPath(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" && hostSpecPath.trim()) {
                      void handleOpenHostPath(hostSpecPath);
                    }
                  }}
                />
                <Button
                  size="xs"
                  variant="secondary"
                  disabled={!hostSpecPath.trim()}
                  onClick={() => void handleOpenHostPath(hostSpecPath)}
                >
                  Open
                </Button>
              </div>
              <div className="max-h-80 overflow-auto space-y-1">
              {specs.map((entry) => (
                <button
                  key={entry.path}
                  type="button"
                  onClick={() => void handleLoadSpec(entry)}
                  className={`w-full rounded-md border px-2.5 py-2 text-left transition-colors cursor-pointer ${
                    activePath === entry.path
                      ? "border-primary/50 bg-primary/10"
                      : "border-transparent bg-[#0c0e14] hover:border-border hover:bg-secondary/60"
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span
                      className="truncate font-mono text-xs font-semibold text-foreground"
                      title={entry.name}
                    >
                      {entry.name}
                    </span>
                    <Badge
                      variant={
                        entry.kind === "compose"
                          ? "info"
                          : entry.source === "preset"
                            ? "default"
                            : "secondary"
                      }
                    >
                      {entry.kind === "compose" ? "compose" : entry.source}
                    </Badge>
                  </div>
                  {entry.description ? (
                    <p className="mt-0.5 text-[11px] text-muted-foreground">{entry.description}</p>
                  ) : null}
                </button>
              ))}
              </div>
            </CardContent>
          </Card>

          {/* Docker Compose Importer */}
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <FileUp className="h-3.5 w-3.5 text-[#ff632e]" />
                Docker Compose Import
              </CardTitle>
            </CardHeader>
            <CardContent className="space-y-2.5">
              <div>
                <FieldLabel>Compose file path (repo-relative or absolute)</FieldLabel>
                <Input
                  value={composePath}
                  onChange={(e) => setComposePath(e.target.value)}
                  placeholder="ui/presets/alpine-compose-lab.compose.yml"
                />
              </div>
              <div>
                <FieldLabel>Or paste Compose YAML directly</FieldLabel>
                <Textarea
                  rows={4}
                  value={composeYaml}
                  onChange={(e) => setComposeYaml(e.target.value)}
                  placeholder="services: ..."
                />
              </div>
              <div className="flex items-end gap-2">
                <div className="flex-1">
                  <FieldLabel>Save output as (optional)</FieldLabel>
                  <Input
                    value={composeOutName}
                    onChange={(e) => setComposeOutName(e.target.value)}
                    placeholder="alpine-converted.json"
                  />
                </div>
                <Button
                  size="sm"
                  onClick={() => void handleConvertCompose()}
                  disabled={composeBusy}
                >
                  {composeBusy ? "Converting..." : "Convert"}
                </Button>
              </div>
            </CardContent>
          </Card>

          {/* OCI Image Pull & Cache */}
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Download className="h-3.5 w-3.5 text-[#ff632e]" />
                OCI Image Resolver
              </CardTitle>
            </CardHeader>
            <CardContent className="space-y-3">
              <div>
                <FieldLabel>Image reference(s) (space or comma separated)</FieldLabel>
                <Input
                  value={pullInput}
                  onChange={(e) => setPullInput(e.target.value)}
                  placeholder="alpine:3.21 valkey/valkey:9.2-alpine"
                />
              </div>
              <div className="flex flex-wrap gap-2">
                <Button
                  size="sm"
                  onClick={() => void handlePullImages(false)}
                  disabled={pullBusy || !pullInput.trim()}
                >
                  {pullBusy ? "Pulling..." : "Pull Image(s)"}
                </Button>
                <Button
                  size="sm"
                  variant="secondary"
                  onClick={() => void handlePullImages(true)}
                  disabled={pullBusy}
                >
                  Pull Active Spec Images
                </Button>
              </div>
              {pullOutput ? (
                <pre className="max-h-36 overflow-auto rounded border border-border bg-[#0b0d13] p-2 font-mono text-[10px] text-emerald-300">
                  {pullOutput}
                </pre>
              ) : null}
              {ociImages.length > 0 ? (
                <div className="space-y-1 border-t border-border pt-2">
                  <div className="font-mono text-[10px] uppercase text-muted-foreground">
                    Cached ({ociImages.length})
                  </div>
                  <div className="max-h-36 overflow-auto space-y-1">
                    {ociImages.map((img) => (
                      <div
                        key={`${img.reference}-${img.digest}`}
                        className="flex items-center justify-between rounded bg-[#0c0e14] px-2 py-1 font-mono text-[10px]"
                      >
                        <span className="truncate text-foreground">{img.reference}</span>
                        <span className="shrink-0 text-muted-foreground">
                          {formatBytes(img.erofsBytes)}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              ) : null}
            </CardContent>
          </Card>
        </div>

        {/* Right column: Visual Builder + JSON Editor + Launch Options */}
        <div className="space-y-4 xl:col-span-8">
          {/* Quick Run / Boot Parameters Bar */}
          <Card>
            <CardContent className="flex flex-wrap items-end gap-3 p-3.5">
              <div className="w-44">
                <FieldLabel>Save filename</FieldLabel>
                <Input value={saveFilename} onChange={(e) => setSaveFilename(e.target.value)} />
              </div>
              <div className="w-24">
                <FieldLabel>Seed</FieldLabel>
                <Input type="number" value={runSeed} onChange={(e) => setRunSeed(e.target.value)} />
              </div>
              <div className="w-24">
                <FieldLabel>Schedule</FieldLabel>
                <Input
                  type="number"
                  value={runSchedule}
                  onChange={(e) => setRunSchedule(e.target.value)}
                />
              </div>
              <div className="flex items-center gap-4 pb-1.5">
                <Switch checked={runNemesis} onCheckedChange={setRunNemesis} label="Nemesis" />
                <Switch checked={runBuggify} onCheckedChange={setRunBuggify} label="Buggify" />
                <Switch
                  checked={runKeyframes}
                  onCheckedChange={setRunKeyframes}
                  label="Keyframes"
                />
              </div>
              <div className="w-28">
                <FieldLabel>Fork Workers</FieldLabel>
                <Input
                  type="number"
                  min={1}
                  placeholder="auto"
                  value={runForkWorkers}
                  onChange={(e) => setRunForkWorkers(e.target.value)}
                />
              </div>
              <div className="w-44">
                <FieldLabel>Fork Cache Dir</FieldLabel>
                <Input
                  placeholder="(optional)"
                  value={runForkCacheDir}
                  onChange={(e) => setRunForkCacheDir(e.target.value)}
                />
              </div>
              <div className="w-36">
                <FieldLabel>Fork Cache Key</FieldLabel>
                <Input
                  placeholder="(optional)"
                  value={runForkCacheKey}
                  onChange={(e) => setRunForkCacheKey(e.target.value)}
                />
              </div>
              <div className="w-32">
                <FieldLabel>Fresh Seed</FieldLabel>
                <Input
                  placeholder="(optional)"
                  value={runFreshSeed}
                  onChange={(e) => setRunFreshSeed(e.target.value)}
                />
              </div>
              <label className="flex items-center gap-1.5 pb-1.5 text-xs text-slate-700">
                <input
                  type="checkbox"
                  checked={runNoCache}
                  onChange={(e) => setRunNoCache(e.target.checked)}
                />
                No Cache
              </label>
              <label className="flex items-center gap-1.5 pb-1.5 text-xs text-slate-700">
                <input
                  type="checkbox"
                  checked={runNoLeafCache}
                  onChange={(e) => setRunNoLeafCache(e.target.checked)}
                />
                No Leaf Cache
              </label>
            </CardContent>
          </Card>

          <Tabs defaultValue="visual">
            <div className="flex items-center justify-between">
              <TabsList>
                <TabsTrigger value="visual">Visual Node &amp; Topology Editor</TabsTrigger>
                <TabsTrigger value="json">
                  <FileCode2 className="h-3.5 w-3.5" />
                  Raw Spec JSON
                </TabsTrigger>
              </TabsList>
              <div className="flex flex-wrap items-center gap-2">
                {specJson !== savedSnapshot ? <Badge variant="warn">UNSAVED</Badge> : null}
                {parseError ? (
                  <Badge variant="fail">JSON Syntax Error</Badge>
                ) : (
                  <Badge variant="pass">
                    {pluralize(parsedSpec?.nodes.length ?? 0, "node")} |{" "}
                    {parsedSpec?.name ?? "unnamed"}
                  </Badge>
                )}
              </div>
            </div>

            <TabsContent value="visual">
              {parsedSpec ? (
                <div className="space-y-4">
                  {/* Cluster Globals + Network */}
                  <Card>
                    <CardHeader>
                      <CardTitle>Cluster &amp; Network Settings</CardTitle>
                    </CardHeader>
                    <CardContent className="grid grid-cols-2 items-end gap-3 md:grid-cols-4">
                      <div>
                        <FieldLabel>Cluster Name</FieldLabel>
                        <Input
                          value={parsedSpec.name}
                          onChange={(e) =>
                            updateSpec((d) => {
                              d.name = e.target.value;
                            })
                          }
                        />
                      </div>
                      <div>
                        <FieldLabel>Stop When</FieldLabel>
                        <Select
                          value={parsedSpec.stop_when ?? "driver"}
                          onChange={(e) =>
                            updateSpec((d) => {
                              d.stop_when = e.target.value;
                            })
                          }
                        >
                          <option value="driver">driver</option>
                          <option value="all">all</option>
                          <option value="any">any</option>
                        </Select>
                      </div>
                      <div>
                        <FieldLabel>Max Virtual ms</FieldLabel>
                        <Input
                          type="number"
                          value={parsedSpec.max_virtual_ms ?? ""}
                          onChange={(e) =>
                            updateSpec((d) => {
                              d.max_virtual_ms = e.target.value ? Number(e.target.value) : null;
                            })
                          }
                        />
                      </div>
                      <div>
                        <FieldLabel>Default RAM (MiB)</FieldLabel>
                        <Input
                          type="number"
                          value={parsedSpec.mem_mib ?? ""}
                          onChange={(e) =>
                            updateSpec((d) => {
                              d.mem_mib = e.target.value ? Number(e.target.value) : null;
                            })
                          }
                        />
                      </div>
                      <div>
                        <FieldLabel>Subnet CIDR</FieldLabel>
                        <Input
                          value={parsedSpec.network?.subnet ?? "10.0.0.0/24"}
                          onChange={(e) =>
                            updateSpec((d) => {
                              d.network = { ...(d.network ?? {}), subnet: e.target.value };
                            })
                          }
                        />
                      </div>
                      <div>
                        <FieldLabel>Link Latency (ms)</FieldLabel>
                        <Input
                          type="number"
                          value={parsedSpec.network?.latency_ms ?? ""}
                          onChange={(e) =>
                            updateSpec((d) => {
                              d.network = {
                                ...(d.network ?? {}),
                                latency_ms: e.target.value ? Number(e.target.value) : null,
                              };
                            })
                          }
                        />
                      </div>
                      <div>
                        <FieldLabel>Jitter (ms)</FieldLabel>
                        <Input
                          type="number"
                          value={parsedSpec.network?.jitter_ms ?? ""}
                          onChange={(e) =>
                            updateSpec((d) => {
                              d.network = {
                                ...(d.network ?? {}),
                                jitter_ms: e.target.value ? Number(e.target.value) : null,
                              };
                            })
                          }
                        />
                      </div>
                      <div>
                        <FieldLabel>Drop PPM</FieldLabel>
                        <Input
                          type="number"
                          value={parsedSpec.network?.drop_ppm ?? 0}
                          onChange={(e) =>
                            updateSpec((d) => {
                              d.network = {
                                ...(d.network ?? {}),
                                drop_ppm: Number(e.target.value) || 0,
                              };
                            })
                          }
                        />
                      </div>
                    </CardContent>
                  </Card>

                  {/* Nemesis & Scheduled Faults Editor */}
                  <Card>
                    <CardHeader className="py-2.5">
                      <CardTitle className="flex items-center gap-2">
                        <ShieldAlert className="h-3.5 w-3.5 text-[#ff632e]" />
                        Nemesis &amp; Scheduled Faults
                      </CardTitle>
                      <Switch
                        checked={Boolean(parsedSpec.nemesis)}
                        onCheckedChange={(enabled) =>
                          updateSpec((d) => {
                            d.nemesis = enabled ? { ...DEFAULT_NEMESIS } : null;
                          })
                        }
                        label={parsedSpec.nemesis ? "Nemesis configured" : "Add Nemesis config"}
                      />
                    </CardHeader>
                    {parsedSpec.nemesis ? (
                      <CardContent className="grid grid-cols-2 items-end gap-2.5 p-3.5 md:grid-cols-4">
                        <div>
                          <FieldLabel>Tick (ms)</FieldLabel>
                          <Input
                            type="number"
                            value={parsedSpec.nemesis.tick_ms ?? 100}
                            onChange={(e) =>
                              updateSpec((d) => {
                                d.nemesis = {
                                  ...(d.nemesis ?? DEFAULT_NEMESIS),
                                  tick_ms: Number(e.target.value) || 100,
                                };
                              })
                            }
                          />
                        </div>
                        <div>
                          <FieldLabel>Partition ppm</FieldLabel>
                          <Input
                            type="number"
                            value={parsedSpec.nemesis.partition_prob_ppm ?? 0}
                            onChange={(e) =>
                              updateSpec((d) => {
                                d.nemesis = {
                                  ...(d.nemesis ?? DEFAULT_NEMESIS),
                                  partition_prob_ppm: Number(e.target.value) || 0,
                                };
                              })
                            }
                          />
                        </div>
                        <div>
                          <FieldLabel>Heal ppm</FieldLabel>
                          <Input
                            type="number"
                            value={parsedSpec.nemesis.heal_prob_ppm ?? 250000}
                            onChange={(e) =>
                              updateSpec((d) => {
                                d.nemesis = {
                                  ...(d.nemesis ?? DEFAULT_NEMESIS),
                                  heal_prob_ppm: Number(e.target.value) || 0,
                                };
                              })
                            }
                          />
                        </div>
                        <div>
                          <FieldLabel>Crash ppm</FieldLabel>
                          <Input
                            type="number"
                            value={parsedSpec.nemesis.crash_prob_ppm ?? 0}
                            onChange={(e) =>
                              updateSpec((d) => {
                                d.nemesis = {
                                  ...(d.nemesis ?? DEFAULT_NEMESIS),
                                  crash_prob_ppm: Number(e.target.value) || 0,
                                };
                              })
                            }
                          />
                        </div>
                        <div>
                          <FieldLabel>Restart ppm</FieldLabel>
                          <Input
                            type="number"
                            value={parsedSpec.nemesis.restart_prob_ppm ?? 300000}
                            onChange={(e) =>
                              updateSpec((d) => {
                                d.nemesis = {
                                  ...(d.nemesis ?? DEFAULT_NEMESIS),
                                  restart_prob_ppm: Number(e.target.value) || 0,
                                };
                              })
                            }
                          />
                        </div>
                        <div>
                          <FieldLabel>Clog ppm</FieldLabel>
                          <Input
                            type="number"
                            value={parsedSpec.nemesis.clog_prob_ppm ?? 0}
                            onChange={(e) =>
                              updateSpec((d) => {
                                d.nemesis = {
                                  ...(d.nemesis ?? DEFAULT_NEMESIS),
                                  clog_prob_ppm: Number(e.target.value) || 0,
                                };
                              })
                            }
                          />
                        </div>
                        <div>
                          <FieldLabel>Pause ppm</FieldLabel>
                          <Input
                            type="number"
                            value={parsedSpec.nemesis.pause_prob_ppm ?? 0}
                            onChange={(e) =>
                              updateSpec((d) => {
                                d.nemesis = {
                                  ...(d.nemesis ?? DEFAULT_NEMESIS),
                                  pause_prob_ppm: Number(e.target.value) || 0,
                                };
                              })
                            }
                          />
                        </div>
                        <div>
                          <FieldLabel>Protect Nodes (csv)</FieldLabel>
                          <Input
                            value={(parsedSpec.nemesis.protect_nodes ?? []).join(", ")}
                            placeholder="oracle, driver"
                            onChange={(e) =>
                              updateSpec((d) => {
                                d.nemesis = {
                                  ...(d.nemesis ?? DEFAULT_NEMESIS),
                                  protect_nodes: e.target.value
                                    .split(",")
                                    .map((s) => s.trim())
                                    .filter(Boolean),
                                };
                              })
                            }
                          />
                        </div>
                      </CardContent>
                    ) : null}
                  </Card>

                  {/* Nodes */}
                  <div className="flex items-center justify-between">
                    <h2 className="font-mono text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                      Nodes ({parsedSpec.nodes.length})
                    </h2>
                    <Button size="xs" variant="secondary" onClick={addNode}>
                      <Plus className="h-3 w-3" />
                      Add Node
                    </Button>
                  </div>

                  <div className="space-y-3">
                    {parsedSpec.nodes.map((node, idx) => {
                      const filesOpen = Boolean(expandedFilesNode[idx]);
                      const nodeFiles = node.files ?? [];
                      const mountsOpen = Boolean(expandedMountsNode[idx]);
                      const nodeMounts = node.mounts ?? [];
                      return (
                        <Card key={`${node.name}-${idx}`}>
                          <CardHeader className="py-2">
                            <div className="flex flex-wrap items-center gap-2">
                              <span className="font-mono text-xs font-bold text-foreground">
                                {node.name}
                              </span>
                              <Badge variant={node.role === "driver" ? "default" : "secondary"}>
                                {node.role ?? "service"}
                              </Badge>
                              {node.image ? <Badge variant="info">{node.image}</Badge> : null}
                              {node.disk_mib ? (
                                <Badge variant="outline">{node.disk_mib} MiB disk</Badge>
                              ) : null}
                              {nodeFiles.length > 0 ? (
                                <Badge variant="outline">
                                  {pluralize(nodeFiles.length, "file")}
                                </Badge>
                              ) : null}
                            </div>
                            <Button
                              size="xs"
                              variant="ghost"
                              aria-label={`Remove node ${node.name}`}
                              onClick={() => removeNode(idx)}
                              disabled={parsedSpec.nodes.length <= 1}
                            >
                              <Trash2 className="h-3.5 w-3.5 text-red-400" />
                            </Button>
                          </CardHeader>
                          <CardContent className="space-y-3 p-3">
                            <div className="grid grid-cols-2 items-end gap-2.5 md:grid-cols-4">
                              <div>
                                <FieldLabel>Name</FieldLabel>
                                <Input
                                  value={node.name}
                                  onChange={(e) => updateNode(idx, { name: e.target.value })}
                                />
                              </div>
                              <div>
                                <FieldLabel>Role</FieldLabel>
                                <Select
                                  value={node.role ?? "service"}
                                  onChange={(e) => updateNode(idx, { role: e.target.value })}
                                >
                                  <option value="service">service</option>
                                  <option value="driver">driver</option>
                                </Select>
                              </div>
                              <div>
                                <FieldLabel>IP</FieldLabel>
                                <Input
                                  value={node.ip ?? ""}
                                  placeholder="auto"
                                  onChange={(e) => updateNode(idx, { ip: e.target.value || null })}
                                />
                              </div>
                              <div>
                                <FieldLabel>Zone</FieldLabel>
                                <Input
                                  value={node.zone ?? ""}
                                  placeholder="az-a"
                                  onChange={(e) =>
                                    updateNode(idx, { zone: e.target.value || null })
                                  }
                                />
                              </div>
                              <div className="col-span-2">
                                <FieldLabel>OCI Image</FieldLabel>
                                <Input
                                  value={node.image ?? ""}
                                  placeholder="e.g. alpine:3.21, valkey/valkey:9.2-alpine"
                                  onChange={(e) =>
                                    updateNode(idx, { image: e.target.value || null })
                                  }
                                />
                              </div>
                              <div className="col-span-2">
                                <FieldLabel>Root Path (.erofs / dir / .tar)</FieldLabel>
                                <Input
                                  value={node.root ?? ""}
                                  placeholder="optional root filesystem path"
                                  onChange={(e) =>
                                    updateNode(idx, { root: e.target.value || null })
                                  }
                                />
                              </div>
                              <div>
                                <FieldLabel>RAM (MiB)</FieldLabel>
                                <Input
                                  type="number"
                                  value={node.mem_mib ?? ""}
                                  placeholder="default"
                                  onChange={(e) =>
                                    updateNode(idx, {
                                      mem_mib: e.target.value ? Number(e.target.value) : null,
                                    })
                                  }
                                />
                              </div>
                              <div>
                                <FieldLabel>Cores</FieldLabel>
                                <Input
                                  type="number"
                                  value={node.cores ?? ""}
                                  placeholder="default"
                                  onChange={(e) =>
                                    updateNode(idx, {
                                      cores: e.target.value ? Number(e.target.value) : null,
                                    })
                                  }
                                />
                              </div>
                              <div>
                                <FieldLabel>Disk (MiB)</FieldLabel>
                                <Input
                                  type="number"
                                  value={node.disk_mib ?? ""}
                                  placeholder="none"
                                  onChange={(e) =>
                                    updateNode(idx, {
                                      disk_mib: e.target.value ? Number(e.target.value) : null,
                                    })
                                  }
                                />
                              </div>
                              <div>
                                <FieldLabel>Disk Mount</FieldLabel>
                                <Input
                                  value={node.disk_mount ?? ""}
                                  placeholder="/data"
                                  onChange={(e) =>
                                    updateNode(idx, { disk_mount: e.target.value || null })
                                  }
                                />
                              </div>
                              <div>
                                <FieldLabel>Clock Skew (ms)</FieldLabel>
                                <Input
                                  type="number"
                                  value={node.clock_skew_ms ?? 0}
                                  onChange={(e) =>
                                    updateNode(idx, {
                                      clock_skew_ms: Number(e.target.value) || 0,
                                    })
                                  }
                                />
                              </div>
                              <div>
                                <FieldLabel>Clock Drift (ppm)</FieldLabel>
                                <Input
                                  type="number"
                                  value={node.clock_drift_ppm ?? 0}
                                  onChange={(e) =>
                                    updateNode(idx, {
                                      clock_drift_ppm: Number(e.target.value) || 0,
                                    })
                                  }
                                />
                              </div>
                              <div className="col-span-2">
                                <FieldLabel>Command (JSON array)</FieldLabel>
                                <JsonCommandInput
                                  value={node.command ?? []}
                                  onCommit={(arr) => updateNode(idx, { command: arr })}
                                />
                              </div>
                              <div className="col-span-2">
                                <FieldLabel>Env (comma-separated KEY=VAL)</FieldLabel>
                                <Input
                                  value={(node.env ?? []).join(", ")}
                                  onChange={(e) =>
                                    updateNode(idx, {
                                      env: e.target.value
                                        .split(",")
                                        .map((s) => s.trim())
                                        .filter(Boolean),
                                    })
                                  }
                                />
                              </div>
                              <div className="col-span-2 flex items-center gap-4 pt-3">
                                <Switch
                                  checked={Boolean(node.display)}
                                  onCheckedChange={(v) => updateNode(idx, { display: v })}
                                  label="Display (/dev/fb0)"
                                />
                                <Switch
                                  checked={Boolean(node.nested_kvm)}
                                  onCheckedChange={(v) => updateNode(idx, { nested_kvm: v })}
                                  label="Nested KVM"
                                />
                              </div>
                            </div>

                            {/* Inline Guest Files Editor */}
                            <div className="border-t border-border/70 pt-2.5">
                              <div className="flex items-center justify-between">
                                <button
                                  type="button"
                                  onClick={() =>
                                    setExpandedFilesNode((prev) => ({
                                      ...prev,
                                      [idx]: !prev[idx],
                                    }))
                                  }
                                  className="flex items-center gap-1.5 font-mono text-[11px] font-semibold text-muted-foreground hover:text-foreground cursor-pointer"
                                >
                                  {filesOpen ? (
                                    <ChevronDown className="h-3.5 w-3.5" />
                                  ) : (
                                    <ChevronRight className="h-3.5 w-3.5" />
                                  )}
                                  <FileText className="h-3.5 w-3.5 text-[#ff632e]" />
                                  Inline Guest Files ({nodeFiles.length})
                                </button>
                                <Button
                                  size="xs"
                                  variant="outline"
                                  onClick={() => {
                                    setExpandedFilesNode((prev) => ({ ...prev, [idx]: true }));
                                    updateNode(idx, {
                                      files: [
                                        ...nodeFiles,
                                        { path: "/tmp/script.sh", contents: "#!/bin/sh\necho ok\n" },
                                      ],
                                    });
                                  }}
                                >
                                  <Plus className="h-3 w-3" />
                                  Add File
                                </Button>
                              </div>

                              {filesOpen && nodeFiles.length > 0 ? (
                                <div className="mt-2.5 space-y-2.5">
                                  {nodeFiles.map((fileEntry, fIdx) => (
                                    <div
                                      key={`${fileEntry.path}-${fIdx}`}
                                      className="rounded border border-border bg-[#0b0d13] p-2.5 space-y-2"
                                    >
                                      <div className="flex items-center gap-2">
                                        <Input
                                          value={fileEntry.path}
                                          onChange={(e) => {
                                            const next = [...nodeFiles];
                                            next[fIdx] = { ...fileEntry, path: e.target.value };
                                            updateNode(idx, { files: next });
                                          }}
                                          placeholder="/tmp/file.sh"
                                        />
                                        <Button
                                          size="xs"
                                          variant="ghost"
                                          aria-label={`Remove guest file ${fileEntry.path}`}
                                          onClick={() => {
                                            const next = nodeFiles.filter((_, i) => i !== fIdx);
                                            updateNode(idx, { files: next });
                                          }}
                                        >
                                          <Trash2 className="h-3.5 w-3.5 text-red-400" />
                                        </Button>
                                      </div>
                                      <Textarea
                                        rows={5}
                                        value={fileEntry.contents}
                                        onChange={(e) => {
                                          const next = [...nodeFiles];
                                          next[fIdx] = { ...fileEntry, contents: e.target.value };
                                          updateNode(idx, { files: next });
                                        }}
                                      />
                                    </div>
                                  ))}
                                </div>
                              ) : null}
                            </div>

                            <div className="border-t border-border/60 pt-2">
                              <div className="flex items-center justify-between">
                                <button
                                  type="button"
                                  onClick={() =>
                                    setExpandedMountsNode((prev) => ({
                                      ...prev,
                                      [idx]: !prev[idx],
                                    }))
                                  }
                                  className="flex items-center gap-1.5 font-mono text-[11px] font-semibold text-muted-foreground hover:text-foreground cursor-pointer"
                                >
                                  {mountsOpen ? (
                                    <ChevronDown className="h-3.5 w-3.5" />
                                  ) : (
                                    <ChevronRight className="h-3.5 w-3.5" />
                                  )}
                                  <FileText className="h-3.5 w-3.5 text-[#38bdf8]" />
                                  Read-Only Bind Mounts ({nodeMounts.length})
                                </button>
                                <Button
                                  size="xs"
                                  variant="outline"
                                  onClick={() => {
                                    setExpandedMountsNode((prev) => ({ ...prev, [idx]: true }));
                                    updateNode(idx, {
                                      mounts: [
                                        ...nodeMounts,
                                        { source: "./tests", target: "/build/tests", read_only: true },
                                      ],
                                    });
                                  }}
                                >
                                  <Plus className="h-3 w-3" />
                                  Add Mount
                                </Button>
                              </div>

                              {mountsOpen && nodeMounts.length > 0 ? (
                                <div className="mt-2.5 space-y-2">
                                  {nodeMounts.map((mountEntry, mIdx) => (
                                    <div
                                      key={`${mountEntry.target}-${mIdx}`}
                                      className="rounded border border-border bg-[#0b0d13] p-2.5 space-y-2"
                                    >
                                      <div className="grid grid-cols-[1fr_1fr_auto] items-center gap-2">
                                        <Input
                                          value={mountEntry.source}
                                          onChange={(e) => {
                                            const next = [...nodeMounts];
                                            next[mIdx] = { ...mountEntry, source: e.target.value };
                                            updateNode(idx, { mounts: next });
                                          }}
                                          placeholder="./tests"
                                        />
                                        <Input
                                          value={mountEntry.target}
                                          onChange={(e) => {
                                            const next = [...nodeMounts];
                                            next[mIdx] = { ...mountEntry, target: e.target.value };
                                            updateNode(idx, { mounts: next });
                                          }}
                                          placeholder="/build/tests"
                                        />
                                        <Button
                                          size="xs"
                                          variant="ghost"
                                          aria-label={`Remove bind mount ${mountEntry.target}`}
                                          onClick={() => {
                                            const next = nodeMounts.filter((_, i) => i !== mIdx);
                                            updateNode(idx, { mounts: next });
                                          }}
                                        >
                                          <Trash2 className="h-3.5 w-3.5 text-red-400" />
                                        </Button>
                                      </div>
                                    </div>
                                  ))}
                                </div>
                              ) : null}
                            </div>
                          </CardContent>
                        </Card>
                      );
                    })}
                  </div>
                </div>
              ) : (
                <div className="rounded-md border border-red-500/40 bg-red-500/10 p-4 font-mono text-xs text-red-300">
                  Fix JSON syntax in the Raw Spec JSON tab: {parseError}
                </div>
              )}
            </TabsContent>

            <TabsContent value="json">
              <Card>
                <CardHeader className="py-2">
                  <CardTitle>Cluster Spec JSON</CardTitle>
                  <Button
                    size="xs"
                    variant="secondary"
                    disabled={Boolean(parseError)}
                    onClick={() => {
                      if (parsedSpec) setSpecJson(JSON.stringify(parsedSpec, null, 2));
                    }}
                  >
                    Format JSON
                  </Button>
                </CardHeader>
                <CardContent className="p-3">
                  <Textarea
                    rows={26}
                    value={specJson}
                    onChange={(e) => setSpecJson(e.target.value)}
                    className="font-mono text-xs leading-relaxed"
                  />
                  {parseError ? (
                    <p className="mt-2 font-mono text-xs text-red-400">{parseError}</p>
                  ) : null}
                </CardContent>
              </Card>
            </TabsContent>
          </Tabs>
        </div>
      </div>
    </div>
  );
}
