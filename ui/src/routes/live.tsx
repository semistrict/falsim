import * as React from "react";
import { createFileRoute, Link } from "@tanstack/react-router";
import {
  Activity,
  Bookmark,
  Bot,
  Camera,
  Check,
  Clock,
  Copy,
  Cpu,
  FastForward,
  FileCode2,
  FileText,
  FolderOpen,
  HardDrive,
  History,
  Network,
  Pause,
  Play,
  Plus,
  Power,
  Radio,
  RefreshCw,
  RotateCcw,
  Save,
  Search,
  Send,
  ShieldAlert,
  Square,
  Terminal,
  Trash2,
  Unplug,
  User,
  X,
  Zap,
} from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button, buttonVariants } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Dialog, DialogContent } from "@/components/ui/dialog";
import { FieldLabel, Input, Select } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { GuestPathBar } from "@/components/GuestPathBar";
import { NetEventTable } from "@/components/NetEventTable";
import { ProcessTable } from "@/components/ProcessTable";
import { formatMs, formatNs, joinGuestPath, notifyStatusChanged, shortHash } from "@/lib/utils";
import {
  exportJournalAsDelayedFaults,
  exportJournalAsPythonSdk,
  type SessionJournalEntry,
} from "@/lib/handoff";
import type { DiskFaultConfig, LiveSessionStatus, WorkspaceSpecEntry } from "@/lib/types";
import {
  advanceClusterFn,
  captureScreenshotFn,
  checkpointActionFn,
  finishClusterFn,
  getCatFn,
  getFilesFn,
  getLiveCoverageFn,
  getLiveDiskStatsFn,
  getLiveStatusFn,
  getLogsFn,
  getNetEventsFn,
  getPsFn,
  injectFaultFn,
  listWorkspaceSpecsFn,
  releaseBarrierFn,
  sendInputFn,
  startFromSnapshotFn,
  startLiveClusterFn,
  waitSignalFn,
} from "@/server/functions";

export const Route = createFileRoute("/live")({
  component: LiveClusterPage,
});

const DEFAULT_DISK_FAULTS: DiskFaultConfig = {
  seed: 0,
  read_latency_us: 0,
  write_latency_us: 0,
  flush_latency_us: 0,
  jitter_us: 0,
  partial_flush_on_crash_ppm: 150000,
  torn_write_on_crash_ppm: 50000,
  io_error_ppm: 0,
};

function LiveClusterPage() {
  const [status, setStatus] = React.useState<LiveSessionStatus | null>(null);
  const [specs, setSpecs] = React.useState<WorkspaceSpecEntry[]>([]);
  const [selectedSpecPath, setSelectedSpecPath] = React.useState("");
  const [bootSeed, setBootSeed] = React.useState("0");
  const [bootSchedule, setBootSchedule] = React.useState("0");
  const [bootNemesis, setBootNemesis] = React.useState(false);
  const [bootBuggify, setBootBuggify] = React.useState(false);
  const [snapshotBootPath, setSnapshotBootPath] = React.useState("");

  const [busy, setBusy] = React.useState<string | null>(null);
  const [banner, setBanner] = React.useState<{ kind: "ok" | "err"; text: string } | null>(null);
  const [finishedRun, setFinishedRun] = React.useState<Record<string, unknown> | null>(null);
  const [autoSync, setAutoSync] = React.useState(true);
  const [copiedAttach, setCopiedAttach] = React.useState(false);
  const [copiedJournalKind, setCopiedJournalKind] = React.useState<"sdk" | "faults" | null>(null);
  const [journal, setJournal] = React.useState<SessionJournalEntry[]>([]);
  const lastStatusRef = React.useRef<LiveSessionStatus | null>(null);
  const busyRef = React.useRef<string | null>(null);
  busyRef.current = busy;

  // Advance / Wait / Checkpoint controls
  const [advanceMs, setAdvanceMs] = React.useState("500");
  const [untilMs, setUntilMs] = React.useState("");
  const [waitSignalName, setWaitSignalName] = React.useState("setup_complete");
  const [checkpointName, setCheckpointName] = React.useState("cp-1");
  const [rewindTarget, setRewindTarget] = React.useState("");
  const [rewindSeed, setRewindSeed] = React.useState("");
  const [rewindSchedule, setRewindSchedule] = React.useState("");
  const [snapshotName, setSnapshotName] = React.useState("snap-1");
  const [restoreTarget, setRestoreTarget] = React.useState("");
  const [finishVerdict, setFinishVerdict] = React.useState("auto");
  const [finishReason, setFinishReason] = React.useState("");

  // Network fault controls
  const [partGroupA, setPartGroupA] = React.useState<string[]>([]);
  const [partGroupB, setPartGroupB] = React.useState<string[]>([]);
  const [partSymmetric, setPartSymmetric] = React.useState(true);
  const [linkFrom, setLinkFrom] = React.useState("");
  const [linkTo, setLinkTo] = React.useState("");
  const [linkLatency, setLinkLatency] = React.useState("25");
  const [linkJitter, setLinkJitter] = React.useState("5");
  const [linkDropPpm, setLinkDropPpm] = React.useState("0");
  const [clogDurationMs, setClogDurationMs] = React.useState("1000");

  // Per-node clock & disk fault modal
  const [faultModalNode, setFaultModalNode] = React.useState<string | null>(null);
  const [clockDeltaMs, setClockDeltaMs] = React.useState("500");
  const [clockDriftPpm, setClockDriftPpm] = React.useState("1000");
  const [diskFaults, setDiskFaults] = React.useState<DiskFaultConfig>(DEFAULT_DISK_FAULTS);
  const [diskStatsJson, setDiskStatsJson] = React.useState<string | null>(null);
  const [mountEntries, setMountEntries] = React.useState<
    Array<{ source: string; target: string }>
  >([{ source: "", target: "" }]);

  // Inspector state
  const nodeGenRef = React.useRef(0);
  const [activeInspectorTab, setActiveInspectorTab] = React.useState("logs");
  const [selectedNode, setSelectedNode] = React.useState("");
  const [logStream, setLogStream] = React.useState("output");
  const [logLines, setLogLines] = React.useState<string[]>([]);
  const [logSearch, setLogSearch] = React.useState("");
  const [copiedLogs, setCopiedLogs] = React.useState(false);
  const [consoleInput, setConsoleInput] = React.useState("");
  const [psData, setPsData] = React.useState<Record<string, unknown> | null>(null);
  const [psAll, setPsAll] = React.useState(false);
  const [filesPath, setFilesPath] = React.useState("/tmp");
  const [filesData, setFilesData] = React.useState<Record<string, unknown> | null>(null);
  const [catPath, setCatPath] = React.useState("");
  const [catContent, setCatContent] = React.useState<string | null>(null);
  const [catLoading, setCatLoading] = React.useState(false);
  const [netFaultsOnly, setNetFaultsOnly] = React.useState(false);
  const [netDropsOnly, setNetDropsOnly] = React.useState(false);
  const [netEvents, setNetEvents] = React.useState<unknown[]>([]);
  const [coverageInfo, setCoverageInfo] = React.useState<Record<string, unknown> | null>(null);
  const [showRawCov, setShowRawCov] = React.useState(false);
  const [screenshotUrl, setScreenshotUrl] = React.useState<string | null>(null);

  const syncNodeDefaults = (st: LiveSessionStatus) => {
    if (!st.active || st.nodes.length === 0) return;
    const names = st.nodes.map((n) => n.name);
    if (!selectedNode || !names.includes(selectedNode)) setSelectedNode(names[0]!);
    if (!linkFrom || !names.includes(linkFrom)) setLinkFrom(names[0]!);
    if (!linkTo || !names.includes(linkTo)) setLinkTo(names[1] ?? names[0]!);
    if (st.checkpoints.length > 0 && !rewindTarget) setRewindTarget(st.checkpoints[0]!);
    if (st.snapshots.length > 0 && !restoreTarget) setRestoreTarget(st.snapshots[0]!);
  };

  const appendJournal = React.useCallback(
    (entry: Omit<SessionJournalEntry, "id" | "wallAt">) => {
      setJournal((prev) => [
        ...prev.slice(-199),
        {
          ...entry,
          id: `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
          wallAt: Date.now(),
        },
      ]);
    },
    [],
  );

  const commitLocalStatus = React.useCallback((st: LiveSessionStatus) => {
    lastStatusRef.current = st;
    setStatus(st);
    syncNodeDefaults(st);
  }, []);

  const refreshStatus = React.useCallback(
    async (opts?: { silent?: boolean; detectExternal?: boolean }) => {
      try {
        const st = await getLiveStatusFn();
        const prev = lastStatusRef.current;
        let externalChanged = false;
        if (opts?.detectExternal && prev && prev.active && st.active) {
          const prevParts = JSON.stringify(prev.raw?.active_partitions ?? []);
          const nextParts = JSON.stringify(st.raw?.active_partitions ?? []);
          const deltas: string[] = [];
          if (st.cluster_ns !== prev.cluster_ns || st.cluster_step !== prev.cluster_step) {
            deltas.push(
              `VT ${formatNs(prev.cluster_ns)} -> ${formatNs(st.cluster_ns)} (step ${st.cluster_step})`,
            );
          }
          if (nextParts !== prevParts) {
            const activeP = (st.raw?.active_partitions as [string, string][] | undefined) ?? [];
            deltas.push(
              activeP.length > 0
                ? `partitions [${activeP.map(([a, b]) => `${a}->${b}`).join(", ")}]`
                : "partitions healed",
            );
          }
          if ((st.crashes ?? 0) !== (prev.crashes ?? 0)) {
            deltas.push(`crashes ${prev.crashes ?? 0} -> ${st.crashes ?? 0}`);
          }
          if ((st.restarts ?? 0) !== (prev.restarts ?? 0)) {
            deltas.push(`restarts ${prev.restarts ?? 0} -> ${st.restarts ?? 0}`);
          }
          if (deltas.length > 0) {
            externalChanged = true;
            const deltaMs = Math.max(0, Math.round((st.cluster_ns - prev.cluster_ns) / 1_000_000));
            appendJournal({
              atNs: st.cluster_ns,
              actor: "agent/sdk",
              summary: `External SDK/CLI update: ${deltas.join(" | ")}`,
              sdkLine: deltaMs > 0 ? `await c.advance(ms=${deltaMs})` : undefined,
            });
          }
        } else if (opts?.detectExternal && prev && !prev.active && st.active) {
          externalChanged = true;
          appendJournal({
            atNs: st.cluster_ns,
            actor: "agent/sdk",
            summary: `External SDK/CLI booted session "${st.name ?? "cluster"}"`,
          });
          notifyStatusChanged();
        } else if (opts?.detectExternal && prev && prev.active && !st.active) {
          externalChanged = true;
          appendJournal({
            atNs: prev.cluster_ns,
            actor: "agent/sdk",
            summary: `External SDK/CLI finished session "${prev.name ?? "cluster"}"`,
          });
          notifyStatusChanged();
        }
        lastStatusRef.current = st;
        setStatus(st);
        syncNodeDefaults(st);
        return externalChanged;
      } catch (err) {
        if (!opts?.silent) {
          setBanner({ kind: "err", text: err instanceof Error ? err.message : String(err) });
        }
        return false;
      }
    },
    [appendJournal],
  );

  React.useEffect(() => {
    void refreshStatus();
    void listWorkspaceSpecsFn().then((list) => {
      setSpecs(list);
      const preferred =
        list.find((s) => s.name === "kv-interactive-cluster.json") ?? list[0];
      if (preferred) setSelectedSpecPath(preferred.path);
    });
  }, [refreshStatus]);

  const activeNode = selectedNode || status?.nodes[0]?.name || "";

  const refreshLogs = async (nodeName?: string, streamOverride?: string) => {
    const target = nodeName || activeNode;
    if (!target) return;
    const gen = nodeGenRef.current;
    try {
      const res = await getLogsFn({
        data: { node: target, stream: streamOverride ?? logStream, since: 0 },
      });
      if (nodeGenRef.current !== gen) return;
      setLogLines(res.lines ?? []);
    } catch (err) {
      if (nodeGenRef.current !== gen) return;
      setBanner({ kind: "err", text: err instanceof Error ? err.message : String(err) });
    }
  };

  const refreshPs = async (nodeName?: string, includeAll?: boolean) => {
    const target = nodeName || activeNode;
    if (!target) return;
    const gen = nodeGenRef.current;
    try {
      const res = await getPsFn({
        data: { node: target, all: includeAll ?? psAll },
      });
      if (nodeGenRef.current !== gen) return;
      setPsData(res);
    } catch (err) {
      if (nodeGenRef.current !== gen) return;
      setBanner({ kind: "err", text: err instanceof Error ? err.message : String(err) });
    }
  };

  const refreshFiles = async (dirPath?: string, nodeName?: string) => {
    const target = nodeName || activeNode;
    if (!target) return;
    const gen = nodeGenRef.current;
    const p = dirPath ?? filesPath;
    setFilesPath(p);
    try {
      const res = await getFilesFn({ data: { node: target, path: p } });
      if (nodeGenRef.current !== gen) return;
      setFilesData(res);
    } catch (err) {
      if (nodeGenRef.current !== gen) return;
      setBanner({ kind: "err", text: err instanceof Error ? err.message : String(err) });
    }
  };

  const handleCat = async (filePath: string) => {
    if (!activeNode) return;
    const gen = nodeGenRef.current;
    setCatPath(filePath);
    setCatLoading(true);
    setCatContent(null);
    try {
      const res = await getCatFn({ data: { node: activeNode, path: filePath } });
      if (nodeGenRef.current !== gen) return;
      setCatContent(res.found ? res.text : `Not found: ${res.error}`);
    } catch (err) {
      if (nodeGenRef.current !== gen) return;
      setCatContent(err instanceof Error ? err.message : String(err));
    } finally {
      if (nodeGenRef.current === gen) setCatLoading(false);
    }
  };

  const refreshNetEvents = async (faultsOverride?: boolean, dropsOverride?: boolean) => {
    try {
      const res = await getNetEventsFn({
        data: {
          faults: faultsOverride ?? netFaultsOnly,
          drops: dropsOverride ?? netDropsOnly,
          since: 0,
        },
      });
      setNetEvents(res.events ?? []);
    } catch (err) {
      setBanner({ kind: "err", text: err instanceof Error ? err.message : String(err) });
    }
  };

  const refreshCoverage = async () => {
    try {
      const res = await getLiveCoverageFn({ data: {} });
      setCoverageInfo(res);
    } catch (err) {
      setBanner({ kind: "err", text: err instanceof Error ? err.message : String(err) });
    }
  };

  const refreshActiveInspector = async (nodeOverride?: string, tabOverride?: string) => {
    const tab = tabOverride ?? activeInspectorTab;
    const target = nodeOverride ?? activeNode;
    if (tab === "logs") {
      await refreshLogs(target);
    } else if (tab === "ps") {
      await refreshPs(target);
    } else if (tab === "files") {
      await refreshFiles(filesPath, target);
    } else if (tab === "net") {
      await refreshNetEvents();
    } else if (tab === "cov") {
      await refreshCoverage();
    }
  };

  const handleSelectNode = (nextNode: string) => {
    nodeGenRef.current += 1;
    setSelectedNode(nextNode);
    setCatPath("");
    setCatContent(null);
    setCatLoading(false);
    setFilesData(null);
    setPsData(null);
    void refreshActiveInspector(nextNode);
  };

  React.useEffect(() => {
    if (!autoSync) return;
    const timer = window.setInterval(() => {
      if (busyRef.current) return;
      void refreshStatus({ silent: true, detectExternal: true }).then((changed) => {
        if (changed && lastStatusRef.current?.active) {
          void refreshActiveInspector();
          void refreshNetEvents();
        }
      });
    }, 1500);
    return () => window.clearInterval(timer);
  }, [autoSync, refreshStatus, activeInspectorTab, activeNode, logStream, filesPath, psAll, netFaultsOnly, netDropsOnly]);

  const handleStartLive = async () => {
    if (!selectedSpecPath) return;
    setBusy("Booting live cluster...");
    setBanner(null);
    setFinishedRun(null);
    try {
      const st = await startLiveClusterFn({
        data: {
          specPath: selectedSpecPath,
          seed: Number(bootSeed) || 0,
          schedule: Number(bootSchedule) || 0,
          nemesis: bootNemesis,
          buggify: bootBuggify,
          keyframes: true,
        },
      });
      commitLocalStatus(st);
      setJournal([
        {
          id: `${Date.now()}-boot`,
          atNs: st.cluster_ns,
          wallAt: Date.now(),
          actor: "human",
          summary: `Booted "${st.name}" (seed=${Number(bootSeed) || 0}, sched=${Number(bootSchedule) || 0})`,
        },
      ]);
      notifyStatusChanged();
      setBanner({ kind: "ok", text: `Live cluster "${st.name}" booted at VT ${formatNs(st.cluster_ns)}` });
      if (st.nodes[0]) {
        await refreshLogs(st.nodes[0].name);
      }
    } catch (err) {
      setBanner({ kind: "err", text: err instanceof Error ? err.message : String(err) });
    } finally {
      setBusy(null);
    }
  };

  const handleBootSnapshot = async () => {
    if (!snapshotBootPath.trim()) return;
    setBusy("Restoring live session from snapshot...");
    setBanner(null);
    try {
      const st = await startFromSnapshotFn({ data: { path: snapshotBootPath.trim() } });
      commitLocalStatus(st);
      setJournal([
        {
          id: `${Date.now()}-snapboot`,
          atNs: st.cluster_ns,
          wallAt: Date.now(),
          actor: "human",
          summary: `Restored live session from ${snapshotBootPath.trim()}`,
        },
      ]);
      notifyStatusChanged();
      setBanner({ kind: "ok", text: `Restored live cluster from ${snapshotBootPath}` });
    } catch (err) {
      setBanner({ kind: "err", text: err instanceof Error ? err.message : String(err) });
    } finally {
      setBusy(null);
    }
  };

  const handleAdvance = async (ms?: number, until?: number) => {
    setBusy(until != null ? `Advancing until ${until}ms...` : `Advancing +${ms}ms...`);
    setBanner(null);
    try {
      const res = await advanceClusterFn({
        data: until != null ? { untilMs: until } : { ms: ms ?? Number(advanceMs) },
      });
      commitLocalStatus(res.status);
      appendJournal({
        atNs: res.status.cluster_ns,
        actor: "human",
        summary: until != null ? `Advance until ${until}ms` : `Advance +${ms ?? Number(advanceMs)}ms`,
        sdkLine:
          until != null
            ? `await c.advance(until_ms=${until})`
            : `await c.advance(ms=${ms ?? Number(advanceMs)})`,
      });
      await Promise.all([refreshActiveInspector(), refreshNetEvents()]);
    } catch (err) {
      setBanner({ kind: "err", text: err instanceof Error ? err.message : String(err) });
    } finally {
      setBusy(null);
    }
  };

  const handleWaitSignal = async () => {
    if (!waitSignalName.trim()) return;
    setBusy(`Waiting for signal "${waitSignalName}"...`);
    setBanner(null);
    try {
      const res = await waitSignalFn({
        data: { name: waitSignalName.trim(), timeoutMs: 15_000, fromStart: true },
      });
      commitLocalStatus(res.status);
      appendJournal({
        atNs: res.status.cluster_ns,
        actor: "human",
        summary: `Wait signal "${waitSignalName.trim()}"`,
        sdkLine: `await c.wait_signal(${JSON.stringify(waitSignalName.trim())}, from_start=True)`,
      });
      setBanner({ kind: "ok", text: `Signal "${waitSignalName}" reached at VT ${formatNs(res.status.cluster_ns)}` });
      await refreshActiveInspector();
    } catch (err) {
      setBanner({ kind: "err", text: err instanceof Error ? err.message : String(err) });
    } finally {
      setBusy(null);
    }
  };

  const runFault = async (
    label: string,
    payload: Parameters<typeof injectFaultFn>[0]["data"],
  ) => {
    setBusy(label);
    setBanner(null);
    try {
      const res = await injectFaultFn({ data: payload });
      commitLocalStatus(res.status);
      const atMs = Math.round(res.status.cluster_ns / 1_000_000);
      let sdkLine: string | undefined;
      let delayedFault: [number, Record<string, unknown>] | undefined;
      if (payload.action === "crash" && payload.node) {
        sdkLine = `await c.node(${JSON.stringify(payload.node)}).crash()`;
        delayedFault = [atMs, { kind: "crash", node: payload.node }];
      } else if (payload.action === "restart" && payload.node) {
        sdkLine = `await c.node(${JSON.stringify(payload.node)}).restart()`;
        delayedFault = [atMs, { kind: "restart", node: payload.node }];
      } else if (payload.action === "pause" && payload.node) {
        sdkLine = `await c.node(${JSON.stringify(payload.node)}).pause()`;
        delayedFault = [atMs, { kind: "pause", node: payload.node }];
      } else if (payload.action === "resume" && payload.node) {
        sdkLine = `await c.node(${JSON.stringify(payload.node)}).resume()`;
        delayedFault = [atMs, { kind: "resume", node: payload.node }];
      } else if (payload.action === "partition") {
        const a = payload.a ?? [];
        const b = payload.b ?? [];
        sdkLine =
          b.length > 0
            ? `await c.partition(${JSON.stringify(a)}, ${JSON.stringify(b)}, symmetric=${payload.symmetric !== false ? "True" : "False"})`
            : `await c.partition(${JSON.stringify(a)})`;
        delayedFault = [
          atMs,
          b.length > 0 ? { kind: "partition", groups: [a, b] } : { kind: "isolate", node: a[0] },
        ];
      } else if (payload.action === "heal") {
        sdkLine = "await c.heal()";
        delayedFault = [atMs, { kind: "heal" }];
      } else if (payload.action === "stepClock" && payload.node) {
        sdkLine = `await c.node(${JSON.stringify(payload.node)}).step_clock(${payload.deltaMs ?? 100})`;
      } else if (payload.action === "setNemesis") {
        sdkLine = `await c.set_nemesis(${payload.enabled ? "True" : "False"})`;
      } else if (payload.action === "setBuggify") {
        sdkLine = `await c.set_buggify(${payload.enabled ? "True" : "False"})`;
      }
      appendJournal({
        atNs: res.status.cluster_ns,
        actor: "human",
        summary: label,
        sdkLine,
        delayedFault,
      });
      setBanner({ kind: "ok", text: `${label} applied at VT ${formatNs(res.status.cluster_ns)}` });
      await refreshNetEvents();
    } catch (err) {
      setBanner({ kind: "err", text: err instanceof Error ? err.message : String(err) });
    } finally {
      setBusy(null);
    }
  };

  const handleCheckpoint = async (
    action: "checkpoint" | "rewind" | "snapshot" | "saveSnapshot" | "restore",
  ) => {
    setBusy(`Running ${action}...`);
    setBanner(null);
    try {
      let branchJson: string | undefined;
      if (action === "rewind" && (rewindSeed.trim() || rewindSchedule.trim())) {
        const b: Record<string, unknown> = {};
        if (rewindSeed.trim()) b.seed = Number(rewindSeed);
        if (rewindSchedule.trim()) b.schedule = Number(rewindSchedule);
        branchJson = JSON.stringify(b);
      }
      const name =
        action === "checkpoint"
          ? checkpointName.trim() || undefined
          : action === "rewind"
            ? rewindTarget
            : action === "snapshot" || action === "saveSnapshot"
              ? snapshotName.trim() || undefined
              : restoreTarget;

      const res = await checkpointActionFn({ data: { action, name, branchJson } });
      commitLocalStatus(res.status);
      appendJournal({
        atNs: res.status.cluster_ns,
        actor: "human",
        summary: `${action}${name ? ` "${name}"` : ""}`,
        sdkLine:
          action === "checkpoint"
            ? `await c.checkpoint(${name ? JSON.stringify(name) : ""})`
            : action === "rewind" && name
              ? `await c.rewind(${JSON.stringify(name)})`
              : undefined,
      });
      if (action === "rewind" || action === "restore") {
        nodeGenRef.current += 1;
        setCatContent(null);
        setCatLoading(false);
        setFilesData(null);
        setPsData(null);
      }
      const r = (res.result ?? {}) as Record<string, unknown>;
      const dirtyPages = r.dirty_pages ?? r.pages_restored;
      const savedPath = typeof r.path === "string" ? r.path : null;
      const labelTarget = name ? ` "${name}"` : "";
      let summaryText = `${action}${labelTarget} succeeded at VT ${formatNs(res.status.cluster_ns)}`;
      if (action === "rewind" && dirtyPages != null) {
        summaryText = `Rewound to${labelTarget} (${Number(dirtyPages).toLocaleString()} dirty pages restored) at VT ${formatNs(res.status.cluster_ns)}`;
      } else if (action === "saveSnapshot" && savedPath) {
        summaryText = `Saved snapshot${labelTarget} to ${savedPath}`;
      } else if (action === "checkpoint") {
        summaryText = `Captured RAM checkpoint${labelTarget} at VT ${formatNs(res.status.cluster_ns)}`;
      } else if (action === "snapshot") {
        summaryText = `Captured snapshot${labelTarget} at VT ${formatNs(res.status.cluster_ns)}`;
      } else if (action === "restore") {
        summaryText = `Restored snapshot${labelTarget} at VT ${formatNs(res.status.cluster_ns)}`;
      }
      setBanner({ kind: "ok", text: summaryText });
      await Promise.all([refreshActiveInspector(), refreshNetEvents()]);
    } catch (err) {
      setBanner({ kind: "err", text: err instanceof Error ? err.message : String(err) });
    } finally {
      setBusy(null);
    }
  };

  const handleSendInput = async () => {
    if (!activeNode || !consoleInput) return;
    try {
      await sendInputFn({ data: { node: activeNode, text: consoleInput, appendNewline: true } });
      setConsoleInput("");
      setBanner({ kind: "ok", text: `Sent input line to ${activeNode}` });
    } catch (err) {
      setBanner({ kind: "err", text: err instanceof Error ? err.message : String(err) });
    }
  };

  const handleFinish = async () => {
    setBusy("Finishing & recording cluster run...");
    setBanner(null);
    try {
      const res = await finishClusterFn({
        data: { verdict: finishVerdict, reason: finishReason },
      });
      setFinishedRun(res);
      commitLocalStatus({
        active: false,
        grpcAddress: status?.grpcAddress ?? null,
        cluster_ns: 0,
        cluster_step: 0,
        nodes: [],
        checkpoints: [],
        snapshots: [],
      });
      notifyStatusChanged();
      setBanner({
        kind: "ok",
        text: `Cluster recorded as ${String(res.id ?? "")} (${String(res.verdict ?? "")})`,
      });
    } catch (err) {
      setBanner({ kind: "err", text: err instanceof Error ? err.message : String(err) });
    } finally {
      setBusy(null);
    }
  };

  const handleScreenshot = async () => {
    if (!activeNode) return;
    setBusy(`Capturing screenshot of ${activeNode}...`);
    try {
      const res = await captureScreenshotFn({ data: { node: activeNode } });
      setScreenshotUrl(`${res.url}&t=${Date.now()}`);
    } catch (err) {
      setBanner({ kind: "err", text: err instanceof Error ? err.message : String(err) });
    } finally {
      setBusy(null);
    }
  };

  const toggleGroupMember = (
    name: string,
    list: string[],
    setter: React.Dispatch<React.SetStateAction<string[]>>,
  ) => {
    setter(list.includes(name) ? list.filter((n) => n !== name) : [...list, name]);
  };

  const activePartitions = (status?.raw?.active_partitions as [string, string][] | undefined) ?? [];
  const waitingBarriers =
    (status?.raw?.waiting_barriers as Array<{ node: string; name: string }> | undefined) ?? [];

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="flex items-center gap-2">
            <h1 className="text-xl font-bold tracking-tight">Live Interactive Cluster</h1>
            {status?.active ? (
              <Badge variant="pass">SESSION ACTIVE: {status.name}</Badge>
            ) : (
              <Badge variant="outline">NO ACTIVE SESSION</Badge>
            )}
            {busy ? <Badge variant="warn">{busy}</Badge> : null}
          </div>
          <p className="mt-1 font-mono text-xs text-muted-foreground">
            Drive deterministic multi-VM clusters over gRPC: step virtual time, inject faults, inspect live state, checkpoint &amp; rewind.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {status?.grpcAddress ? (
            <div className="flex items-center gap-1.5 rounded-md border border-border bg-[#0b0d13] px-2.5 py-1 font-mono text-[11px]">
              <span className="text-muted-foreground">gRPC</span>
              <code className="text-sky-300">{status.grpcAddress}</code>
              <button
                type="button"
                title="Copy FALSIM_GRPC_TARGET env var for Python SDK / agent co-driving"
                onClick={() => {
                  void navigator.clipboard?.writeText(`FALSIM_GRPC_TARGET=${status.grpcAddress}`);
                  setCopiedAttach(true);
                  setTimeout(() => setCopiedAttach(false), 1600);
                }}
                className="ml-1 inline-flex items-center gap-1 rounded border border-border/80 bg-secondary/40 px-1.5 py-0.5 text-[10px] text-foreground hover:bg-secondary cursor-pointer"
              >
                {copiedAttach ? (
                  <Check className="h-3 w-3 text-emerald-400" />
                ) : (
                  <Copy className="h-3 w-3" />
                )}
                {copiedAttach ? "Copied SDK Attach" : "Copy SDK Attach"}
              </button>
            </div>
          ) : null}
          <Switch checked={autoSync} onCheckedChange={setAutoSync} label="Auto-Sync" />
          <Button variant="outline" size="sm" onClick={() => void refreshStatus({ detectExternal: true })}>
            <RefreshCw className="h-3.5 w-3.5" />
            Sync Status
          </Button>
        </div>
      </div>

      {banner ? (
        <div
          className={`flex items-start justify-between gap-3 rounded-md border px-3 py-2 font-mono text-xs ${
            banner.kind === "ok"
              ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-300"
              : "border-red-500/35 bg-red-500/10 text-red-300"
          }`}
        >
          <span className="min-w-0 flex-1 break-words">{banner.text}</span>
          <button
            type="button"
            aria-label="Dismiss status message"
            onClick={() => setBanner(null)}
            className="shrink-0 rounded p-0.5 opacity-70 hover:opacity-100 cursor-pointer"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      ) : null}

      {finishedRun ? (
        <Card className="border-emerald-500/40">
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              Recorded Cluster Ready for Forensics
              <Badge variant={finishedRun.verdict === "passed" ? "pass" : "fail"}>
                {String(finishedRun.verdict)}
              </Badge>
            </CardTitle>
            {finishedRun.id ? (
              <Link
                to="/forensics/$clusterId"
                params={{ clusterId: String(finishedRun.id) }}
                className={buttonVariants({ variant: "default", size: "xs" })}
              >
                Open in Forensics ({shortHash(String(finishedRun.id), 12)}) -&gt;
              </Link>
            ) : null}
          </CardHeader>
          <CardContent className="grid grid-cols-2 gap-2.5 p-3.5 sm:grid-cols-4 font-mono text-[11px]">
            <div className="rounded border border-border bg-[#0b0d13] p-2">
              <div className="text-[10px] text-muted-foreground">CLUSTER ID</div>
              <div className="font-semibold text-foreground">
                {shortHash(String(finishedRun.id ?? ""), 16)}
              </div>
            </div>
            <div className="rounded border border-border bg-[#0b0d13] p-2">
              <div className="text-[10px] text-muted-foreground">VIRTUAL TIME</div>
              <div className="font-semibold tabular-nums text-[#ff7847]">
                {formatNs(
                  Number(
                    ((finishedRun.outcome ?? {}) as Record<string, unknown>).cluster_ns ?? 0,
                  ),
                )}
              </div>
            </div>
            <div className="rounded border border-border bg-[#0b0d13] p-2">
              <div className="text-[10px] text-muted-foreground">WALL TIME</div>
              <div className="font-semibold tabular-nums">
                {formatMs(
                  Number(((finishedRun.outcome ?? {}) as Record<string, unknown>).wall_ms ?? 0),
                )}
              </div>
            </div>
            <div className="rounded border border-border bg-[#0b0d13] p-2">
              <div className="text-[10px] text-muted-foreground">TRACE HASH</div>
              <div className="font-semibold text-slate-300">
                {shortHash(String(finishedRun.trace_hash ?? ""), 12)}
              </div>
            </div>
          </CardContent>
        </Card>
      ) : null}

      {!status?.active ? (
        /* Idle Boot Launcher */
        <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
          <Card className="lg:col-span-7">
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Radio className="h-3.5 w-3.5 text-[#ff632e]" />
                Start Interactive Cluster Session
              </CardTitle>
            </CardHeader>
            <CardContent className="space-y-4">
              <div>
                <FieldLabel>Cluster Spec or Docker Compose File</FieldLabel>
                <Select
                  value={selectedSpecPath}
                  onChange={(e) => setSelectedSpecPath(e.target.value)}
                >
                  {specs.map((s) => (
                    <option key={s.path} value={s.path}>
                      [{s.source}] {s.name}
                    </option>
                  ))}
                </Select>
              </div>
              <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                <div>
                  <FieldLabel>Seed</FieldLabel>
                  <Input type="number" value={bootSeed} onChange={(e) => setBootSeed(e.target.value)} />
                </div>
                <div>
                  <FieldLabel>Schedule</FieldLabel>
                  <Input
                    type="number"
                    value={bootSchedule}
                    onChange={(e) => setBootSchedule(e.target.value)}
                  />
                </div>
                <div className="flex items-end pb-1.5">
                  <Switch checked={bootNemesis} onCheckedChange={setBootNemesis} label="Nemesis" />
                </div>
                <div className="flex items-end pb-1.5">
                  <Switch checked={bootBuggify} onCheckedChange={setBootBuggify} label="Buggify" />
                </div>
              </div>
              <Button
                onClick={() => void handleStartLive()}
                disabled={Boolean(busy) || !selectedSpecPath}
              >
                <Play className="h-3.5 w-3.5" />
                Boot Live Cluster Session
              </Button>
            </CardContent>
          </Card>

          <Card className="lg:col-span-5">
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Bookmark className="h-3.5 w-3.5 text-[#ff632e]" />
                Resume From Saved Snapshot (.snap)
              </CardTitle>
            </CardHeader>
            <CardContent className="space-y-3">
              <div>
                <FieldLabel>Snapshot File Path</FieldLabel>
                <Input
                  value={snapshotBootPath}
                  onChange={(e) => setSnapshotBootPath(e.target.value)}
                  placeholder="/path/to/snapshot.snap"
                />
              </div>
              <Button
                variant="secondary"
                onClick={() => void handleBootSnapshot()}
                disabled={Boolean(busy) || !snapshotBootPath.trim()}
              >
                Start From Snapshot
              </Button>
            </CardContent>
          </Card>
        </div>
      ) : (
        /* Active Session Flight Deck */
        <div className="space-y-5">
          {/* Virtual Time Transport Bar */}
          <Card className="border-primary/35 bg-[#0e1118]">
            <CardContent className="space-y-3 p-4">
              <div className="flex flex-wrap items-center justify-between gap-4">
                <div className="flex flex-wrap items-center gap-5 font-mono">
                  <div>
                    <div className="text-[10px] uppercase text-muted-foreground">Cluster Virtual Time</div>
                    <div className="text-xl font-bold tabular-nums text-[#ff7847]">
                      {formatNs(status.cluster_ns)}
                    </div>
                  </div>
                  <div>
                    <div className="text-[10px] uppercase text-muted-foreground">Step</div>
                    <div className="text-lg font-semibold tabular-nums text-foreground">
                      {status.cluster_step}
                    </div>
                  </div>
                  <div className="text-[11px] text-muted-foreground space-y-0.5 tabular-nums">
                    <div>
                      TX <span className="text-foreground">{status.tx_frames ?? 0}</span> | DELIV{" "}
                      <span className="text-emerald-400">{status.delivered_frames ?? 0}</span> | DROP{" "}
                      <span className="text-amber-300">{status.dropped_frames ?? 0}</span>
                    </div>
                    <div>
                      PART <span className="text-foreground">{status.partitions ?? 0}</span> | CRASH{" "}
                      <span className="text-red-400">{status.crashes ?? 0}</span> | RESTART{" "}
                      <span className="text-sky-300">{status.restarts ?? 0}</span>
                    </div>
                  </div>
                </div>

                {/* Global Toggles + Finish */}
                <div className="flex flex-wrap items-center gap-3">
                  <Switch
                    checked={Boolean(status.nemesis_enabled)}
                    onCheckedChange={(v) =>
                      void runFault(v ? "Enable Nemesis" : "Disable Nemesis", {
                        action: "setNemesis",
                        enabled: v,
                      })
                    }
                    label="Nemesis"
                  />
                  <Switch
                    checked={Boolean(status.buggify_enabled)}
                    onCheckedChange={(v) =>
                      void runFault(v ? "Enable Buggify" : "Disable Buggify", {
                        action: "setBuggify",
                        enabled: v,
                      })
                    }
                    label="Buggify"
                  />
                  <div className="flex items-center gap-1.5 border-l border-border pl-3">
                    <Select
                      className="w-24"
                      value={finishVerdict}
                      onChange={(e) => setFinishVerdict(e.target.value)}
                    >
                      <option value="auto">auto</option>
                      <option value="passed">passed</option>
                      <option value="failed">failed</option>
                    </Select>
                    <Input
                      className="w-32"
                      placeholder="reason (opt)"
                      value={finishReason}
                      onChange={(e) => setFinishReason(e.target.value)}
                    />
                    <Button
                      size="sm"
                      variant="destructive"
                      onClick={() => void handleFinish()}
                      disabled={Boolean(busy)}
                    >
                      <Square className="h-3 w-3" />
                      Finish &amp; Record
                    </Button>
                  </div>
                </div>
              </div>

              {/* Transport Controls */}
              <div className="flex flex-wrap items-end gap-2 border-t border-border/70 pt-3">
                <Button size="sm" onClick={() => void handleAdvance(50)} disabled={Boolean(busy)}>
                  <FastForward className="h-3.5 w-3.5" />
                  +50ms
                </Button>
                <Button size="sm" onClick={() => void handleAdvance(200)} disabled={Boolean(busy)}>
                  +200ms
                </Button>
                <Button size="sm" onClick={() => void handleAdvance(1000)} disabled={Boolean(busy)}>
                  +1000ms
                </Button>
                <div className="flex items-center gap-1.5">
                  <Input
                    className="w-24"
                    type="number"
                    value={advanceMs}
                    onChange={(e) => setAdvanceMs(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" && !busy) {
                        void handleAdvance(Number(advanceMs) || 100);
                      }
                    }}
                    aria-label="Advance ms"
                  />
                  <Button
                    size="sm"
                    variant="secondary"
                    onClick={() => void handleAdvance(Number(advanceMs) || 100)}
                    disabled={Boolean(busy)}
                  >
                    Advance ms
                  </Button>
                </div>
                <div className="flex items-center gap-1.5">
                  <Input
                    className="w-24"
                    type="number"
                    placeholder="until ms"
                    value={untilMs}
                    onChange={(e) => setUntilMs(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" && !busy && untilMs.trim()) {
                        void handleAdvance(undefined, Number(untilMs));
                      }
                    }}
                  />
                  <Button
                    size="sm"
                    variant="secondary"
                    onClick={() => untilMs.trim() && void handleAdvance(undefined, Number(untilMs))}
                    disabled={Boolean(busy) || !untilMs.trim()}
                  >
                    Until ms
                  </Button>
                </div>
                <div className="flex items-center gap-1.5 border-l border-border pl-2">
                  <Input
                    className="w-36"
                    value={waitSignalName}
                    onChange={(e) => setWaitSignalName(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" && !busy && waitSignalName.trim()) {
                        void handleWaitSignal();
                      }
                    }}
                    placeholder="signal name"
                  />
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={() => void handleWaitSignal()}
                    disabled={Boolean(busy)}
                  >
                    Wait Signal
                  </Button>
                </div>
              </div>

              {/* Checkpoints & Snapshots */}
              <div className="flex flex-wrap items-center gap-2 border-t border-border/70 pt-3 text-xs">
                <div className="flex items-center gap-1.5">
                  <Input
                    className="w-24"
                    value={checkpointName}
                    onChange={(e) => setCheckpointName(e.target.value)}
                    placeholder="cp-1"
                  />
                  <Button
                    size="xs"
                    variant="secondary"
                    onClick={() => void handleCheckpoint("checkpoint")}
                    disabled={Boolean(busy)}
                  >
                    <Bookmark className="h-3 w-3" />
                    Checkpoint (RAM)
                  </Button>
                </div>
                {status.checkpoints.length > 0 ? (
                  <div className="flex items-center gap-1.5">
                    <Select
                      className="w-28"
                      value={rewindTarget}
                      onChange={(e) => setRewindTarget(e.target.value)}
                    >
                      {status.checkpoints.map((cp) => (
                        <option key={cp} value={cp}>
                          {cp}
                        </option>
                      ))}
                    </Select>
                    <Input
                      className="w-20"
                      placeholder="seed"
                      value={rewindSeed}
                      onChange={(e) => setRewindSeed(e.target.value)}
                    />
                    <Input
                      className="w-20"
                      placeholder="sched"
                      value={rewindSchedule}
                      onChange={(e) => setRewindSchedule(e.target.value)}
                    />
                    <Button
                      size="xs"
                      onClick={() => void handleCheckpoint("rewind")}
                      disabled={Boolean(busy)}
                    >
                      <RotateCcw className="h-3 w-3" />
                      Rewind
                    </Button>
                  </div>
                ) : null}

                <div className="flex items-center gap-1.5 border-l border-border pl-2">
                  <Input
                    className="w-24"
                    value={snapshotName}
                    onChange={(e) => setSnapshotName(e.target.value)}
                    placeholder="snap-1"
                  />
                  <Button
                    size="xs"
                    variant="outline"
                    onClick={() => void handleCheckpoint("snapshot")}
                    disabled={Boolean(busy)}
                  >
                    Snapshot
                  </Button>
                  <Button
                    size="xs"
                    variant="outline"
                    onClick={() => void handleCheckpoint("saveSnapshot")}
                    disabled={Boolean(busy)}
                  >
                    <Save className="h-3 w-3" />
                    Save .snap
                  </Button>
                  {status.snapshots.length > 0 ? (
                    <>
                      <Select
                        className="w-28"
                        value={restoreTarget}
                        onChange={(e) => setRestoreTarget(e.target.value)}
                      >
                        {status.snapshots.map((s) => (
                          <option key={s} value={s}>
                            {s}
                          </option>
                        ))}
                      </Select>
                      <Button
                        size="xs"
                        variant="secondary"
                        onClick={() => void handleCheckpoint("restore")}
                        disabled={Boolean(busy)}
                      >
                        Restore
                      </Button>
                    </>
                  ) : null}
                </div>
              </div>
            </CardContent>
          </Card>

          {/* Nodes + Network Fault Matrix */}
          <div className="grid grid-cols-1 gap-5 xl:grid-cols-12">
            {/* Nodes */}
            <div className="space-y-3 xl:col-span-7">
              <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                {status.nodes.map((node) => {
                  const stateLabel = node.crashed
                    ? "CRASHED"
                    : node.paused
                      ? "PAUSED"
                      : node.exited
                        ? `EXITED (${node.status ?? 0})`
                        : "RUNNING";
                  const stateVariant = node.crashed
                    ? "fail"
                    : node.paused
                      ? "warn"
                      : node.exited
                        ? "info"
                        : "pass";
                  return (
                    <Card
                      key={node.name}
                      className={activeNode === node.name ? "border-primary/50" : undefined}
                    >
                      <CardHeader className="py-2">
                        <button
                          type="button"
                          onClick={() => handleSelectNode(node.name)}
                          className="flex items-center gap-2 text-left cursor-pointer"
                        >
                          <span className="font-mono text-xs font-bold text-foreground">
                            {node.name}
                          </span>
                          <Badge variant={stateVariant}>{stateLabel}</Badge>
                        </button>
                        <span className="font-mono text-[10px] text-muted-foreground">
                          {node.ip} | boot #{node.boot_count}
                        </span>
                      </CardHeader>
                      <CardContent className="space-y-2.5 p-3">
                        <div className="flex items-center justify-between font-mono text-[10px] text-muted-foreground tabular-nums">
                          <span>role={node.role}</span>
                          <span>step={node.steps}</span>
                          <span>local={formatNs(node.local_ns)}</span>
                        </div>
                        <div className="flex flex-wrap gap-1.5">
                          {!node.crashed ? (
                            <Button
                              size="xs"
                              variant="destructive"
                              onClick={() =>
                                void runFault(`Crash ${node.name}`, {
                                  action: "crash",
                                  node: node.name,
                                })
                              }
                              disabled={Boolean(busy)}
                            >
                              <Power className="h-3 w-3" />
                              Crash
                            </Button>
                          ) : (
                            <Button
                              size="xs"
                              variant="success"
                              onClick={() =>
                                void runFault(`Restart ${node.name}`, {
                                  action: "restart",
                                  node: node.name,
                                })
                              }
                              disabled={Boolean(busy)}
                            >
                              <Play className="h-3 w-3" />
                              Restart
                            </Button>
                          )}
                          {!node.paused ? (
                            <Button
                              size="xs"
                              variant="secondary"
                              onClick={() =>
                                void runFault(`Pause ${node.name}`, {
                                  action: "pause",
                                  node: node.name,
                                })
                              }
                              disabled={Boolean(busy)}
                            >
                              <Pause className="h-3 w-3" />
                              Pause
                            </Button>
                          ) : (
                            <Button
                              size="xs"
                              variant="success"
                              onClick={() =>
                                void runFault(`Resume ${node.name}`, {
                                  action: "resume",
                                  node: node.name,
                                })
                              }
                              disabled={Boolean(busy)}
                            >
                              <Play className="h-3 w-3" />
                              Resume
                            </Button>
                          )}
                          <Button
                            size="xs"
                            variant="outline"
                            onClick={() =>
                              void runFault(`Clog ${node.name}`, {
                                action: "clogNode",
                                node: node.name,
                                durationMs: Number(clogDurationMs) || 1000,
                              })
                            }
                            disabled={Boolean(busy)}
                          >
                            Clog
                          </Button>
                          <Button
                            size="xs"
                            variant="outline"
                            onClick={() => {
                              setFaultModalNode(node.name);
                              setDiskStatsJson(null);
                            }}
                          >
                            <Clock className="h-3 w-3" />
                            Clock / Disk
                          </Button>
                        </div>
                      </CardContent>
                    </Card>
                  );
                })}
              </div>

              {/* Waiting Barriers */}
              {waitingBarriers.length > 0 ? (
                <Card className="border-amber-500/40">
                  <CardHeader className="py-2">
                    <CardTitle>Parked Guest Barriers ({waitingBarriers.length})</CardTitle>
                  </CardHeader>
                  <CardContent className="flex flex-wrap gap-2 p-3">
                    {waitingBarriers.map((b) => (
                      <Button
                        key={`${b.node}-${b.name}`}
                        size="xs"
                        variant="secondary"
                        onClick={async () => {
                          const res = await releaseBarrierFn({
                            data: { name: b.name, node: b.node },
                          });
                          setStatus(res.status);
                        }}
                      >
                        Release {b.node}:{b.name}
                      </Button>
                    ))}
                  </CardContent>
                </Card>
              ) : null}
            </div>

            {/* Network Fault Injection Panel */}
            <Card className="xl:col-span-5">
              <CardHeader className="py-2.5">
                <CardTitle className="flex items-center gap-2 whitespace-nowrap">
                  <Unplug className="h-3.5 w-3.5 shrink-0 text-[#ff632e]" />
                  Partitions &amp; Link Shaping
                </CardTitle>
                <div className="flex items-center gap-1.5">
                  <Button
                    size="xs"
                    variant="secondary"
                    onClick={() => void runFault("Heal all partitions", { action: "heal" })}
                    disabled={Boolean(busy)}
                  >
                    Heal All
                  </Button>
                  <Button
                    size="xs"
                    variant="outline"
                    onClick={() => void runFault("Unclog all", { action: "unclog" })}
                    disabled={Boolean(busy)}
                  >
                    Unclog All
                  </Button>
                </div>
              </CardHeader>
              <CardContent className="space-y-3 p-3.5">
                <div className="space-y-2">
                  <FieldLabel>Partition Group A (isolated if Group B empty)</FieldLabel>
                  <div className="flex flex-wrap gap-1.5">
                    {status.nodes.map((n) => (
                      <Button
                        key={`a-${n.name}`}
                        size="xs"
                        variant={partGroupA.includes(n.name) ? "default" : "outline"}
                        onClick={() => toggleGroupMember(n.name, partGroupA, setPartGroupA)}
                      >
                        {n.name}
                      </Button>
                    ))}
                  </div>
                  <FieldLabel>Partition Group B (optional)</FieldLabel>
                  <div className="flex flex-wrap gap-1.5">
                    {status.nodes.map((n) => (
                      <Button
                        key={`b-${n.name}`}
                        size="xs"
                        variant={partGroupB.includes(n.name) ? "default" : "outline"}
                        onClick={() => toggleGroupMember(n.name, partGroupB, setPartGroupB)}
                      >
                        {n.name}
                      </Button>
                    ))}
                  </div>
                  <div className="flex items-center justify-between pt-1">
                    <Switch
                      checked={partSymmetric}
                      onCheckedChange={setPartSymmetric}
                      label="Symmetric partition"
                    />
                    <Button
                      size="xs"
                      variant="destructive"
                      disabled={Boolean(busy) || partGroupA.length === 0}
                      onClick={() =>
                        void runFault(`Partition [${partGroupA.join(",")}]`, {
                          action: "partition",
                          a: partGroupA,
                          b: partGroupB,
                          symmetric: partSymmetric,
                        })
                      }
                    >
                      <Zap className="h-3 w-3" />
                      Apply Partition
                    </Button>
                  </div>
                  {activePartitions.length > 0 ? (
                    <div className="rounded border border-red-500/35 bg-red-500/10 px-2.5 py-1.5 font-mono text-[10px] text-red-300">
                      Blocked links:{" "}
                      {activePartitions.map(([a, b]) => `${a}->${b}`).join(", ")}
                    </div>
                  ) : null}
                </div>

                {/* Directed Link Controls */}
                <div className="border-t border-border pt-3 space-y-2">
                  <div className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
                    Link Latency, Drop &amp; Clog
                  </div>
                  <div className="grid grid-cols-2 gap-2">
                    <div>
                      <FieldLabel>From</FieldLabel>
                      <Select value={linkFrom} onChange={(e) => setLinkFrom(e.target.value)}>
                        {status.nodes.map((n) => (
                          <option key={n.name} value={n.name}>
                            {n.name}
                          </option>
                        ))}
                      </Select>
                    </div>
                    <div>
                      <FieldLabel>To</FieldLabel>
                      <Select value={linkTo} onChange={(e) => setLinkTo(e.target.value)}>
                        {status.nodes.map((n) => (
                          <option key={n.name} value={n.name}>
                            {n.name}
                          </option>
                        ))}
                      </Select>
                    </div>
                  </div>
                  <div className="grid grid-cols-4 gap-2">
                    <div>
                      <FieldLabel>Lat (ms)</FieldLabel>
                      <Input
                        type="number"
                        value={linkLatency}
                        onChange={(e) => setLinkLatency(e.target.value)}
                      />
                    </div>
                    <div>
                      <FieldLabel>Jitter</FieldLabel>
                      <Input
                        type="number"
                        value={linkJitter}
                        onChange={(e) => setLinkJitter(e.target.value)}
                      />
                    </div>
                    <div>
                      <FieldLabel>Drop ppm</FieldLabel>
                      <Input
                        type="number"
                        value={linkDropPpm}
                        onChange={(e) => setLinkDropPpm(e.target.value)}
                      />
                    </div>
                    <div>
                      <FieldLabel>Clog ms</FieldLabel>
                      <Input
                        type="number"
                        value={clogDurationMs}
                        onChange={(e) => setClogDurationMs(e.target.value)}
                      />
                    </div>
                  </div>
                  <div className="flex flex-wrap gap-2">
                    <Button
                      size="xs"
                      variant="secondary"
                      disabled={Boolean(busy) || !linkFrom || !linkTo}
                      onClick={() =>
                        void runFault(`SetLink ${linkFrom}<->${linkTo}`, {
                          action: "setLink",
                          from: linkFrom,
                          to: linkTo,
                          latencyMs: Number(linkLatency) || 0,
                          jitterMs: Number(linkJitter) || 0,
                          dropPpm: Number(linkDropPpm) || 0,
                          bidirectional: true,
                        })
                      }
                    >
                      Apply Link
                    </Button>
                    <Button
                      size="xs"
                      variant="outline"
                      disabled={Boolean(busy) || !linkFrom || !linkTo}
                      onClick={() =>
                        void runFault(`ClogLink ${linkFrom}<->${linkTo}`, {
                          action: "clogLink",
                          from: linkFrom,
                          to: linkTo,
                          durationMs: Number(clogDurationMs) || 1000,
                          bidirectional: true,
                        })
                      }
                    >
                      Clog Link
                    </Button>
                    <Button
                      size="xs"
                      variant="outline"
                      disabled={Boolean(busy) || !linkFrom || !linkTo}
                      onClick={() =>
                        void runFault(`UnclogLink ${linkFrom}<->${linkTo}`, {
                          action: "unclogLink",
                          from: linkFrom,
                          to: linkTo,
                          bidirectional: true,
                        })
                      }
                    >
                      Unclog Link
                    </Button>
                  </div>
                </div>
              </CardContent>
            </Card>
          </div>

          {/* Live Inspector Tabs */}
          <Card>
            <CardContent className="p-4">
              <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <span className="font-mono text-[11px] uppercase text-muted-foreground">
                    Target Node:
                  </span>
                  <Select
                    className="w-40"
                    value={activeNode}
                    onChange={(e) => handleSelectNode(e.target.value)}
                  >
                    {status.nodes.map((n) => (
                      <option key={n.name} value={n.name}>
                        {n.name} ({n.ip})
                      </option>
                    ))}
                  </Select>
                </div>
              </div>

              <Tabs
                value={activeInspectorTab}
                onValueChange={(v) => {
                  const nextTab = String(v);
                  setActiveInspectorTab(nextTab);
                  void refreshActiveInspector(undefined, nextTab);
                }}
              >
                <TabsList>
                  <TabsTrigger value="logs">
                    <Terminal className="h-3.5 w-3.5" />
                    Logs &amp; Console
                  </TabsTrigger>
                  <TabsTrigger value="ps">
                    <Cpu className="h-3.5 w-3.5" />
                    Processes (ps)
                  </TabsTrigger>
                  <TabsTrigger value="files">
                    <FolderOpen className="h-3.5 w-3.5" />
                    Guest Files
                  </TabsTrigger>
                  <TabsTrigger value="net">
                    <Network className="h-3.5 w-3.5" />
                    Net &amp; Faults
                  </TabsTrigger>
                  <TabsTrigger value="cov">
                    <Activity className="h-3.5 w-3.5" />
                    Coverage &amp; Probes
                  </TabsTrigger>
                  <TabsTrigger value="screen">
                    <Camera className="h-3.5 w-3.5" />
                    Display
                  </TabsTrigger>
                  <TabsTrigger value="journal">
                    <History className="h-3.5 w-3.5" />
                    Journal ({journal.length})
                  </TabsTrigger>
                </TabsList>

                <TabsContent value="logs" className="space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <Select
                        className="w-28"
                        value={logStream}
                        onChange={(e) => {
                          setLogStream(e.target.value);
                          void refreshLogs(activeNode, e.target.value);
                        }}
                      >
                        <option value="output">output</option>
                        <option value="console">console</option>
                        <option value="mark">mark</option>
                        <option value="any">any</option>
                      </Select>
                      <div className="relative w-44">
                        <Search className="pointer-events-none absolute left-2 top-2 h-3.5 w-3.5 text-muted-foreground" />
                        <Input
                          className="h-7 pl-7 pr-7 text-[11px]"
                          placeholder="Filter logs..."
                          value={logSearch}
                          onChange={(e) => setLogSearch(e.target.value)}
                        />
                        {logSearch ? (
                          <button
                            type="button"
                            aria-label="Clear log filter"
                            onClick={() => setLogSearch("")}
                            className="absolute right-1.5 top-1.5 rounded p-0.5 text-muted-foreground hover:text-foreground cursor-pointer"
                          >
                            <X className="h-3 w-3" />
                          </button>
                        ) : null}
                      </div>
                      <Button size="xs" variant="secondary" onClick={() => void refreshLogs()}>
                        Refresh ({logLines.length})
                      </Button>
                      <Button
                        size="xs"
                        variant="ghost"
                        disabled={logLines.length === 0}
                        onClick={() => {
                          const visible = logSearch.trim()
                            ? logLines.filter((l) =>
                                l.toLowerCase().includes(logSearch.trim().toLowerCase()),
                              )
                            : logLines;
                          void navigator.clipboard?.writeText(visible.join("\n"));
                          setCopiedLogs(true);
                          setTimeout(() => setCopiedLogs(false), 1500);
                        }}
                      >
                        {copiedLogs ? (
                          <Check className="h-3 w-3 text-emerald-400" />
                        ) : (
                          <Copy className="h-3 w-3" />
                        )}
                        {copiedLogs ? "Copied" : "Copy"}
                      </Button>
                    </div>
                    <div className="flex flex-1 min-w-[220px] max-w-md items-center gap-1.5">
                      <Input
                        placeholder={`Send stdin line to ${activeNode}...`}
                        value={consoleInput}
                        onChange={(e) => setConsoleInput(e.target.value)}
                        onKeyDown={(e) => {
                          if (e.key === "Enter") void handleSendInput();
                        }}
                      />
                      <Button size="xs" onClick={() => void handleSendInput()}>
                        <Send className="h-3 w-3" />
                        Send
                      </Button>
                    </div>
                  </div>
                  <pre className="h-72 overflow-auto rounded-md border border-border bg-[#08090d] p-3 font-mono text-[11px] leading-relaxed text-slate-200">
                    {(() => {
                      const visible = logSearch.trim()
                        ? logLines.filter((l) =>
                            l.toLowerCase().includes(logSearch.trim().toLowerCase()),
                          )
                        : logLines;
                      if (visible.length > 0) return visible.join("\n");
                      return logLines.length > 0
                        ? "(No log lines match the current filter.)"
                        : "(No lines captured yet. Click Advance or Refresh.)";
                    })()}
                  </pre>
                </TabsContent>

                <TabsContent value="ps" className="space-y-3">
                  <div className="flex items-center gap-3">
                    <Switch
                      checked={psAll}
                      onCheckedChange={(v) => {
                        setPsAll(v);
                        void refreshPs(activeNode, v);
                      }}
                      label="Include exited processes"
                    />
                    <Button size="xs" variant="secondary" onClick={() => void refreshPs()}>
                      Refresh ps
                    </Button>
                  </div>
                  <ProcessTable data={psData} />
                </TabsContent>

                <TabsContent value="files" className="space-y-3">
                  <GuestPathBar
                    path={filesPath}
                    onNavigate={(nextPath) => void refreshFiles(nextPath)}
                  />
                  <div className="flex flex-wrap items-center gap-2">
                    <Input
                      className="flex-1 min-w-[160px]"
                      value={filesPath}
                      onChange={(e) => setFilesPath(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter") void refreshFiles();
                      }}
                      placeholder="/tmp or /data"
                    />
                    <Button size="xs" variant="secondary" onClick={() => void refreshFiles()}>
                      List Directory
                    </Button>
                    <Input
                      className="flex-1 min-w-[160px]"
                      value={catPath}
                      onChange={(e) => setCatPath(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter" && catPath.trim()) void handleCat(catPath.trim());
                      }}
                      placeholder="/tmp/file.txt"
                    />
                    <Button
                      size="xs"
                      onClick={() => catPath.trim() && void handleCat(catPath.trim())}
                    >
                      <FileText className="h-3 w-3" />
                      Read File (cat)
                    </Button>
                  </div>
                  <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
                    <div className="h-64 overflow-auto rounded-md border border-border bg-[#08090d] p-2.5 font-mono text-[11px]">
                      {Array.isArray(filesData?.entries) ? (
                        <div className="space-y-1">
                          {(filesData.entries as Array<Record<string, unknown>>).map((entry, idx) => {
                            const rawName = String(entry.path ?? entry.name ?? "");
                            const fullPath = joinGuestPath(filesPath, rawName);
                            const kind = String(entry.kind ?? "file");
                            return (
                              <button
                                key={`${fullPath}-${idx}`}
                                type="button"
                                onClick={() =>
                                  kind === "dir" || kind === "directory"
                                    ? void refreshFiles(fullPath)
                                    : void handleCat(fullPath)
                                }
                                className="flex w-full items-center justify-between rounded px-2 py-1 text-left hover:bg-secondary/60 cursor-pointer"
                              >
                                <span className="truncate text-foreground">{rawName}</span>
                                <span className="text-[10px] text-muted-foreground">
                                  {kind} | {String(entry.size ?? 0)} B
                                </span>
                              </button>
                            );
                          })}
                        </div>
                      ) : (
                        <pre className="text-slate-400">
                          {filesData
                            ? JSON.stringify(filesData, null, 2)
                            : "Click List Directory to inspect guest files."}
                        </pre>
                      )}
                    </div>
                    <pre className="h-64 overflow-auto rounded-md border border-border bg-[#08090d] p-2.5 font-mono text-[11px] text-emerald-200 whitespace-pre-wrap">
                      {catLoading
                        ? `Reading ${catPath} on ${activeNode}...`
                        : (catContent ?? "Select a file or enter a path to read its contents.")}
                    </pre>
                  </div>
                </TabsContent>

                <TabsContent value="net" className="space-y-3">
                  <div className="flex items-center gap-4">
                    <Switch
                      checked={netFaultsOnly}
                      onCheckedChange={(v) => {
                        setNetFaultsOnly(v);
                        void refreshNetEvents(v, netDropsOnly);
                      }}
                      label="Faults only"
                    />
                    <Switch
                      checked={netDropsOnly}
                      onCheckedChange={(v) => {
                        setNetDropsOnly(v);
                        void refreshNetEvents(netFaultsOnly, v);
                      }}
                      label="Drops only"
                    />
                    <Button size="xs" variant="secondary" onClick={() => void refreshNetEvents()}>
                      Refresh ({netEvents.length})
                    </Button>
                  </div>
                  <NetEventTable
                    events={netEvents as Array<Record<string, unknown>>}
                    nodeNames={status.nodes.map((n) => n.name)}
                  />
                </TabsContent>

                <TabsContent value="cov" className="space-y-3">
                  <div className="flex items-center justify-between gap-2">
                    <Button size="xs" variant="secondary" onClick={() => void refreshCoverage()}>
                      Refresh Live Coverage &amp; Probes
                    </Button>
                    {coverageInfo ? (
                      <Button size="xs" variant="ghost" onClick={() => setShowRawCov((v) => !v)}>
                        {showRawCov ? "Structured Summary" : "Raw JSON"}
                      </Button>
                    ) : null}
                  </div>
                  {!coverageInfo ? (
                    <div className="rounded-md border border-border bg-[#08090d] p-6 text-center font-mono text-xs text-muted-foreground">
                      Click Refresh to inspect live probes, BUGGIFY sites, signals, and coverage region.
                    </div>
                  ) : showRawCov ? (
                    <pre className="h-72 overflow-auto rounded-md border border-border bg-[#08090d] p-3 font-mono text-[11px] text-slate-200">
                      {JSON.stringify(coverageInfo, null, 2)}
                    </pre>
                  ) : (
                    <div className="space-y-3 font-mono text-[11px]">
                      <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
                        <div className="rounded border border-border bg-[#0b0d13] p-2.5">
                          <div className="text-[10px] text-muted-foreground">COVERAGE FEATURES</div>
                          <div className="text-base font-bold tabular-nums text-[#ff7847]">
                            {Number(
                              coverageInfo.features ??
                                ((coverageInfo.coverage ?? {}) as Record<string, unknown>)
                                  .features ??
                                0,
                            ).toLocaleString()}
                          </div>
                        </div>
                        <div className="rounded border border-border bg-[#0b0d13] p-2.5">
                          <div className="text-[10px] text-muted-foreground">SIGNALS</div>
                          <div className="text-base font-bold tabular-nums text-sky-300">
                            {Array.isArray(coverageInfo.signals)
                              ? coverageInfo.signals.length
                              : Object.keys((coverageInfo.signals ?? {}) as Record<string, unknown>)
                                  .length}
                          </div>
                        </div>
                        <div className="rounded border border-border bg-[#0b0d13] p-2.5">
                          <div className="text-[10px] text-muted-foreground">PROBES</div>
                          <div className="text-base font-bold tabular-nums text-emerald-300">
                            {Array.isArray(coverageInfo.probes)
                              ? coverageInfo.probes.length
                              : Object.keys((coverageInfo.probes ?? {}) as Record<string, unknown>)
                                  .length}
                          </div>
                        </div>
                        <div className="rounded border border-border bg-[#0b0d13] p-2.5">
                          <div className="text-[10px] text-muted-foreground">BUGGIFY SITES</div>
                          <div className="text-base font-bold tabular-nums text-amber-300">
                            {Array.isArray(coverageInfo.buggify)
                              ? coverageInfo.buggify.length
                              : Array.isArray(coverageInfo.buggify_sites)
                                ? coverageInfo.buggify_sites.length
                                : 0}
                          </div>
                        </div>
                      </div>
                      <pre className="max-h-52 overflow-auto rounded-md border border-border bg-[#08090d] p-3 text-[11px] text-slate-300">
                        {JSON.stringify(coverageInfo, null, 2)}
                      </pre>
                    </div>
                  )}
                </TabsContent>

                <TabsContent value="screen" className="space-y-3">
                  <div className="flex items-center gap-2">
                    <Button size="xs" onClick={() => void handleScreenshot()} disabled={Boolean(busy)}>
                      <Camera className="h-3.5 w-3.5" />
                      Capture Live Screenshot ({activeNode})
                    </Button>
                    <span className="font-mono text-[11px] text-muted-foreground">
                      Requires display: true on the node spec.
                    </span>
                  </div>
                  {screenshotUrl ? (
                    <img
                      src={screenshotUrl}
                      alt={`Framebuffer of ${activeNode}`}
                      className="max-h-[420px] rounded-md border border-border bg-black"
                    />
                  ) : null}
                </TabsContent>

                <TabsContent value="journal" className="space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-mono text-[11px] text-muted-foreground">
                      Chronological record of human UI actions and auto-synced external SDK/CLI updates.
                    </span>
                    <div className="flex items-center gap-2">
                      <Button
                        size="xs"
                        variant="secondary"
                        disabled={journal.length === 0}
                        onClick={() => {
                          void navigator.clipboard?.writeText(
                            exportJournalAsPythonSdk(journal, selectedSpecPath),
                          );
                          setCopiedJournalKind("sdk");
                          setTimeout(() => setCopiedJournalKind(null), 1600);
                        }}
                      >
                        {copiedJournalKind === "sdk" ? (
                          <Check className="h-3 w-3 text-emerald-400" />
                        ) : (
                          <FileCode2 className="h-3 w-3" />
                        )}
                        {copiedJournalKind === "sdk" ? "Copied Python SDK" : "Copy Python SDK"}
                      </Button>
                      <Button
                        size="xs"
                        variant="outline"
                        disabled={journal.every((j) => !j.delayedFault)}
                        onClick={() => {
                          void navigator.clipboard?.writeText(
                            exportJournalAsDelayedFaults(journal),
                          );
                          setCopiedJournalKind("faults");
                          setTimeout(() => setCopiedJournalKind(null), 1600);
                        }}
                      >
                        {copiedJournalKind === "faults" ? (
                          <Check className="h-3 w-3 text-emerald-400" />
                        ) : (
                          <Copy className="h-3 w-3" />
                        )}
                        {copiedJournalKind === "faults" ? "Copied Faults JSON" : "Copy delayed_faults"}
                      </Button>
                    </div>
                  </div>
                  <div className="max-h-72 overflow-auto rounded-md border border-border bg-[#08090d] divide-y divide-border/50 font-mono text-[11px]">
                    {journal.length === 0 ? (
                      <div className="p-6 text-center text-muted-foreground">
                        No actions recorded yet. Drive the cluster from this UI or attach via FALSIM_GRPC_TARGET.
                      </div>
                    ) : (
                      journal.map((entry) => (
                        <div
                          key={entry.id}
                          className="flex flex-wrap items-center justify-between gap-2 px-3 py-2"
                        >
                          <div className="flex items-center gap-2 min-w-0">
                            <span className="tabular-nums text-[#ff7847] shrink-0">
                              {formatNs(entry.atNs)}
                            </span>
                            <Badge variant={entry.actor === "agent/sdk" ? "info" : "outline"}>
                              {entry.actor === "agent/sdk" ? (
                                <Bot className="h-2.5 w-2.5 mr-1" />
                              ) : (
                                <User className="h-2.5 w-2.5 mr-1" />
                              )}
                              {entry.actor}
                            </Badge>
                            <span className="truncate text-foreground">{entry.summary}</span>
                          </div>
                          {entry.sdkLine ? (
                            <code className="text-[10px] text-slate-400 truncate max-w-[340px]">
                              {entry.sdkLine}
                            </code>
                          ) : null}
                        </div>
                      ))
                    )}
                  </div>
                </TabsContent>
              </Tabs>
            </CardContent>
          </Card>
        </div>
      )}

      {/* Clock & Disk Faults Modal */}
      <Dialog
        open={Boolean(faultModalNode)}
        onOpenChange={(open) => {
          if (!open) setFaultModalNode(null);
        }}
      >
        <DialogContent
          title={`Clock & Disk Fault Injection: ${faultModalNode ?? ""}`}
          description="Step monotonic/wall clock, set deterministic drift ppm, or configure VirtIO disk crash-loss & I/O faults."
        >
          {faultModalNode ? (
            <div className="space-y-4">
              <div className="grid grid-cols-2 gap-3 rounded-md border border-border bg-[#0b0d13] p-3">
                <div className="space-y-2">
                  <FieldLabel>Step Clock Forward (ms)</FieldLabel>
                  <div className="flex gap-1.5">
                    <Input
                      type="number"
                      value={clockDeltaMs}
                      onChange={(e) => setClockDeltaMs(e.target.value)}
                    />
                    <Button
                      size="sm"
                      onClick={() =>
                        void runFault(`StepClock ${faultModalNode} +${clockDeltaMs}ms`, {
                          action: "stepClock",
                          node: faultModalNode,
                          deltaMs: Number(clockDeltaMs) || 100,
                        })
                      }
                    >
                      Step
                    </Button>
                  </div>
                </div>
                <div className="space-y-2">
                  <FieldLabel>Clock Drift (ppm, +/-)</FieldLabel>
                  <div className="flex gap-1.5">
                    <Input
                      type="number"
                      value={clockDriftPpm}
                      onChange={(e) => setClockDriftPpm(e.target.value)}
                    />
                    <Button
                      size="sm"
                      variant="secondary"
                      onClick={() =>
                        void runFault(`SetClockDrift ${faultModalNode} ${clockDriftPpm}ppm`, {
                          action: "setClockDrift",
                          node: faultModalNode,
                          driftPpm: Number(clockDriftPpm) || 0,
                        })
                      }
                    >
                      Set Drift
                    </Button>
                  </div>
                </div>
              </div>

              <div className="space-y-3 rounded-md border border-border bg-[#0b0d13] p-3">
                <div className="flex items-center justify-between">
                    <span className="flex items-center gap-1.5 font-mono text-xs font-semibold">
                    <HardDrive className="h-3.5 w-3.5 text-[#ff632e]" />
                    Disk Fault Config (/dev/rwd0)
                  </span>
                  <Button
                    size="xs"
                    variant="outline"
                    onClick={async () => {
                      try {
                        const stats = await getLiveDiskStatsFn({ data: { node: faultModalNode } });
                        setDiskStatsJson(JSON.stringify(stats, null, 2));
                      } catch (err) {
                        setDiskStatsJson(err instanceof Error ? err.message : String(err));
                      }
                    }}
                  >
                    Read DiskStats
                  </Button>
                </div>
                <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-3">
                  <div>
                    <FieldLabel>Partial Flush ppm</FieldLabel>
                    <Input
                      type="number"
                      value={diskFaults.partial_flush_on_crash_ppm}
                      onChange={(e) =>
                        setDiskFaults({
                          ...diskFaults,
                          partial_flush_on_crash_ppm: Number(e.target.value) || 0,
                        })
                      }
                    />
                  </div>
                  <div>
                    <FieldLabel>Torn Write ppm</FieldLabel>
                    <Input
                      type="number"
                      value={diskFaults.torn_write_on_crash_ppm}
                      onChange={(e) =>
                        setDiskFaults({
                          ...diskFaults,
                          torn_write_on_crash_ppm: Number(e.target.value) || 0,
                        })
                      }
                    />
                  </div>
                  <div>
                    <FieldLabel>I/O Error (EIO) ppm</FieldLabel>
                    <Input
                      type="number"
                      value={diskFaults.io_error_ppm}
                      onChange={(e) =>
                        setDiskFaults({ ...diskFaults, io_error_ppm: Number(e.target.value) || 0 })
                      }
                    />
                  </div>
                  <div>
                    <FieldLabel>Read Lat (us)</FieldLabel>
                    <Input
                      type="number"
                      value={diskFaults.read_latency_us}
                      onChange={(e) =>
                        setDiskFaults({
                          ...diskFaults,
                          read_latency_us: Number(e.target.value) || 0,
                        })
                      }
                    />
                  </div>
                  <div>
                    <FieldLabel>Write Lat (us)</FieldLabel>
                    <Input
                      type="number"
                      value={diskFaults.write_latency_us}
                      onChange={(e) =>
                        setDiskFaults({
                          ...diskFaults,
                          write_latency_us: Number(e.target.value) || 0,
                        })
                      }
                    />
                  </div>
                  <div>
                    <FieldLabel>Flush Lat (us)</FieldLabel>
                    <Input
                      type="number"
                      value={diskFaults.flush_latency_us}
                      onChange={(e) =>
                        setDiskFaults({
                          ...diskFaults,
                          flush_latency_us: Number(e.target.value) || 0,
                        })
                      }
                    />
                  </div>
                </div>
                <Button
                  size="sm"
                  onClick={() =>
                    void runFault(`SetDiskFaults ${faultModalNode}`, {
                      action: "setDiskFaults",
                      node: faultModalNode,
                      diskFaults,
                    })
                  }
                >
                  <ShieldAlert className="h-3.5 w-3.5" />
                  Apply Disk Faults
                </Button>
                {diskStatsJson ? (
                  <pre className="max-h-36 overflow-auto rounded bg-black/50 p-2 font-mono text-[10px] text-slate-300">
                    {diskStatsJson}
                  </pre>
                ) : null}
              </div>

              <div className="rounded border border-border bg-[#0b0d13] p-3 space-y-2.5">
                <div className="flex items-center justify-between">
                  <div className="font-mono text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">
                    VirtIO-FS Read-Only Bind Mounts
                  </div>
                  <Button
                    size="xs"
                    variant="outline"
                    onClick={() =>
                      setMountEntries((prev) => [...prev, { source: "", target: "" }])
                    }
                  >
                    <Plus className="h-3 w-3" />
                    Add Mount
                  </Button>
                </div>
                <div className="space-y-2">
                  {mountEntries.map((entry, mIdx) => (
                    <div key={mIdx} className="grid grid-cols-[1fr_1fr_auto] items-end gap-2">
                      <div>
                        {mIdx === 0 ? <FieldLabel>Host Source Path</FieldLabel> : null}
                        <Input
                          value={entry.source}
                          onChange={(e) => {
                            const next = [...mountEntries];
                            next[mIdx] = { ...entry, source: e.target.value };
                            setMountEntries(next);
                          }}
                          placeholder="/path/to/host/dir"
                        />
                      </div>
                      <div>
                        {mIdx === 0 ? <FieldLabel>Guest Target Path</FieldLabel> : null}
                        <Input
                          value={entry.target}
                          onChange={(e) => {
                            const next = [...mountEntries];
                            next[mIdx] = { ...entry, target: e.target.value };
                            setMountEntries(next);
                          }}
                          placeholder="/build/tests"
                        />
                      </div>
                      <Button
                        size="xs"
                        variant="ghost"
                        disabled={mountEntries.length <= 1}
                        aria-label={`Remove mount row ${mIdx + 1}`}
                        onClick={() =>
                          setMountEntries((prev) => prev.filter((_, i) => i !== mIdx))
                        }
                      >
                        <Trash2 className="h-3.5 w-3.5 text-red-400" />
                      </Button>
                    </div>
                  ))}
                </div>
                <Button
                  size="sm"
                  disabled={
                    mountEntries.length === 0 ||
                    mountEntries.some((m) => !m.source.trim() || !m.target.trim())
                  }
                  onClick={() =>
                    void runFault(`MountFiles ${faultModalNode}`, {
                      action: "mountFiles",
                      node: faultModalNode,
                      mounts: mountEntries.map((m) => ({
                        source: m.source.trim(),
                        target: m.target.trim(),
                        readOnly: true,
                      })),
                    })
                  }
                >
                  <FileText className="h-3.5 w-3.5" />
                  Attach Mount Files ({mountEntries.length})
                </Button>
              </div>
            </div>
          ) : null}
        </DialogContent>
      </Dialog>
    </div>
  );
}
