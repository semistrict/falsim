import { desktop } from "@/lib/desktop";
import * as React from "react";
import { createFileRoute, Link } from "@tanstack/react-router";
import {
  Activity,
  ArrowLeft,
  Camera,
  Check,
  CheckCircle2,
  Copy,
  Cpu,
  Download,
  FileText,
  FolderOpen,
  GitBranch,
  Globe,
  Network,
  Play,
  Radio,
  RotateCcw,
  Send,
  Square,
  Terminal,
  X,
  XCircle,
} from "lucide-react";
import { GuestPathBar } from "@/components/GuestPathBar";
import { NetEventTable } from "@/components/NetEventTable";
import { ProcessTable } from "@/components/ProcessTable";
import { Badge } from "@/components/ui/badge";
import { Button, buttonVariants } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { FieldLabel, Input, Select } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import {
  formatBytes,
  formatHexAsciiRows,
  formatMs,
  formatNs,
  formatTimestamp,
  formatWaitStatus,
  joinGuestPath,
  shortHash,
} from "@/lib/utils";
import {
  buildAgentHandoffMarkdown,
  buildForensicsCliCommand,
  type ForensicsCliContext,
} from "@/lib/handoff";
import type {
  ClusterManifest,
  InspectionSession,
  PcapPacket,
  PcapSummary,
  ReplayReport,
} from "@/lib/types";
import {
  closeInspectionFn,
  exportAndParsePcapFn,
  exportFramesFn,
  exportVideoFn,
  forkClusterFn,
  getCatFn,
  getEventsFn,
  getFilesFn,
  getLogsFn,
  getNetEventsFn,
  getPsFn,
  listInspectionsFn,
  openInspectionFn,
  probeForwardedPortFn,
  replayClusterFn,
  showClusterFn,
} from "@/server/functions";

interface ForensicsSearch {
  tab?: string;
  node?: string;
  fromMs?: string | number;
  toMs?: string | number;
  faults?: string | number | boolean;
  drops?: string | number | boolean;
  step?: string | number;
  fromStep?: string | number;
  toStep?: string | number;
  q?: string;
}

function asOptionalStr(val: unknown): string | undefined {
  if (val == null || val === "") return undefined;
  return String(val);
}

function asOptionalNumOrStr(val: unknown): string | number | undefined {
  if (val == null || val === "") return undefined;
  if (typeof val === "number") return val;
  return String(val);
}

export const Route = createFileRoute("/forensics/$clusterId")({
  validateSearch: (search: Record<string, unknown>): ForensicsSearch => ({
    tab: asOptionalStr(search.tab),
    node: asOptionalStr(search.node),
    fromMs: asOptionalNumOrStr(search.fromMs),
    toMs: asOptionalNumOrStr(search.toMs),
    faults: asOptionalNumOrStr(search.faults),
    drops: asOptionalNumOrStr(search.drops),
    step: asOptionalNumOrStr(search.step),
    fromStep: asOptionalNumOrStr(search.fromStep),
    toStep: asOptionalNumOrStr(search.toStep),
    q: asOptionalStr(search.q),
  }),
  component: ClusterForensicsDetailPage,
});

function ClusterForensicsDetailPage() {
  const { clusterId } = Route.useParams();
  const search = Route.useSearch();
  return <ClusterForensicsDetailInner key={clusterId} clusterId={clusterId} initialSearch={search} />;
}

function formatGuestEvent(ev: Record<string, unknown>): {
  tag: string;
  variant: "default" | "info" | "warn" | "fail" | "pass" | "secondary";
  detail: string;
} {
  const kind = ev.kind;
  if (typeof kind === "string") {
    const lower = kind.toLowerCase();
    const variant = /exit|fail|error|kill|crash/.test(lower)
      ? "fail"
      : /output|write|stdout|stderr/.test(lower)
        ? "info"
        : /exec|fork|clone/.test(lower)
          ? "warn"
          : "secondary";
    const rest = Object.fromEntries(
      Object.entries(ev).filter(([k]) => k !== "step" && k !== "kind"),
    );
    return {
      tag: kind,
      variant,
      detail: Object.keys(rest).length > 0 ? JSON.stringify(rest) : kind,
    };
  }
  if (kind && typeof kind === "object" && !Array.isArray(kind)) {
    const kObj = kind as Record<string, unknown>;
    if (typeof kObj.type === "string") {
      const tag = kObj.type;
      const lower = tag.toLowerCase();
      const variant = /exit|fail|error|kill|crash|fault/.test(lower)
        ? "fail"
        : /output|console|stdout|stderr|write/.test(lower)
          ? "info"
          : /exec|spawn|signal|probe|mark|property/.test(lower)
            ? "warn"
            : "secondary";
      let detail = "";
      if (typeof kObj.text === "string" || typeof kObj.line === "string") {
        detail = String(kObj.text ?? kObj.line).replace(/\r?\n$/, "");
      } else if (typeof kObj.path === "string") {
        detail = kObj.path;
      } else {
        const rest = Object.fromEntries(Object.entries(kObj).filter(([k]) => k !== "type"));
        detail = Object.keys(rest).length > 0 ? JSON.stringify(rest) : tag;
      }
      return { tag, variant, detail };
    }
    const entries = Object.entries(kObj);
    if (entries.length === 1) {
      const [tag, body] = entries[0]!;
      const lower = tag.toLowerCase();
      const variant = /exit|fail|error|kill|crash|fault/.test(lower)
        ? "fail"
        : /output|console|stdout|stderr|write/.test(lower)
          ? "info"
          : /exec|spawn|signal|probe|mark/.test(lower)
            ? "warn"
            : "secondary";
      let detail = "";
      if (body && typeof body === "object") {
        const b = body as Record<string, unknown>;
        if (typeof b.text === "string" || typeof b.line === "string") {
          detail = String(b.text ?? b.line);
        } else if (typeof b.path === "string") {
          detail = b.path;
        } else {
          detail = JSON.stringify(b);
        }
      } else {
        detail = String(body ?? "");
      }
      return { tag, variant, detail };
    }
  }
  return { tag: "event", variant: "secondary", detail: JSON.stringify(kind ?? ev) };
}

function extractDiffMeta(raw: unknown): {
  title: string;
  summary: string;
  node: string | null;
  step: number | null;
} {
  if (typeof raw === "string") {
    const nodeMatch = /node\s+([a-zA-Z0-9_.-]+)/i.exec(raw);
    const stepMatch = /step[=\s]+(\d+)/i.exec(raw);
    return {
      title: "Divergence",
      summary: raw,
      node: nodeMatch?.[1] ?? null,
      step: stepMatch?.[1] ? Number(stepMatch[1]) : null,
    };
  }
  if (raw && typeof raw === "object") {
    const o = raw as Record<string, unknown>;
    const node = typeof o.node === "string" ? o.node : null;
    const step =
      typeof o.step === "number"
        ? o.step
        : typeof o.keyframe_step === "number"
          ? o.keyframe_step
          : null;
    const parts: string[] = [];
    if (node) parts.push(`node=${node}`);
    if (step != null) parts.push(`step=${step}`);
    if (typeof o.at_ns === "number") parts.push(`vt=${formatNs(o.at_ns)}`);
    if (typeof o.cluster_ns === "number") parts.push(`vt=${formatNs(o.cluster_ns)}`);
    if (typeof o.field === "string") parts.push(`field=${o.field}`);
    if (typeof o.register === "string") parts.push(`reg=${o.register}`);
    if (typeof o.detail === "string") parts.push(o.detail);
    else if (typeof o.message === "string") parts.push(o.message);
    else if (typeof o.reason === "string") parts.push(o.reason);
    else if (parts.length === 0) parts.push(JSON.stringify(o));
    return {
      title: typeof o.kind === "string" ? o.kind : "Divergence",
      summary: parts.join(" | "),
      node,
      step,
    };
  }
  return { title: "Divergence", summary: String(raw), node: null, step: null };
}

function ClusterForensicsDetailInner({
  clusterId,
  initialSearch,
}: {
  clusterId: string;
  initialSearch: ForensicsSearch;
}) {
  const validTabs = new Set(["logs", "net", "pcap", "events", "fs", "inspect", "display"]);
  const initialTab =
    initialSearch.tab && validTabs.has(initialSearch.tab) ? initialSearch.tab : "logs";

  const [manifest, setManifest] = React.useState<ClusterManifest | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState<string | null>(null);
  const [copiedId, setCopiedId] = React.useState(false);
  const [copiedCli, setCopiedCli] = React.useState(false);
  const [copiedHandoff, setCopiedHandoff] = React.useState(false);
  const [showRawReplayDiff, setShowRawReplayDiff] = React.useState(false);
  const [activeTab, setActiveTab] = React.useState(initialTab);
  const [pinnedTimeNotice, setPinnedTimeNotice] = React.useState<string | null>(null);

  // Replay state
  const [replayMachine, setReplayMachine] = React.useState<"every" | "last" | "none">("every");
  const [replayBusy, setReplayBusy] = React.useState(false);
  const [replayResult, setReplayResult] = React.useState<ReplayReport | null>(null);

  // Fork state
  const [forkAtMs, setForkAtMs] = React.useState("500");
  const [forkSchedule, setForkSchedule] = React.useState("1");
  const [forkSeed, setForkSeed] = React.useState("");
  const [forkBusy, setForkBusy] = React.useState(false);
  const [forkResult, setForkResult] = React.useState<Record<string, unknown> | null>(null);

  // Logs state
  const [logNode, setLogNode] = React.useState(initialSearch.node ?? "__all__");
  const [logStep, setLogStep] = React.useState(asOptionalStr(initialSearch.step) ?? "");
  const [logSearch, setLogSearch] = React.useState(initialSearch.q ?? "");
  const [logLines, setLogLines] = React.useState<Array<{ node: string; line: string }>>([]);
  const [logBusy, setLogBusy] = React.useState(false);
  const [copiedLogs, setCopiedLogs] = React.useState(false);

  // Net & Fault Timeline state
  const [netNode, setNetNode] = React.useState(initialSearch.node ?? "all");
  const [netFaultsOnly, setNetFaultsOnly] = React.useState(
    String(initialSearch.faults) === "1" || String(initialSearch.faults) === "true",
  );
  const [netDropsOnly, setNetDropsOnly] = React.useState(
    String(initialSearch.drops) === "1" || String(initialSearch.drops) === "true",
  );
  const [netFromMs, setNetFromMs] = React.useState(asOptionalStr(initialSearch.fromMs) ?? "");
  const [netToMs, setNetToMs] = React.useState(asOptionalStr(initialSearch.toMs) ?? "");
  const [netEvents, setNetEvents] = React.useState<Array<Record<string, unknown>>>([]);
  const [faultCountSummary, setFaultCountSummary] = React.useState<{
    pauses: number;
    clogs: number;
  }>({ pauses: 0, clogs: 0 });
  const [netBusy, setNetBusy] = React.useState(false);

  // PCAP state
  const [pcapNode, setPcapNode] = React.useState(initialSearch.node ?? "all");
  const [pcapFromMs, setPcapFromMs] = React.useState(asOptionalStr(initialSearch.fromMs) ?? "");
  const [pcapToMs, setPcapToMs] = React.useState(asOptionalStr(initialSearch.toMs) ?? "");
  const [pcapBusy, setPcapBusy] = React.useState(false);
  const [pcapSummary, setPcapSummary] = React.useState<PcapSummary | null>(null);
  const [selectedPacket, setSelectedPacket] = React.useState<PcapPacket | null>(null);

  // Syscalls / Events state
  const [evNode, setEvNode] = React.useState(initialSearch.node ?? "");
  const [evFromStep, setEvFromStep] = React.useState(asOptionalStr(initialSearch.fromStep) ?? "");
  const [evToStep, setEvToStep] = React.useState(asOptionalStr(initialSearch.toStep) ?? "");
  const [evFilter, setEvFilter] = React.useState(initialSearch.q ?? "");
  const [eventsData, setEventsData] = React.useState<{
    total: number;
    truncated: boolean;
    events: Array<Record<string, unknown>>;
  } | null>(null);
  const [evBusy, setEvBusy] = React.useState(false);
  const [showRawEvents, setShowRawEvents] = React.useState(false);

  // Ps / Files / Cat state
  const fsGenRef = React.useRef(0);
  const [fsNode, setFsNode] = React.useState(initialSearch.node ?? "");
  const [fsStep, setFsStep] = React.useState(asOptionalStr(initialSearch.step) ?? "");
  const [psJson, setPsJson] = React.useState<Record<string, unknown> | null>(null);
  const [filesPath, setFilesPath] = React.useState("/tmp");
  const [filesJson, setFilesJson] = React.useState<Record<string, unknown> | null>(null);
  const [catPath, setCatPath] = React.useState("");
  const [catText, setCatText] = React.useState<string | null>(null);
  const [catLoading, setCatLoading] = React.useState(false);
  const [fsBusy, setFsBusy] = React.useState(false);

  // Time-Travel Inspect state
  const [inspections, setInspections] = React.useState<InspectionSession[]>([]);
  const [inspectAtMs, setInspectAtMs] = React.useState("500");
  const [inspectNode, setInspectNode] = React.useState("");
  const [inspectGuestPort, setInspectGuestPort] = React.useState("8080");
  const [inspectHostPort, setInspectHostPort] = React.useState("");
  const [inspectKeepAlive, setInspectKeepAlive] = React.useState(true);
  const [inspectBusy, setInspectBusy] = React.useState(false);
  const [probeMode, setProbeMode] = React.useState<"http" | "tcp">("tcp");
  const [probePath, setProbePath] = React.useState("/");
  const [probeTcpPayload, setProbeTcpPayload] = React.useState("PING\\n");
  const [probeResponse, setProbeResponse] = React.useState<string | null>(null);

  // Display / Video state
  const [displayOutput, setDisplayOutput] = React.useState<{
    json?: string;
    mediaUrl?: string;
  } | null>(null);
  const [displayBusy, setDisplayBusy] = React.useState(false);

  const loadManifest = React.useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [m, activeInsp, faultEvs] = await Promise.all([
        showClusterFn({ data: { cluster: clusterId } }),
        listInspectionsFn().catch(() => [] as InspectionSession[]),
        getNetEventsFn({ data: { cluster: clusterId, faults: true } }).catch(() => ({
          events: [],
        })),
      ]);
      setManifest(m);
      setInspections(activeInsp);
      const rawFaults = Array.isArray(faultEvs.events) ? faultEvs.events : [];
      let pauses = 0;
      let clogs = 0;
      for (const ev of rawFaults) {
        const s = JSON.stringify(ev).toLowerCase();
        if (s.includes("node_pause") || s.includes("\"pause\"")) pauses += 1;
        if (s.includes("clog")) clogs += 1;
      }
      setFaultCountSummary({ pauses, clogs });

      const firstNode = m.nodes[0]?.name ?? "";
      const validNode =
        initialSearch.node && m.nodes.some((n) => n.name === initialSearch.node)
          ? initialSearch.node
          : firstNode;
      setEvNode((prev) => (prev && m.nodes.some((n) => n.name === prev) ? prev : validNode));
      setFsNode((prev) => (prev && m.nodes.some((n) => n.name === prev) ? prev : validNode));
      setInspectNode((prev) => (prev && m.nodes.some((n) => n.name === prev) ? prev : validNode));
      if (initialSearch.node && !m.nodes.some((n) => n.name === initialSearch.node)) {
        setLogNode("__all__");
        setNetNode("all");
        setPcapNode("all");
      }
      const halfMs = Math.max(
        10,
        Math.round(((m.outcome?.cluster_ns ?? 1_000_000_000) / 1_000_000) * 0.5),
      );
      setForkAtMs(String(halfMs));
      setInspectAtMs(String(halfMs));
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }, [clusterId]);

  React.useEffect(() => {
    void loadManifest();
  }, [loadManifest]);

  const loadLogs = React.useCallback(
    async (m: ClusterManifest | null, targetNode?: string) => {
      if (!m) return;
      setLogBusy(true);
      try {
        const chosen = targetNode ?? logNode;
        const stepVal = logStep.trim() ? Number(logStep) : null;
        if (chosen === "__all__") {
          const all = await Promise.all(
            m.nodes.map(async (n) => {
              const res = await getLogsFn({
                data: { cluster: m.id, node: n.name, since: 0, step: stepVal },
              });
              return (res.lines ?? []).map((line) => ({ node: n.name, line }));
            }),
          );
          setLogLines(all.flat());
        } else {
          const res = await getLogsFn({
            data: { cluster: m.id, node: chosen, since: 0, step: stepVal },
          });
          setLogLines((res.lines ?? []).map((line) => ({ node: chosen, line })));
        }
      } catch (err) {
        setError(err instanceof Error ? err.message : String(err));
      } finally {
        setLogBusy(false);
      }
    },
    [logNode, logStep],
  );

  React.useEffect(() => {
    if (!manifest) return;
    void loadLogs(manifest, logNode);
    if (initialTab === "net") {
      void getNetEventsFn({
        data: {
          cluster: manifest.id,
          node: netNode === "all" ? undefined : netNode,
          faults: netFaultsOnly,
          drops: netDropsOnly,
          fromMs: netFromMs.trim() ? Number(netFromMs) : null,
          toMs: netToMs.trim() ? Number(netToMs) : null,
        },
      }).then((res) => setNetEvents((res.events ?? []) as Array<Record<string, unknown>>));
    } else if (initialTab === "events") {
      const target =
        initialSearch.node && manifest.nodes.some((n) => n.name === initialSearch.node)
          ? initialSearch.node
          : manifest.nodes[0]?.name;
      if (target) {
        void loadEvents({ node: target, fromStep: evFromStep, toStep: evToStep });
      }
    }
  }, [manifest]);

  // Keep browser URL query string in sync with active forensics view state.
  React.useEffect(() => {
    if (typeof window === "undefined") return;
    const params = new URLSearchParams();
    if (activeTab !== "logs") params.set("tab", activeTab);
    if (activeTab === "logs") {
      if (logNode && logNode !== "__all__") params.set("node", logNode);
      if (logStep.trim()) params.set("step", logStep.trim());
      if (logSearch.trim()) params.set("q", logSearch.trim());
    } else if (activeTab === "net") {
      if (netNode && netNode !== "all") params.set("node", netNode);
      if (netFromMs.trim()) params.set("fromMs", netFromMs.trim());
      if (netToMs.trim()) params.set("toMs", netToMs.trim());
      if (netFaultsOnly) params.set("faults", "1");
      if (netDropsOnly) params.set("drops", "1");
    } else if (activeTab === "pcap") {
      if (pcapNode && pcapNode !== "all") params.set("node", pcapNode);
      if (pcapFromMs.trim()) params.set("fromMs", pcapFromMs.trim());
      if (pcapToMs.trim()) params.set("toMs", pcapToMs.trim());
    } else if (activeTab === "events") {
      if (evNode) params.set("node", evNode);
      if (evFromStep.trim()) params.set("fromStep", evFromStep.trim());
      if (evToStep.trim()) params.set("toStep", evToStep.trim());
      if (evFilter.trim()) params.set("q", evFilter.trim());
    } else if (activeTab === "fs") {
      if (fsNode) params.set("node", fsNode);
      if (fsStep.trim()) params.set("step", fsStep.trim());
    }
    const qs = params.toString();
    const nextUrl = qs ? `${window.location.pathname}?${qs}` : window.location.pathname;
    if (nextUrl !== window.location.pathname + window.location.search) {
      window.history.replaceState(null, "", nextUrl);
    }
  }, [
    activeTab,
    logNode,
    logStep,
    logSearch,
    netNode,
    netFromMs,
    netToMs,
    netFaultsOnly,
    netDropsOnly,
    pcapNode,
    pcapFromMs,
    pcapToMs,
    evNode,
    evFromStep,
    evToStep,
    evFilter,
    fsNode,
    fsStep,
  ]);

  const handleReplay = async () => {
    if (!manifest) return;
    setReplayBusy(true);
    setReplayResult(null);
    setError(null);
    try {
      const res = await replayClusterFn({
        data: { cluster: manifest.id, machine: replayMachine },
      });
      setReplayResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setReplayBusy(false);
    }
  };

  const handleFork = async () => {
    if (!manifest) return;
    setForkBusy(true);
    setForkResult(null);
    setError(null);
    try {
      const res = await forkClusterFn({
        data: {
          cluster: manifest.id,
          atMs: Number(forkAtMs) || 0,
          schedule: Number(forkSchedule) || 1,
          seed: forkSeed.trim() ? Number(forkSeed) : null,
          keyframes: true,
        },
      });
      setForkResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setForkBusy(false);
    }
  };

  const loadNetEvents = async (faultsOverride?: boolean, dropsOverride?: boolean) => {
    if (!manifest) return;
    setNetBusy(true);
    try {
      const res = await getNetEventsFn({
        data: {
          cluster: manifest.id,
          node: netNode === "all" ? undefined : netNode,
          faults: faultsOverride ?? netFaultsOnly,
          drops: dropsOverride ?? netDropsOnly,
          fromMs: netFromMs.trim() ? Number(netFromMs) : null,
          toMs: netToMs.trim() ? Number(netToMs) : null,
        },
      });
      setNetEvents((res.events ?? []) as Array<Record<string, unknown>>);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setNetBusy(false);
    }
  };

  const handleExportPcap = async () => {
    if (!manifest) return;
    setPcapBusy(true);
    setError(null);
    try {
      const summary = await exportAndParsePcapFn({
        data: {
          cluster: manifest.id,
          node: pcapNode === "all" ? null : pcapNode,
          fromMs: pcapFromMs.trim() ? Number(pcapFromMs) : null,
          toMs: pcapToMs.trim() ? Number(pcapToMs) : null,
        },
      });
      setPcapSummary(summary);
      setSelectedPacket(summary.packets[0] ?? null);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setPcapBusy(false);
    }
  };

  const loadEvents = async (overrides?: {
    node?: string;
    fromStep?: string;
    toStep?: string;
  }) => {
    const targetNode = overrides?.node ?? evNode;
    if (!manifest || !targetNode) return;
    const fromVal = overrides?.fromStep ?? evFromStep;
    const toVal = overrides?.toStep ?? evToStep;
    setEvBusy(true);
    try {
      const res = await getEventsFn({
        data: {
          cluster: manifest.id,
          node: targetNode,
          fromStep: fromVal.trim() ? Number(fromVal) : null,
          toStep: toVal.trim() ? Number(toVal) : null,
          limit: 600,
        },
      });
      setEventsData({
        total: res.total,
        truncated: res.truncated,
        events: res.events as Array<Record<string, unknown>>,
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setEvBusy(false);
    }
  };

  const applyTimestampMs = (ms: number) => {
    const rounded = Math.max(0, Math.round(ms));
    setForkAtMs(String(rounded));
    setInspectAtMs(String(rounded));
    setPinnedTimeNotice(`Pinned ${rounded} ms to Fork & Time-Travel Inspect`);
    setTimeout(() => setPinnedTimeNotice(null), 3000);
  };

  const loadPsAndFiles = async (dirPathOverride?: string) => {
    if (!manifest || !fsNode) return;
    const gen = fsGenRef.current;
    setFsBusy(true);
    const stepVal = fsStep.trim() ? Number(fsStep) : null;
    const p = dirPathOverride ?? filesPath;
    setFilesPath(p);
    try {
      const [ps, files] = await Promise.all([
        getPsFn({ data: { cluster: manifest.id, node: fsNode, step: stepVal, all: true } }),
        getFilesFn({ data: { cluster: manifest.id, node: fsNode, path: p, step: stepVal } }),
      ]);
      if (fsGenRef.current !== gen) return;
      setPsJson(ps);
      setFilesJson(files);
    } catch (err) {
      if (fsGenRef.current !== gen) return;
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      if (fsGenRef.current === gen) setFsBusy(false);
    }
  };

  const handleCat = async (targetPath: string) => {
    if (!manifest || !fsNode) return;
    const gen = fsGenRef.current;
    setCatPath(targetPath);
    setCatLoading(true);
    setCatText(null);
    const stepVal = fsStep.trim() ? Number(fsStep) : null;
    try {
      const res = await getCatFn({
        data: { cluster: manifest.id, node: fsNode, path: targetPath, step: stepVal },
      });
      if (fsGenRef.current !== gen) return;
      setCatText(res.found ? res.text : `Not found: ${res.error}`);
    } catch (err) {
      if (fsGenRef.current !== gen) return;
      setCatText(err instanceof Error ? err.message : String(err));
    } finally {
      if (fsGenRef.current === gen) setCatLoading(false);
    }
  };

  const handleOpenInspection = async () => {
    if (!manifest || !inspectNode) return;
    setInspectBusy(true);
    setError(null);
    try {
      const session = await openInspectionFn({
        data: {
          cluster: manifest.id,
          atMs: Number(inspectAtMs) || 0,
          forwards: [
            {
              node: inspectNode,
              guest_port: Number(inspectGuestPort) || 8080,
              host_port: inspectHostPort.trim() ? Number(inspectHostPort) : 0,
            },
          ],
          keepAlive: inspectKeepAlive,
        },
      });
      setInspections((prev) => [session, ...prev.filter((s) => s.id !== session.id)]);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setInspectBusy(false);
    }
  };

  const handleCloseInspection = async (id: number) => {
    try {
      await closeInspectionFn({ data: { id } });
      setInspections((prev) => prev.filter((s) => s.id !== id));
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleProbeForward = async (host: string, port: number) => {
    setProbeResponse("Probing forwarded endpoint...");
    try {
      const res = await probeForwardedPortFn({
        data: {
          host,
          port,
          mode: probeMode,
          httpPath: probePath,
          tcpPayload: probeTcpPayload,
        },
      });
      setProbeResponse(
        probeMode === "http"
          ? `HTTP ${res.status}\n${JSON.stringify(res.headers, null, 2)}\n\n${res.body}`
          : res.body || "(connected, empty response)",
      );
    } catch (err) {
      setProbeResponse(err instanceof Error ? err.message : String(err));
    }
  };

  const filteredLogs = logSearch.trim()
    ? logLines.filter((l) => l.line.toLowerCase().includes(logSearch.trim().toLowerCase()))
    : logLines;

  const filteredEvents =
    eventsData && evFilter.trim()
      ? eventsData.events.filter((e) =>
          JSON.stringify(e).toLowerCase().includes(evFilter.trim().toLowerCase()),
        )
      : (eventsData?.events ?? []);

  const hasDisplayNode = Boolean(manifest?.nodes.some((n) => n.display));
  const clusterNodeNames = manifest?.nodes.map((n) => n.name) ?? [];

  const cliContext: ForensicsCliContext = {
    clusterId,
    tab: activeTab,
    node:
      activeTab === "logs"
        ? logNode === "__all__"
          ? ""
          : logNode
        : activeTab === "events"
          ? evNode || clusterNodeNames[0] || "node0"
          : activeTab === "fs"
            ? fsNode || clusterNodeNames[0] || "node0"
            : clusterNodeNames[0] ?? "node0",
    logStep,
    netNode,
    netFaultsOnly,
    netDropsOnly,
    netFromMs,
    netToMs,
    pcapNode,
    pcapFromMs,
    pcapToMs,
    eventsFromStep: evFromStep,
    eventsToStep: evToStep,
    fsPath: filesPath,
    fsStep:
      fsStep.trim() ||
      String(manifest?.outcome?.nodes.find((n) => n.name === (fsNode || clusterNodeNames[0]))?.steps ?? ""),
    catPath,
    inspectAtMs,
    inspectNode,
    inspectPort: inspectGuestPort,
  };
  const currentCliCommand = buildForensicsCliCommand(cliContext);

  if (loading && !manifest) {
    return (
      <div className="p-8 font-mono text-xs text-muted-foreground">
        Loading cluster manifest {clusterId}...
      </div>
    );
  }

  return (
    <div className="space-y-5">
      {/* Top Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <Link to="/forensics" className={buttonVariants({ variant: "ghost", size: "xs" })}>
              <ArrowLeft className="h-3.5 w-3.5" />
              All Clusters
            </Link>
            <h1 className="text-xl font-bold tracking-tight">{manifest?.name ?? clusterId}</h1>
            {manifest ? (
              <Badge
                variant={
                  manifest.verdict?.state === "passed"
                    ? "pass"
                    : manifest.verdict?.state === "failed"
                      ? "fail"
                      : "warn"
                }
              >
                {manifest.verdict?.state ?? "unknown"}
              </Badge>
            ) : null}
            <span className="font-mono text-xs text-muted-foreground">{clusterId}</span>
            <Button
              size="xs"
              variant="ghost"
              className="h-6 px-1.5 text-muted-foreground"
              aria-label="Copy cluster ID"
              onClick={() => {
                void navigator.clipboard?.writeText(clusterId);
                setCopiedId(true);
                setTimeout(() => setCopiedId(false), 1500);
              }}
            >
              {copiedId ? (
                <Check className="h-3 w-3 text-emerald-400" />
              ) : (
                <Copy className="h-3 w-3" />
              )}
              {copiedId ? "Copied" : "Copy ID"}
            </Button>
          </div>
          {manifest ? (
            <p className="mt-1 font-mono text-[11px] text-muted-foreground">
              VT {formatNs(manifest.outcome?.cluster_ns)} | wall {formatMs(manifest.outcome?.wall_ms)}{" "}
              | seed={manifest.explore_branch?.seed ?? manifest.seed} sched=
              {manifest.explore_branch?.schedule ?? manifest.schedule}
              {manifest.explore_branch ? ` (depth=${manifest.explore_branch.depth})` : ""} | trace{" "}
              {shortHash(manifest.trace_hash, 16)} | {formatTimestamp(manifest.created)}
              {manifest.parent ? (
                <>
                  {" | "}
                  <Link
                    to="/forensics/$clusterId"
                    params={{ clusterId: manifest.parent.cluster }}
                    className="text-sky-400 hover:underline"
                  >
                    parent {shortHash(manifest.parent.cluster, 10)} @{" "}
                    {formatNs(manifest.parent.at_ns)}
                  </Link>
                </>
              ) : null}
            </p>
          ) : null}
        </div>
        {manifest ? (
          <div className="flex flex-wrap items-center gap-2">
            <Button
              size="xs"
              variant="outline"
              title={currentCliCommand}
              onClick={() => {
                void navigator.clipboard?.writeText(currentCliCommand);
                setCopiedCli(true);
                setTimeout(() => setCopiedCli(false), 1600);
              }}
            >
              {copiedCli ? (
                <Check className="h-3 w-3 text-emerald-400" />
              ) : (
                <Terminal className="h-3 w-3" />
              )}
              {copiedCli ? "Copied CLI" : "Copy as CLI"}
            </Button>
            <Button
              size="xs"
              variant="secondary"
              title="Copy structured markdown handoff (cluster ID, verdict, deep link, CLI commands)"
              onClick={() => {
                const url = !desktop && typeof window !== "undefined" ? window.location.href : "";
                void navigator.clipboard?.writeText(
                  buildAgentHandoffMarkdown(manifest, cliContext, url),
                );
                setCopiedHandoff(true);
                setTimeout(() => setCopiedHandoff(false), 1600);
              }}
            >
              {copiedHandoff ? (
                <Check className="h-3 w-3 text-emerald-400" />
              ) : (
                <Copy className="h-3 w-3" />
              )}
              {copiedHandoff ? "Copied Handoff" : "Copy Agent Handoff"}
            </Button>
          </div>
        ) : null}
      </div>

      {error ? (
        <div className="rounded-md border border-red-500/40 bg-red-500/10 px-3 py-2 font-mono text-xs text-red-300">
          {error}
        </div>
      ) : null}

      {pinnedTimeNotice ? (
        <div className="rounded-md border border-sky-500/40 bg-sky-500/10 px-3 py-2 font-mono text-xs text-sky-200">
          {pinnedTimeNotice}
        </div>
      ) : null}

      {/* Failure Reasons Banner */}
      {manifest?.verdict?.reasons && manifest.verdict.reasons.length > 0 ? (
        <div className="rounded-md border border-red-500/40 bg-red-500/10 p-3 font-mono text-xs text-red-200 space-y-1.5">
          <div className="font-semibold text-red-300">Failure Verdict Reasons</div>
          {manifest.verdict.reasons.map((r, i) => {
            const match = /^node\s+([a-zA-Z0-9_.-]+):(?:\s+step\s+(\d+):)?/.exec(r.trim());
            const reasonNode = match?.[1];
            const reasonStep = match?.[2] ? Number(match[2]) : null;
            return (
              <div key={i} className="flex flex-wrap items-center justify-between gap-2">
                <span className="break-words">- {r}</span>
                {reasonNode && clusterNodeNames.includes(reasonNode) ? (
                  <div className="flex items-center gap-1.5 shrink-0">
                    <Button
                      size="xs"
                      variant="outline"
                      className="h-5 border-red-400/35 bg-black/25 px-1.5 text-[10px] text-red-100 hover:bg-red-500/20"
                      onClick={() => {
                        setActiveTab("logs");
                        setLogNode(reasonNode);
                        void loadLogs(manifest, reasonNode);
                      }}
                    >
                      {reasonNode} logs
                    </Button>
                    {reasonStep != null ? (
                      <Button
                        size="xs"
                        variant="outline"
                        className="h-5 border-red-400/35 bg-black/25 px-1.5 text-[10px] text-red-100 hover:bg-red-500/20"
                        onClick={() => {
                          const fromS = String(Math.max(0, reasonStep - 40));
                          const toS = String(reasonStep + 10);
                          setActiveTab("events");
                          setEvNode(reasonNode);
                          setEvFromStep(fromS);
                          setEvToStep(toS);
                          void loadEvents({ node: reasonNode, fromStep: fromS, toStep: toS });
                        }}
                      >
                        events @{reasonStep}
                      </Button>
                    ) : null}
                  </div>
                ) : null}
              </div>
            );
          })}
        </div>
      ) : null}

      {/* Replay & Fork Controls Row */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        <Card className="lg:col-span-6">
          <CardHeader className="py-2.5">
            <CardTitle className="flex items-center gap-2">
              <RotateCcw className="h-3.5 w-3.5 text-[#ff632e]" />
              Bit-for-Bit Determinism Verification
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-3 p-3.5">
            <div className="flex flex-wrap items-end gap-2">
              <div className="w-40">
                <FieldLabel>Machine State Check</FieldLabel>
                <Select
                  value={replayMachine}
                  onChange={(e) => setReplayMachine(e.target.value as "every" | "last" | "none")}
                >
                  <option value="every">--machine every</option>
                  <option value="last">--machine last</option>
                  <option value="none">--machine none</option>
                </Select>
              </div>
              <Button size="sm" onClick={() => void handleReplay()} disabled={replayBusy}>
                <Play className="h-3.5 w-3.5" />
                {replayBusy ? "Replaying..." : "Verify Bit-for-Bit Replay"}
              </Button>
            </div>
            {replayResult ? (
              <div
                className={`rounded-md border p-2.5 font-mono text-xs ${
                  replayResult.identical
                    ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
                    : "border-red-500/40 bg-red-500/10 text-red-300"
                }`}
              >
                <div className="flex items-center gap-2 font-semibold">
                  {replayResult.identical ? (
                    <CheckCircle2 className="h-4 w-4" />
                  ) : (
                    <XCircle className="h-4 w-4" />
                  )}
                  {replayResult.identical ? "REPLAY IDENTICAL (BIT-FOR-BIT)" : "REPLAY DIVERGED"}
                </div>
                <div className="mt-1 text-[11px] tabular-nums">
                  events={replayResult.total_events} | net_events={replayResult.net_events} |
                  keyframes_compared={replayResult.keyframes_compared}
                </div>
                {!replayResult.identical ? (
                  <div className="mt-2 space-y-2">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-[10px] uppercase tracking-wider text-red-200/80">
                        Divergence Breakdown
                      </span>
                      <Button
                        size="xs"
                        variant="ghost"
                        className="h-5 px-1.5 text-[10px] text-red-200"
                        onClick={() => setShowRawReplayDiff((v) => !v)}
                      >
                        {showRawReplayDiff ? "Structured" : "Raw JSON"}
                      </Button>
                    </div>
                    {showRawReplayDiff ? (
                      <pre className="max-h-36 overflow-auto rounded bg-black/40 p-2 text-[10px]">
                        {JSON.stringify(
                          {
                            node_diffs: replayResult.node_diffs,
                            net_diff: replayResult.net_diff,
                            machine_diff: replayResult.machine_diff,
                          },
                          null,
                          2,
                        )}
                      </pre>
                    ) : (
                      <div className="space-y-1.5 text-[11px]">
                        {[
                          ...(Array.isArray(replayResult.node_diffs)
                            ? replayResult.node_diffs.map((d) => ({
                                category: "NODE",
                                meta: extractDiffMeta(d),
                              }))
                            : []),
                          ...(replayResult.net_diff
                            ? [{ category: "NETWORK", meta: extractDiffMeta(replayResult.net_diff) }]
                            : []),
                          ...(replayResult.machine_diff
                            ? [
                                {
                                  category: "MACHINE STATE",
                                  meta: extractDiffMeta(replayResult.machine_diff),
                                },
                              ]
                            : []),
                        ].map((item, idx) => (
                          <div
                            key={idx}
                            className="flex flex-wrap items-start justify-between gap-2 rounded border border-red-400/25 bg-black/35 px-2.5 py-1.5"
                          >
                            <div className="min-w-0 flex-1 space-y-0.5">
                              <Badge variant="fail" className="mr-1.5">
                                {item.category}
                              </Badge>
                              <span className="break-words text-red-100">{item.meta.summary}</span>
                            </div>
                            {item.meta.node && clusterNodeNames.includes(item.meta.node) ? (
                              <div className="flex items-center gap-1 shrink-0">
                                <Button
                                  size="xs"
                                  variant="outline"
                                  className="h-5 border-red-400/35 bg-black/25 px-1.5 text-[10px] text-red-100"
                                  onClick={() => {
                                    setActiveTab("logs");
                                    setLogNode(item.meta.node!);
                                    void loadLogs(manifest, item.meta.node!);
                                  }}
                                >
                                  {item.meta.node} logs
                                </Button>
                                {item.meta.step != null ? (
                                  <Button
                                    size="xs"
                                    variant="outline"
                                    className="h-5 border-red-400/35 bg-black/25 px-1.5 text-[10px] text-red-100"
                                    onClick={() => {
                                      const fromS = String(Math.max(0, item.meta.step! - 40));
                                      const toS = String(item.meta.step! + 10);
                                      setActiveTab("events");
                                      setEvNode(item.meta.node!);
                                      setEvFromStep(fromS);
                                      setEvToStep(toS);
                                      void loadEvents({
                                        node: item.meta.node!,
                                        fromStep: fromS,
                                        toStep: toS,
                                      });
                                    }}
                                  >
                                    events @{item.meta.step}
                                  </Button>
                                ) : null}
                              </div>
                            ) : null}
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                ) : null}
              </div>
            ) : null}
          </CardContent>
        </Card>

        <Card className="lg:col-span-6">
          <CardHeader className="py-2.5">
            <CardTitle className="flex items-center gap-2">
              <GitBranch className="h-3.5 w-3.5 text-[#ff632e]" />
              Fork Timeline From Virtual Timestamp
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-3 p-3.5">
            <div className="flex flex-wrap items-end gap-2">
              <div className="w-28">
                <FieldLabel>At VT (ms)</FieldLabel>
                <Input
                  type="number"
                  value={forkAtMs}
                  onChange={(e) => setForkAtMs(e.target.value)}
                />
              </div>
              <div className="w-28">
                <FieldLabel>New Schedule</FieldLabel>
                <Input
                  type="number"
                  value={forkSchedule}
                  onChange={(e) => setForkSchedule(e.target.value)}
                />
              </div>
              <div className="w-28">
                <FieldLabel>New Seed (opt)</FieldLabel>
                <Input
                  type="number"
                  placeholder="keep"
                  value={forkSeed}
                  onChange={(e) => setForkSeed(e.target.value)}
                />
              </div>
              <Button
                size="sm"
                variant="secondary"
                onClick={() => void handleFork()}
                disabled={forkBusy}
              >
                <GitBranch className="h-3.5 w-3.5" />
                {forkBusy ? "Forking..." : "Fork Cluster"}
              </Button>
            </div>
            {forkResult ? (
              <div className="flex items-center justify-between gap-2 rounded-md border border-sky-500/35 bg-sky-500/10 px-3 py-2 font-mono text-xs text-sky-200">
                <span>
                  Forked run {shortHash(String(forkResult.id ?? ""), 12)} (
                  {String(forkResult.verdict)})
                </span>
                {forkResult.id ? (
                  <Link
                    to="/forensics/$clusterId"
                    params={{ clusterId: String(forkResult.id) }}
                    className={buttonVariants({ variant: "default", size: "xs" })}
                  >
                    Open Fork -&gt;
                  </Link>
                ) : null}
              </div>
            ) : null}
          </CardContent>
        </Card>
      </div>

      {/* Node Outcomes Summary */}
      {manifest?.outcome?.nodes ? (
        <Card>
          <CardHeader className="py-2">
            <CardTitle>Node Outcomes ({manifest.outcome.nodes.length})</CardTitle>
            <span className="font-mono text-[10px] text-muted-foreground tabular-nums">
              tx={manifest.outcome.tx_frames} | delivered={manifest.outcome.delivered_frames} |
              dropped={manifest.outcome.dropped_frames} | partitions={manifest.outcome.partitions} |
              crashes={manifest.outcome.crashes} | restarts={manifest.outcome.restarts} |
              pauses={faultCountSummary.pauses} | clogs={faultCountSummary.clogs}
            </span>
          </CardHeader>
          <CardContent className="p-0 overflow-auto">
            <table className="w-full text-left font-mono text-[11px]">
              <thead className="border-b border-border bg-[#0e1118] text-[10px] uppercase text-muted-foreground">
                <tr>
                  <th className="px-3 py-2">Node</th>
                  <th className="px-3 py-2">IP / Role</th>
                  <th className="px-3 py-2">Verdict</th>
                  <th className="px-3 py-2 text-right">Exit Code</th>
                  <th className="px-3 py-2 text-right">Boots</th>
                  <th className="px-3 py-2 text-right">Steps</th>
                  <th className="px-3 py-2 text-right">Local VT</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border/60">
                {manifest.outcome.nodes.map((nr) => {
                  const meta = manifest.nodes.find((n) => n.name === nr.name);
                  return (
                    <tr key={nr.name}>
                      <td className="px-3 py-2 font-semibold text-foreground">{nr.name}</td>
                      <td className="px-3 py-2 text-muted-foreground">
                        {meta?.ip ?? "-"} ({nr.role})
                      </td>
                      <td className="px-3 py-2">
                        <Badge variant={nr.verdict?.state === "passed" ? "pass" : "fail"}>
                          {nr.verdict?.state ?? "unknown"}
                        </Badge>
                      </td>
                      <td
                        className="px-3 py-2 text-right tabular-nums"
                        title={nr.status != null ? `Raw wait status: ${nr.status}` : undefined}
                      >
                        {formatWaitStatus(nr.status)}
                      </td>
                      <td className="px-3 py-2 text-right tabular-nums">{nr.boot_count}</td>
                      <td className="px-3 py-2 text-right tabular-nums">{nr.steps}</td>
                      <td className="px-3 py-2 text-right tabular-nums">
                        {formatNs(nr.local_ns)}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </CardContent>
        </Card>
      ) : null}

      {/* Deep Forensics Tabs */}
      {manifest ? (
        <Card>
          <CardContent className="p-4">
            <Tabs value={activeTab} onValueChange={(v) => setActiveTab(String(v))}>
              <TabsList className="flex-wrap">
                <TabsTrigger value="logs">
                  <Terminal className="h-3.5 w-3.5" />
                  Node Logs
                </TabsTrigger>
                <TabsTrigger value="net" onClick={() => void loadNetEvents()}>
                  <Network className="h-3.5 w-3.5" />
                  Net &amp; Fault Timeline
                </TabsTrigger>
                <TabsTrigger value="pcap">
                  <Globe className="h-3.5 w-3.5" />
                  PCAP Inspector
                </TabsTrigger>
                <TabsTrigger value="events" onClick={() => void loadEvents()}>
                  <Activity className="h-3.5 w-3.5" />
                  Syscalls &amp; Events
                </TabsTrigger>
                <TabsTrigger value="fs" onClick={() => void loadPsAndFiles()}>
                  <FolderOpen className="h-3.5 w-3.5" />
                  Ps &amp; Files at Step
                </TabsTrigger>
                <TabsTrigger value="inspect">
                  <Radio className="h-3.5 w-3.5" />
                  Time-Travel Inspect ({inspections.filter((i) => i.cluster === manifest.id).length})
                </TabsTrigger>
                {hasDisplayNode ? (
                  <TabsTrigger value="display">
                    <Camera className="h-3.5 w-3.5" />
                    Framebuffer
                  </TabsTrigger>
                ) : null}
              </TabsList>

              {/* 1. Node Logs */}
              <TabsContent value="logs" className="space-y-3">
                <div className="flex flex-wrap items-end gap-2">
                  <div className="w-40">
                    <FieldLabel>Node</FieldLabel>
                    <Select
                      value={logNode}
                      onChange={(e) => {
                        setLogNode(e.target.value);
                        void loadLogs(manifest, e.target.value);
                      }}
                    >
                      <option value="__all__">All nodes</option>
                      {manifest.nodes.map((n) => (
                        <option key={n.name} value={n.name}>
                          {n.name}
                        </option>
                      ))}
                    </Select>
                  </div>
                  <div className="w-28">
                    <FieldLabel>Up to Step</FieldLabel>
                    <Input
                      type="number"
                      placeholder="end"
                      value={logStep}
                      onChange={(e) => setLogStep(e.target.value)}
                    />
                  </div>
                  <div className="flex-1 min-w-[200px]">
                    <FieldLabel>Filter Lines</FieldLabel>
                    <div className="relative">
                      <Input
                        className="pr-7"
                        placeholder="grep substring..."
                        value={logSearch}
                        onChange={(e) => setLogSearch(e.target.value)}
                      />
                      {logSearch ? (
                        <button
                          type="button"
                          aria-label="Clear log filter"
                          onClick={() => setLogSearch("")}
                          className="absolute right-2 top-2 rounded p-0.5 text-muted-foreground hover:text-foreground cursor-pointer"
                        >
                          <X className="h-3.5 w-3.5" />
                        </button>
                      ) : null}
                    </div>
                  </div>
                  <Button
                    size="sm"
                    variant="secondary"
                    onClick={() => void loadLogs(manifest)}
                    disabled={logBusy}
                  >
                    Reload Logs ({filteredLogs.length})
                  </Button>
                  <Button
                    size="sm"
                    variant="ghost"
                    disabled={filteredLogs.length === 0}
                    onClick={() => {
                      void navigator.clipboard?.writeText(
                        filteredLogs.map((l) => `[${l.node}] ${l.line}`).join("\n"),
                      );
                      setCopiedLogs(true);
                      setTimeout(() => setCopiedLogs(false), 1500);
                    }}
                  >
                    {copiedLogs ? (
                      <Check className="h-3.5 w-3.5 text-emerald-400" />
                    ) : (
                      <Copy className="h-3.5 w-3.5" />
                    )}
                    {copiedLogs ? "Copied" : "Copy"}
                  </Button>
                </div>
                <div className="h-96 overflow-auto rounded-md border border-border bg-[#08090d] p-3 font-mono text-[11px] leading-relaxed">
                  {filteredLogs.length === 0 ? (
                    <span className="text-muted-foreground">(No log lines captured.)</span>
                  ) : (
                    filteredLogs.map((entry, idx) => {
                      const nodeColors = [
                        "text-[#ff7847]",
                        "text-sky-400",
                        "text-emerald-400",
                        "text-amber-300",
                        "text-violet-400",
                      ];
                      const nodeIdx = Math.max(0, clusterNodeNames.indexOf(entry.node));
                      const nodeColor = nodeColors[nodeIdx % nodeColors.length];
                      return (
                        <div key={idx} className="flex gap-2.5 hover:bg-secondary/30">
                          <span className="w-8 shrink-0 text-right text-slate-600 select-none tabular-nums">
                            {idx + 1}
                          </span>
                          <span className={`w-20 shrink-0 truncate font-semibold ${nodeColor}`}>
                            [{entry.node}]
                          </span>
                          <span className="whitespace-pre-wrap break-words text-slate-200">
                            {entry.line}
                          </span>
                        </div>
                      );
                    })
                  )}
                </div>
              </TabsContent>

              {/* 2. Network & Fault Timeline */}
              <TabsContent value="net" className="space-y-3">
                <div className="flex flex-wrap items-end gap-3">
                  <div className="w-36">
                    <FieldLabel>Node Filter</FieldLabel>
                    <Select value={netNode} onChange={(e) => setNetNode(e.target.value)}>
                      <option value="all">all nodes</option>
                      {manifest.nodes.map((n) => (
                        <option key={n.name} value={n.name}>
                          {n.name}
                        </option>
                      ))}
                    </Select>
                  </div>
                  <div className="w-28">
                    <FieldLabel>From ms</FieldLabel>
                    <Input
                      type="number"
                      value={netFromMs}
                      onChange={(e) => setNetFromMs(e.target.value)}
                    />
                  </div>
                  <div className="w-28">
                    <FieldLabel>To ms</FieldLabel>
                    <Input
                      type="number"
                      value={netToMs}
                      onChange={(e) => setNetToMs(e.target.value)}
                    />
                  </div>
                  <div className="flex items-center gap-3 pb-1.5">
                    <Switch
                      checked={netFaultsOnly}
                      onCheckedChange={(v) => {
                        setNetFaultsOnly(v);
                        void loadNetEvents(v, netDropsOnly);
                      }}
                      label="Faults only"
                    />
                    <Switch
                      checked={netDropsOnly}
                      onCheckedChange={(v) => {
                        setNetDropsOnly(v);
                        void loadNetEvents(netFaultsOnly, v);
                      }}
                      label="Drops only"
                    />
                  </div>
                  <Button
                    size="sm"
                    variant="secondary"
                    onClick={() => void loadNetEvents()}
                    disabled={netBusy}
                  >
                    Query ({netEvents.length})
                  </Button>
                </div>

                <NetEventTable
                  events={netEvents}
                  nodeNames={clusterNodeNames}
                  onUseTimestampMs={applyTimestampMs}
                />
              </TabsContent>

              {/* 3. PCAP Capture & Inspector */}
              <TabsContent value="pcap" className="space-y-3">
                <div className="flex flex-wrap items-end gap-2">
                  <div className="w-36">
                    <FieldLabel>Node Filter</FieldLabel>
                    <Select value={pcapNode} onChange={(e) => setPcapNode(e.target.value)}>
                      <option value="all">all nodes</option>
                      {manifest.nodes.map((n) => (
                        <option key={n.name} value={n.name}>
                          {n.name}
                        </option>
                      ))}
                    </Select>
                  </div>
                  <div className="w-28">
                    <FieldLabel>From ms</FieldLabel>
                    <Input
                      type="number"
                      value={pcapFromMs}
                      onChange={(e) => setPcapFromMs(e.target.value)}
                    />
                  </div>
                  <div className="w-28">
                    <FieldLabel>To ms</FieldLabel>
                    <Input
                      type="number"
                      value={pcapToMs}
                      onChange={(e) => setPcapToMs(e.target.value)}
                    />
                  </div>
                  <Button size="sm" onClick={() => void handleExportPcap()} disabled={pcapBusy}>
                    <Globe className="h-3.5 w-3.5" />
                    {pcapBusy ? "Reconstructing PCAP..." : "Export & Inspect .pcap"}
                  </Button>
                  {pcapSummary ? (
                    <a
                      href={`/api/artifact?path=${encodeURIComponent(pcapSummary.path)}&download=1`}
                      className={buttonVariants({ variant: "secondary", size: "sm" })}
                    >
                      <Download className="h-3.5 w-3.5" />
                      Download .pcap ({formatBytes(pcapSummary.totalBytes)})
                    </a>
                  ) : null}
                </div>

                {pcapSummary ? (
                  <div className="grid grid-cols-1 gap-3 lg:grid-cols-12">
                    <div
                      tabIndex={0}
                      onKeyDown={(e) => {
                        if (!pcapSummary || pcapSummary.packets.length === 0) return;
                        const currIdx = pcapSummary.packets.findIndex(
                          (p) => p.index === selectedPacket?.index,
                        );
                        if (e.key === "ArrowDown") {
                          e.preventDefault();
                          const next =
                            pcapSummary.packets[
                              Math.min(pcapSummary.packets.length - 1, Math.max(0, currIdx + 1))
                            ];
                          if (next) setSelectedPacket(next);
                        } else if (e.key === "ArrowUp") {
                          e.preventDefault();
                          const prev = pcapSummary.packets[Math.max(0, currIdx - 1)];
                          if (prev) setSelectedPacket(prev);
                        }
                      }}
                      className="lg:col-span-7 h-80 overflow-auto rounded-md border border-border bg-[#08090d] focus:outline-none focus:ring-1 focus:ring-ring"
                    >
                      <table className="w-full text-left font-mono text-[11px]">
                        <thead className="sticky top-0 border-b border-border bg-[#0e1118] text-[10px] uppercase text-muted-foreground">
                          <tr>
                            <th className="whitespace-nowrap px-2.5 py-1.5">#</th>
                            <th className="whitespace-nowrap px-2.5 py-1.5">Cluster VT</th>
                            <th className="whitespace-nowrap px-2.5 py-1.5">Rel ms</th>
                            <th className="whitespace-nowrap px-2.5 py-1.5">Proto</th>
                            <th className="whitespace-nowrap px-2.5 py-1.5">Src -&gt; Dst</th>
                            <th className="whitespace-nowrap px-2.5 py-1.5 text-right">Len</th>
                            <th className="px-2.5 py-1.5">Info</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-border/50">
                          {pcapSummary.packets.map((pkt) => (
                            <tr
                              key={pkt.index}
                              onClick={() => setSelectedPacket(pkt)}
                              className={`cursor-pointer hover:bg-secondary/50 ${
                                selectedPacket?.index === pkt.index ? "bg-primary/15" : ""
                              }`}
                            >
                              <td className="px-2.5 py-1 tabular-nums text-muted-foreground">
                                {pkt.index}
                              </td>
                              <td className="px-2.5 py-1 tabular-nums text-sky-300 whitespace-nowrap">
                                {formatNs((pcapSummary.fromNs ?? 0) + pkt.tsMs * 1_000_000)}
                              </td>
                              <td className="px-2.5 py-1 tabular-nums text-muted-foreground">
                                +{pkt.tsMs.toFixed(2)}
                              </td>
                              <td className="px-2.5 py-1 whitespace-nowrap">
                                <Badge variant={pkt.protocol.startsWith("TCP") ? "default" : "info"}>
                                  {pkt.protocol}
                                </Badge>
                              </td>
                              <td className="px-2.5 py-1 whitespace-nowrap">
                                {pkt.srcIp} -&gt; {pkt.dstIp}
                              </td>
                              <td className="px-2.5 py-1 text-right tabular-nums">{pkt.length}</td>
                              <td
                                className="px-2.5 py-1 truncate max-w-[200px] text-slate-300"
                                title={pkt.summary}
                              >
                                {pkt.summary}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>

                    <div className="lg:col-span-5 rounded-md border border-border bg-[#0b0d13] p-3 font-mono text-[11px] space-y-2.5">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="text-xs font-semibold text-foreground">
                          Packet Detail ({pcapSummary.totalPackets} frames)
                        </span>
                        {selectedPacket ? (
                          <div className="flex items-center gap-1.5">
                            <span className="text-[10px] text-muted-foreground">
                              #{selectedPacket.index} · {selectedPacket.length} B
                            </span>
                            <Button
                              size="xs"
                              variant="outline"
                              className="h-5 px-1.5 text-[10px] text-sky-300"
                              onClick={() =>
                                applyTimestampMs(
                                  ((pcapSummary.fromNs ?? 0) + selectedPacket.tsMs * 1_000_000) /
                                    1_000_000,
                                )
                              }
                            >
                              Use in Fork/Inspect
                            </Button>
                          </div>
                        ) : null}
                      </div>
                      {selectedPacket ? (
                        <>
                          <div className="text-[10px] text-muted-foreground break-words">
                            MAC {selectedPacket.srcMac} -&gt; {selectedPacket.dstMac} (
                            {selectedPacket.etherType})
                          </div>
                          <div className="text-foreground break-words">{selectedPacket.summary}</div>
                          <div>
                            <div className="text-[10px] uppercase text-muted-foreground mb-1">
                              Hex &amp; ASCII (first 96 bytes)
                            </div>
                            <div className="overflow-x-auto rounded bg-black/55 p-2 text-[10px] leading-relaxed">
                              {formatHexAsciiRows(selectedPacket.hexPreview).map((row) => (
                                <div key={row.offset} className="flex gap-2.5 whitespace-pre">
                                  <span className="text-slate-500 select-none">{row.offset}</span>
                                  <span className="text-sky-200">
                                    {row.hexLeft}  {row.hexRight}
                                  </span>
                                  <span className="text-emerald-300 border-l border-border/60 pl-2">
                                    {row.ascii}
                                  </span>
                                </div>
                              ))}
                            </div>
                          </div>
                        </>
                      ) : (
                        <div className="text-muted-foreground">
                          Select a packet (or press Up/Down) to inspect bytes.
                        </div>
                      )}
                    </div>
                  </div>
                ) : (
                  <div className="rounded-md border border-border bg-[#090b10] p-6 text-center font-mono text-xs text-muted-foreground">
                    Click &quot;Export &amp; Inspect .pcap&quot; to reconstruct Ethernet frames by deterministic replay.
                  </div>
                )}
              </TabsContent>

              {/* 4. Syscalls & Events */}
              <TabsContent value="events" className="space-y-3">
                <div className="flex flex-wrap items-end gap-2">
                  <div className="w-36">
                    <FieldLabel>Node</FieldLabel>
                    <Select value={evNode} onChange={(e) => setEvNode(e.target.value)}>
                      {manifest.nodes.map((n) => (
                        <option key={n.name} value={n.name}>
                          {n.name}
                        </option>
                      ))}
                    </Select>
                  </div>
                  <div className="w-28">
                    <FieldLabel>From Step</FieldLabel>
                    <Input
                      type="number"
                      value={evFromStep}
                      onChange={(e) => setEvFromStep(e.target.value)}
                    />
                  </div>
                  <div className="w-28">
                    <FieldLabel>To Step</FieldLabel>
                    <Input
                      type="number"
                      value={evToStep}
                      onChange={(e) => setEvToStep(e.target.value)}
                    />
                  </div>
                  <div className="flex-1 min-w-[180px]">
                    <FieldLabel>Filter Events</FieldLabel>
                    <div className="relative">
                      <Input
                        className="pr-7"
                        placeholder="syscall / output / exec..."
                        value={evFilter}
                        onChange={(e) => setEvFilter(e.target.value)}
                      />
                      {evFilter ? (
                        <button
                          type="button"
                          aria-label="Clear event filter"
                          onClick={() => setEvFilter("")}
                          className="absolute right-2 top-2 rounded p-0.5 text-muted-foreground hover:text-foreground cursor-pointer"
                        >
                          <X className="h-3.5 w-3.5" />
                        </button>
                      ) : null}
                    </div>
                  </div>
                  <Button
                    size="sm"
                    variant="secondary"
                    onClick={() => void loadEvents()}
                    disabled={evBusy}
                  >
                    Load Events
                  </Button>
                </div>
                {eventsData ? (
                  <div className="flex items-center justify-between gap-2 font-mono text-[10px] text-muted-foreground">
                    <span>
                      Showing {filteredEvents.length} of {eventsData.total} events
                      {eventsData.truncated
                        ? " (capped at 600; narrow step range to inspect deeper)"
                        : ""}
                    </span>
                    <Button size="xs" variant="ghost" onClick={() => setShowRawEvents((v) => !v)}>
                      {showRawEvents ? "Structured View" : "Raw JSON"}
                    </Button>
                  </div>
                ) : null}
                {showRawEvents ? (
                  <pre className="h-80 overflow-auto rounded-md border border-border bg-[#08090d] p-2.5 font-mono text-[11px] text-slate-300">
                    {JSON.stringify(filteredEvents.slice(0, 300), null, 2)}
                  </pre>
                ) : (
                  <div className="h-80 overflow-auto rounded-md border border-border bg-[#08090d] p-2.5 font-mono text-[11px] space-y-1">
                    {filteredEvents.length === 0 ? (
                      <div className="p-4 text-center text-muted-foreground">
                        {eventsData
                          ? "No events match the current filter."
                          : "Click Load Events to inspect recorded guest syscalls and timeline events."}
                      </div>
                    ) : (
                      filteredEvents.map((ev, idx) => {
                        const fmt = formatGuestEvent(ev);
                        return (
                          <div
                            key={idx}
                            className="flex items-start gap-2 rounded px-1.5 py-0.5 hover:bg-secondary/40"
                          >
                            <span className="w-16 shrink-0 tabular-nums text-[#ff7847]">
                              step {String(ev.step ?? idx)}
                            </span>
                            <Badge variant={fmt.variant} className="shrink-0">
                              {fmt.tag}
                            </Badge>
                            <span className="min-w-0 flex-1 break-words text-slate-200">
                              {fmt.detail}
                            </span>
                          </div>
                        );
                      })
                    )}
                  </div>
                )}
              </TabsContent>

              {/* 5. Processes & Guest Files at Step */}
              <TabsContent value="fs" className="space-y-4">
                <div className="flex flex-wrap items-end gap-2">
                  <div className="w-36">
                    <FieldLabel>Node</FieldLabel>
                    <Select
                      value={fsNode}
                      onChange={(e) => {
                        fsGenRef.current += 1;
                        setFsNode(e.target.value);
                        setPsJson(null);
                        setFilesJson(null);
                        setCatPath("");
                        setCatText(null);
                        setCatLoading(false);
                      }}
                    >
                      {manifest.nodes.map((n) => (
                        <option key={n.name} value={n.name}>
                          {n.name}
                        </option>
                      ))}
                    </Select>
                  </div>
                  <div className="w-28">
                    <FieldLabel>At Step (opt)</FieldLabel>
                    <Input
                      type="number"
                      placeholder="last"
                      value={fsStep}
                      onChange={(e) => setFsStep(e.target.value)}
                    />
                  </div>
                  <div className="w-44">
                    <FieldLabel>Directory Path</FieldLabel>
                    <Input
                      value={filesPath}
                      onChange={(e) => setFilesPath(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter") void loadPsAndFiles();
                      }}
                    />
                  </div>
                  <Button
                    size="sm"
                    variant="secondary"
                    onClick={() => void loadPsAndFiles()}
                    disabled={fsBusy}
                  >
                    <Cpu className="h-3.5 w-3.5" />
                    {fsBusy ? "Seeking..." : "Inspect Ps & Files"}
                  </Button>
                  <div className="flex items-end gap-1.5">
                    <div className="w-44">
                      <FieldLabel>Cat File Path</FieldLabel>
                      <Input
                        value={catPath}
                        onChange={(e) => setCatPath(e.target.value)}
                        onKeyDown={(e) => {
                          if (e.key === "Enter" && catPath.trim()) {
                            void handleCat(catPath.trim());
                          }
                        }}
                        placeholder="/data/store.log"
                      />
                    </div>
                    <Button
                      size="sm"
                      onClick={() => catPath.trim() && void handleCat(catPath.trim())}
                    >
                      <FileText className="h-3.5 w-3.5" />
                      Cat
                    </Button>
                  </div>
                </div>

                <GuestPathBar
                  path={filesPath}
                  disabled={fsBusy}
                  onNavigate={(nextPath) => void loadPsAndFiles(nextPath)}
                />

                <ProcessTable data={psJson} />

                <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
                  <div className="h-64 overflow-auto rounded-md border border-border bg-[#08090d] p-2.5 font-mono text-[11px]">
                    {Array.isArray(filesJson?.entries) ? (
                      (filesJson.entries as Array<Record<string, unknown>>).map((entry, idx) => {
                        const rawName = String(entry.path ?? entry.name ?? "");
                        const fullPath = joinGuestPath(filesPath, rawName);
                        const kind = String(entry.kind ?? "file");
                        return (
                          <button
                            key={`${fullPath}-${idx}`}
                            type="button"
                            onClick={() =>
                              kind === "dir" || kind === "directory"
                                ? void loadPsAndFiles(fullPath)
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
                      })
                    ) : (
                      <pre className="text-slate-400">
                        {filesJson ? JSON.stringify(filesJson, null, 2) : "Directory listing."}
                      </pre>
                    )}
                  </div>
                  <pre className="h-64 overflow-auto rounded-md border border-border bg-[#08090d] p-2.5 font-mono text-[11px] text-emerald-200 whitespace-pre-wrap">
                    {catLoading
                      ? `Reading ${catPath} on ${fsNode}...`
                      : (catText ??
                        "Select a file or enter a path to read its contents at this step.")}
                  </pre>
                </div>
              </TabsContent>

              {/* 6. Time-Travel Port-Forwarded Inspection */}
              <TabsContent value="inspect" className="space-y-4">
                <div className="rounded-md border border-border bg-[#0b0d13] p-3.5 space-y-3">
                  <div className="font-mono text-xs font-semibold text-foreground">
                    Open Read-Only Time-Travel Fork
                  </div>
                  <div className="grid grid-cols-2 gap-2.5 md:grid-cols-5 items-end">
                    <div>
                      <FieldLabel>At VT (ms)</FieldLabel>
                      <Input
                        type="number"
                        value={inspectAtMs}
                        onChange={(e) => setInspectAtMs(e.target.value)}
                      />
                    </div>
                    <div>
                      <FieldLabel>Target Node</FieldLabel>
                      <Select value={inspectNode} onChange={(e) => setInspectNode(e.target.value)}>
                        {manifest.nodes.map((n) => (
                          <option key={n.name} value={n.name}>
                            {n.name} ({n.ip})
                          </option>
                        ))}
                      </Select>
                    </div>
                    <div>
                      <FieldLabel>Guest Port</FieldLabel>
                      <Input
                        type="number"
                        value={inspectGuestPort}
                        onChange={(e) => setInspectGuestPort(e.target.value)}
                      />
                    </div>
                    <div>
                      <FieldLabel>Host Port (0=auto)</FieldLabel>
                      <Input
                        type="number"
                        placeholder="auto"
                        value={inspectHostPort}
                        onChange={(e) => setInspectHostPort(e.target.value)}
                      />
                    </div>
                    <Button
                      size="sm"
                      onClick={() => void handleOpenInspection()}
                      disabled={inspectBusy}
                    >
                      <Radio className="h-3.5 w-3.5" />
                      {inspectBusy ? "Opening Fork..." : "Open Inspection"}
                    </Button>
                  </div>
                  <Switch
                    checked={inspectKeepAlive}
                    onCheckedChange={setInspectKeepAlive}
                    label="Keep service nodes alive even if driver exits after at_ms (--keep-alive)"
                  />
                </div>

                {/* Active Inspections */}
                {inspections.length > 0 ? (
                  <div className="space-y-3">
                    {inspections.map((sess) => (
                      <div
                        key={sess.id}
                        className="rounded-md border border-emerald-500/35 bg-[#0a0f0d] p-3.5 space-y-3"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex items-center gap-2 font-mono text-xs">
                            <Badge variant="pass">INSPECTION #{sess.id}</Badge>
                            <span className="text-foreground">
                              cluster {shortHash(sess.cluster, 10)} @ {sess.at_ms}ms VT
                            </span>
                            <Badge variant="outline">read-only fork</Badge>
                          </div>
                          <Button
                            size="xs"
                            variant="destructive"
                            onClick={() => void handleCloseInspection(sess.id)}
                          >
                            <Square className="h-3 w-3" />
                            Close Inspection
                          </Button>
                        </div>

                        {sess.forwards.map((fw) => (
                          <div
                            key={`${fw.host}:${fw.host_port}`}
                            className="rounded border border-border bg-[#0b0d13] p-3 space-y-2.5"
                          >
                            <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-xs">
                              <span className="text-emerald-300 font-semibold">
                                {fw.host}:{fw.host_port} -&gt; {fw.node} ({fw.guest_ip}:
                                {fw.guest_port})
                              </span>
                              <span className="text-[11px] text-muted-foreground">{fw.url}</span>
                            </div>

                            {/* Built-in Loopback HTTP/TCP Probe */}
                            <div className="flex flex-wrap items-center gap-1.5 font-mono text-[10px]">
                              <span className="text-muted-foreground">Presets:</span>
                              {[
                                { label: "TCP PING", mode: "tcp" as const, payload: "PING\\n" },
                                { label: "Redis INFO", mode: "tcp" as const, payload: "INFO\\r\\n" },
                                { label: "HTTP /", mode: "http" as const, path: "/" },
                                { label: "HTTP /health", mode: "http" as const, path: "/health" },
                              ].map((preset) => (
                                <button
                                  key={preset.label}
                                  type="button"
                                  onClick={() => {
                                    setProbeMode(preset.mode);
                                    if (preset.mode === "tcp" && preset.payload) {
                                      setProbeTcpPayload(preset.payload);
                                    }
                                    if (preset.mode === "http" && preset.path) {
                                      setProbePath(preset.path);
                                    }
                                  }}
                                  className="rounded border border-border bg-[#090b10] px-1.5 py-0.5 text-muted-foreground hover:border-primary/40 hover:text-foreground cursor-pointer"
                                >
                                  {preset.label}
                                </button>
                              ))}
                            </div>
                            <div className="flex flex-wrap items-end gap-2">
                              <div className="w-24">
                                <FieldLabel>Mode</FieldLabel>
                                <Select
                                  value={probeMode}
                                  onChange={(e) => setProbeMode(e.target.value as "http" | "tcp")}
                                >
                                  <option value="tcp">TCP</option>
                                  <option value="http">HTTP GET</option>
                                </Select>
                              </div>
                              {probeMode === "http" ? (
                                <div className="flex-1 min-w-[160px]">
                                  <FieldLabel>HTTP Path</FieldLabel>
                                  <Input
                                    value={probePath}
                                    onChange={(e) => setProbePath(e.target.value)}
                                    placeholder="/status"
                                  />
                                </div>
                              ) : (
                                <div className="flex-1 min-w-[160px]">
                                  <FieldLabel className="normal-case">
                                    TCP Payload (use \n for newline)
                                  </FieldLabel>
                                  <Input
                                    value={probeTcpPayload}
                                    onChange={(e) => setProbeTcpPayload(e.target.value)}
                                    placeholder="PING\n"
                                  />
                                </div>
                              )}
                              <Button
                                size="xs"
                                onClick={() => void handleProbeForward(fw.host, fw.host_port)}
                              >
                                <Send className="h-3 w-3" />
                                Probe Endpoint
                              </Button>
                            </div>
                          </div>
                        ))}
                      </div>
                    ))}

                    {probeResponse ? (
                      <pre className="max-h-56 overflow-auto rounded-md border border-border bg-[#08090d] p-3 font-mono text-[11px] text-emerald-200 whitespace-pre-wrap">
                        {probeResponse}
                      </pre>
                    ) : null}
                  </div>
                ) : (
                  <div className="rounded border border-border bg-[#090b10] p-4 font-mono text-xs text-muted-foreground">
                    No active time-travel inspection forks open.
                  </div>
                )}
              </TabsContent>

              {/* 7. Framebuffer / Display */}
              {hasDisplayNode ? (
                <TabsContent value="display" className="space-y-3">
                  <div className="flex flex-wrap gap-2">
                    {manifest.nodes
                      .filter((n) => n.display)
                      .map((n) => (
                        <React.Fragment key={n.name}>
                          <Button
                            size="xs"
                            disabled={displayBusy}
                            onClick={async () => {
                              setDisplayBusy(true);
                              try {
                                const res = await exportVideoFn({
                                  data: { cluster: manifest.id, node: n.name, ext: "png" },
                                });
                                setDisplayOutput({
                                  json: JSON.stringify(res, null, 2),
                                  mediaUrl: res.url,
                                });
                              } finally {
                                setDisplayBusy(false);
                              }
                            }}
                          >
                            Export PNG ({n.name})
                          </Button>
                          <Button
                            size="xs"
                            variant="secondary"
                            disabled={displayBusy}
                            onClick={async () => {
                              setDisplayBusy(true);
                              try {
                                const res = await exportFramesFn({
                                  data: { cluster: manifest.id, node: n.name },
                                });
                                setDisplayOutput({ json: JSON.stringify(res, null, 2) });
                              } finally {
                                setDisplayBusy(false);
                              }
                            }}
                          >
                            Build Frame Strip ({n.name})
                          </Button>
                        </React.Fragment>
                      ))}
                  </div>
                  {displayOutput?.mediaUrl ? (
                    <img
                      src={displayOutput.mediaUrl}
                      alt="Recorded framebuffer"
                      className="max-h-96 rounded border border-border"
                    />
                  ) : null}
                  {displayOutput?.json ? (
                    <pre className="rounded border border-border bg-[#08090d] p-3 font-mono text-[11px] text-slate-300">
                      {displayOutput.json}
                    </pre>
                  ) : null}
                </TabsContent>
              ) : null}
            </Tabs>
          </CardContent>
        </Card>
      ) : null}
    </div>
  );
}
