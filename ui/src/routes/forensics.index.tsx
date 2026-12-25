import * as React from "react";
import { createFileRoute, Link } from "@tanstack/react-router";
import {
  ArrowLeftRight,
  Check,
  CheckCircle2,
  Copy,
  GitCompare,
  History,
  RefreshCw,
  RotateCcw,
  Search,
  Terminal,
  Trash2,
} from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button, buttonVariants } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { FieldLabel, Input, Select } from "@/components/ui/input";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { formatMs, formatNs, formatTimestamp, shortHash } from "@/lib/utils";
import type { ClusterManifest, StandaloneRunEntry } from "@/lib/types";
import {
  blameFileFn,
  diffRunsFn,
  listClustersFn,
  listStandaloneRunsFn,
  removeClustersFn,
  replayStandaloneRunFn,
  resolveClusterNodeDirFn,
  showStandaloneRunFn,
} from "@/server/functions";

export const Route = createFileRoute("/forensics/")({
  component: ForensicsIndexPage,
});

function colorizeDiffLine(line: string): string {
  if (/^\s*(left|---|- )/i.test(line)) return "text-amber-300 bg-amber-500/8";
  if (/^\s*(right|\+\+\+|\+ )/i.test(line)) return "text-sky-300 bg-sky-500/8";
  if (/^(IDENTICAL|DIFFERS|exit=)/i.test(line)) return "text-foreground font-bold";
  if (/^\s*both\b/i.test(line)) return "text-slate-400";
  return "text-slate-200";
}

function ForensicsIndexPage() {
  const [clusters, setClusters] = React.useState<ClusterManifest[]>([]);
  const [standaloneRuns, setStandaloneRuns] = React.useState<StandaloneRunEntry[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState<string | null>(null);

  const [query, setQuery] = React.useState("");
  const [verdictFilter, setVerdictFilter] = React.useState("all");
  const [selectedIds, setSelectedIds] = React.useState<string[]>([]);
  const [removing, setRemoving] = React.useState(false);

  const [standaloneOutput, setStandaloneOutput] = React.useState<string | null>(null);
  const [standaloneBusy, setStandaloneBusy] = React.useState(false);

  const [activeTab, setActiveTab] = React.useState("clusters");
  const [copiedDiff, setCopiedDiff] = React.useState(false);

  // Diff & Blame state
  const [diffLeft, setDiffLeft] = React.useState("");
  const [diffRight, setDiffRight] = React.useState("");
  const [diffMode, setDiffMode] = React.useState<"events" | "outputs" | "file" | "blame">("events");
  const [diffFilePath, setDiffFilePath] = React.useState("");
  const [diffClusterLeft, setDiffClusterLeft] = React.useState("");
  const [diffNodeLeft, setDiffNodeLeft] = React.useState("");
  const [diffClusterRight, setDiffClusterRight] = React.useState("");
  const [diffNodeRight, setDiffNodeRight] = React.useState("");
  const [diffBusy, setDiffBusy] = React.useState(false);
  const [diffOutput, setDiffOutput] = React.useState<string | null>(null);

  const refresh = React.useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [cl, sr] = await Promise.all([
        listClustersFn(),
        listStandaloneRunsFn().catch(() => [] as StandaloneRunEntry[]),
      ]);
      setClusters(cl);
      setStandaloneRuns(sr);
      if (cl.length > 0 && !diffClusterLeft) {
        setDiffClusterLeft(cl[0]!.id);
        setDiffNodeLeft(cl[0]!.nodes[0]?.name ?? "");
        const second = cl[1] ?? cl[0]!;
        setDiffClusterRight(second.id);
        setDiffNodeRight(second.nodes[0]?.name ?? "");
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }, [diffClusterLeft]);

  React.useEffect(() => {
    void refresh();
  }, [refresh]);

  const filteredClusters = clusters.filter((c) => {
    if (verdictFilter !== "all" && c.verdict?.state !== verdictFilter) return false;
    if (query.trim()) {
      const q = query.trim().toLowerCase();
      return (
        c.id.toLowerCase().includes(q) ||
        c.name.toLowerCase().includes(q) ||
        c.nodes.some((n) => n.name.toLowerCase().includes(q))
      );
    }
    return true;
  });

  const toggleSelect = (id: string) => {
    setSelectedIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  };

  const handleRemoveSelected = async () => {
    if (selectedIds.length === 0) return;
    setRemoving(true);
    try {
      await removeClustersFn({ data: { clusters: selectedIds } });
      setSelectedIds([]);
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setRemoving(false);
    }
  };

  const handleFillNodePaths = async (
    leftCid = diffClusterLeft,
    leftNode = diffNodeLeft,
    rightCid = diffClusterRight,
    rightNode = diffNodeRight,
  ) => {
    if (!leftCid || !leftNode || !rightCid || !rightNode) return null;
    const [l, r] = await Promise.all([
      resolveClusterNodeDirFn({ data: { cluster: leftCid, node: leftNode } }),
      resolveClusterNodeDirFn({ data: { cluster: rightCid, node: rightNode } }),
    ]);
    setDiffLeft(l.nodeDir);
    setDiffRight(r.nodeDir);
    return { leftDir: l.nodeDir, rightDir: r.nodeDir };
  };

  const handleRunDiffOrBlame = async (leftOverride?: string, rightOverride?: string) => {
    const leftVal = (leftOverride ?? diffLeft).trim();
    const rightVal = (rightOverride ?? diffRight).trim();
    if (!leftVal || !rightVal) return;
    setDiffBusy(true);
    setDiffOutput(null);
    try {
      if (diffMode === "blame") {
        if (!diffFilePath.trim()) {
          throw new Error("Provide a guest file path for blame");
        }
        const res = await blameFileFn({
          data: { left: leftVal, right: rightVal, filePath: diffFilePath.trim() },
        });
        setDiffOutput(`exit=${res.code}\n\n${res.output}`);
      } else {
        const res = await diffRunsFn({
          data: {
            left: leftVal,
            right: rightVal,
            outputs: diffMode === "outputs",
            file: diffMode === "file" ? diffFilePath.trim() : null,
          },
        });
        setDiffOutput(
          `${res.identical ? "IDENTICAL (exit 0)" : `DIFFERS (exit ${res.code})`}\n\n${res.output || "(no output)"}`,
        );
      }
    } catch (err) {
      setDiffOutput(err instanceof Error ? err.message : String(err));
    } finally {
      setDiffBusy(false);
    }
  };

  const handleCompareSelected = async () => {
    if (selectedIds.length !== 2) return;
    const leftC = clusters.find((c) => c.id === selectedIds[0]);
    const rightC = clusters.find((c) => c.id === selectedIds[1]);
    if (!leftC || !rightC) return;
    const commonNode =
      leftC.nodes.find((ln) => rightC.nodes.some((rn) => rn.name === ln.name))?.name ??
      leftC.nodes[0]?.name ??
      "";
    const rightNode =
      rightC.nodes.find((rn) => rn.name === commonNode)?.name ?? rightC.nodes[0]?.name ?? "";
    setDiffClusterLeft(leftC.id);
    setDiffNodeLeft(commonNode);
    setDiffClusterRight(rightC.id);
    setDiffNodeRight(rightNode);
    setActiveTab("diff");
    const resolved = await handleFillNodePaths(leftC.id, commonNode, rightC.id, rightNode);
    if (resolved) {
      await handleRunDiffOrBlame(resolved.leftDir, resolved.rightDir);
    }
  };

  const leftClusterObj = clusters.find((c) => c.id === diffClusterLeft);
  const rightClusterObj = clusters.find((c) => c.id === diffClusterRight);

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-start justify-between gap-3 sm:flex-nowrap">
        <div className="min-w-0 flex-1">
          <h1 className="text-xl font-bold tracking-tight">
            Time-Travel Forensics &amp; Verification
          </h1>
          <p className="mt-1 font-mono text-xs text-muted-foreground">
            Inspect recorded clusters and standalone runs, verify bit-for-bit replay, trace faults, capture PCAPs, fork timelines, diff, and blame.
          </p>
        </div>
        <Button
          variant="outline"
          size="sm"
          className="shrink-0"
          onClick={() => void refresh()}
          disabled={loading}
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
          Refresh
        </Button>
      </div>

      {error ? (
        <div className="rounded-md border border-red-500/40 bg-red-500/10 px-3 py-2 font-mono text-xs text-red-300">
          {error}
        </div>
      ) : null}

      <Tabs value={activeTab} onValueChange={(v) => setActiveTab(String(v))}>
        <TabsList>
          <TabsTrigger value="clusters">
            <History className="h-3.5 w-3.5" />
            Recorded Clusters ({clusters.length})
          </TabsTrigger>
          <TabsTrigger value="standalone">
            <Terminal className="h-3.5 w-3.5" />
            Standalone Runs ({standaloneRuns.length})
          </TabsTrigger>
          <TabsTrigger value="diff">
            <GitCompare className="h-3.5 w-3.5" />
            Diff &amp; Blame
          </TabsTrigger>
        </TabsList>

        {/* Recorded Clusters */}
        <TabsContent value="clusters" className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <div className="relative w-64">
                <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-muted-foreground" />
                <Input
                  className="pl-8"
                  placeholder="Filter by name, id, or node..."
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                />
              </div>
              <Select
                className="w-36"
                value={verdictFilter}
                onChange={(e) => setVerdictFilter(e.target.value)}
              >
                <option value="all">all verdicts</option>
                <option value="passed">passed</option>
                <option value="failed">failed</option>
                <option value="unfinished">unfinished</option>
              </Select>
            </div>
            {selectedIds.length > 0 ? (
              <div className="flex flex-wrap items-center gap-2">
                {selectedIds.length === 2 ? (
                  <Button
                    size="sm"
                    onClick={() => void handleCompareSelected()}
                    disabled={diffBusy}
                  >
                    <GitCompare className="h-3.5 w-3.5" />
                    Compare Selected (Diff)
                  </Button>
                ) : null}
                <Button
                  size="sm"
                  variant="destructive"
                  onClick={() => void handleRemoveSelected()}
                  disabled={removing}
                >
                  <Trash2 className="h-3.5 w-3.5" />
                  Remove {selectedIds.length} Selected
                </Button>
              </div>
            ) : null}
          </div>

          <Card>
            <CardContent className="p-0 overflow-auto">
              {filteredClusters.length === 0 ? (
                <div className="p-8 text-center font-mono text-xs text-muted-foreground">
                  No recorded clusters match the current filter.
                </div>
              ) : (
                <table className="w-full text-left font-mono text-[11px]">
                  <thead className="border-b border-border bg-[#0e1118] text-[10px] uppercase text-muted-foreground">
                    <tr>
                      <th className="w-8 px-3 py-2.5">
                        <input
                          type="checkbox"
                          aria-label="Select all filtered clusters"
                          checked={
                            filteredClusters.length > 0 &&
                            filteredClusters.every((c) => selectedIds.includes(c.id))
                          }
                          onChange={(e) => {
                            if (e.target.checked) {
                              setSelectedIds(filteredClusters.map((c) => c.id));
                            } else {
                              setSelectedIds([]);
                            }
                          }}
                          className="accent-[#ff5627]"
                        />
                      </th>
                      <th className="whitespace-nowrap px-3 py-2.5">Cluster</th>
                      <th className="whitespace-nowrap px-3 py-2.5">Verdict</th>
                      <th className="whitespace-nowrap px-3 py-2.5">Nodes</th>
                      <th className="whitespace-nowrap px-3 py-2.5 text-right">Virtual Time</th>
                      <th className="whitespace-nowrap px-3 py-2.5 text-right">Wall</th>
                      <th className="whitespace-nowrap px-3 py-2.5 text-right">Packets / Faults</th>
                      <th className="whitespace-nowrap px-3 py-2.5">Seed / Sched</th>
                      <th className="whitespace-nowrap px-3 py-2.5">Created</th>
                      <th className="whitespace-nowrap px-3 py-2.5 text-right">Action</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border/60">
                    {filteredClusters.map((c) => (
                      <tr key={c.id} className="hover:bg-secondary/40">
                        <td className="px-3 py-2.5">
                          <input
                            type="checkbox"
                            aria-label={`Select cluster ${c.name} ${c.id}`}
                            checked={selectedIds.includes(c.id)}
                            onChange={() => toggleSelect(c.id)}
                            className="accent-[#ff5627]"
                          />
                        </td>
                        <td className="px-3 py-2.5">
                          <Link
                            to="/forensics/$clusterId"
                            params={{ clusterId: c.id }}
                            className="font-semibold text-foreground hover:text-[#ff7847]"
                          >
                            {c.name}
                          </Link>
                          <div className="flex flex-wrap items-center gap-1.5 text-[10px] text-muted-foreground">
                            <span>{shortHash(c.id, 16)}</span>
                            {c.parent ? (
                              <Badge variant="info">fork @ {formatNs(c.parent.at_ns)}</Badge>
                            ) : null}
                            {c.explore_branch ? (
                              <Badge variant="default">explore d={c.explore_branch.depth}</Badge>
                            ) : null}
                          </div>
                        </td>
                        <td className="px-3 py-2.5">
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
                        </td>
                        <td className="px-3 py-2.5 text-muted-foreground">
                          {c.nodes.map((n) => n.name).join(", ")}
                        </td>
                        <td className="px-3 py-2.5 whitespace-nowrap text-right tabular-nums text-foreground">
                          {formatNs(c.outcome?.cluster_ns)}
                        </td>
                        <td className="px-3 py-2.5 whitespace-nowrap text-right tabular-nums text-muted-foreground">
                          {formatMs(c.outcome?.wall_ms)}
                        </td>
                        <td className="px-3 py-2.5 whitespace-nowrap text-right tabular-nums text-muted-foreground">
                          {c.outcome
                            ? `${c.outcome.tx_frames}tx / ${c.outcome.partitions}p ${c.outcome.crashes}c`
                            : "-"}
                        </td>
                        <td className="px-3 py-2.5 whitespace-nowrap tabular-nums text-muted-foreground">
                          {c.seed} / {c.schedule}
                        </td>
                        <td className="px-3 py-2.5 whitespace-nowrap text-muted-foreground">
                          {formatTimestamp(c.created)}
                        </td>
                        <td className="px-3 py-2.5 whitespace-nowrap text-right">
                          <Link
                            to="/forensics/$clusterId"
                            params={{ clusterId: c.id }}
                            className={buttonVariants({ variant: "secondary", size: "xs" })}
                          >
                            Inspect -&gt;
                          </Link>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        {/* Standalone Runs */}
        <TabsContent value="standalone" className="space-y-3">
          <Card>
            <CardContent className="p-0 overflow-auto">
              {standaloneRuns.length === 0 ? (
                <div className="p-8 text-center font-mono text-xs text-muted-foreground">
                  No standalone single-VM runs in the local store.
                </div>
              ) : (
                <table className="w-full text-left font-mono text-[11px]">
                  <thead className="border-b border-border bg-[#0e1118] text-[10px] uppercase text-muted-foreground">
                    <tr>
                      <th className="px-3 py-2.5">ID</th>
                      <th className="px-3 py-2.5">Name</th>
                      <th className="px-3 py-2.5">Status</th>
                      <th className="px-3 py-2.5 text-right">Steps</th>
                      <th className="px-3 py-2.5 text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border/60">
                    {standaloneRuns.map((r) => (
                      <tr key={r.id} className="hover:bg-secondary/40">
                        <td className="px-3 py-2">{shortHash(r.id, 16)}</td>
                        <td className="px-3 py-2 font-semibold text-foreground">{r.name}</td>
                        <td className="px-3 py-2">
                          <Badge variant={r.status === "passed" ? "pass" : "warn"}>
                            {String(r.status ?? r.ending ?? "-")}
                          </Badge>
                        </td>
                        <td className="px-3 py-2 text-right tabular-nums">{r.steps ?? "-"}</td>
                        <td className="px-3 py-2 text-right space-x-1.5">
                          <Button
                            size="xs"
                            variant="outline"
                            disabled={standaloneBusy}
                            onClick={async () => {
                              setStandaloneBusy(true);
                              try {
                                const res = await showStandaloneRunFn({ data: { runId: r.id } });
                                setStandaloneOutput(JSON.stringify(res, null, 2));
                              } catch (err) {
                                setStandaloneOutput(String(err));
                              } finally {
                                setStandaloneBusy(false);
                              }
                            }}
                          >
                            Show
                          </Button>
                          <Button
                            size="xs"
                            variant="secondary"
                            disabled={standaloneBusy}
                            onClick={async () => {
                              setStandaloneBusy(true);
                              try {
                                const res = await replayStandaloneRunFn({
                                  data: { runId: r.id, machine: "every" },
                                });
                                setStandaloneOutput(
                                  `${res.identical ? "IDENTICAL" : "DIVERGED"} (exit ${res.code})\n\n${res.output}`,
                                );
                              } catch (err) {
                                setStandaloneOutput(String(err));
                              } finally {
                                setStandaloneBusy(false);
                              }
                            }}
                          >
                            <RotateCcw className="h-3 w-3" />
                            Replay
                          </Button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </CardContent>
          </Card>

          {standaloneOutput ? (
            <pre className="max-h-72 overflow-auto rounded-md border border-border bg-[#08090d] p-3 font-mono text-[11px] text-slate-200 whitespace-pre-wrap">
              {standaloneOutput}
            </pre>
          ) : null}
        </TabsContent>

        {/* Diff & Blame */}
        <TabsContent value="diff" className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <GitCompare className="h-3.5 w-3.5 text-[#ff632e]" />
                Compare Runs or Cluster Nodes (Diff &amp; Blame)
              </CardTitle>
            </CardHeader>
            <CardContent className="space-y-4">
              {/* Wide 2-row picker so cluster IDs never truncate */}
              {clusters.length > 0 ? (
                <div className="rounded-md border border-border bg-[#0b0d13] p-3.5 space-y-3">
                  <div className="flex items-center justify-between">
                    <span className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
                      Quick-pick Cluster Node Directories
                    </span>
                    <div className="flex items-center gap-2">
                      <Button
                        size="xs"
                        variant="outline"
                        onClick={() => {
                          setDiffClusterLeft(diffClusterRight);
                          setDiffNodeLeft(diffNodeRight);
                          setDiffClusterRight(diffClusterLeft);
                          setDiffNodeRight(diffNodeLeft);
                          setDiffLeft(diffRight);
                          setDiffRight(diffLeft);
                        }}
                      >
                        <ArrowLeftRight className="h-3 w-3" />
                        Swap
                      </Button>
                      <Button size="xs" variant="secondary" onClick={() => void handleFillNodePaths()}>
                        Fill Node Paths
                      </Button>
                    </div>
                  </div>
                  <div className="grid grid-cols-1 gap-3 xl:grid-cols-2">
                    <div className="grid grid-cols-4 gap-2">
                      <div className="col-span-3">
                        <FieldLabel>Left Cluster</FieldLabel>
                        <Select
                          value={diffClusterLeft}
                          onChange={(e) => {
                            const cid = e.target.value;
                            setDiffClusterLeft(cid);
                            const c = clusters.find((x) => x.id === cid);
                            setDiffNodeLeft(c?.nodes[0]?.name ?? "");
                          }}
                        >
                          {clusters.map((c) => (
                            <option key={c.id} value={c.id}>
                              {c.name} [{shortHash(c.id, 8)}] ({c.verdict?.state ?? "?"})
                            </option>
                          ))}
                        </Select>
                      </div>
                      <div>
                        <FieldLabel>Left Node</FieldLabel>
                        <Select
                          value={diffNodeLeft}
                          onChange={(e) => setDiffNodeLeft(e.target.value)}
                        >
                          {(leftClusterObj?.nodes ?? []).map((n) => (
                            <option key={n.name} value={n.name}>
                              {n.name}
                            </option>
                          ))}
                        </Select>
                      </div>
                    </div>

                    <div className="grid grid-cols-4 gap-2">
                      <div className="col-span-3">
                        <FieldLabel>Right Cluster</FieldLabel>
                        <Select
                          value={diffClusterRight}
                          onChange={(e) => {
                            const cid = e.target.value;
                            setDiffClusterRight(cid);
                            const c = clusters.find((x) => x.id === cid);
                            setDiffNodeRight(c?.nodes[0]?.name ?? "");
                          }}
                        >
                          {clusters.map((c) => (
                            <option key={c.id} value={c.id}>
                              {c.name} [{shortHash(c.id, 8)}] ({c.verdict?.state ?? "?"})
                            </option>
                          ))}
                        </Select>
                      </div>
                      <div>
                        <FieldLabel>Right Node</FieldLabel>
                        <Select
                          value={diffNodeRight}
                          onChange={(e) => setDiffNodeRight(e.target.value)}
                        >
                          {(rightClusterObj?.nodes ?? []).map((n) => (
                            <option key={n.name} value={n.name}>
                              {n.name}
                            </option>
                          ))}
                        </Select>
                      </div>
                    </div>
                  </div>
                </div>
              ) : null}

              <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                <div>
                  <FieldLabel>Left Run ID or Node Directory</FieldLabel>
                  <Input
                    value={diffLeft}
                    onChange={(e) => setDiffLeft(e.target.value)}
                    placeholder="run id or /path/to/clusters/<id>/nodes/<node>"
                  />
                </div>
                <div>
                  <FieldLabel>Right Run ID or Node Directory</FieldLabel>
                  <Input
                    value={diffRight}
                    onChange={(e) => setDiffRight(e.target.value)}
                    placeholder="run id or /path/to/clusters/<id>/nodes/<node>"
                  />
                </div>
              </div>

              <div className="flex flex-wrap items-end gap-3">
                <div className="w-60">
                  <FieldLabel>Comparison Mode</FieldLabel>
                  <Select
                    value={diffMode}
                    onChange={(e) =>
                      setDiffMode(e.target.value as "events" | "outputs" | "file" | "blame")
                    }
                  >
                    <option value="events">diff (syscall events)</option>
                    <option value="outputs">diff --outputs</option>
                    <option value="file">diff --file</option>
                    <option value="blame">blame (file writer)</option>
                  </Select>
                </div>
                {diffMode === "file" || diffMode === "blame" ? (
                  <div className="flex-1 min-w-[200px]">
                    <FieldLabel>Guest File Path</FieldLabel>
                    <Input
                      value={diffFilePath}
                      onChange={(e) => setDiffFilePath(e.target.value)}
                      placeholder="/data/store.log"
                    />
                  </div>
                ) : null}
                <Button
                  size="sm"
                  onClick={() => {
                    if (!diffLeft.trim() || !diffRight.trim()) {
                      void handleFillNodePaths().then((res) => {
                        if (res) void handleRunDiffOrBlame(res.leftDir, res.rightDir);
                      });
                    } else {
                      void handleRunDiffOrBlame();
                    }
                  }}
                  disabled={
                    diffBusy ||
                    ((!diffLeft.trim() || !diffRight.trim()) &&
                      (!diffClusterLeft || !diffClusterRight))
                  }
                >
                  <CheckCircle2 className="h-3.5 w-3.5" />
                  {diffBusy ? "Comparing..." : diffMode === "blame" ? "Run Blame" : "Run Diff"}
                </Button>
              </div>

              {diffOutput ? (
                <div className="space-y-1.5">
                  <div className="flex justify-end">
                    <Button
                      size="xs"
                      variant="ghost"
                      onClick={() => {
                        void navigator.clipboard?.writeText(diffOutput);
                        setCopiedDiff(true);
                        setTimeout(() => setCopiedDiff(false), 1500);
                      }}
                    >
                      {copiedDiff ? (
                        <Check className="h-3 w-3 text-emerald-400" />
                      ) : (
                        <Copy className="h-3 w-3" />
                      )}
                      {copiedDiff ? "Copied Diff" : "Copy Diff"}
                    </Button>
                  </div>
                  <div className="max-h-96 overflow-auto rounded-md border border-border bg-[#08090d] p-3 font-mono text-[11px] leading-relaxed">
                    {diffOutput.split("\n").map((line, i) => (
                      <div
                        key={i}
                        className={`whitespace-pre-wrap px-1.5 py-0.5 rounded-xs ${colorizeDiffLine(line)}`}
                      >
                        {line || " "}
                      </div>
                    ))}
                  </div>
                </div>
              ) : null}
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>
    </div>
  );
}
