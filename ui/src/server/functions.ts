import { createServerFn } from "@tanstack/react-start";
import type {
  CampaignJob,
  ClusterManifest,
  DiskFaultConfig,
  ExploreConfig,
  HostEnvironment,
  InspectionSession,
  LiveSessionStatus,
  OciCachedImage,
  PcapSummary,
  ReplayReport,
  StandaloneRunEntry,
  WorkspaceSpecEntry,
} from "@/lib/types";

// ============================================================================
// 1. Host & Environment
// ============================================================================

export const getHostEnvironmentFn = createServerFn({ method: "GET", strict: false }).handler(
  async (): Promise<HostEnvironment> => {
    const [{ getFalsimPaths }, { runDoctor, computeDiskBreakdown, listOciCache, listStandaloneRuns }, { getGrpcBridge }] =
      await Promise.all([
        import("./falsim-env"),
        import("./cli-runner"),
        import("./grpc-client"),
      ]);

    const paths = getFalsimPaths();
    const [doctor, standaloneRuns] = await Promise.all([
      runDoctor(),
      listStandaloneRuns().catch(() => [] as StandaloneRunEntry[]),
    ]);
    const disk = computeDiskBreakdown();
    const ociImages = listOciCache();

    let grpcOk = false;
    let grpcAddress: string | null = null;
    let clusterCount = 0;

    try {
      const bridge = getGrpcBridge();
      const ping = await bridge.ping();
      grpcOk = ping.ok;
      grpcAddress = ping.address;
      const listRes = await bridge.callJson<{ clusters: ClusterManifest[] }>("ListClusters");
      clusterCount = Array.isArray(listRes.clusters) ? listRes.clusters.length : 0;
    } catch {
      grpcOk = false;
    }

    return {
      version: doctor.version,
      falsimBin: paths.falsimBin,
      kernelPath: paths.kernelPath,
      initrdPath: paths.initrdPath,
      falsimHome: paths.falsimHome,
      repoRoot: paths.repoRoot,
      grpcAddress,
      grpcOk,
      findings: doctor.findings,
      canRecord: doctor.canRecord,
      disk,
      ociImages,
      clusterCount,
      standaloneRunCount: standaloneRuns.length,
    };
  },
);

export const runGcFn = createServerFn({ method: "POST", strict: false }).handler(async () => {
  const { runGc } = await import("./cli-runner");
  return runGc();
});

export const listOciCacheFn = createServerFn({ method: "GET", strict: false }).handler(
  async (): Promise<OciCachedImage[]> => {
    const { listOciCache } = await import("./cli-runner");
    return listOciCache();
  },
);

export const pullImagesFn = createServerFn({ method: "POST", strict: false })
  .validator((d: { specPath?: string; images?: string[] }) => d)
  .handler(async ({ data }) => {
    const { getGrpcBridge } = await import("./grpc-client");
    const bridge = getGrpcBridge();
    const req: Record<string, unknown> = {};
    if (data.specPath && data.specPath.trim()) {
      req.spec_path = data.specPath.trim();
    }
    if (data.images && data.images.length > 0) {
      req.images = data.images.map((s) => s.trim()).filter(Boolean);
    }
    return bridge.callJson<{ images: unknown[] }>("PullImages", req, 300_000);
  });

// ============================================================================
// 2. Specs, Compose & Single Run
// ============================================================================

export const listWorkspaceSpecsFn = createServerFn({ method: "GET", strict: false }).handler(
  async (): Promise<WorkspaceSpecEntry[]> => {
    const { listWorkspaceSpecs } = await import("./cli-runner");
    return listWorkspaceSpecs();
  },
);

export const readSpecFileFn = createServerFn({ method: "POST", strict: false })
  .validator((d: { path: string; hydratePreset?: boolean }) => d)
  .handler(async ({ data }) => {
    const { readTextFileAtPath, hydratePresetSpec } = await import("./cli-runner");
    const { getFalsimPaths } = await import("./falsim-env");
    const res = readTextFileAtPath(data.path);
    const paths = getFalsimPaths();
    if (data.hydratePreset !== false && res.path.startsWith(paths.presetsDir)) {
      return { path: res.path, content: hydratePresetSpec(res.path) };
    }
    return res;
  });

export const saveSpecFileFn = createServerFn({ method: "POST", strict: false })
  .validator((d: { filename: string; content: string }) => d)
  .handler(async ({ data }) => {
    const { saveSpecFile } = await import("./cli-runner");
    return saveSpecFile(data.filename, data.content);
  });

export const fromComposeFn = createServerFn({ method: "POST", strict: false })
  .validator(
    (d: { path?: string; composeYaml?: string; outFilename?: string }) => d,
  )
  .handler(async ({ data }) => {
    const fs = await import("node:fs");
    const path = await import("node:path");
    const { getGrpcBridge } = await import("./grpc-client");
    const { getFalsimPaths } = await import("./falsim-env");
    const paths = getFalsimPaths();

    let composePath = data.path?.trim() ?? "";
    let ephemeralFile: string | null = null;
    if (!composePath && data.composeYaml?.trim()) {
      const yamlBody = /^\s*name\s*:/m.test(data.composeYaml)
        ? data.composeYaml
        : `name: compose-cluster\n${data.composeYaml}`;
      const tmpCompose = path.join(paths.uiTmpDir, `import-${Date.now()}-${process.pid}.compose.yml`);
      fs.writeFileSync(tmpCompose, yamlBody, "utf8");
      composePath = tmpCompose;
      ephemeralFile = tmpCompose;
    }
    if (!composePath) {
      throw new Error("Provide a Compose file path or paste Compose YAML");
    }

    const req: Record<string, unknown> = { path: composePath };
    if (data.outFilename && data.outFilename.trim()) {
      const clean = path.basename(data.outFilename.trim()).replace(/[^a-zA-Z0-9._-]/g, "_");
      const finalName = clean.endsWith(".json") ? clean : `${clean}.json`;
      req.out_path = path.join(paths.uiSpecsDir, finalName);
    }

    const bridge = getGrpcBridge();
    try {
      return await bridge.callJson<{ spec: unknown; out_path: string | null }>("FromCompose", req, 60_000);
    } finally {
      if (ephemeralFile && fs.existsSync(ephemeralFile)) {
        try {
          fs.unlinkSync(ephemeralFile);
        } catch {
          // Ignore temp cleanup errors.
        }
      }
    }
  });

export const runSpecOnceFn = createServerFn({ method: "POST", strict: false })
  .validator(
    (d: {
      specPath?: string;
      inlineSpecJson?: string;
      seed?: number;
      schedule?: number;
      maxVirtualMs?: number | null;
      memMib?: number | null;
      cores?: number | null;
      nemesis?: boolean;
      buggify?: boolean;
      keyframes?: boolean;
      wallTimeoutSecs?: number | null;
      forkWorkers?: number | null;
      forkCacheDir?: string | null;
      forkCacheKey?: string | null;
      noCache?: boolean;
      noLeafCache?: boolean;
      freshSeed?: number | null;
    }) => d,
  )
  .handler(async ({ data }) => {
    const fs = await import("node:fs");
    const path = await import("node:path");
    const { getGrpcBridge } = await import("./grpc-client");
    const { getFalsimPaths } = await import("./falsim-env");
    const { hydratePresetSpec } = await import("./cli-runner");
    const paths = getFalsimPaths();

    let resolvedPath = data.specPath?.trim() ?? "";
    let ephemeralFile: string | null = null;
    if (data.inlineSpecJson && data.inlineSpecJson.trim()) {
      const target = path.join(paths.uiTmpDir, `run-${Date.now()}-${process.pid}.json`);
      fs.writeFileSync(target, data.inlineSpecJson, "utf8");
      resolvedPath = target;
      ephemeralFile = target;
    } else if (resolvedPath) {
      const abs = path.isAbsolute(resolvedPath)
        ? resolvedPath
        : path.resolve(paths.repoRoot, resolvedPath);
      if (abs.startsWith(paths.presetsDir) && abs.endsWith(".json")) {
        const target = path.join(paths.uiTmpDir, `preset-run-${Date.now()}-${process.pid}.json`);
        fs.writeFileSync(target, hydratePresetSpec(abs), "utf8");
        resolvedPath = target;
        ephemeralFile = target;
      } else {
        resolvedPath = abs;
      }
    } else {
      throw new Error("RunSpec requires a spec path or inline JSON");
    }

    const req: Record<string, unknown> = {
      path: resolvedPath,
      seed: data.seed ?? 0,
      schedule: data.schedule ?? 0,
      nemesis_enabled: Boolean(data.nemesis),
      buggify: Boolean(data.buggify),
      keyframes: data.keyframes !== false,
      echo: false,
    };
    if (data.maxVirtualMs && data.maxVirtualMs > 0) req.max_virtual_ms = data.maxVirtualMs;
    if (data.memMib && data.memMib > 0) req.mem_mib = data.memMib;
    if (data.cores && data.cores > 0) req.cores = data.cores;
    if (data.wallTimeoutSecs && data.wallTimeoutSecs > 0) {
      req.wall_timeout_ms = data.wallTimeoutSecs * 1000;
    }
    if (data.forkWorkers && data.forkWorkers > 0) {
      req.fork_workers = Math.trunc(data.forkWorkers);
    }
    if (data.forkCacheDir && data.forkCacheDir.trim()) {
      req.fork_cache_dir = data.forkCacheDir.trim();
    }
    if (data.forkCacheKey && data.forkCacheKey.trim()) {
      req.fork_cache_key = data.forkCacheKey.trim();
    }
    if (data.noCache) {
      req.no_cache = true;
    }
    if (data.noLeafCache) {
      req.no_leaf_cache = true;
    }
    if (data.freshSeed !== undefined && data.freshSeed !== null && Number.isFinite(data.freshSeed)) {
      req.fresh_seed = Math.max(0, Math.trunc(data.freshSeed));
    }

    const bridge = getGrpcBridge();
    try {
      return await bridge.callJson<Record<string, unknown>>("RunSpec", req, 300_000);
    } finally {
      if (ephemeralFile && fs.existsSync(ephemeralFile)) {
        try {
          fs.unlinkSync(ephemeralFile);
        } catch {
          // Ignore temp cleanup errors.
        }
      }
    }
  });

// ============================================================================
// 3. Live Interactive Cluster Control
// ============================================================================

function normalizeLiveStatus(
  raw: Record<string, unknown>,
  checkpoints: string[],
  snapshots: string[],
  nemesisOverride?: boolean | null,
  grpcAddress?: string | null,
): LiveSessionStatus {
  const stats = (raw.stats ?? {}) as Record<string, unknown>;
  const rawNodes = Array.isArray(raw.nodes) ? (raw.nodes as Record<string, unknown>[]) : [];
  return {
    active: true,
    grpcAddress: grpcAddress ?? null,
    name: String(raw.name ?? "cluster"),
    cluster_ns: Number(raw.cluster_ns ?? 0),
    cluster_step: Number(raw.cluster_step ?? 0),
    nemesis_enabled:
      nemesisOverride != null ? nemesisOverride : Boolean(raw.nemesis_enabled),
    buggify_enabled: Boolean(raw.buggify_enabled),
    nodes: rawNodes.map((n) => ({
      name: String(n.name ?? ""),
      ip: String(n.ip ?? ""),
      role: String(n.role ?? "service"),
      crashed: Boolean(n.crashed),
      paused: Boolean(n.paused),
      exited: Boolean(n.exited),
      status: n.exit_code != null ? Number(n.exit_code) : null,
      steps: Number(n.step ?? n.steps ?? 0),
      local_ns: Number(n.local_ns ?? 0),
      boot_count: Number(n.boot_count ?? 1),
      display: Boolean(n.display),
    })),
    tx_frames: Number(stats.tx_frames ?? 0),
    delivered_frames: Number(stats.delivered_frames ?? 0),
    dropped_frames: Number(stats.dropped_frames ?? 0),
    partitions: Number(stats.partitions ?? 0),
    crashes: Number(stats.crashes ?? 0),
    restarts: Number(stats.restarts ?? 0),
    checkpoints: [...checkpoints],
    snapshots: [...snapshots],
    raw,
  };
}

export const getLiveStatusFn = createServerFn({ method: "GET", strict: false }).handler(
  async (): Promise<LiveSessionStatus> => {
    const { getGrpcBridge } = await import("./grpc-client");
    const bridge = getGrpcBridge();
    try {
      const raw = await bridge.callJson<Record<string, unknown>>("Status", {}, 15_000);
      return normalizeLiveStatus(
        raw,
        bridge.checkpoints,
        bridge.snapshots,
        bridge.sessionNemesisEnabled,
        bridge.getAddress(),
      );
    } catch {
      return {
        active: false,
        grpcAddress: bridge.getAddress(),
        cluster_ns: 0,
        cluster_step: 0,
        nodes: [],
        checkpoints: [],
        snapshots: [],
      };
    }
  },
);

export const startLiveClusterFn = createServerFn({ method: "POST", strict: false })
  .validator(
    (d: {
      specJson?: string;
      specPath?: string;
      seed?: number;
      schedule?: number;
      nemesis?: boolean;
      buggify?: boolean;
      keyframes?: boolean;
    }) => d,
  )
  .handler(async ({ data }): Promise<LiveSessionStatus> => {
    const { getGrpcBridge } = await import("./grpc-client");
    const { readTextFileAtPath, hydratePresetSpec } = await import("./cli-runner");
    const { getFalsimPaths } = await import("./falsim-env");
    const bridge = getGrpcBridge();
    const paths = getFalsimPaths();

    let specObj: Record<string, unknown>;
    if (data.specJson && data.specJson.trim()) {
      specObj = JSON.parse(data.specJson) as Record<string, unknown>;
    } else if (data.specPath && data.specPath.trim()) {
      const f = readTextFileAtPath(data.specPath.trim());
      if (f.path.endsWith(".yml") || f.path.endsWith(".yaml")) {
        const conv = await bridge.callJson<{ spec: Record<string, unknown> }>("FromCompose", {
          path: f.path,
        });
        specObj = conv.spec;
      } else {
        const content = f.path.startsWith(paths.presetsDir) ? hydratePresetSpec(f.path) : f.content;
        specObj = JSON.parse(content) as Record<string, unknown>;
      }
    } else {
      throw new Error("Provide a cluster spec JSON or path to start a live session");
    }

    const startParams: Record<string, unknown> = {
      ...specObj,
      seed: data.seed ?? 0,
      schedule: data.schedule ?? 0,
      nemesis_enabled: Boolean(data.nemesis),
      buggify: Boolean(data.buggify),
      keyframes: data.keyframes !== false,
      echo: false,
    };

    bridge.checkpoints = [];
    bridge.snapshots = [];
    bridge.sessionNemesisEnabled = Boolean(data.nemesis);
    const raw = await bridge.callJson<Record<string, unknown>>(
      "Start",
      { params_json: JSON.stringify(startParams) },
      180_000,
    );
    return normalizeLiveStatus(
      raw,
      bridge.checkpoints,
      bridge.snapshots,
      bridge.sessionNemesisEnabled,
      bridge.getAddress(),
    );
  });

export const startFromSnapshotFn = createServerFn({ method: "POST", strict: false })
  .validator((d: { path: string; name?: string }) => d)
  .handler(async ({ data }): Promise<LiveSessionStatus> => {
    const { getGrpcBridge } = await import("./grpc-client");
    const bridge = getGrpcBridge();
    bridge.checkpoints = [];
    bridge.snapshots = [];
    const req: Record<string, unknown> = { path: data.path, keyframes: true, echo: false };
    if (data.name && data.name.trim()) req.name = data.name.trim();
    const raw = await bridge.callJson<Record<string, unknown>>("StartFromSnapshot", req, 120_000);
    return normalizeLiveStatus(raw, bridge.checkpoints, bridge.snapshots, bridge.sessionNemesisEnabled, bridge.getAddress());
  });

export const advanceClusterFn = createServerFn({ method: "POST", strict: false })
  .validator((d: { ms?: number; untilMs?: number; wallTimeoutMs?: number }) => d)
  .handler(async ({ data }) => {
    const { getGrpcBridge } = await import("./grpc-client");
    const bridge = getGrpcBridge();
    const req: Record<string, unknown> = {};
    if (data.untilMs != null) req.until_ms = data.untilMs;
    else req.ms = data.ms ?? 100;
    req.wall_timeout_ms = data.wallTimeoutMs ?? 60_000;
    const adv = await bridge.callJson<Record<string, unknown>>("Advance", req, 120_000);
    const raw = await bridge.callJson<Record<string, unknown>>("Status");
    return {
      result: adv,
      status: normalizeLiveStatus(raw, bridge.checkpoints, bridge.snapshots, bridge.sessionNemesisEnabled, bridge.getAddress()),
    };
  });

export const waitSignalFn = createServerFn({ method: "POST", strict: false })
  .validator((d: { name: string; node?: string; timeoutMs?: number; fromStart?: boolean }) => d)
  .handler(async ({ data }) => {
    const { getGrpcBridge } = await import("./grpc-client");
    const bridge = getGrpcBridge();
    const req: Record<string, unknown> = {
      name: data.name,
      timeout_ms: data.timeoutMs ?? 10_000,
      from_start: Boolean(data.fromStart),
      wall_timeout_ms: 60_000,
      detect_deadlock: true,
    };
    if (data.node && data.node.trim()) req.node = data.node.trim();
    const res = await bridge.callJson<Record<string, unknown>>("WaitSignal", req, 90_000);
    const raw = await bridge.callJson<Record<string, unknown>>("Status");
    return {
      result: res,
      status: normalizeLiveStatus(raw, bridge.checkpoints, bridge.snapshots, bridge.sessionNemesisEnabled, bridge.getAddress()),
    };
  });

export const releaseBarrierFn = createServerFn({ method: "POST", strict: false })
  .validator((d: { name: string; node?: string; status?: number; body?: string }) => d)
  .handler(async ({ data }) => {
    const { getGrpcBridge } = await import("./grpc-client");
    const bridge = getGrpcBridge();
    const req: Record<string, unknown> = {
      name: data.name,
      status: data.status ?? 200,
      body: Buffer.from(data.body ?? "", "utf8"),
    };
    if (data.node) req.node = data.node;
    const res = await bridge.call("Release", req);
    const raw = await bridge.callJson<Record<string, unknown>>("Status");
    return {
      result: res,
      status: normalizeLiveStatus(raw, bridge.checkpoints, bridge.snapshots, bridge.sessionNemesisEnabled, bridge.getAddress()),
    };
  });

export const finishClusterFn = createServerFn({ method: "POST", strict: false })
  .validator((d: { verdict?: string; reason?: string }) => d)
  .handler(async ({ data }) => {
    const { getGrpcBridge } = await import("./grpc-client");
    const bridge = getGrpcBridge();
    const req: Record<string, unknown> = {};
    if (data.verdict && data.verdict !== "auto") req.verdict = data.verdict;
    if (data.reason && data.reason.trim()) req.reason = data.reason.trim();
    const res = await bridge.callJson<Record<string, unknown>>("Finish", req, 120_000);
    bridge.checkpoints = [];
    bridge.snapshots = [];
    bridge.sessionNemesisEnabled = null;
    return res;
  });

export const injectFaultFn = createServerFn({ method: "POST", strict: false })
  .validator(
    (d: {
      action:
        | "crash"
        | "restart"
        | "pause"
        | "resume"
        | "partition"
        | "heal"
        | "setLink"
        | "clogLink"
        | "unclogLink"
        | "clogNode"
        | "unclog"
        | "stepClock"
        | "setClockDrift"
        | "setDiskFaults"
        | "mountFiles"
        | "setNemesis"
        | "setBuggify";
      node?: string;
      a?: string[];
      b?: string[];
      symmetric?: boolean;
      from?: string;
      to?: string;
      latencyMs?: number;
      jitterMs?: number;
      dropPpm?: number;
      duplicatePpm?: number;
      bidirectional?: boolean;
      durationMs?: number;
      mode?: string;
      deltaMs?: number;
      driftPpm?: number;
      enabled?: boolean;
      diskFaults?: DiskFaultConfig;
      mounts?: Array<{ source: string; target: string; readOnly?: boolean }>;
    }) => d,
  )
  .handler(async ({ data }) => {
    const { getGrpcBridge } = await import("./grpc-client");
    const bridge = getGrpcBridge();
    let result: unknown;

    switch (data.action) {
      case "crash":
        result = await bridge.call("Crash", { node: data.node });
        break;
      case "restart":
        result = await bridge.call("Restart", { node: data.node });
        break;
      case "pause":
        result = await bridge.call("Pause", { node: data.node });
        break;
      case "resume":
        result = await bridge.call("Resume", { node: data.node });
        break;
      case "partition":
        result = await bridge.call("Partition", {
          a: data.a ?? [],
          b: data.b ?? [],
          has_b: Boolean(data.b && data.b.length > 0),
          symmetric: data.symmetric !== false,
        });
        break;
      case "heal":
        result = await bridge.call("Heal", {
          a: data.a ?? [],
          has_a: Boolean(data.a && data.a.length > 0),
          b: data.b ?? [],
          has_b: Boolean(data.b && data.b.length > 0),
        });
        break;
      case "setLink":
        result = await bridge.call("SetLink", {
          from: data.from,
          to: data.to,
          latency_ms: data.latencyMs,
          jitter_ms: data.jitterMs,
          drop_ppm: data.dropPpm,
          duplicate_ppm: data.duplicatePpm,
          bidirectional: data.bidirectional !== false,
        });
        break;
      case "clogLink":
        result = await bridge.call("ClogLink", {
          from: data.from,
          to: data.to,
          duration_ms: data.durationMs ?? 1000,
          bidirectional: data.bidirectional !== false,
        });
        break;
      case "unclogLink":
        result = await bridge.call("UnclogLink", {
          from: data.from,
          to: data.to,
          bidirectional: data.bidirectional !== false,
        });
        break;
      case "clogNode":
        result = await bridge.call("ClogNode", {
          node: data.node,
          duration_ms: data.durationMs ?? 1000,
          mode: data.mode ?? "all",
        });
        break;
      case "unclog":
        result = await bridge.call("Unclog", data.node ? { node: data.node } : {});
        break;
      case "stepClock":
        result = await bridge.call("StepClock", {
          node: data.node,
          delta_ms: data.deltaMs ?? 1000,
        });
        break;
      case "setClockDrift":
        result = await bridge.call("SetClockDrift", {
          node: data.node,
          drift_ppm: data.driftPpm ?? 0,
        });
        break;
      case "setDiskFaults": {
        const df = data.diskFaults!;
        result = await bridge.call("SetDiskFaults", {
          node: data.node,
          seed: df.seed ?? 0,
          read_latency_us: df.read_latency_us ?? 0,
          write_latency_us: df.write_latency_us ?? 0,
          flush_latency_us: df.flush_latency_us ?? 0,
          jitter_us: df.jitter_us ?? 0,
          partial_flush_on_crash_ppm: df.partial_flush_on_crash_ppm ?? 0,
          torn_write_on_crash_ppm: df.torn_write_on_crash_ppm ?? 0,
          io_error_ppm: df.io_error_ppm ?? 0,
        });
        break;
      }
      case "mountFiles": {
        const mounts = (data.mounts ?? []).map((m) => ({
          source: m.source,
          target: m.target,
          read_only: m.readOnly !== false,
        }));
        result = await bridge.call("MountFiles", {
          node: data.node,
          mounts,
        });
        break;
      }
      case "setNemesis":
        result = await bridge.call("SetNemesis", { enabled: Boolean(data.enabled) });
        bridge.sessionNemesisEnabled = Boolean(data.enabled);
        break;
      case "setBuggify":
        result = await bridge.call("SetBuggify", { enabled: Boolean(data.enabled) });
        break;
    }

    const raw = await bridge.callJson<Record<string, unknown>>("Status");
    return {
      result,
      status: normalizeLiveStatus(raw, bridge.checkpoints, bridge.snapshots, bridge.sessionNemesisEnabled, bridge.getAddress()),
    };
  });

export const sendInputFn = createServerFn({ method: "POST", strict: false })
  .validator((d: { node: string; text: string; appendNewline?: boolean }) => d)
  .handler(async ({ data }) => {
    const { getGrpcBridge } = await import("./grpc-client");
    const bridge = getGrpcBridge();
    const payload = data.appendNewline !== false ? `${data.text}\n` : data.text;
    return bridge.call("SendInput", {
      node: data.node,
      data: Buffer.from(payload, "utf8"),
    });
  });

export const checkpointActionFn = createServerFn({ method: "POST", strict: false })
  .validator(
    (d: {
      action: "checkpoint" | "rewind" | "snapshot" | "saveSnapshot" | "restore";
      name?: string;
      path?: string;
      branchJson?: string;
    }) => d,
  )
  .handler(async ({ data }) => {
    const path = await import("node:path");
    const { getGrpcBridge } = await import("./grpc-client");
    const { getFalsimPaths } = await import("./falsim-env");
    const bridge = getGrpcBridge();
    const paths = getFalsimPaths();

    let result: Record<string, unknown>;
    if (data.action === "checkpoint") {
      result = await bridge.call("Checkpoint", data.name ? { name: data.name } : {});
      const cpName = String(result.checkpoint ?? "");
      if (cpName && !bridge.checkpoints.includes(cpName)) bridge.checkpoints.push(cpName);
    } else if (data.action === "rewind") {
      const req: Record<string, unknown> = { checkpoint: data.name };
      if (data.branchJson && data.branchJson.trim()) req.branch_json = data.branchJson.trim();
      result = await bridge.call("Rewind", req);
    } else if (data.action === "snapshot") {
      result = await bridge.call("Snapshot", data.name ? { name: data.name } : {});
      const snapName = String(result.snapshot ?? "");
      if (snapName && !bridge.snapshots.includes(snapName)) bridge.snapshots.push(snapName);
    } else if (data.action === "saveSnapshot") {
      const outPath =
        data.path?.trim() ||
        path.join(paths.uiExportsDir, `snapshot-${Date.now()}.snap`);
      result = await bridge.call("SaveSnapshot", {
        path: outPath,
        ...(data.name ? { name: data.name } : {}),
      });
    } else {
      result = await bridge.call("Restore", { snapshot: data.name });
    }

    const raw = await bridge.callJson<Record<string, unknown>>("Status");
    return {
      result,
      status: normalizeLiveStatus(raw, bridge.checkpoints, bridge.snapshots, bridge.sessionNemesisEnabled, bridge.getAddress()),
    };
  });

export const getLiveCoverageFn = createServerFn({ method: "POST", strict: false })
  .validator((d: { node?: string }) => d)
  .handler(async ({ data }) => {
    const { getGrpcBridge } = await import("./grpc-client");
    const bridge = getGrpcBridge();
    const [coverage, probes, buggify, signals] = await Promise.all([
      bridge.callJson<Record<string, unknown>>("Coverage", data.node ? { node: data.node } : {}),
      bridge.call<{ probes: Record<string, number> }>("Probes", {}),
      bridge.call<{ sites: Record<string, boolean> }>("BuggifySites", {}),
      bridge.callJson<Record<string, unknown>>("Signals", { since: 0 }).catch(() => ({})),
    ]);
    return {
      coverage,
      probes: probes.probes ?? {},
      buggifySites: buggify.sites ?? {},
      signals,
    };
  });

export const getLiveDiskStatsFn = createServerFn({ method: "POST", strict: false })
  .validator((d: { node: string }) => d)
  .handler(async ({ data }) => {
    const { getGrpcBridge } = await import("./grpc-client");
    const bridge = getGrpcBridge();
    return bridge.callJson<Record<string, unknown>>("DiskStats", { node: data.node });
  });

export const captureScreenshotFn = createServerFn({ method: "POST", strict: false })
  .validator((d: { node: string; timestamp?: boolean; showInput?: boolean }) => d)
  .handler(async ({ data }) => {
    const path = await import("node:path");
    const { getGrpcBridge } = await import("./grpc-client");
    const { getFalsimPaths } = await import("./falsim-env");
    const paths = getFalsimPaths();
    const outPath = path.join(paths.uiExportsDir, `screen-${data.node}-${Date.now()}.png`);
    const bridge = getGrpcBridge();
    const res = await bridge.callJson<Record<string, unknown>>("Screenshot", {
      node: data.node,
      path: outPath,
      timestamp: data.timestamp !== false,
      show_input: data.showInput !== false,
    });
    return {
      ...res,
      path: outPath,
      url: `/api/artifact?path=${encodeURIComponent(outPath)}`,
    };
  });

// ============================================================================
// 4. Guided Exploration Campaigns & Reproducers
// ============================================================================

export const listCampaignsFn = createServerFn({ method: "GET", strict: false }).handler(
  async (): Promise<CampaignJob[]> => {
    const { getCampaignManager } = await import("./campaign-manager");
    return getCampaignManager().list();
  },
);

export const getCampaignFn = createServerFn({ method: "POST", strict: false })
  .validator((d: { id: string }) => d)
  .handler(async ({ data }): Promise<CampaignJob | null> => {
    const { getCampaignManager } = await import("./campaign-manager");
    return getCampaignManager().get(data.id);
  });

export const startCampaignFn = createServerFn({ method: "POST", strict: false })
  .validator((d: ExploreConfig) => d)
  .handler(async ({ data }): Promise<CampaignJob> => {
    const { getCampaignManager } = await import("./campaign-manager");
    return getCampaignManager().start(data);
  });

export const cancelCampaignFn = createServerFn({ method: "POST", strict: false })
  .validator((d: { id: string }) => d)
  .handler(async ({ data }): Promise<CampaignJob> => {
    const { getCampaignManager } = await import("./campaign-manager");
    return getCampaignManager().cancel(data.id);
  });

export const deleteCampaignFn = createServerFn({ method: "POST", strict: false })
  .validator((d: { id: string }) => d)
  .handler(async ({ data }) => {
    const { getCampaignManager } = await import("./campaign-manager");
    getCampaignManager().delete(data.id);
    return { ok: true };
  });

export const importCampaignReportFn = createServerFn({ method: "POST", strict: false })
  .validator(
    (d: { reportPath: string; label?: string; specPath?: string; reproPath?: string }) => d,
  )
  .handler(async ({ data }): Promise<CampaignJob> => {
    const { getCampaignManager } = await import("./campaign-manager");
    return getCampaignManager().importReport(data);
  });

export const replayReproducerFn = createServerFn({ method: "POST", strict: false })
  .validator((d: { path: string; record?: boolean; wallTimeoutSecs?: number }) => d)
  .handler(async ({ data }) => {
    const { getGrpcBridge } = await import("./grpc-client");
    const bridge = getGrpcBridge();
    const req: Record<string, unknown> = {
      path: data.path,
      record: Boolean(data.record),
    };
    if (data.wallTimeoutSecs && data.wallTimeoutSecs > 0) {
      req.wall_timeout_ms = data.wallTimeoutSecs * 1000;
    }
    return bridge.callJson<Record<string, unknown>>("ReplayReproducer", req, 300_000);
  });

export const minimizeReproducerFn = createServerFn({ method: "POST", strict: false })
  .validator(
    (d: { path: string; maxTrials?: number; jobs?: number; record?: boolean }) => d,
  )
  .handler(async ({ data }) => {
    const path = await import("node:path");
    const { getGrpcBridge } = await import("./grpc-client");
    const { getFalsimPaths } = await import("./falsim-env");
    const paths = getFalsimPaths();
    const outPath = path.join(paths.uiExportsDir, `minimized-${Date.now()}-repro.json`);
    const bridge = getGrpcBridge();
    const req: Record<string, unknown> = {
      path: data.path,
      out_path: outPath,
      record: Boolean(data.record),
    };
    if (data.maxTrials && data.maxTrials > 0) req.max_trials = data.maxTrials;
    if (data.jobs && data.jobs > 0) req.jobs = data.jobs;
    const res = await bridge.callJson<Record<string, unknown>>("MinimizeReproducer", req, 300_000);
    return { ...res, out_path: outPath };
  });

// ============================================================================
// 5. Time-Travel Forensics & Verification (Clusters + Standalone Runs)
// ============================================================================

export const listClustersFn = createServerFn({ method: "GET", strict: false }).handler(
  async (): Promise<ClusterManifest[]> => {
    const { getGrpcBridge } = await import("./grpc-client");
    const bridge = getGrpcBridge();
    const res = await bridge.callJson<{ clusters: ClusterManifest[] }>("ListClusters");
    const clusters = Array.isArray(res.clusters) ? res.clusters : [];
    return clusters.sort((a, b) => (b.created ?? 0) - (a.created ?? 0));
  },
);

export const showClusterFn = createServerFn({ method: "POST", strict: false })
  .validator((d: { cluster: string }) => d)
  .handler(async ({ data }): Promise<ClusterManifest> => {
    const { getGrpcBridge } = await import("./grpc-client");
    const bridge = getGrpcBridge();
    return bridge.callJson<ClusterManifest>("ShowCluster", { cluster: data.cluster });
  });

export const removeClustersFn = createServerFn({ method: "POST", strict: false })
  .validator((d: { clusters: string[] }) => d)
  .handler(async ({ data }) => {
    const { getGrpcBridge } = await import("./grpc-client");
    const bridge = getGrpcBridge();
    return bridge.call<{ removed: string[] }>("RemoveClusters", { clusters: data.clusters });
  });

export const pruneClustersFn = createServerFn({ method: "POST", strict: false })
  .validator(
    (d: {
      olderThanSecs?: number | null;
      keep?: number | null;
      name?: string | null;
      verdict?: string | null;
      invalid?: boolean;
      dryRun?: boolean;
    }) => d,
  )
  .handler(async ({ data }) => {
    const { getGrpcBridge } = await import("./grpc-client");
    const bridge = getGrpcBridge();
    const req: Record<string, unknown> = {
      invalid: Boolean(data.invalid),
      dry_run: Boolean(data.dryRun),
    };
    if (data.olderThanSecs && data.olderThanSecs > 0) req.older_than_secs = data.olderThanSecs;
    if (data.keep != null && data.keep >= 0) req.keep = data.keep;
    if (data.name && data.name.trim()) req.name = data.name.trim();
    if (data.verdict && data.verdict !== "all") req.verdict = data.verdict;
    return bridge.callJson<Record<string, unknown>>("PruneClusters", req);
  });

export const replayClusterFn = createServerFn({ method: "POST", strict: false })
  .validator((d: { cluster: string; machine?: "every" | "last" | "none" }) => d)
  .handler(async ({ data }): Promise<ReplayReport> => {
    const { getGrpcBridge } = await import("./grpc-client");
    const bridge = getGrpcBridge();
    return bridge.callJson<ReplayReport>(
      "Replay",
      { cluster: data.cluster, machine: data.machine ?? "every" },
      300_000,
    );
  });

export const forkClusterFn = createServerFn({ method: "POST", strict: false })
  .validator(
    (d: {
      cluster: string;
      atMs: number;
      schedule: number;
      seed?: number | null;
      keyframes?: boolean;
    }) => d,
  )
  .handler(async ({ data }) => {
    const { getGrpcBridge } = await import("./grpc-client");
    const bridge = getGrpcBridge();
    const req: Record<string, unknown> = {
      cluster: data.cluster,
      at_ms: data.atMs,
      schedule: data.schedule,
      keyframes: data.keyframes !== false,
      echo: false,
    };
    if (data.seed != null) req.seed = data.seed;
    return bridge.callJson<Record<string, unknown>>("Fork", req, 300_000);
  });

export const getLogsFn = createServerFn({ method: "POST", strict: false })
  .validator(
    (d: {
      node: string;
      cluster?: string;
      stream?: string;
      since?: number;
      step?: number | null;
    }) => d,
  )
  .handler(async ({ data }) => {
    const { getGrpcBridge } = await import("./grpc-client");
    const bridge = getGrpcBridge();
    const req: Record<string, unknown> = {
      node: data.node,
      since: data.since ?? 0,
    };
    if (data.cluster) req.cluster = data.cluster;
    if (data.stream) req.stream = data.stream;
    if (data.step != null) req.step = data.step;
    return bridge.call<{ lines: string[]; next_offset: number }>("Logs", req);
  });

export const getNetEventsFn = createServerFn({ method: "POST", strict: false })
  .validator(
    (d: {
      cluster?: string;
      node?: string;
      faults?: boolean;
      drops?: boolean;
      fromMs?: number | null;
      toMs?: number | null;
      since?: number;
    }) => d,
  )
  .handler(async ({ data }) => {
    const { getGrpcBridge } = await import("./grpc-client");
    const bridge = getGrpcBridge();
    const req: Record<string, unknown> = {
      since: data.since ?? 0,
      faults: Boolean(data.faults),
      drops: Boolean(data.drops),
    };
    if (data.cluster) req.cluster = data.cluster;
    if (data.node && data.node !== "all") req.node = data.node;
    if (data.fromMs != null) req.from_ms = data.fromMs;
    if (data.toMs != null) req.to_ms = data.toMs;
    return bridge.callJson<{ events: unknown[]; next_offset: number }>("NetEvents", req);
  });

export const exportAndParsePcapFn = createServerFn({ method: "POST", strict: false })
  .validator(
    (d: {
      cluster: string;
      node?: string | null;
      fromMs?: number | null;
      toMs?: number | null;
    }) => d,
  )
  .handler(async ({ data }): Promise<PcapSummary> => {
    const path = await import("node:path");
    const { getGrpcBridge } = await import("./grpc-client");
    const { getFalsimPaths } = await import("./falsim-env");
    const { parsePcapFile } = await import("./pcap-parser");

    const paths = getFalsimPaths();
    const outPath = path.join(paths.uiExportsDir, `capture-${data.cluster}-${Date.now()}.pcap`);
    const req: Record<string, unknown> = {
      cluster: data.cluster,
      path: outPath,
    };
    if (data.node && data.node !== "all") req.node = data.node;
    if (data.fromMs != null) req.from_ms = data.fromMs;
    if (data.toMs != null) req.to_ms = data.toMs;

    const bridge = getGrpcBridge();
    const stats = await bridge.callJson<{
      path: string;
      packets: number;
      bytes: number;
      from_ns: number;
      to_ns: number;
    }>("ExportPcap", req, 180_000);

    const packets = parsePcapFile(stats.path, 500);
    return {
      path: stats.path,
      totalPackets: stats.packets,
      totalBytes: stats.bytes,
      fromNs: stats.from_ns,
      toNs: stats.to_ns,
      packets,
    };
  });

export const getPsFn = createServerFn({ method: "POST", strict: false })
  .validator((d: { node: string; cluster?: string; step?: number | null; all?: boolean }) => d)
  .handler(async ({ data }) => {
    const { getGrpcBridge } = await import("./grpc-client");
    const bridge = getGrpcBridge();
    const req: Record<string, unknown> = {
      node: data.node,
      all: Boolean(data.all),
    };
    if (data.cluster) req.cluster = data.cluster;
    if (data.step != null) req.step = data.step;
    return bridge.callJson<Record<string, unknown>>("Ps", req);
  });

export const getEventsFn = createServerFn({ method: "POST", strict: false })
  .validator(
    (d: {
      node: string;
      cluster?: string;
      fromStep?: number | null;
      toStep?: number | null;
      limit?: number;
    }) => d,
  )
  .handler(async ({ data }) => {
    const { getGrpcBridge } = await import("./grpc-client");
    const bridge = getGrpcBridge();
    const req: Record<string, unknown> = { node: data.node };
    if (data.cluster) req.cluster = data.cluster;
    if (data.fromStep != null) req.from_step = data.fromStep;
    if (data.toStep != null) req.to_step = data.toStep;
    const res = await bridge.callJson<{ events: unknown[] }>("Events", req);
    const all = Array.isArray(res.events) ? res.events : [];
    const cap = data.limit ?? 500;
    return {
      total: all.length,
      truncated: all.length > cap,
      events: all.slice(0, cap),
    };
  });

export const getFilesFn = createServerFn({ method: "POST", strict: false })
  .validator((d: { node: string; path: string; cluster?: string; step?: number | null }) => d)
  .handler(async ({ data }) => {
    const { getGrpcBridge } = await import("./grpc-client");
    const bridge = getGrpcBridge();
    const req: Record<string, unknown> = {
      node: data.node,
      path: data.path || "/",
    };
    if (data.cluster) req.cluster = data.cluster;
    if (data.step != null) req.step = data.step;
    return bridge.callJson<Record<string, unknown>>("Files", req, 90_000);
  });

export const getCatFn = createServerFn({ method: "POST", strict: false })
  .validator((d: { node: string; path: string; cluster?: string; step?: number | null }) => d)
  .handler(async ({ data }) => {
    const { getGrpcBridge } = await import("./grpc-client");
    const bridge = getGrpcBridge();
    const req: Record<string, unknown> = {
      node: data.node,
      path: data.path,
    };
    if (data.cluster) req.cluster = data.cluster;
    if (data.step != null) req.step = data.step;
    const res = await bridge.call<{
      found: boolean;
      content: Buffer | Uint8Array;
      error: string;
      bytes_written: number;
    }>("Cat", req, 90_000);

    const buf = res.content ? Buffer.from(res.content) : Buffer.alloc(0);
    const maxBytes = 256 * 1024;
    const slice = buf.subarray(0, maxBytes);
    return {
      found: res.found,
      error: res.error,
      bytes: buf.length,
      truncated: buf.length > maxBytes,
      text: slice.toString("utf8"),
    };
  });

export const listInspectionsFn = createServerFn({ method: "GET", strict: false }).handler(
  async (): Promise<InspectionSession[]> => {
    const { getGrpcBridge } = await import("./grpc-client");
    const bridge = getGrpcBridge();
    return Array.from(bridge.inspections.values());
  },
);

export const openInspectionFn = createServerFn({ method: "POST", strict: false })
  .validator(
    (d: {
      cluster: string;
      atMs: number;
      forwards: Array<{ node: string; guest_port: number; host_port?: number }>;
      keepAlive?: boolean;
    }) => d,
  )
  .handler(async ({ data }): Promise<InspectionSession> => {
    const { getGrpcBridge } = await import("./grpc-client");
    const bridge = getGrpcBridge();
    const res = await bridge.call<{
      id: number;
      cluster: string;
      at_ms: number;
      read_only_fork: boolean;
      nodes: string[];
      forwards: InspectionSession["forwards"];
    }>(
      "OpenInspection",
      {
        cluster: data.cluster,
        at_ms: data.atMs,
        forwards: data.forwards.map((f) => ({
          node: f.node,
          guest_port: f.guest_port,
          host_port: f.host_port ?? 0,
        })),
        bind: "127.0.0.1",
        keep_alive: data.keepAlive !== false,
      },
      120_000,
    );
    const session: InspectionSession = {
      ...res,
      openedAt: Date.now(),
    };
    bridge.inspections.set(session.id, session);
    return session;
  });

export const closeInspectionFn = createServerFn({ method: "POST", strict: false })
  .validator((d: { id: number }) => d)
  .handler(async ({ data }) => {
    const { getGrpcBridge } = await import("./grpc-client");
    const bridge = getGrpcBridge();
    const res = await bridge.call<{ id: number; stopped: boolean }>("CloseInspection", {
      id: data.id,
    });
    bridge.inspections.delete(data.id);
    return res;
  });

export const probeForwardedPortFn = createServerFn({ method: "POST", strict: false })
  .validator(
    (d: {
      host: string;
      port: number;
      mode: "http" | "tcp";
      httpPath?: string;
      tcpPayload?: string;
    }) => d,
  )
  .handler(async ({ data }) => {
    if (data.host !== "127.0.0.1" && data.host !== "localhost") {
      throw new Error("Port probe is restricted to loopback addresses");
    }
    if (data.mode === "http") {
      const pathStr = data.httpPath?.startsWith("/") ? data.httpPath : `/${data.httpPath ?? ""}`;
      const url = `http://${data.host}:${data.port}${pathStr}`;
      const resp = await fetch(url, { signal: AbortSignal.timeout(5000) });
      const body = await resp.text();
      return {
        ok: resp.ok,
        status: resp.status,
        headers: Object.fromEntries(resp.headers.entries()),
        body: body.slice(0, 16_384),
      };
    }

    const net = await import("node:net");
    return new Promise<{ ok: boolean; status: number; headers: Record<string, string>; body: string }>(
      (resolve, reject) => {
        const socket = net.createConnection({ host: data.host, port: data.port });
        let out = "";
        const timer = setTimeout(() => {
          socket.destroy();
          resolve({ ok: true, status: 0, headers: {}, body: out });
        }, 1500);

        socket.on("connect", () => {
          if (data.tcpPayload) {
            socket.write(data.tcpPayload.replace(/\\r/g, "\r").replace(/\\n/g, "\n"));
          }
        });
        socket.on("data", (chunk: Buffer) => {
          out += chunk.toString("utf8");
          if (out.length >= 8192) {
            clearTimeout(timer);
            socket.end();
            resolve({ ok: true, status: 0, headers: {}, body: out });
          }
        });
        socket.on("end", () => {
          clearTimeout(timer);
          resolve({ ok: true, status: 0, headers: {}, body: out });
        });
        socket.on("error", (err) => {
          clearTimeout(timer);
          reject(err);
        });
      },
    );
  });

export const exportFramesFn = createServerFn({ method: "POST", strict: false })
  .validator((d: { cluster: string; node: string; fps?: number; maxWidth?: number }) => d)
  .handler(async ({ data }) => {
    const { getGrpcBridge } = await import("./grpc-client");
    const bridge = getGrpcBridge();
    return bridge.callJson<Record<string, unknown>>(
      "ExportFrames",
      {
        cluster: data.cluster,
        node: data.node,
        fps: data.fps ?? 10,
        max_width: data.maxWidth ?? 480,
        show_input: true,
      },
      180_000,
    );
  });

export const exportVideoFn = createServerFn({ method: "POST", strict: false })
  .validator(
    (d: { cluster: string; node: string; ext?: "mp4" | "gif" | "png"; fps?: number }) => d,
  )
  .handler(async ({ data }) => {
    const path = await import("node:path");
    const { getGrpcBridge } = await import("./grpc-client");
    const { getFalsimPaths } = await import("./falsim-env");
    const paths = getFalsimPaths();
    const ext = data.ext ?? "png";
    const outPath = path.join(paths.uiExportsDir, `video-${data.cluster}-${data.node}-${Date.now()}.${ext}`);
    const bridge = getGrpcBridge();
    const res = await bridge.callJson<Record<string, unknown>>(
      "ExportVideo",
      {
        cluster: data.cluster,
        node: data.node,
        path: outPath,
        fps: data.fps ?? 30,
        timestamp: true,
        show_input: true,
      },
      180_000,
    );
    return { ...res, url: `/api/artifact?path=${encodeURIComponent(outPath)}` };
  });

export const listStandaloneRunsFn = createServerFn({ method: "GET", strict: false }).handler(
  async (): Promise<StandaloneRunEntry[]> => {
    const { listStandaloneRuns } = await import("./cli-runner");
    return listStandaloneRuns();
  },
);

export const showStandaloneRunFn = createServerFn({ method: "POST", strict: false })
  .validator((d: { runId: string }) => d)
  .handler(async ({ data }) => {
    const { showStandaloneRun } = await import("./cli-runner");
    return showStandaloneRun(data.runId);
  });

export const replayStandaloneRunFn = createServerFn({ method: "POST", strict: false })
  .validator((d: { runId: string; machine?: "every" | "last" | "none" }) => d)
  .handler(async ({ data }) => {
    const { replayStandaloneRun } = await import("./cli-runner");
    return replayStandaloneRun(data.runId, data.machine ?? "every");
  });

export const diffRunsFn = createServerFn({ method: "POST", strict: false })
  .validator(
    (d: { left: string; right: string; file?: string | null; outputs?: boolean }) => d,
  )
  .handler(async ({ data }) => {
    const { diffRuns } = await import("./cli-runner");
    return diffRuns(data);
  });

export const blameFileFn = createServerFn({ method: "POST", strict: false })
  .validator((d: { left: string; right: string; filePath: string }) => d)
  .handler(async ({ data }) => {
    const { blameFile } = await import("./cli-runner");
    return blameFile(data);
  });

export const resolveClusterNodeDirFn = createServerFn({ method: "POST", strict: false })
  .validator((d: { cluster: string; node: string }) => d)
  .handler(async ({ data }) => {
    const path = await import("node:path");
    const { getFalsimPaths } = await import("./falsim-env");
    const paths = getFalsimPaths();
    return {
      nodeDir: path.join(paths.falsimHome, "clusters", data.cluster, "nodes", data.node),
    };
  });
