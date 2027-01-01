import type { ExploreFailureGroup } from "../../../sdk/ts/sdk/src/types";

export interface DoctorFinding {
  level: "ok" | "warn" | "fail";
  topic: string;
  text: string;
}

export interface DiskBreakdown {
  stagingBytes: number;
  clustersBytes: number;
  imagesBytes: number;
  storeBytes: number;
  ociCacheBytes: number;
  totalBytes: number;
}

export interface OciCachedImage {
  reference: string;
  digest: string;
  platform: string;
  erofsPath: string;
  erofsBytes: number;
  erofsLayers: number;
  entrypoint: string[];
  cmd: string[];
  env: string[];
  workingDir: string | null;
  user: string | null;
  cachedAt: string | null;
}

export interface HostEnvironment {
  version: string;
  falsimBin: string;
  kernelPath: string | null;
  initrdPath: string | null;
  falsimHome: string;
  repoRoot: string;
  grpcAddress: string | null;
  grpcOk: boolean;
  findings: DoctorFinding[];
  canRecord: boolean;
  disk: DiskBreakdown;
  ociImages: OciCachedImage[];
  clusterCount: number;
  singleNodeCount: number;
}

export interface NodeFileSpec {
  path: string;
  contents: string;
}

export interface LinkSpecFile {
  from: string;
  to: string;
  latency_ms?: number | null;
  latency_us?: number | null;
  jitter_ms?: number | null;
  jitter_us?: number | null;
  drop_ppm?: number | null;
}

export interface NetworkSpecFile {
  subnet?: string | null;
  latency_ms?: number | null;
  latency_us?: number | null;
  jitter_ms?: number | null;
  jitter_us?: number | null;
  drop_ppm?: number | null;
  duplicate_ppm?: number | null;
  links?: LinkSpecFile[];
}

export interface FaultSpecFile {
  after_signal?: string;
  after_probe?: string;
  until_ms?: number;
  io_error_ppm?: number;
  at_ms: number;
  kind: string;
  groups?: string[][];
  blocked?: [string, string][];
  node?: string | null;
}

export interface NemesisSpecFile {
  tick_ms?: number;
  partition_prob_ppm?: number;
  heal_prob_ppm?: number;
  crash_prob_ppm?: number;
  restart_prob_ppm?: number;
  max_crashed?: number;
  clog_prob_ppm?: number;
  pause_prob_ppm?: number;
  asymmetric_partition_prob_ppm?: number;
  clock_step_prob_ppm?: number;
  max_clock_step_ms?: number;
  clock_drift_prob_ppm?: number;
  max_clock_drift_ppm?: number;
  protect_nodes?: string[];
}

export interface NodeSpecFile {
  name: string;
  ip?: string | null;
  root?: string | null;
  packages?: string[];
  image?: string | null;
  entrypoint?: string[] | null;
  cwd?: string | null;
  command?: string[];
  env?: string[];
  uid?: number | null;
  gid?: number | null;
  mem_mib?: number | null;
  cores?: number | null;
  clock_skew_ms?: number;
  clock_drift_ppm?: number;
  role?: string | null;
  zone?: string | null;
  rack?: string | null;
  dc?: string | null;
  display?: boolean;
  display_width?: number | null;
  display_height?: number | null;
  disk_mib?: number | null;
  disk_image?: string | null;
  disk_mount?: string | null;
  nested_kvm?: boolean;
  files?: NodeFileSpec[];
  mounts?: Array<{source: string; target: string; read_only?: boolean}>;
}

export interface ClusterSpecFile {
  name: string;
  mem_mib?: number | null;
  cores?: number | null;
  stop_when?: string | null;
  max_virtual_ms?: number | null;
  slice_us?: number | null;
  packages?: string[];
  network?: NetworkSpecFile;
  faults?: FaultSpecFile[];
  nemesis?: NemesisSpecFile | null;
  nodes: NodeSpecFile[];
}

export interface WorkspaceSpecEntry {
  name: string;
  path: string;
  kind: "json" | "compose" | "preset";
  source: "saved" | "fixture" | "preset" | "example";
  description?: string;
}

export interface ClusterVerdict {
  state: "passed" | "failed" | "unfinished" | string;
  reasons?: string[];
}

export interface ClusterNodeResult {
  name: string;
  role: string;
  steps: number;
  local_ns: number;
  boot_count: number;
  status: number | null;
  verdict: ClusterVerdict;
}

export interface ClusterRunOutcome {
  stop: string;
  cluster_ns: number;
  cluster_step: number;
  wall_ms: number;
  nodes: ClusterNodeResult[];
  tx_frames: number;
  delivered_frames: number;
  dropped_frames: number;
  duplicated_frames: number;
  partitions: number;
  crashes: number;
  restarts: number;
}

export interface ClusterNodeManifest {
  name: string;
  ip: string;
  role: string;
  zone?: string | null;
  rack?: string | null;
  dc?: string | null;
  clock_skew_ns: number;
  clock_drift_ppm: number;
  display: boolean;
  display_width?: number | null;
  display_height?: number | null;
  disk_mib?: number | null;
  disk_mount?: string | null;
  nested_kvm: boolean;
}

export interface ClusterManifest {
  version: number;
  id: string;
  name: string;
  created: number;
  spec_source: string;
  seed: number;
  schedule: number;
  epoch: number;
  cpu: string;
  clock: string;
  stop_when: string;
  max_virtual_ns: number | null;
  slice_ns: number;
  network_json?: Record<string, unknown>;
  nodes: ClusterNodeManifest[];
  parent: { cluster: string; at_ns: number } | null;
  outcome: ClusterRunOutcome | null;
  verdict: ClusterVerdict;
  trace_hash: string | null;
  probes?: Record<string, number>;
  buggify_sites?: Record<string, boolean>;
  explore_branch?: { seed: number; schedule: number; depth: number } | null;
  recorded_by: string;
}

export interface LiveNodeStatus {
  name: string;
  ip: string;
  role: string;
  alive?: boolean;
  crashed?: boolean;
  paused?: boolean;
  exited?: boolean;
  status?: number | null;
  steps: number;
  local_ns: number;
  boot_count: number;
  display?: boolean;
  disk_mib?: number | null;
  clock_drift_ppm?: number;
}

export interface LiveSessionStatus {
  active: boolean;
  grpcAddress?: string | null;
  name?: string;
  cluster_ns: number;
  cluster_step: number;
  nemesis_enabled?: boolean;
  buggify_enabled?: boolean;
  stopped?: boolean;
  stop?: string | null;
  nodes: LiveNodeStatus[];
  checkpoints: string[];
  snapshots: string[];
  tx_frames?: number;
  delivered_frames?: number;
  dropped_frames?: number;
  partitions?: number;
  crashes?: number;
  restarts?: number;
  raw?: Record<string, unknown>;
}

export interface NetEventEntry {
  ns?: number;
  step?: number;
  kind?: string;
  summary?: string;
  from?: string;
  to?: string;
  node?: string;
  bytes?: number;
  raw?: Record<string, unknown>;
}

export interface ProcessEntry {
  pid: number;
  ppid?: number;
  comm?: string;
  cmdline?: string;
  state?: string;
  alive?: boolean;
  exit_status?: number | null;
  [key: string]: unknown;
}

export interface GuestFileEntry {
  path: string;
  name?: string;
  kind: string;
  mode?: string;
  size: number;
  target?: string | null;
}

export interface TraceEventEntry {
  step: number;
  ns?: number;
  pid?: number;
  tid?: number;
  kind: unknown;
  [key: string]: unknown;
}

export interface DiskFaultConfig {
  seed?: number;
  read_latency_us: number;
  write_latency_us: number;
  flush_latency_us: number;
  jitter_us: number;
  partial_flush_on_crash_ppm: number;
  torn_write_on_crash_ppm: number;
  io_error_ppm: number;
}

export interface ExploreConfig {
  label?: string;
  specPath?: string;
  inlineSpecJson?: string;
  mode: "guided" | "flat";
  /** Null when only the time budget ends the exploration. */
  branches: number | null;
  timeBudgetSecs?: number | null;
  jobs?: number | null;
  seed: number;
  warmMs: number;
  warmUntilSignal?: string | null;
  quiesceMs: number;
  warmCache: boolean;
  sampleMs: number;
  edgeBuckets: "presence" | "afl";
  sancov?: string | null;
  nemesis: boolean;
  buggify: boolean;
  jitterMs?: number | null;
  diskFaults: DiskFaultConfig;
  edgePausePpm: number;
  edgePauseMode: "uniform" | "adaptive";
  strictProperties: boolean;
  all: boolean;
  maxFailureGroups?: number | null;
  abortOnSystematicFailure: boolean;
  recordFailure: boolean;
  recordMaxGroups?: number | null;
  minimize: boolean;
  minimizeMaxTrials?: number | null;
  minimizeBudgetSecs?: number | null;
  exportRepro: boolean;
  exportReportHtml: boolean;
  maxVirtualMs?: number | null;
  memMib?: number | null;
  cores?: number | null;
  wallTimeoutSecs?: number | null;
}

export interface GrowthPoint {
  at_ms: number;
  branches: number;
  features: number;
  points: number;
  corpus: number;
}

/** One checkpoint and its ordered disposable computations. */
export interface ExploreAudit {
  rejection?: string | null;
  observation: string;
  node: number;
  at_ns: number;
  request_hash: string;
  variants: {
    name: string;
    operations: unknown[];
    timeout_ms: number;
    elapsed_ns: number;
    steps: number;
    result: { evidence: string; value: unknown } | null;
    error: string | null;
  }[];
}

export interface LineageStep {
  audits?: ExploreAudit[];
  alternatives?: { node:number; at_ns:number; index:number; value:unknown; menu_hash:string; checkpoint:string }[];
  operations?: unknown[] | null;
  from_ns: number;
  seed: number;
  schedule: number;
  buggify: boolean;
  nemesis: boolean;
  force_buggify: [number, boolean][];
  faults: unknown[];
  delayed_faults: [number, unknown][];
}

export interface ResponseIntervention {
  driver: number;
  driver_boot: number;
  node: string;
  site: string;
  filter: Record<string, boolean | number | string | {readonly u64: string}>;
  armed_at_ns: number;
  hit: {
    boot: number;
    seq: number | string;
    at_ns: number;
    context: Record<string, boolean | number | string | {readonly u64: string}>;
  } | null;
  decision: "deliver" | "suppress" | { delay_ms: number } | null;
  decided_at_ns: number | null;
}

export interface BranchOutcome {
  interventions?: ResponseIntervention[];
  seed: number;
  schedule: number;
  passed: boolean;
  stop: string;
  cluster_ns: number;
  cluster_step: number;
  wall_ms: number;
  rewind_us: number;
  pages_rewritten: number;
  failure_reasons: string[];
  depth: number;
  lineage: LineageStep[];
  features: number;
  new_features: number;
  corpus_entry: number | null;
  at_ms: number;
  budget_cutoff?: boolean;
  error: string | null;
}

export interface GuidanceSummary {
  kind: string;
  maximize: boolean;
  best_value: number;
  hits: number;
}

export interface PropertySummary {
  kind: "always" | "always_or_unreachable" | "sometimes" | "reachable" | "unreachable" | string;
  must_hit: boolean;
  registered: boolean;
  hits: number;
  true_hits: number;
  /** Branches cut off while a temporal property was still open. */
  inconclusive_hits?: number;
  false_hits: number;
  branches_hit: number;
  branches_true: number;
  branches_false: number;
}

export type FailureGroup = ExploreFailureGroup;

export interface DivergenceDiff {
  fork_at_ns: number;
  passing_lineage: LineageStep[];
  boundary_reached?: boolean;
  trace_truncated?: boolean;
  truncated_streams?: string[];
  earliest_kind?: string | null;
  earliest_ns?: number | null;
  first_probe?: Record<string, unknown> | null;
  failing_only_probes?: string[];
  passing_only_probes?: string[];
  divergent_edges?: number;
  first_net_event?: Record<string, unknown> | null;
  first_log?: Record<string, unknown> | null;
}

export interface MinimizedFailure {
  original_steps: number;
  minimized_steps: number;
  original_mutations: number;
  minimized_mutations: number;
  materialized_mutations?: number | null;
  nemesis_materialized_faults?: number;
  trials: number;
  error_trials?: number;
  incomplete?: boolean;
  error?: string | null;
  elapsed_ms: number;
  outcome: BranchOutcome;
  divergence?: DivergenceDiff | null;
  reproducer_path?: string | null;
}

export interface CorpusEntry {
  id: number;
  parent: number | null;
  lineage: LineageStep[];
  branch: number;
  found_ms: number;
  new_features: number;
  new_probes: string[];
  new_probe_orders?: string[];
  new_edges: [number, number, number][];
  new_syscalls?: [number, string][];
  picks: number;
}

export interface ExploreReport {
  interrupted_audits?: (Omit<ExploreAudit, "variants" | "rejection"> & { variant: string })[];
  interrupted_interventions?: ResponseIntervention[];
  alternatives?: { checkpoint:string; seed:number; node:number; at_ns:number; path:number[]; choices:{value:unknown;passed:number;failed:number}[]; missing:number[] }[];
  name: string;
  mode: string;
  workers: number;
  warm_ms: number;
  warm_until_signal?: string | null;
  quiesce_ms?: number;
  warm_cache_hit?: boolean;
  boot_ms: number;
  elapsed_ms: number;
  minimize_ms?: number;
  record_ms?: number;
  branches_per_sec: number;
  total_branches: number;
  passed: number;
  failed: number;
  features: number;
  points: number;
  corpus_size: number;
  probes: string[];
  max_probes?: Record<string, number>;
  guidance?: Record<string, GuidanceSummary>;
  properties?: Record<string, PropertySummary>;
  unmet_properties?: string[];
  strict_properties?: boolean;
  properties_failed?: boolean;
  verdict?: string;
  edge_pauses?: number;
  probe_orders?: number;
  order_forks?: number;
  cross_node_pairs?: number;
  switch_features?: number;
  syscall_features?: number;
  syscalls_dropped?: number;
  unreached_probes?: string[];
  avg_rewind_ms: number;
  avg_branch_ms?: number;
  first_failure: BranchOutcome | null;
  first_failure_ms: number | null;
  minimized_failure?: MinimizedFailure | null;
  failure_groups?: FailureGroup[];
  errors: number;
  first_error: BranchOutcome | null;
  aborted_reason?: string | null;
  reproducer_path?: string | null;
  recorded_run_id?: string | null;
  report_html_path?: string | null;
  report_html_error?: string | null;
  growth: GrowthPoint[];
  corpus: CorpusEntry[];
  outcomes: BranchOutcome[];
}

export interface LiveExploreProgress {
  phase: "warming" | "exploring" | "finalizing";
  completed: number;
  /** Null when only the time budget ends the exploration. */
  total: number | null;
  passed: number;
  failed: number;
  latestFeatures: number;
}

export interface CampaignJob {
  id: string;
  label: string;
  source?: "ui" | "cli" | "imported";
  status: "running" | "completed" | "failed" | "cancelled";
  startedAt: number;
  finishedAt: number | null;
  config: ExploreConfig;
  specPath: string;
  commandPreview: string;
  progressLines: string[];
  liveProgress?: LiveExploreProgress;
  error: string | null;
  report: ExploreReport | null;
}

export interface ReplayReport {
  cluster: string;
  identical: boolean;
  total_events: number;
  net_events: number;
  keyframes_compared: number;
  node_diffs: unknown[];
  net_diff: unknown | null;
  machine_diff: unknown | null;
}

export interface BoundForward {
  node: string;
  guest_ip: string;
  guest_port: number;
  host: string;
  host_port: number;
  url: string;
}

export interface InspectionSession {
  id: number;
  cluster: string;
  at_ms: number;
  read_only_fork: boolean;
  nodes: string[];
  forwards: BoundForward[];
  openedAt: number;
}

export interface PcapPacket {
  index: number;
  tsMs: number;
  length: number;
  capturedLength: number;
  srcMac: string;
  dstMac: string;
  etherType: string;
  protocol: string;
  srcIp: string;
  dstIp: string;
  srcPort: number | null;
  dstPort: number | null;
  summary: string;
  hexPreview: string;
  asciiPreview: string;
}

export interface PcapSummary {
  path: string;
  totalPackets: number;
  totalBytes: number;
  fromNs: number;
  toNs: number;
  packets: PcapPacket[];
}
