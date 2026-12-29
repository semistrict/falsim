/**
 * Async TypeScript SDK for Falsim:
 * - Declarative workload descriptor (`defineWorkload`, `defineNode`, `defineCompose`, ...)
 * - Docker Compose typed codegen (`codegenComposeFile`, `parseComposeFileMetadata`)
 * - Full-parity async host orchestrator (`Cluster`, `NodeHandle`, `ClusterInspection`, `LocalTcpProxy`)
 * - Zero-port gRPC `Tunnel` streams (`TunnelReader`, `TunnelWriter`)
 * - Hotbed L0 bare-metal backend (`HotbedBackend`, `extractProbeSitesFromElf`)
 * - Paravirtual HID constants and helpers (`hid`)
 */

export {
  CheckpointHandle,
  Cluster,
  ClusterInspection,
  LocalTcpProxy,
  Simulation,
  SnapshotHandle,
  TunnelConnection,
  createRunsClient,
  inspect,
  runs,
  type ClusterInspectionOptions,
  type ClusterOptions,
  type ExploreOptions,
  type NetworkController,
  type WaitController,
  type ZonesController,
} from "./cluster.js";

export {
  NodeHandle,
  type NodeClockController,
  type NodeDiskController,
  type NodeDisplayController,
  type NodeFsController,
  type NodeInputController,
  type WaitTimeoutOptions,
} from "./node.js";

export {
  durationToMs,
  durationToNs,
  durationToPositiveSecs,
  durationToUs,
  parseDurationStringToNs,
  type Duration,
  type DurationObject,
  type DurationString,
  type DurationUnit,
} from "./duration.js";

export {
  AsyncGrpcClient,
  TunnelReader,
  TunnelWriter,
  defaultAppSocket,
  discoverAppSocket,
  findFalsimBin,
  type AsyncGrpcClientOptions,
} from "./grpcClient.js";

export {
  ENV_BACKEND,
  ENV_HOTBED_URL,
  HotbedBackend,
  collectKnownProbes,
  extractProbeSitesFromElf,
  resolveBackend,
  resolveHotbedUrl,
  type FalsimBackend,
  type HotbedOverride,
  type ProgressCallback,
} from "./hotbed.js";

export {
  defineEbpf,
  ebpf,
  ebpfObject,
  ebpfObjectFile,
  normalizeEbpfSpecs,
  type EbpfAttach,
  type EbpfBinOp,
  type EbpfBoundCounters,
  type EbpfBoundStateSlots,
  type EbpfCmpOp,
  type EbpfCommField,
  type EbpfCond,
  type EbpfCounterColumn,
  type EbpfCounterRef,
  type EbpfCounterSchema,
  type EbpfExpr,
  type EbpfExprInput,
  type EbpfHook,
  type EbpfHookBuilder,
  type EbpfHookOptions,
  type EbpfInput,
  type EbpfObjectSpec,
  type EbpfProcField,
  type EbpfProgramOptions,
  type EbpfProgramSpec,
  type EbpfSchemaContext,
  type EbpfSchemaOptions,
  type EbpfScope,
  type EbpfSpec,
  type EbpfSpecItem,
  type EbpfStateSlotRef,
  type EbpfStateSlotSchema,
  type EbpfStmt,
  type EbpfWhenBuilder,
  type EbpfWhenDoStmt,
} from "./ebpf.js";

export * as hid from "./hid.js";
export {
  ABS_X,
  ABS_Y,
  BTN_LEFT,
  BTN_MIDDLE,
  BTN_RIGHT,
  EV_ABS,
  EV_KEY,
  EV_REL,
  EV_SYN,
  KEY_LEFTSHIFT,
  REL_HWHEEL,
  REL_WHEEL,
  SYN_REPORT,
  type HidEventTuple,
} from "./hid.js";

export {
  BranchConfig,
  ClusterError,
  DeadlockError,
  DiskFaults,
  GuestFileNotFoundError,
  Nemesis,
  ProbeEvent,
  SignalEvent,
  type BootCountResult,
  type BoundForward,
  type BranchConfigInput,
  type BranchInput,
  type CatToFileResult,
  type CheckpointResult,
  type ClusterTimeResult,
  type DeadlockInfo,
  type DiskFaultsConfig,
  type DiskFaultsInput,
  type DockerBuildConfig,
  type DockerBuildInput,
  type ForkBranchResult,
  type ForkRunReport,
  type ForwardSpec,
  type InspectionInfo,
  type LinkOptions,
  type LogsResult,
  type NemesisConfig,
  type NemesisInput,
  type NetworkOptions,
  type NodeClockOptions,
  type NodeDiskOptions,
  type NodeDisplayOptions,
  type NodeFileEntry,
  type NodeLocalityOptions,
  type NodeOptions,
  type PartitionResult,
  type PathInput,
  type ReleaseResult,
  type ReplaceNodeResult,
  type RewindResult,
  type RunForkTreeOptions,
  type SnapshotResult,
  type ToggleBuggifyResult,
  type ToggleNemesisResult,
  type UntilResult,
} from "./types.js";

export {
  hostPath,
  isUriRef,
  normalizeBuildSpec,
  normalizeOciImageRef,
  parseDurationSecs,
  prefixCwd,
  rebaseOciImageRef,
  rebaseRelativePath,
  resolveLocalClusterSelector,
  toPathString,
} from "./paths.js";

export {
  codegenComposeFile,
  defaultCodegenOutputPath,
  parseComposeFileMetadata,
  parseComposeMetadataFromString,
  renderComposeCodegen,
  type ComposeMetadata,
  type ComposeServiceMeta,
} from "./composeCodegen.js";

export { registerComposeImportHook } from "./composeLoader.js";

export {
  COMPOSE_BRAND,
  WORKLOAD_BRAND,
  defineBranch,
  defineCompose,
  defineDiskFaults,
  defineNemesis,
  defineNode,
  defineWorkload,
  isComposeRef,
  isDefinedWorkload,
  readRelativeFile,
  resolveRelativePath,
  type AnyWorkloadDefinition,
  type ComposeFile,
  type ComposeInput,
  type ComposeRef,
  type ComposeWorkload,
  type CustomWorkload,
  type DefinedWorkload,
  type LinkDefinition,
  type MultiNodeWorkload,
  type NodeDefinition,
  type ServiceNameOf,
  type SingleNodeWorkload,
  type SingleShorthandWorkload,
  type WorkloadBaseOptions,
  type WorkloadCliArgs,
  type WorkloadContext,
  type WorkloadFactory,
  type WorkloadRunFn,
} from "./workload.js";

export {
  configureClusterFromWorkload,
  executeWorkload,
  loadWorkloadModule,
  parseWorkloadArgs,
  resolveWorkloadDefinition,
  runCli,
} from "./runner.js";
