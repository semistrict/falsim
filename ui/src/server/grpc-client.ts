import fs from "node:fs";
import { spawn, type ChildProcess } from "node:child_process";
import readline from "node:readline";
import * as grpc from "@grpc/grpc-js";
import * as protoLoader from "@grpc/proto-loader";
import type { InspectionSession } from "@/lib/types";
import { buildFalsimEnv, getFalsimPaths } from "./falsim-env";

type GrpcMethod = (
  req: Record<string, unknown>,
  options: grpc.CallOptions,
  cb: (err: grpc.ServiceError | null, res: Record<string, unknown>) => void,
) => void;

type ClusterServiceClient = grpc.Client & Record<string, GrpcMethod>;

class FalsimGrpcBridge {
  private child: ChildProcess | null = null;
  private client: ClusterServiceClient | null = null;
  private address: string | null = null;
  private starting: Promise<ClusterServiceClient> | null = null;
  private stderrTail: string[] = [];

  public checkpoints: string[] = [];
  public snapshots: string[] = [];
  public inspections = new Map<number, InspectionSession>();
  public sessionNemesisEnabled: boolean | null = null;

  constructor() {
    const cleanup = () => {
      this.stop();
    };
    process.once("exit", cleanup);
    process.once("SIGTERM", cleanup);
    process.once("SIGINT", cleanup);
  }

  public getAddress(): string | null {
    return this.address;
  }

  private writeUiDiscovery(address: string): void {
    // The desktop window authenticates requests. A browser cannot open its links.
    if (process.versions.electron || process.env.VITE_FALSIM_DESKTOP === "1") return;
    try {
      const paths = getFalsimPaths();
      const url = (process.env.FALSIM_UI_URL?.trim() || "http://127.0.0.1:3180").replace(/\/+$/, "");
      const payload = {
        url,
        grpc: address,
        pid: process.pid,
        started_at: Date.now(),
      };
      const tmp = `${paths.uiInfoPath}.tmp.${process.pid}`;
      fs.writeFileSync(tmp, JSON.stringify(payload, null, 2), "utf8");
      fs.renameSync(tmp, paths.uiInfoPath);
    } catch {
      // Discovery file is advisory; never fail daemon startup over it.
    }
  }

  private clearUiDiscovery(): void {
    try {
      const paths = getFalsimPaths();
      if (!fs.existsSync(paths.uiInfoPath)) return;
      const existing = JSON.parse(fs.readFileSync(paths.uiInfoPath, "utf8")) as { pid?: number };
      if (existing.pid === process.pid) {
        fs.unlinkSync(paths.uiInfoPath);
      }
    } catch {
      // Ignore discovery cleanup errors.
    }
  }

  public stop(): void {
    this.clearUiDiscovery();
    if (this.client) {
      try {
        this.client.close();
      } catch {
        // Ignore close errors during teardown.
      }
      this.client = null;
    }
    if (this.child && !this.child.killed) {
      try {
        this.child.stdin?.end();
        this.child.kill("SIGTERM");
      } catch {
        // Ignore kill errors during teardown.
      }
    }
    this.child = null;
    this.address = null;
    this.starting = null;
    this.checkpoints = [];
    this.snapshots = [];
    this.inspections.clear();
    this.sessionNemesisEnabled = null;
  }

  public async ensureClient(): Promise<ClusterServiceClient> {
    if (this.client && this.child && this.child.exitCode === null) {
      return this.client;
    }
    if (this.starting) {
      return this.starting;
    }
    this.starting = this.startDaemon().finally(() => {
      this.starting = null;
    });
    return this.starting;
  }

  private async startDaemon(): Promise<ClusterServiceClient> {
    this.stop();
    const paths = getFalsimPaths();
    this.stderrTail = [];

    const child = spawn(
      paths.falsimBin,
      ["serve", "--listen", "127.0.0.1:0", "--exit-on-stdin-eof"],
      {
        cwd: paths.repoRoot,
        env: buildFalsimEnv(paths),
        stdio: ["pipe", "pipe", "pipe"],
      },
    );
    this.child = child;

    const rlErr = readline.createInterface({ input: child.stderr! });
    rlErr.on("line", (line) => {
      this.stderrTail.push(line);
      if (this.stderrTail.length > 40) this.stderrTail.shift();
    });

    const address = await new Promise<string>((resolve, reject) => {
      const timer = setTimeout(() => {
        reject(
          new Error(
            `Timed out waiting for falsim serve to start. stderr: ${this.stderrTail.join(" | ")}`,
          ),
        );
      }, 15_000);

      const rlOut = readline.createInterface({ input: child.stdout! });
      rlOut.once("line", (line) => {
        clearTimeout(timer);
        try {
          const parsed = JSON.parse(line) as { address?: string; listen?: string; socket?: string };
          const addr = parsed.address ?? parsed.listen;
          if (!addr) {
            reject(new Error(`Unexpected serve ready payload: ${line}`));
            return;
          }
          resolve(addr);
        } catch (err) {
          reject(new Error(`Failed to parse falsim serve ready line "${line}": ${String(err)}`));
        }
      });

      child.once("exit", (code, sig) => {
        clearTimeout(timer);
        this.child = null;
        this.client = null;
        this.address = null;
        reject(
          new Error(
            `falsim serve exited early (code=${code}, sig=${sig}): ${this.stderrTail.join(" | ")}`,
          ),
        );
      });
    });

    child.on("exit", () => {
      this.clearUiDiscovery();
      this.child = null;
      this.client = null;
      this.address = null;
      this.checkpoints = [];
      this.snapshots = [];
      this.inspections.clear();
    });

    const pkgDef = protoLoader.loadSync(paths.protoPath, {
      keepCase: true,
      longs: Number,
      enums: String,
      defaults: true,
      oneofs: true,
    });
    const grpcObj = grpc.loadPackageDefinition(pkgDef) as unknown as {
      falsim: {
        cluster: {
          v1: {
            ClusterService: new (
              addr: string,
              creds: grpc.ChannelCredentials,
              opts?: grpc.ChannelOptions,
            ) => ClusterServiceClient;
          };
        };
      };
    };

    const client = new grpcObj.falsim.cluster.v1.ClusterService(
      address,
      grpc.credentials.createInsecure(),
      {
        "grpc.max_receive_message_length": 64 * 1024 * 1024,
        "grpc.max_send_message_length": 64 * 1024 * 1024,
      },
    );

    this.address = address;
    this.client = client;
    this.writeUiDiscovery(address);
    return client;
  }

  public async call<T = Record<string, unknown>>(
    method: string,
    payload: Record<string, unknown> = {},
    timeoutMs = 120_000,
  ): Promise<T> {
    const client = await this.ensureClient();
    const fn = client[method];
    if (typeof fn !== "function") {
      throw new Error(`Unknown ClusterService RPC method: ${method}`);
    }
    return new Promise<T>((resolve, reject) => {
      const deadline = new Date(Date.now() + timeoutMs);
      fn.call(client, payload, { deadline }, (err, res) => {
        if (err) {
          reject(new Error(err.details || err.message));
          return;
        }
        resolve(res as T);
      });
    });
  }

  public async callJson<T = unknown>(
    method: string,
    payload: Record<string, unknown> = {},
    timeoutMs = 120_000,
  ): Promise<T> {
    const res = await this.call<{ json: string }>(method, payload, timeoutMs);
    return JSON.parse(res.json) as T;
  }

  public async ping(): Promise<{ ok: boolean; version: string; address: string | null }> {
    const res = await this.call<{ ok: boolean; version: string }>("Ping", {}, 10_000);
    return { ...res, address: this.address };
  }
}

const globalForBridge = globalThis as unknown as { __falsimGrpcBridge?: FalsimGrpcBridge };

export function getGrpcBridge(): FalsimGrpcBridge {
  if (!globalForBridge.__falsimGrpcBridge) {
    globalForBridge.__falsimGrpcBridge = new FalsimGrpcBridge();
  }
  return globalForBridge.__falsimGrpcBridge;
}
