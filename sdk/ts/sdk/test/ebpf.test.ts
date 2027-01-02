import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, test } from "node:test";

import {
  and,
  counter,
  defineEbpf,
  ebpfObject,
  ebpfObjectFile,
  ebpfRustFile,
  ebpfRustSource,
  eq,
  fail,
  fentry,
  fexit,
  gt,
  gte,
  pid,
  point,
  probe,
  probeMax,
  proc,
  rawTp,
  retval,
  stateClear,
  stateSet,
  uprobe,
  uprobes,
  uretprobe,
  when,
} from "../dist/ebpf.js";
import { Cluster, defineNode, defineWorkload, normalizeEbpfSpecs } from "../dist/index.js";
import { configureClusterFromWorkload, resolveWorkloadDefinition } from "../dist/runner.js";
import { workloadToClusterOptions } from "../dist/workload.js";

describe("Drizzle-style eBPF DSL & defineWorkload integration", () => {
  test("defineEbpf schema + fluent .where().do() builds wire-exact Rust IR", () => {
    const prog = defineEbpf(
      {
        name: "kvm-detectors",
        trackProc: "cladefsd",
        counters: {
          mmuInval: counter("mmu_inval"),
        },
        slots: {
          inval: 24,
        },
      },
      ({ counters, slots }) => [
        fentry("kvm_mmu_invalidate_start").do(
          counters.mmuInval.inc(),
          slots.inval.set(counters.mmuInval),
        ),

        fexit("kvm_mmu_invalidate_end").do(
          counters.mmuInval.decSaturating(),
          when(eq(counters.mmuInval, 0))
            .do(slots.inval.clear())
            .else(slots.inval.set(counters.mmuInval)),
        ),

        fexit("ext4_buffered_write_iter")
          .where(and(eq(proc, "cladefsd"), gt(retval, 0), undefined))
          .do(
            probe("ebpf_buffered_write"),
            probeMax("ebpf_buffered_write_bytes", retval),
            when(gte(retval, 512)).do(
              fail("ebpf_buffered_write", "pid=%lld write=%lld", pid, retval),
            ),
          ),

        rawTp("sched_switch").do(point()),
      ],
    );

    assert.equal(prog.kind, "program");
    assert.equal(prog.name, "kvm-detectors");
    assert.deepEqual(prog.track_procs, ["cladefsd"]);
    assert.equal(prog.hooks.length, 4);
    assert.deepEqual(prog.hooks[0], {
      attach: { kind: "fentry", func: "kvm_mmu_invalidate_start" },
      ops: [
        { kind: "inc", counter: "mmu_inval", delta: 1 },
        { kind: "state_set", slot: 24, value: { kind: "counter", name: "mmu_inval" } },
      ],
    });
    assert.deepEqual(prog.hooks[1], {
      attach: { kind: "fexit", func: "kvm_mmu_invalidate_end" },
      ops: [
        { kind: "dec_saturating", counter: "mmu_inval" },
        {
          kind: "when",
          cond: {
            kind: "cmp",
            op: "eq",
            lhs: { kind: "counter", name: "mmu_inval" },
            rhs: { kind: "int", value: 0 },
          },
          then_ops: [{ kind: "state_clear", slot: 24 }],
          else_ops: [
            { kind: "state_set", slot: 24, value: { kind: "counter", name: "mmu_inval" } },
          ],
        },
      ],
    });
    assert.deepEqual(prog.hooks[2].filter, {
      kind: "and",
      conds: [
        { kind: "proc_eq", name: "cladefsd" },
        {
          kind: "cmp",
          op: "gt",
          lhs: { kind: "retval" },
          rhs: { kind: "int", value: 0 },
        },
      ],
    });
    assert.deepEqual(prog.hooks[3].attach, { kind: "raw_tp", name: "sched_switch" });
  });

  test("standalone counters, chained .where(), and bare hooks normalize cleanly", () => {
    const hits = counter("sync_hits");
    const hook = fentry("ksys_sync")
      .where(eq(proc, "srv"))
      .where(gt(hits, 0))
      .do(hits.inc(), probe("ebpf_sync"), stateSet(1, hits), stateClear(2));

    assert.deepEqual(hook.filter, {
      kind: "and",
      conds: [
        { kind: "proc_eq", name: "srv" },
        {
          kind: "cmp",
          op: "gt",
          lhs: { kind: "counter", name: "sync_hits" },
          rhs: { kind: "int", value: 0 },
        },
      ],
    });

    const normalized = normalizeEbpfSpecs([hook]);
    assert.deepEqual(normalized, [{ kind: "program", hooks: [hook] }]);
  });

  test("ebpfObject and ebpfObjectFile encode raw ELF64 bytes as base64", () => {
    const raw = new Uint8Array([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0]);
    const fromBytes = ebpfObject(raw, { name: "custom.bpf.o" });
    assert.equal(fromBytes.kind, "object");
    assert.equal(fromBytes.name, "custom.bpf.o");
    assert.equal(Buffer.from(fromBytes.bytes, "base64").compare(Buffer.from(raw)), 0);

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "falsim-ebpf-ts-"));
    try {
      const objPath = path.join(tmpDir, "probe.bpf.o");
      fs.writeFileSync(objPath, raw);
      const fromFile = ebpfObjectFile(objPath);
      assert.equal(fromFile.kind, "object");
      assert.equal(fromFile.name, "probe.bpf.o");
      assert.equal(fromFile.bytes, fromBytes.bytes);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  test("defineWorkload, Cluster.toSpec, applySpec, and Hotbed toExploreRequest preserve ebpf", async () => {
    const clusterProg = defineEbpf({
      name: "cluster-sync",
      hooks: [fentry("ksys_sync").do(probe("ebpf_cluster_sync"))],
    });
    const nodeProg = defineEbpf({
      name: "node-det",
      trackProc: "srv",
      hooks: [fentry("do_sys_openat2").do(probe("ebpf_node_open"))],
    });

    const wl = defineWorkload({
      name: "ebpf-workload",
      ebpf: clusterProg,
      nodes: {
        srv: defineNode({
          command: ["/bin/srv"],
          ebpf: nodeProg,
        }),
        drv: defineNode({
          role: "driver",
          command: ["/bin/drv"],
        }),
      },
    });

    const def = await resolveWorkloadDefinition(wl, { raw: [], positionals: [], flags: {} });
    const cluster = new Cluster(workloadToClusterOptions(def));
    try {
      await configureClusterFromWorkload(cluster, def);
      const spec = cluster.toSpec();
      assert.deepEqual(spec.ebpf, [clusterProg]);
      const nodes = spec.nodes as Array<Record<string, unknown>>;
      assert.deepEqual(nodes[0].ebpf, [nodeProg]);
      assert.equal(nodes[1].ebpf, undefined);

      // Hotbed explore request carries full self-contained eBPF specs.
      const exploreReq = cluster.toExploreRequest({ branches: 8 });
      const hotbedSpec = exploreReq.spec as Record<string, unknown>;
      assert.deepEqual(hotbedSpec.ebpf, [clusterProg]);
      assert.deepEqual((hotbedSpec.nodes as Array<Record<string, unknown>>)[0].ebpf, [nodeProg]);

      // applySpec round-trips ebpf cleanly.
      const reloaded = new Cluster({ name: "reloaded", dedicated: true });
      try {
        reloaded.applySpec(spec);
        assert.deepEqual(reloaded.toSpec().ebpf, [clusterProg]);
      } finally {
        await reloaded.close();
      }
    } finally {
      await cluster.close();
    }
  });

  test("shorthand single-node defineWorkload accepts bare hooks directly", async () => {
    const syncHook = fentry("ksys_sync").do(probe("ebpf_single_sync"));
    const wl = defineWorkload({
      name: "single-ebpf",
      command: ["/bin/sh", "-c", "sync"],
      ebpf: syncHook,
    });
    const def = await resolveWorkloadDefinition(wl, { raw: [], positionals: [], flags: {} });
    const cluster = new Cluster(workloadToClusterOptions(def));
    try {
      await configureClusterFromWorkload(cluster, def);
      const spec = cluster.toSpec();
      assert.deepEqual(spec.ebpf, normalizeEbpfSpecs(syncHook));
      const nodes = spec.nodes as Array<Record<string, unknown>>;
      assert.equal(nodes[0].ebpf, undefined);
    } finally {
      await cluster.close();
    }
  });

  test("ebpfRustSource, ebpfRustFile, and ebpfObject preserve track_procs", () => {
    const srcSpec = ebpfRustSource("mod guard {}", {
      name: "aya-guard",
      trackProc: "cladefsd",
    });
    assert.deepEqual(srcSpec, {
      kind: "rust_source",
      name: "aya-guard",
      track_procs: ["cladefsd"],
      source: "mod guard {}",
    });

    const objSpec = ebpfObject(new Uint8Array([0x7f, 0x45, 0x4c, 0x46]), {
      name: "raw-obj",
      trackProcs: ["cladefsd", "worker"],
    });
    assert.deepEqual(objSpec, {
      kind: "object",
      name: "raw-obj",
      track_procs: ["cladefsd", "worker"],
      bytes: "f0VMRg==",
    });

    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "falsim-ebpf-rs-"));
    try {
      const rsPath = path.join(dir, "detector.rs");
      fs.writeFileSync(rsPath, "mod detector {}\n", "utf8");
      const fromFile = ebpfRustFile(rsPath, { trackProc: "cladefsd" });
      assert.deepEqual(fromFile, {
        kind: "rust_source",
        name: "detector.rs",
        track_procs: ["cladefsd"],
        source: "mod detector {}\n",
      });
      assert.deepEqual(normalizeEbpfSpecs([srcSpec, objSpec, fromFile]), [
        srcSpec,
        objSpec,
        fromFile,
      ]);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  test("uprobe, uretprobe, and uprobes default probe names to trapped symbol names", () => {
    const walSave = "go.etcd.io/etcd/server/v3/wal.(*WAL).Save";
    const applyFn = "go.etcd.io/etcd/server/v3/etcdserver.(*EtcdServer).applyEntryNormal";

    const bare = uprobe("/usr/local/bin/etcd", walSave);
    assert.deepEqual(normalizeEbpfSpecs(bare), [
      {
        kind: "program",
        hooks: [
          {
            attach: { kind: "uprobe", path: "/usr/local/bin/etcd", symbol: walSave },
            ops: [{ kind: "probe", name: walSave }],
          },
        ],
      },
    ]);

    const filtered = uprobe("/usr/local/bin/etcd", applyFn).where(eq(proc, "etcd")).do(probe());
    assert.deepEqual(filtered, {
      attach: { kind: "uprobe", path: "/usr/local/bin/etcd", symbol: applyFn },
      filter: { kind: "proc_eq", name: "etcd" },
      ops: [{ kind: "probe", name: applyFn }],
    });

    const retHook = uretprobe("/bin/app", "handle_req");
    assert.deepEqual(normalizeEbpfSpecs(retHook), [
      {
        kind: "program",
        hooks: [
          {
            attach: { kind: "uretprobe", path: "/bin/app", symbol: "handle_req" },
            ops: [{ kind: "probe", name: "handle_req" }],
          },
        ],
      },
    ]);

    const prog = uprobes("/usr/local/bin/etcd", [walSave, applyFn], { name: "etcd-uprobes" });
    assert.deepEqual(prog, {
      kind: "program",
      name: "etcd-uprobes",
      hooks: [
        {
          attach: { kind: "uprobe", path: "/usr/local/bin/etcd", symbol: walSave },
          ops: [{ kind: "probe", name: walSave }],
        },
        {
          attach: { kind: "uprobe", path: "/usr/local/bin/etcd", symbol: applyFn },
          ops: [{ kind: "probe", name: applyFn }],
        },
      ],
    });

    // Omitted `ops` in JSON/Compose specs normalizes cleanly without crashing,
    // while explicit empty `ops: []` / `.do([])` stays inert.
    const omittedOpsSpec = {
      kind: "program" as const,
      hooks: [
        {
          attach: { kind: "uprobe" as const, path: "/usr/local/bin/app", symbol: "app.Handle" },
        },
      ],
    };
    assert.deepEqual(normalizeEbpfSpecs(omittedOpsSpec), [
      {
        kind: "program",
        hooks: [
          {
            attach: { kind: "uprobe", path: "/usr/local/bin/app", symbol: "app.Handle" },
            ops: [{ kind: "probe", name: "app.Handle" }],
          },
        ],
      },
    ]);
    assert.deepEqual(
      normalizeEbpfSpecs({
        attach: { kind: "uprobe", path: "/usr/local/bin/app", symbol: "app.Handle" },
      }),
      [
        {
          kind: "program",
          hooks: [
            {
              attach: { kind: "uprobe", path: "/usr/local/bin/app", symbol: "app.Handle" },
              ops: [{ kind: "probe", name: "app.Handle" }],
            },
          ],
        },
      ],
    );
    assert.deepEqual(uprobe("/usr/local/bin/app", "app.Handle", { where: eq(proc, "app") }), {
      attach: { kind: "uprobe", path: "/usr/local/bin/app", symbol: "app.Handle" },
      filter: { kind: "proc_eq", name: "app" },
      ops: [{ kind: "probe", name: "app.Handle" }],
    });

    // Explicit empty action lists stay inert (do not implicitly emit a probe).
    assert.deepEqual(fentry("ksys_sync").do([]), {
      attach: { kind: "fentry", func: "ksys_sync" },
      ops: [],
    });
    assert.deepEqual(
      normalizeEbpfSpecs({
        kind: "program",
        hooks: [{ attach: { kind: "fentry", func: "ksys_sync" }, ops: [] }],
      }),
      [{ kind: "program", hooks: [{ attach: { kind: "fentry", func: "ksys_sync" }, ops: [] }] }],
    );
  });

  test("Cluster.applySpec accepts omitted-ops uprobe hooks from JSON/Compose specs", async () => {
    const cluster = new Cluster({ name: "omitted-ops-spec", dedicated: true });
    try {
      cluster.applySpec({
        name: "omitted-ops-spec",
        ebpf: [
          {
            kind: "program",
            hooks: [
              {
                attach: { kind: "uprobe", path: "/usr/local/bin/app", symbol: "app.Handle" },
              },
            ],
          },
        ],
        nodes: [{ name: "n1", command: ["/bin/true"] }],
      });
      assert.deepEqual(cluster.toSpec().ebpf, [
        {
          kind: "program",
          hooks: [
            {
              attach: { kind: "uprobe", path: "/usr/local/bin/app", symbol: "app.Handle" },
              ops: [{ kind: "probe", name: "app.Handle" }],
            },
          ],
        },
      ]);
    } finally {
      await cluster.close();
    }
  });

  test("uprobe symbol globs preserve pattern defaults and explicit overrides", () => {
    const globSpec = uprobes("/usr/local/bin/etcd", ["*/wal.(*WAL).Save*", "sqlite3Pager*"]);
    assert.deepEqual(globSpec, {
      kind: "program",
      hooks: [
        {
          attach: { kind: "uprobe", path: "/usr/local/bin/etcd", symbol: "*/wal.(*WAL).Save*" },
          ops: [{ kind: "probe", name: "*/wal.(*WAL).Save*" }],
        },
        {
          attach: { kind: "uprobe", path: "/usr/local/bin/etcd", symbol: "sqlite3Pager*" },
          ops: [{ kind: "probe", name: "sqlite3Pager*" }],
        },
      ],
    });

    const grouped = uprobe("/usr/lib/libsqlite3.so.0", "sqlite3_close*").do(probe("sqlite_close"));
    assert.deepEqual(grouped, {
      attach: { kind: "uprobe", path: "/usr/lib/libsqlite3.so.0", symbol: "sqlite3_close*" },
      ops: [{ kind: "probe", name: "sqlite_close" }],
    });

    const inert = uprobe("/usr/lib/libsqlite3.so.0", "sqlite3_close*").do([]);
    assert.deepEqual(inert, {
      attach: { kind: "uprobe", path: "/usr/lib/libsqlite3.so.0", symbol: "sqlite3_close*" },
      ops: [],
    });

    // Omitting `path` targets the node's own spawned executable (`path: ""`).
    assert.deepEqual(normalizeEbpfSpecs(uprobe("runtime.gcStart*")), [
      {
        kind: "program",
        hooks: [
          {
            attach: { kind: "uprobe", path: "", symbol: "runtime.gcStart*" },
            ops: [{ kind: "probe", name: "runtime.gcStart*" }],
          },
        ],
      },
    ]);
    assert.deepEqual(uprobe("runtime.throw", [fail("go_throw", "fatal throw")]), {
      attach: { kind: "uprobe", path: "", symbol: "runtime.throw" },
      ops: [{ kind: "fail", id: "go_throw", msg: "fatal throw" }],
    });
    assert.deepEqual(normalizeEbpfSpecs(uretprobe("handle_req")), [
      {
        kind: "program",
        hooks: [
          {
            attach: { kind: "uretprobe", path: "", symbol: "handle_req" },
            ops: [{ kind: "probe", name: "handle_req" }],
          },
        ],
      },
    ]);
    assert.deepEqual(uprobes(["*/wal.(*WAL).Save*", "runtime.gcStart*"]), {
      kind: "program",
      hooks: [
        {
          attach: { kind: "uprobe", path: "", symbol: "*/wal.(*WAL).Save*" },
          ops: [{ kind: "probe", name: "*/wal.(*WAL).Save*" }],
        },
        {
          attach: { kind: "uprobe", path: "", symbol: "runtime.gcStart*" },
          ops: [{ kind: "probe", name: "runtime.gcStart*" }],
        },
      ],
    });
  });

  test("Cluster triggerUprobes and scoped once faults round-trip across spec and explore", async () => {
    const cluster = new Cluster({
      name: "uprobe-ergonomics",
      dedicated: true,
      triggerUprobes: true,
      ebpf: uprobes(["*/wal.(*WAL).Save*"]),
      faults: [
        {
          at_ms: 0,
          after_probe: "wal.Save",
          after_probe_node: "etcd1",
          once: true,
          kind: "crash",
          node: "etcd2",
        },
      ],
    });
    try {
      cluster.addNode("etcd1", ["/usr/local/bin/etcd"]);
      cluster.addNode("etcd2", ["/usr/local/bin/etcd"]);
      const spec = cluster.toSpec();
      assert.equal(spec.trigger_uprobes, true);
      assert.equal(spec.faults?.[0]?.after_probe_node, "etcd1");
      assert.equal(spec.faults?.[0]?.once, true);

      const req = cluster.toExploreRequest({ triggerUprobes: true, branches: 4 });
      assert.equal(req.spec.trigger_uprobes, true);
      assert.equal(req.options.trigger_uprobes, true);

      const reloaded = new Cluster({ name: "reloaded", dedicated: true });
      try {
        reloaded.applySpec(spec);
        assert.equal(reloaded.toSpec().trigger_uprobes, true);
        assert.equal(reloaded.toSpec().faults?.[0]?.after_probe_node, "etcd1");
        assert.equal(reloaded.toSpec().faults?.[0]?.once, true);
      } finally {
        await reloaded.close();
      }
    } finally {
      await cluster.close();
    }
  });
});
