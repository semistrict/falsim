# Run a diagnostic in a disposable fork

Use [trace](tracing.md) to find an interesting node step and a live PID.
When a tool needs the application to respond, use `falsim diagnose`.
The guest resumes **only in the fork**. A stack dump, file or answer can
reflect work the application did after that step. The recording stays
unchanged. For a file exactly as it was at the step, use `falsim cat`.

For example, ask a JDK 21 process to include parked virtual threads in
a JSON thread dump. Choose the step and PID from your own timeline.

```sh
falsim diagnose "$RUN" --step 315 --pid 41 --timeout-ms 30000 \
  -o investigation --export /tmp/threads.json -- \
  jcmd 41 Thread.dump_to_file -format=json /tmp/threads.json
jq '.threadDump.threadContainers[].threads[] | select(.name == "parked-credit")' \
  investigation/artifacts/threads.json
```

The output directory must be new. Its parent must exist. Falsim creates
the directory with owner-only access and refuses to replace a directory
created while the command runs. Without `-o` the
CLI forwards stdout and stderr after the command finishes. With `-o` it
writes raw `stdout`, `stderr` and a `result.json` summary and prints the
summary. Both modes return the command's exit code. Each `--export` copies
one regular guest file into `artifacts/` under its basename. Use distinct
basenames and supply `-o` when exporting files.

- `observation` is `resumed_fork`. The step in the report identifies the
  fork point. The diagnostic observation has no exact recording timestamp.
- The command gets the process's root, working directory and environment,
  with the same tools and PATH setup as `falsim shell`. Pass arguments
  individually after `--`. There is no interactive stdin. Give an absolute
  path for tools outside PATH. Repeat `--with` to inject Nix packages into
  the fork, for example `--with nixpkgs#jdk21`. A matching JDK, working
  attach support and enough guest memory are necessary for `jcmd`.
- For multiple nodes specify `--node NAME` or use `RUN:NAME` on the CLI. Falsim replays the cluster to
  the selected step and takes that node for inspection. It sends SIGCONT
  to the named process, including its threads. Other stopped processes
  and peer nodes do not run alongside it. Select a point where the target
  will stay alive long enough to answer.
- Run on the host holding the recording, inside the same workspace for
  Hotbed. The remote run and exploration bridge cannot inspect a recording.
  The recorded guest needs the existing inspection shell and a writable
  `/tmp`. No change to the workload or new guest image is required.
- The wall timeout covers starting the inspection, running the command and
  returning the files. Package preparation and replay to the fork point
  precede it. Default 30 seconds. The encoded request including the helper
  is limited to 64 KiB and the console transfer to 256 MiB. Allow guest
  scratch space for the two streams and copies of requested files.
- A timeout, interrupted transfer or missing file after a successful command
  leaves no export. A command that exits unsuccessfully still returns its
  streams, exit code and available files. Check `missing_artifacts` for
  files it did not produce. Treat the results as sensitive.

## Automate the same request

The Python and TypeScript host SDKs use the gRPC `Diagnose` operation on
`falsim serve`. They take a new directory on the recording host and return
only the summary. Guest paths remain guest paths. Check `exit_code` even
when the RPC succeeded.

```python
report = await sim.diagnose(
    "investigation", cluster=run, step=315, pid=41,
    argv=["jcmd", "41", "Thread.dump_to_file", "-format=json", "/tmp/threads.json"],
    artifacts=["/tmp/threads.json"], timeout_ms=30000,
)
```

```ts
const report = await sim.diagnose("investigation", {
  cluster: run, step: 315, pid: 41,
  argv: ["jcmd", "41", "Thread.dump_to_file", "-format=json", "/tmp/threads.json"],
  artifacts: ["/tmp/threads.json"], timeoutMs: 30000,
});
```

Both SDKs accept an optional `node` and a list of Nix `packages`.
The [Java eval](../evals/diagnose/README.md) checks the parked thread's
frames through each interface.
