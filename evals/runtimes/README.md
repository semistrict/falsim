# Inspect the same ledger in three runtimes

Each program credits an account twice. Find the two output steps in the
recording and confirm which function and state produced the output. The
[trace plan](../../docs/tracing.md) is created after recording. The programs
need no Falsim hooks.

Run on a Linux KVM replay host with a built Falsim CLI, its Python and
TypeScript SDKs, guest images, `ldd` and `readelf`. The example was tested
with Go 1.24, `dlv` 1.24, OpenJDK 21, a standalone Node 20 Linux binary,
LLDB 19 and LLNode 4.0.0 built against that LLDB. For Node use the standalone
distribution with V8 debug symbols and bundled JS modules. The SDK runner
can use a newer Node on the host.

From the repository root, choose a fresh directory and set the tool paths.

```sh
export FALSIM_BIN="$PWD/target/debug/falsim" PYTHONPATH=sdk/python
export FALSIM_LLNODE=/path/to/llnode.so FALSIM_LLDB=lldb-19
PATH="/path/to/node20/bin:$PATH" python3 evals/runtimes/prepare.py /work/ledger
for lang in go java node; do
  "$FALSIM_BIN" run "/work/ledger/$lang/spec.json" --mem 768 --seed 91
  python3 evals/runtimes/verify.py "/work/ledger/$lang" @
done
```

To prepare one case, append its runtime name to the preparation command.
Pass the recording ID instead of `@` when another recording might be newer.
The verifier checks the `credit` frame, the transition from 325 to 375,
preservation of a previous export on error, a fresh replay, and byte equality
across CLI, Python and TypeScript through the host service. It leaves the
timeline, plan and resulting observations in the case directory.
