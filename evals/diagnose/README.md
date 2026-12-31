# Recover a parked Java virtual thread

The [ledger](Ledger.java) runs two virtual threads with just one carrier.
The first waits on a latch in `Ledger.parkedCredit`. The second can only
print the ready line after the first gives up its carrier. The main thread
leaves time for an attached tool to ask the runtime for the unmounted stack.

Use a Linux KVM replay host with guest images, the Falsim CLI, Python SDK
dependencies, a full OpenJDK 21 installation and `ldd`. Run from the repo
root with Java, javac and jcmd from the same JDK. The verifier prepares a
temporary root, records once and derives the PID and step from the timeline.

```sh
pnpm run build:sdk
export FALSIM_BIN="$PWD/target/debug/falsim" PYTHONPATH=sdk/python
python3 evals/diagnose/verify.py
```

The [verifier](verify.py) uses the CLI and both host SDKs to ask the JVM
for a dump. It requires the named virtual thread to contain both a park
frame and the application method. It also tests binary exports, command
arguments, timeouts, exit status and failure handling. Finally it checks
that replay is identical and the diagnostic dump is absent from the
recorded step. Pass the recording ID as an argument to repeat the checks
against a previous run of this fixture.
