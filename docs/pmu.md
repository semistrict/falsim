# Time inside the VM

Falsum replays a run exactly, so the programs inside the VM cannot read your
machine's real clock: two runs would see different times and could go
different ways. Falsum keeps a clock of its own for the VM instead, in one of
two ways. This page explains both, and the one setting AMD machines need. The
site publishes it at <https://github.com/semistrict/falsum/blob/main/docs/pmu.md>, the link
`falsum` prints.

## The short version

- **Intel:** nothing to do. Falsum uses counter time. On a hybrid Intel CPU,
  with performance and efficient cores, it counts on every kind of core and
  adds the counts up, and the self-test runs on each kind: they must all
  count the same for runs to use counter time.
- **AMD Ryzen or EPYC:** run `sudo falsum pmu enable` once after each boot,
  or turn on the NixOS setting below. Until then Falsum records with exit
  time and prints:

  ```console
  falsum: recording with exit time: this AMD CPU's branch counter is not exact until rr's workaround is set. ...
  ```

  Runs still work and still replay exactly. What changes is how the VM's
  clock moves.

- `falsum pmu status` says which clock your runs will use.
- **A job that hangs because one thread computes and never yields**, such
  as Go with `GOMAXPROCS` above 1: add
  [`--preempt`](#preempting-a-computing-thread). It needs counter time.

## What the two clocks do

By default, Falsum advances time when the VM hands control back to the
monitor. A clock read or a system call that reports a file or a process
counts as one step. With the same inputs, each step occurs at the same
point in the program.

**Exit time** moves the clock 5 microseconds per step. When nothing is
runnable, it jumps straight to the next timer, so `sleep 10` takes ten
seconds on the VM's clock and almost none of yours.
Computation between steps takes no time at all: a program that computes for
a second of real time sees a few microseconds pass.

**Counter time** also adds the work done since the last step. Your CPU's
performance counter counts the conditional branches the VM's programs run,
and each one adds a nanosecond. Falsum adds the count to the clock at
each step. An exact counter gives the same count on every run.

Building GNU hello in the VM shows the difference:

| Clock        | Time inside the VM | Time on your machine |
| ------------ | ------------------ | -------------------- |
| Exit time    | 2.1 s              | 15.7 s               |
| Counter time | 11.7 s             | 14.2 s               |

With exit time, timing in code that computes is off. A check that some
computation finishes within a second always passes, and a timeout that
should fire during a long computation never does. Counter time gives such
code a clock close to the real one.

## Preempting a computing thread

Even with counter time, Falsum delivers a timer only when the VM hands
control back to the monitor. Locks, sleeps and I/O that make system calls
are fine, but a thread that spins on a lock keeps the VM's one CPU while
the thread that would release the lock waits. Go's garbage collector does
not need help here: the guest kernel attaches deterministic yield uprobes
to Go's background sweeper, so collection works at `GOMAXPROCS` above 1.

On x86_64, `--preempt` lets the timer interrupt such a loop. It needs
counter time, and ARM64 hosts refuse it:

```console
$ falsum run --root ./root --cores 4 --clock branches --preempt -- /bin/job
```

The interrupt arrives right after the conditional branch that takes the
thread 10 million branches past the timer's deadline. That branch
follows from the run's inputs, so two fresh recordings are still the
same run, and the run replays, forks and exports like any other.

Before you turn it on:

- A job that already yields often gains nothing and runs slower. A
  BusyBox awk loop that needed no preemption took 284 ms with the flag
  and 171 ms without.
- A recording keeps a compressed copy of the memory the guest has
  touched, to retry an interrupt that arrives late. Allow up to another
  copy of that memory.
- `falsum gdb` has one hardware breakpoint, since the timer uses the
  other three debug registers. Software breakpoints work. Reverse
  commands that need the counter's interrupt are unavailable.
- It covers 64-bit user code. A loop in the kernel, or one with no
  conditional branch, still needs `--timeout`. Self-modifying code, or
  a program that debugs itself, can stop the run.
- It has run on AMD Zen 3 and Zen 4. Intel is unverified.

[Preemption](design.md#preemption) in the design notes says how Falsum
finds the branch and what a late interrupt costs.

## Why AMD needs a setting

Counter time needs the branch count to be the same on every run. On AMD Zen
CPUs it is not, out of the box: a speculation feature around locked
instructions makes the counter count a few extra branches, a few in tens of
millions. A second of work is billions of branches, so two runs disagree
almost at once and a recording would not replay. rr, the record and replay
debugger, has the same problem and documents the same fix: set bit 54 of the
model-specific register `0xc0011020` on every CPU, which turns that
speculation off.

`sudo falsum pmu enable` makes that change:

```console
$ sudo falsum pmu enable
set the branch counter workaround on 16 CPUs, until reboot
```

It needs root, because it writes the register through `/dev/cpu/*/msr`, and
it lasts until you reboot. It changes how the CPU speculates for every
program on the machine; Falsum has not measured what that costs them. It
also leaves a note in `/run/falsum/amd-branch-workaround`. Reading the
register back needs root too, and the note is how Falsum, running as you,
knows the setting is on.

## Checking

```console
$ falsum pmu status
cpu: AMD Zen (family 25)
amd workaround (MSR 0xc0011020 bit 54): set by `falsum pmu enable` this boot
perf_event_paranoid: 2
probe branches: 3000000 branches, as built
probe locked: 2000000 branches, as built
probe not-branches: 1000000 branches, as built
probe exits: 8192 branches, as built
self-test: 58071879 and 58071879 branches, exact at every step
runs will use counter time
```

The self-test runs a small program twice in the VM, threads adding to one
shared number, which is the pattern the miscount comes from, and compares the
branch count at every step. It also runs four probes, loops whose branch
counts are known from how they are written, and the counter must read
exactly those counts. A counter can agree with itself and still count the
wrong branches; a run recorded with it would replay differently on another
machine. Falsum uses counter time when the self-test
passes and, on AMD, the setting is on. On AMD the self-test alone is not
enough: without the setting, its two runs sometimes agree by chance. Falsum
remembers the verdict until the next boot, and `falsum pmu status` runs the
test again.

## Every boot on NixOS

Use the flake's `programs.falsum` module:

```nix
inputs.falsum.url = "github:semistrict/falsum";

# in your configuration, with inputs.falsum.nixosModules.default imported
programs.falsum.enable = true;
programs.falsum.amdBranchCounterWorkaround = true;
```

The module loads the `msr` kernel module and runs `falsum pmu enable` at
boot. It also puts `/run/falsum`, where `falsum pmu enable` notes the
setting, in Nix's build sandbox, so a derivation that runs Falsum in its
build gets counter time too. With `programs.falsum.systemFeature` set, it
also runs `falsum pmu selftest` at boot, which keeps the verdict of the
self-test in `/run/falsum/pmu-selftest` for every user, so builds do not
run the self-test again.

## Choosing yourself

`--clock exits` or `--clock branches` on `falsum run`, `nix` or `check`
overrides Falsum's choice. `--clock branches` refuses where the counter is
not exact this boot, rather than record a run that would not replay. A run
remembers its clock and replays with it. A
run recorded with counter time replays exactly only on a machine whose
counter is exact too; one recorded with exit time does not depend on the
counter.
