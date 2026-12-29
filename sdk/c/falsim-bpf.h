/* SPDX-License-Identifier: MIT */
/*
 * Falsim eBPF kfunc SDK header for tracing, kprobe, uprobe, tracepoint, and
 * raw_tp BPF programs running inside a Falsim guest kernel.
 *
 * Include this header in your `.bpf.c` program (after `vmlinux.h` and
 * `<bpf/bpf_helpers.h>`, or standalone):
 *
 *	#include "vmlinux.h"
 *	#include <bpf/bpf_helpers.h>
 *	#include <bpf/bpf_tracing.h>
 *	#include "falsim-bpf.h"
 *
 *	SEC("fentry/do_sys_openat2")
 *	int BPF_PROG(on_openat2)
 *	{
 *		bpf_falsim_probe("kernel_openat2");
 *		bpf_falsim_probe_max("kernel_open_depth", 1);
 *		bpf_falsim_state_set(24, 1);
 *		return 0;
 *	}
 *
 * Recommended exploration workflow:
 *   Load and attach your `.bpf.o` once during node startup, before signaling
 *   `setup_complete` (or taking the exploration root snapshot). Because BPF
 *   JIT pages, maps, and ftrace/kprobe trampolines live in normal guest RAM,
 *   every snapshot rewind restores the attached programs in place with zero
 *   per-branch BPF load, verification, or JIT overhead.
 *
 * Concurrency & overhead:
 *   - `bpf_falsim_probe*`, `bpf_falsim_probe_max*`, and `bpf_falsim_state_*`
 *     write locklessly to the /dev/falsim-cov control region using hardware
 *     atomics with zero VM exits. They are concurrency-safe with other kernel
 *     eBPF programs in any context (syscall, page fault, softirq, hardirq, KVM
 *     ioctl) and with userspace SDKs that use lockless atomics (C, Rust, Go,
 *     and libvoidstar). Overlapping pure-Python `falsim.guest`
 *     (`sdk/python/falsim/cov.py`) probe/event writers and BPF probe/event
 *     kfuncs are unsupported even for disjoint names, because Python uses
 *     non-atomic read-modify-write on shared `NAMES_USED`/`EVENTS_USED` header
 *     counters that any kernel hook on a fault or allocation can interrupt.
 *     Disjoint semantic state slots (`bpf_falsim_state_set`/`clear`) remain
 *     safe alongside Python.
 *   - `bpf_falsim_fail` and `bpf_falsim_fail_buf` emit a synchronous
 *     `falsim-sdk 1 always fail <id> <msg>` mark (one VM exit) using a
 *     dedicated kernel mark buffer so ordinary trace emission never blocks or
 *     drops a failure mark. They fail the current exploration branch or
 *     `falsim check` run immediately, even if the node crashes right after.
 *   - `bpf_falsim_point` performs a synchronous zero-trace-record schedule
 *     point exit (matching userspace `falsim_point()`), allowing mid-syscall
 *     preemption or crash injection at rare kernel-internal windows. Prefer
 *     `bpf_falsim_probe` + `trigger_probes` on hot paths and reserve
 *     `bpf_falsim_point` for rare sites where mid-syscall exits are wanted.
 *
 * Verifier notes (Linux 7.4):
 *   - Parameters suffixed `__str` accept constant NUL-terminated string
 *     literals stored in a frozen read-only map (`.rodata` / `.rodata.str1.1`,
 *     handled automatically by libbpf, Aya, cilium/ebpf, and CO-RE loaders).
 *   - `*_buf` variants accept writable stack or map buffers (`char buf[N]`),
 *     such as strings formatted dynamically with `bpf_snprintf()`. Trailing
 *     NUL bytes are trimmed via `strnlen(buf, sz)`.
 *   - Probe names longer than `FALSIM_BPF_NAME_MAX` (256 bytes) are rejected
 *     with `-ENAMETOOLONG` rather than silently truncated.
 */
#ifndef FALSIM_BPF_H
#define FALSIM_BPF_H

#ifndef __ksym
#define __ksym __attribute__((section(".ksyms")))
#endif

/* Number of semantic state slots in /dev/falsim-cov (0..31). */
#define FALSIM_BPF_STATE_SLOTS 32U

/* Maximum probe name length in bytes; longer names return -ENAMETOOLONG. */
#define FALSIM_BPF_NAME_MAX 256U

/* Maximum emitted invariant ID length (longer IDs get a 16-hex FNV-1a suffix). */
#define FALSIM_BPF_FAIL_ID_MAX 64U

/* Maximum detail message length emitted by bpf_falsim_fail* (truncated past 160). */
#define FALSIM_BPF_FAIL_MSG_MAX 160U

/*
 * Record a named probe hit in /dev/falsim-cov (zero VM exits).
 * Integrates automatically with coverage guidance and `trigger_probes`.
 * Returns 0 on success, -ENODEV if /dev/falsim-cov is absent, -EINVAL if empty,
 * -ENAMETOOLONG if longer than FALSIM_BPF_NAME_MAX, or -ENOSPC if full.
 */
extern int bpf_falsim_probe(const char *name__str) __ksym;

/*
 * Record a named probe hit from a BPF stack or writable map buffer (zero exits).
 * Stops at the first NUL byte or `name__sz`; returns -ENAMETOOLONG if the
 * resulting name exceeds FALSIM_BPF_NAME_MAX.
 */
extern int bpf_falsim_probe_buf(const char *name, unsigned int name__sz) __ksym;

/*
 * Record a continuous unsigned 64-bit maximum value in /dev/falsim-cov
 * (zero VM exits), stamping the slice virtual time when a new peak is reached.
 * Returns 0 on success, -ENODEV, -EINVAL, -ENAMETOOLONG, or -ENOSPC.
 */
extern int bpf_falsim_probe_max(const char *name__str,
				unsigned long long val) __ksym;

/*
 * Record a continuous maximum value using a BPF stack or map buffer name.
 * Returns 0 on success, -ENODEV, -EINVAL, -ENAMETOOLONG, or -ENOSPC.
 */
extern int bpf_falsim_probe_max_buf(const char *name, unsigned int name__sz,
				    unsigned long long val) __ksym;

/*
 * Set semantic state slot `slot` (0..31) to `val` in /dev/falsim-cov (zero
 * exits). Each active `(node, slot, val)` emits a per-node guided-exploration
 * feature, and matching slot indices active simultaneously on distinct cluster
 * nodes emit cross-node state-pair features. Reserve disjoint slot ranges on a
 * node (for example, slots 16..31 for kernel eBPF and 0..15 for userspace
 * StateScope) so kernel and userspace do not overwrite each other, and use the
 * same kernel slot index across nodes to pair kernel states across the cluster.
 */
extern int bpf_falsim_state_set(unsigned int slot,
				unsigned long long val) __ksym;

/*
 * Deactivate semantic state slot `slot` (0..31) in /dev/falsim-cov (zero exits).
 */
extern int bpf_falsim_state_clear(unsigned int slot) __ksym;

/*
 * Report a kernel-detected invariant violation as `always fail <id> <msg>`
 * (synchronous VM exit). Pass "" for `msg__str` if no detail message is needed.
 * Whitespace/control bytes in `id__str` are replaced with `_`. IDs longer than
 * FALSIM_BPF_FAIL_ID_MAX (64 bytes) keep a 47-byte prefix plus `_<16-hex-fnv1a>`
 * so distinct long IDs never collapse; detail messages truncate past
 * FALSIM_BPF_FAIL_MSG_MAX (160 bytes).
 * Returns 0 on success, -ENODEV outside Falsim, -EINVAL if `id__str` is empty,
 * or -EBUSY only on recursive re-entry into `bpf_falsim_fail*`.
 */
extern int bpf_falsim_fail(const char *id__str, const char *msg__str) __ksym;

/*
 * Report a kernel-detected invariant violation with a constant `id__str` and
 * a dynamic detail message buffer (for example from `bpf_snprintf()`).
 * Returns 0 on success, -ENODEV, -EINVAL, or -EBUSY.
 */
extern int bpf_falsim_fail_buf(const char *id__str, const char *msg,
			       unsigned int msg__sz) __ksym;

/*
 * Take a synchronous deterministic schedule/fault point (zero trace record).
 * Returns 0 on success, -ENODEV outside Falsim, or -EBUSY on recursive entry.
 */
extern int bpf_falsim_point(void) __ksym;

#endif /* FALSIM_BPF_H */
