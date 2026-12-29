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
 *     write locklessly to the /dev/falsim-cov control region with zero VM
 *     exits and are safe to call concurrently with userspace SDK updates in
 *     any kernel context (syscall, page fault, softirq, hardirq, KVM ioctl).
 *   - `bpf_falsim_fail` and `bpf_falsim_fail_buf` emit a synchronous
 *     `falsim-sdk 1 always fail <id> <msg>` mark (one VM exit) that fails the
 *     current exploration branch or `falsim check` run immediately, even if
 *     the node crashes right after.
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
 */
#ifndef FALSIM_BPF_H
#define FALSIM_BPF_H

#ifndef __ksym
#define __ksym __attribute__((section(".ksyms")))
#endif

/* Number of semantic state slots in /dev/falsim-cov (0..31). */
#define FALSIM_BPF_STATE_SLOTS 32U

/*
 * Record a named probe hit in /dev/falsim-cov (zero VM exits).
 * Integrates automatically with coverage guidance and `trigger_probes`.
 * Returns 0 on success, -ENODEV if /dev/falsim-cov is absent, -EINVAL if empty,
 * or -ENOSPC if the site table is full.
 */
extern int bpf_falsim_probe(const char *name__str) __ksym;

/*
 * Record a named probe hit from a BPF stack or writable map buffer (zero exits).
 * Stops at the first NUL byte or `name__sz`.
 */
extern int bpf_falsim_probe_buf(const char *name, unsigned int name__sz) __ksym;

/*
 * Record a continuous unsigned 64-bit maximum value in /dev/falsim-cov
 * (zero VM exits), stamping the slice virtual time when a new peak is reached.
 */
extern int bpf_falsim_probe_max(const char *name__str,
				unsigned long long val) __ksym;

/*
 * Record a continuous maximum value using a BPF stack or map buffer name.
 */
extern int bpf_falsim_probe_max_buf(const char *name, unsigned int name__sz,
				    unsigned long long val) __ksym;

/*
 * Set semantic state slot `slot` (0..31) to `val` in /dev/falsim-cov (zero
 * exits). Kernel state slots pair automatically with userspace StateScope
 * slots during guided exploration; reserve a disjoint range (for example,
 * slots 16..31) for kernel eBPF programs when userspace uses lower slots.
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
 */
extern int bpf_falsim_fail(const char *id__str, const char *msg__str) __ksym;

/*
 * Report a kernel-detected invariant violation with a constant `id__str` and
 * a dynamic detail message buffer (for example from `bpf_snprintf()`).
 */
extern int bpf_falsim_fail_buf(const char *id__str, const char *msg,
			       unsigned int msg__sz) __ksym;

/*
 * Take a synchronous deterministic schedule/fault point (zero trace record).
 */
extern int bpf_falsim_point(void) __ksym;

#endif /* FALSIM_BPF_H */
