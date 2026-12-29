/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Shared ABI and arch-shim contract for the Falsim guest platform
 * (used by both arch/x86/kernel/cpu/falsim.c and arch/arm64/kernel/falsim.c).
 *
 * The layout of struct falsim_shared, struct falsim_record, and
 * struct falsim_io_record must match crates/falsim-vmm and crates/falsim-trace.
 */
#ifndef _FALSIM_COMMON_H
#define _FALSIM_COMMON_H

#include <linux/atomic.h>
#include <linux/bits.h>
#include <linux/build_bug.h>
#include <linux/stddef.h>
#include <linux/types.h>
#include <asm/page.h>

struct clock_event_device;
struct console;
struct task_struct;

/*
 * Interface version shared between the guest kernel and monitor: the exits,
 * trace records, and struct falsim_shared layout. Interface 8 reserves the
 * remainder of the shared page past io_lost so monitor setup writes never
 * overflow into adjacent .bss.
 */
#define FALSIM_INTERFACE	8

/* Values passed to the exit exit-port / MMIO register. */
enum falsim_exit {
	FALSIM_EXIT_POWER_OFF = 0,
	FALSIM_EXIT_RESTART = 1,
	FALSIM_EXIT_HALT = 2,
};

/* Record kinds. The payload of each is described next to it. */
enum falsim_kind {
	FALSIM_EV_CONSOLE = 1,	/* kernel log text */
	FALSIM_EV_OUTPUT = 2,	/* aux: fd (1 or 2); payload: bytes written */
	FALSIM_EV_EXEC = 3,	/* aux: old pid; payload: filename NUL argv */
	FALSIM_EV_FORK = 4,	/* aux: child tid; flags: FALSIM_FLAG_THREAD */
	FALSIM_EV_EXIT = 5,	/* aux: exit code; payload: comm */
	FALSIM_EV_SIGNAL = 6,	/* aux: signal; payload: s32 code, u64 addr */
	FALSIM_EV_OPEN = 7,	/* aux: open flags; payload: path */
	FALSIM_EV_UNLINK = 8,	/* payload: path */
	FALSIM_EV_RENAME = 9,	/* payload: old path NUL new path */
	FALSIM_EV_MARK = 10,	/* payload: text written to /dev/falsim */
	FALSIM_EV_READ_OPEN = 11, /* aux: open flags; payload: path */
	FALSIM_EV_CLOSE = 12,	/* payload: path */
	/*
	 * Never sent by this kernel: the kind the monitor stores the read
	 * and write records under in the trace, after it drains them.
	 */
	FALSIM_EV_IO = 13,
	FALSIM_EV_SWITCH = 14,	/* the task now on the CPU; aux: the thread
				 * that left it; payload: s32 its system
				 * call or -1, then comm */
};

#define FALSIM_FLAG_THREAD		BIT(0)
/* On a switch record: the task has no memory of its own. */
#define FALSIM_FLAG_NO_MEMORY		BIT(1)
/*
 * On a switch record: the task that left the CPU could still run, so it
 * was preempted or yielded rather than blocked.
 */
#define FALSIM_FLAG_PREV_RUNNABLE	BIT(2)

/*
 * One record, as the monitor reads it out of guest memory. len covers the
 * whole record including this header.
 */
struct falsim_record {
	u32 len;
	u16 kind;
	u16 flags;
	u32 pid;
	u32 tid;
	u32 aux;
	u8 data[];
} __packed;

#define FALSIM_RECORD_MAX	8192
#define FALSIM_PAYLOAD_MAX	(FALSIM_RECORD_MAX - sizeof(struct falsim_record))

#define FALSIM_REQUEST_MAX	2048
#define FALSIM_INPUT_MAX	1024

/*
 * Where `falsim gdb` finds a process's threads, written once at setup:
 * the head of the task list, where the running task's pointer is, the
 * direct map's base for turning mm->pgd into a page table address, and
 * the offsets of the fields read to walk from one task to the next.
 */
struct falsim_tasks {
	u64 init_task;
	u64 current_task;
	u64 page_offset;
	u64 tasks;		/* in struct task_struct, as are those to comm */
	u64 thread_node;
	u64 signal;
	u64 pid;
	u64 tgid;
	u64 stack;
	u64 mm;
	u64 comm;
	u64 thread_head;	/* in struct signal_struct */
	u64 pgd;		/* in struct mm_struct */
	u64 pt_regs;
};

/*
 * The page shared with the monitor: virtual clock, boot wall clock, pending
 * interrupt reasons, inspection request arguments, task-list offsets, RNG
 * reseed buffer, and the lockless read/write/wake record ring header.
 *
 * Console input now uses standard virtio-console (/dev/hvc0), so input_len
 * and input are kept only as fixed-offset padding for Interface 8 ABI
 * compatibility.
 */
struct falsim_shared {
	u64 now;
	u64 epoch;
	u32 pending;
	u32 request_len;
	u8 request[FALSIM_REQUEST_MAX];
	u32 input_len;
	u8 input[FALSIM_INPUT_MAX];
	u32 stall_ns;
	struct falsim_tasks tasks;
	u32 interface;		/* FALSIM_INTERFACE, written by the kernel */
	u64 fsbase;
	u64 gsbase;
	u8 reseed[32];
	u64 io_buf;		/* physical address of falsim_io_buf */
	u32 io_size;
	u32 io_head;
	u32 io_lost;
	/*
	 * Interface 8 reserves 3292..3632 for monitor setup writes (legacy PV
	 * net/fb/hid/blk offsets), followed by the /dev/falsim-cov coverage
	 * region's guest physical address and byte size (written during
	 * PORT_SETUP; both zero when the machine has no coverage region).
	 */
	u8 reserved_monitor[3632 - 3292];
	u64 cov_addr;		/* physical address of /dev/falsim-cov */
	u32 cov_size;		/* byte size of /dev/falsim-cov */
	u32 cov_pad;
	/*
	 * Zero-exit presence-only syscall coverage table published by the
	 * guest kernel before setup (all zero on kernels before syscall cov).
	 */
	u64 syscall_cov_buf;	/* physical address of falsim_syscall_cov */
	u32 syscall_cov_size;
	u32 syscall_cov_arch;	/* 1 = x86_64, 2 = aarch64 */
	/*
	 * Monitor-configured exit-reduction knobs written during PORT_SETUP
	 * (all zero on older monitors, preserving exact legacy behavior):
	 * - clock_stride: in exits-clock mode, read falsim_shared.now without
	 *   a VM exit until this many consecutive reads observe the same time.
	 * - trace_flags: bitmask of FALSIM_TRACE_FLAG_* options.
	 */
	u32 clock_stride;
	u32 trace_flags;
	/*
	 * Wave 2 exit-reduction shared fields (all zero unless negotiated via
	 * FALSIM_TRACE_FLAG_SHARED_TIMER / FALSIM_TRACE_FLAG_FAST_VIRTIO):
	 * - timer_pending_delta/dirty: guest writes next clockevent delta (0 to
	 *   disarm) and sets dirty = 1 without taking PORT_TIMER; monitor
	 *   consumes and clears dirty = 0 before advancing/checking deadlines.
	 * - virtio_isr_mask / virtio_isr[16]: monitor writes per-slot VirtIO
	 *   interrupt status bits and raises FALSIM_PENDING_VIRTIO_FAST so the
	 *   guest handles VirtIO interrupts without MMIO status/ack exits.
	 */
	u64 timer_pending_delta;
	u32 timer_pending_dirty;
	u32 virtio_isr_mask;
	u32 virtio_isr[16];
	/*
	 * Guest physical address of the 4 KiB falsim_swcount_page shared
	 * between falsim-swcount (EL0) and the monitor (0 on x86/legacy).
	 */
	u64 swcount_buf;
	/*
	 * Deterministic guest scheduler and wakeup-order perturbation state
	 * (negotiated via FALSIM_TRACE_CAP_SCHED_FUZZ /
	 * FALSIM_TRACE_FLAG_SCHED_FUZZ; all zero on legacy monitors and
	 * default runs for bit-for-bit backwards compatibility):
	 * - sched_fuzz_seed: 64-bit splitmix64 PRNG state seeded at PORT_SETUP
	 *   and updated directly in guest RAM on branch fork/reseed with zero
	 *   extra VM exits.
	 * - sched_fuzz_ppm: perturbation rate in parts per million
	 *   (0..=1_000_000; 0 disables all perturbation).
	 * - sched_fuzz_events: cumulative count of applied perturbations.
	 */
	u64 sched_fuzz_seed;
	u32 sched_fuzz_ppm;
	u32 sched_fuzz_pad;
	u64 sched_fuzz_events;
	u8 reserved_tail[PAGE_SIZE - 3784];
};
static_assert(sizeof(struct falsim_shared) == PAGE_SIZE);
static_assert(offsetof(struct falsim_shared, io_lost) == 3288);
static_assert(offsetof(struct falsim_shared, cov_addr) == 3632);
static_assert(offsetof(struct falsim_shared, cov_size) == 3640);
static_assert(offsetof(struct falsim_shared, syscall_cov_buf) == 3648);
static_assert(offsetof(struct falsim_shared, syscall_cov_size) == 3656);
static_assert(offsetof(struct falsim_shared, syscall_cov_arch) == 3660);
static_assert(offsetof(struct falsim_shared, clock_stride) == 3664);
static_assert(offsetof(struct falsim_shared, trace_flags) == 3668);
static_assert(offsetof(struct falsim_shared, timer_pending_delta) == 3672);
static_assert(offsetof(struct falsim_shared, timer_pending_dirty) == 3680);
static_assert(offsetof(struct falsim_shared, virtio_isr_mask) == 3684);
static_assert(offsetof(struct falsim_shared, virtio_isr) == 3688);
static_assert(offsetof(struct falsim_shared, swcount_buf) == 3752);
static_assert(offsetof(struct falsim_shared, sched_fuzz_seed) == 3760);
static_assert(offsetof(struct falsim_shared, sched_fuzz_ppm) == 3768);
static_assert(offsetof(struct falsim_shared, sched_fuzz_events) == 3776);

/*
 * Trace/exit fast-path capability and activation bits in `falsim_shared.trace_flags`:
 * - Guest advertises supported capabilities in bits 16..31 before PORT_SETUP.
 * - Monitor acknowledges active features in bits 0..15 during PORT_SETUP.
 * An older monitor never sets bits 0..15, so a newer guest never enables
 * fast paths on an older monitor that cannot decode them (#3019).
 */
#define FALSIM_TRACE_FLAG_BUFFER_SWITCH		BIT(0)
#define FALSIM_TRACE_FLAG_DEFERRED_IRQ		BIT(1)
#define FALSIM_TRACE_FLAG_FAST_VIRTIO		BIT(2)
#define FALSIM_TRACE_FLAG_SHARED_TIMER		BIT(3)
#define FALSIM_TRACE_FLAG_BUFFER_EVENTS		BIT(4)
#define FALSIM_TRACE_FLAG_SWCOUNT		BIT(5)
#define FALSIM_TRACE_FLAG_SCHED_FUZZ		BIT(6)
#define FALSIM_TRACE_CAP_BUFFER_SWITCH		BIT(16)
#define FALSIM_TRACE_CAP_DEFERRED_IRQ		BIT(17)
#define FALSIM_TRACE_CAP_FAST_VIRTIO		BIT(18)
#define FALSIM_TRACE_CAP_SHARED_TIMER		BIT(19)
#define FALSIM_TRACE_CAP_BUFFER_EVENTS		BIT(20)
#define FALSIM_TRACE_CAP_SWCOUNT		BIT(21)
#define FALSIM_TRACE_CAP_SCHED_FUZZ		BIT(22)

#define FALSIM_VIRTIO_MAX_SLOTS			16U
#define FALSIM_VIRTIO_NOTIFY_SYNC		BIT(31)

#define FALSIM_SWCOUNT_FLAG_ACTIVE		BIT_ULL(0)
#define FALSIM_SWCOUNT_FLAG_INIT_READY		BIT_ULL(1)

/*
 * Single-page memory shared between EL0 falsim-swcount and the Falsim VMM
 * (mapped via /dev/falsim-swcount).
 */
struct falsim_swcount_page {
	u64 retired_branches;	/* +0: monotonic branch count from EL0 */
	u64 target_branches;	/* +8: monitor-armed preemption target */
	u64 last_preempt_pc;	/* +16: guest user PC at exact preemption */
	u64 flags;		/* +24: bit 0 = active, bit 1 = init ready */
	u8 reserved[PAGE_SIZE - 32];
};
static_assert(sizeof(struct falsim_swcount_page) == PAGE_SIZE);

/*
 * Presence-only syscall coverage shared-memory table.
 *
 * Separate fixed-capacity open-addressed hash tables for Level 1 (base syscall
 * nr + outcome) and Level 2 (structured enum/pair/bitmask argument + outcome)
 * guarantee that noisy or fuzzed Level 2 argument values can never crowd out
 * Level 1 syscall presence entries.
 */
#define FALSIM_SYSCALL_COV_MAGIC	0x56435346U	/* "FSCV" little-endian */
#define FALSIM_SYSCALL_COV_VERSION	1U
#define FALSIM_SYSCALL_ARCH_X86_64	1U
#define FALSIM_SYSCALL_ARCH_ARM64	2U

#define FALSIM_SYSCALL_L1_CAP		1024U
#define FALSIM_SYSCALL_L2_CAP		4096U
#define FALSIM_SYSCALL_MAX_PROBE	64U

/*
 * Packed 64-bit syscall coverage key (0 == empty slot):
 *   bits 63..52 (12 bits): syscall nr (0..4094; 4095 = out-of-range nr)
 *   bits 51..40 (12 bits): outcome (0 = ok, 1..4095 = -errno)
 *   bits 39..32 ( 8 bits): kind (always non-zero for valid entries)
 *   bits 31..0  (32 bits): val (0 for BASE; enum, packed pair, or bit index)
 */
#define FALSIM_SC_KIND_BASE		1U
#define FALSIM_SC_KIND_ENUM0		2U
#define FALSIM_SC_KIND_ENUM1		3U
#define FALSIM_SC_KIND_PAIR		4U
#define FALSIM_SC_KIND_BIT0		5U
#define FALSIM_SC_KIND_BIT1		6U

struct falsim_syscall_cov_hdr {
	u32 magic;
	u32 version;
	u32 arch;
	u32 l1_cap;
	u32 l2_cap;
	atomic_t l1_dropped;
	atomic_t l2_dropped;
	u32 reserved[9];
};
static_assert(sizeof(struct falsim_syscall_cov_hdr) == 64);
static_assert(sizeof(atomic_t) == sizeof(u32));
static_assert(offsetof(struct falsim_syscall_cov_hdr, l1_dropped) == 20);
static_assert(offsetof(struct falsim_syscall_cov_hdr, l2_dropped) == 24);

struct falsim_syscall_cov {
	struct falsim_syscall_cov_hdr hdr;
	u64 l1[FALSIM_SYSCALL_L1_CAP];
	u64 l2[FALSIM_SYSCALL_L2_CAP];
};
static_assert(offsetof(struct falsim_syscall_cov, l1) == 64);
static_assert(offsetof(struct falsim_syscall_cov, l2) == 64 + FALSIM_SYSCALL_L1_CAP * sizeof(u64));

/* Reasons for an interrupt, in falsim_shared.pending. */
#define FALSIM_PENDING_TIMER	BIT(0)	/* the armed timer is due */
#define FALSIM_PENDING_PREEMPT	BIT(1)	/* reschedule at this point */
#define FALSIM_PENDING_INSPECT	BIT(2)	/* run the request in falsim_shared */
/* BIT(3) was legacy PV console input; console I/O now uses virtio-console. */
#define FALSIM_PENDING_STALL	BIT(4)	/* stall the running task stall_ns */
#define FALSIM_PENDING_RESEED	BIT(5)	/* reseed the RNG from reseed */
#define FALSIM_PENDING_VIRTIO		BIT(8)	/* one or more deferred VirtIO SPIs pending */
#define FALSIM_PENDING_VIRTIO_FAST	BIT(9)	/* shared-page virtio_isr[] slots pending */

#define FALSIM_IO_BUF_SIZE	(1024 * 1024)

extern struct falsim_shared falsim_shared;
extern u8 falsim_io_buf[FALSIM_IO_BUF_SIZE];
extern struct falsim_syscall_cov falsim_syscall_cov;
extern struct console falsim_console;
extern bool falsim_running;

/* Shared core entrypoints implemented in falsim_common.c. */
void falsim_common_init_shared(void);
void falsim_emit(u16 kind, u16 flags, u32 pid, u32 tid, u32 aux,
		 const void *a, size_t alen, const void *b, size_t blen);
int falsim_emit_trylock_mark(u32 pid, u32 tid, const void *buf, size_t len);
u64 falsim_common_clock_read(void);
bool falsim_common_set_timer(u64 delta);
void falsim_common_dispatch_pending(u32 pending);

/* Thin architecture hooks implemented by x86/falsim.c and arm64/falsim.c. */
void falsim_arch_emit(u64 pa);
void falsim_arch_after_emit(void);
void falsim_arch_clock_exit(void);
void falsim_arch_yield(void);
void falsim_arch_on_switch(struct task_struct *next);
void falsim_arch_events_init(void);
bool falsim_arch_is_compat_syscall(void);
void falsim_arch_swcount_preempt(u64 pc);
struct clock_event_device *falsim_arch_clockevent(void);
int falsim_arch_virtio_slot(phys_addr_t base);
void falsim_arch_virtio_notify(u32 val, bool sync);

#endif /* _FALSIM_COMMON_H */
