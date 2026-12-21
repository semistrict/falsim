/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Shared ABI and arch-shim contract for the Falsum guest platform
 * (used by both arch/x86/kernel/cpu/falsum.c and arch/arm64/kernel/falsum.c).
 *
 * The layout of struct falsum_shared, struct falsum_record, and
 * struct falsum_io_record must match crates/falsum-vmm and crates/falsum-trace.
 */
#ifndef _FALSUM_COMMON_H
#define _FALSUM_COMMON_H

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
 * trace records, and struct falsum_shared layout. Interface 8 reserves the
 * remainder of the shared page past io_lost so monitor setup writes never
 * overflow into adjacent .bss.
 */
#define FALSUM_INTERFACE	8

/* Values passed to the exit exit-port / MMIO register. */
enum falsum_exit {
	FALSUM_EXIT_POWER_OFF = 0,
	FALSUM_EXIT_RESTART = 1,
	FALSUM_EXIT_HALT = 2,
};

/* Record kinds. The payload of each is described next to it. */
enum falsum_kind {
	FALSUM_EV_CONSOLE = 1,	/* kernel log text */
	FALSUM_EV_OUTPUT = 2,	/* aux: fd (1 or 2); payload: bytes written */
	FALSUM_EV_EXEC = 3,	/* aux: old pid; payload: filename NUL argv */
	FALSUM_EV_FORK = 4,	/* aux: child tid; flags: FALSUM_FLAG_THREAD */
	FALSUM_EV_EXIT = 5,	/* aux: exit code; payload: comm */
	FALSUM_EV_SIGNAL = 6,	/* aux: signal; payload: s32 code, u64 addr */
	FALSUM_EV_OPEN = 7,	/* aux: open flags; payload: path */
	FALSUM_EV_UNLINK = 8,	/* payload: path */
	FALSUM_EV_RENAME = 9,	/* payload: old path NUL new path */
	FALSUM_EV_MARK = 10,	/* payload: text written to /dev/falsum */
	FALSUM_EV_READ_OPEN = 11, /* aux: open flags; payload: path */
	FALSUM_EV_CLOSE = 12,	/* payload: path */
	/*
	 * Never sent by this kernel: the kind the monitor stores the read
	 * and write records under in the trace, after it drains them.
	 */
	FALSUM_EV_IO = 13,
	FALSUM_EV_SWITCH = 14,	/* the task now on the CPU; aux: the thread
				 * that left it; payload: s32 its system
				 * call or -1, then comm */
};

#define FALSUM_FLAG_THREAD		BIT(0)
/* On a switch record: the task has no memory of its own. */
#define FALSUM_FLAG_NO_MEMORY		BIT(1)
/*
 * On a switch record: the task that left the CPU could still run, so it
 * was preempted or yielded rather than blocked.
 */
#define FALSUM_FLAG_PREV_RUNNABLE	BIT(2)

/*
 * One record, as the monitor reads it out of guest memory. len covers the
 * whole record including this header.
 */
struct falsum_record {
	u32 len;
	u16 kind;
	u16 flags;
	u32 pid;
	u32 tid;
	u32 aux;
	u8 data[];
} __packed;

#define FALSUM_RECORD_MAX	8192
#define FALSUM_PAYLOAD_MAX	(FALSUM_RECORD_MAX - sizeof(struct falsum_record))

#define FALSUM_REQUEST_MAX	2048
#define FALSUM_INPUT_MAX	1024

/*
 * Where `falsum gdb` finds a process's threads, written once at setup:
 * the head of the task list, where the running task's pointer is, the
 * direct map's base for turning mm->pgd into a page table address, and
 * the offsets of the fields read to walk from one task to the next.
 */
struct falsum_tasks {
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
struct falsum_shared {
	u64 now;
	u64 epoch;
	u32 pending;
	u32 request_len;
	u8 request[FALSUM_REQUEST_MAX];
	u32 input_len;
	u8 input[FALSUM_INPUT_MAX];
	u32 stall_ns;
	struct falsum_tasks tasks;
	u32 interface;		/* FALSUM_INTERFACE, written by the kernel */
	u64 fsbase;
	u64 gsbase;
	u8 reseed[32];
	u64 io_buf;		/* physical address of falsum_io_buf */
	u32 io_size;
	u32 io_head;
	u32 io_lost;
	/*
	 * Interface 8 reserves 3292..3648 for monitor setup writes (legacy PV
	 * net/fb/hid/blk/cov offsets up to 3648) so setup never writes past
	 * falsum_shared into adjacent .bss.
	 */
	u8 reserved_monitor[3648 - 3292];
	/*
	 * Zero-exit presence-only syscall coverage table published by the
	 * guest kernel before setup (all zero on kernels before syscall cov).
	 */
	u64 syscall_cov_buf;	/* physical address of falsum_syscall_cov */
	u32 syscall_cov_size;
	u32 syscall_cov_arch;	/* 1 = x86_64, 2 = aarch64 */
	/*
	 * Monitor-configured exit-reduction knobs written during PORT_SETUP
	 * (all zero on older monitors, preserving exact legacy behavior):
	 * - clock_stride: in exits-clock mode, read falsum_shared.now without
	 *   a VM exit until this many consecutive reads observe the same time.
	 * - trace_flags: bitmask of FALSUM_TRACE_FLAG_* options.
	 */
	u32 clock_stride;
	u32 trace_flags;
	u8 reserved_tail[PAGE_SIZE - 3672];
};
static_assert(sizeof(struct falsum_shared) == PAGE_SIZE);
static_assert(offsetof(struct falsum_shared, io_lost) == 3288);
static_assert(offsetof(struct falsum_shared, syscall_cov_buf) == 3648);
static_assert(offsetof(struct falsum_shared, syscall_cov_size) == 3656);
static_assert(offsetof(struct falsum_shared, syscall_cov_arch) == 3660);
static_assert(offsetof(struct falsum_shared, clock_stride) == 3664);
static_assert(offsetof(struct falsum_shared, trace_flags) == 3668);

/*
 * Trace/exit fast-path capability and activation bits in `falsum_shared.trace_flags`:
 * - Guest advertises supported capabilities in bits 16..31 before PORT_SETUP.
 * - Monitor acknowledges active features in bits 0..15 during PORT_SETUP.
 * An older monitor never sets bits 0..15, so a newer guest never buffers
 * switches on an older monitor that cannot decode FALSUM_IO_SWITCH (#3019).
 */
#define FALSUM_TRACE_FLAG_BUFFER_SWITCH		BIT(0)
#define FALSUM_TRACE_FLAG_DEFERRED_IRQ		BIT(1)
#define FALSUM_TRACE_CAP_BUFFER_SWITCH		BIT(16)
#define FALSUM_TRACE_CAP_DEFERRED_IRQ		BIT(17)

/*
 * Presence-only syscall coverage shared-memory table.
 *
 * Separate fixed-capacity open-addressed hash tables for Level 1 (base syscall
 * nr + outcome) and Level 2 (structured enum/pair/bitmask argument + outcome)
 * guarantee that noisy or fuzzed Level 2 argument values can never crowd out
 * Level 1 syscall presence entries.
 */
#define FALSUM_SYSCALL_COV_MAGIC	0x56435346U	/* "FSCV" little-endian */
#define FALSUM_SYSCALL_COV_VERSION	1U
#define FALSUM_SYSCALL_ARCH_X86_64	1U
#define FALSUM_SYSCALL_ARCH_ARM64	2U

#define FALSUM_SYSCALL_L1_CAP		1024U
#define FALSUM_SYSCALL_L2_CAP		4096U
#define FALSUM_SYSCALL_MAX_PROBE	64U

/*
 * Packed 64-bit syscall coverage key (0 == empty slot):
 *   bits 63..52 (12 bits): syscall nr (0..4094; 4095 = out-of-range nr)
 *   bits 51..40 (12 bits): outcome (0 = ok, 1..4095 = -errno)
 *   bits 39..32 ( 8 bits): kind (always non-zero for valid entries)
 *   bits 31..0  (32 bits): val (0 for BASE; enum, packed pair, or bit index)
 */
#define FALSUM_SC_KIND_BASE		1U
#define FALSUM_SC_KIND_ENUM0		2U
#define FALSUM_SC_KIND_ENUM1		3U
#define FALSUM_SC_KIND_PAIR		4U
#define FALSUM_SC_KIND_BIT0		5U
#define FALSUM_SC_KIND_BIT1		6U

struct falsum_syscall_cov_hdr {
	u32 magic;
	u32 version;
	u32 arch;
	u32 l1_cap;
	u32 l2_cap;
	atomic_t l1_dropped;
	atomic_t l2_dropped;
	u32 reserved[9];
};
static_assert(sizeof(struct falsum_syscall_cov_hdr) == 64);
static_assert(sizeof(atomic_t) == sizeof(u32));
static_assert(offsetof(struct falsum_syscall_cov_hdr, l1_dropped) == 20);
static_assert(offsetof(struct falsum_syscall_cov_hdr, l2_dropped) == 24);

struct falsum_syscall_cov {
	struct falsum_syscall_cov_hdr hdr;
	u64 l1[FALSUM_SYSCALL_L1_CAP];
	u64 l2[FALSUM_SYSCALL_L2_CAP];
};
static_assert(offsetof(struct falsum_syscall_cov, l1) == 64);
static_assert(offsetof(struct falsum_syscall_cov, l2) == 64 + FALSUM_SYSCALL_L1_CAP * sizeof(u64));

/* Reasons for an interrupt, in falsum_shared.pending. */
#define FALSUM_PENDING_TIMER	BIT(0)	/* the armed timer is due */
#define FALSUM_PENDING_PREEMPT	BIT(1)	/* reschedule at this point */
#define FALSUM_PENDING_INSPECT	BIT(2)	/* run the request in falsum_shared */
/* BIT(3) was legacy PV console input; console I/O now uses virtio-console. */
#define FALSUM_PENDING_STALL	BIT(4)	/* stall the running task stall_ns */
#define FALSUM_PENDING_RESEED	BIT(5)	/* reseed the RNG from reseed */
#define FALSUM_PENDING_VIRTIO	BIT(8)	/* one or more deferred VirtIO SPIs pending */

#define FALSUM_IO_BUF_SIZE	(1024 * 1024)

extern struct falsum_shared falsum_shared;
extern u8 falsum_io_buf[FALSUM_IO_BUF_SIZE];
extern struct falsum_syscall_cov falsum_syscall_cov;
extern struct console falsum_console;
extern bool falsum_running;

/* Shared core entrypoints implemented in falsum_common.c. */
void falsum_common_init_shared(void);
void falsum_emit(u16 kind, u16 flags, u32 pid, u32 tid, u32 aux,
		 const void *a, size_t alen, const void *b, size_t blen);
u64 falsum_common_clock_read(void);
void falsum_common_dispatch_pending(u32 pending);

/* Thin architecture hooks implemented by x86/falsum.c and arm64/falsum.c. */
void falsum_arch_emit(u64 pa);
void falsum_arch_after_emit(void);
void falsum_arch_clock_exit(void);
void falsum_arch_yield(void);
void falsum_arch_on_switch(struct task_struct *next);
void falsum_arch_events_init(void);
bool falsum_arch_is_compat_syscall(void);
struct clock_event_device *falsum_arch_clockevent(void);

#endif /* _FALSUM_COMMON_H */
