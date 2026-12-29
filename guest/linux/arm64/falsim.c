// SPDX-License-Identifier: GPL-2.0
/*
 * Falsim ARM64 guest platform shim (Linux ARM64 KVM and macOS HVF).
 *
 * Supplies the ARM64-specific transport and hardware hooks for falsim_common.c:
 * Device Tree detection ("falsum,arm64-vm"), fixmap MMIO exits, GICv3 / raw
 * virtual IRQ handling, virtual clocksource/clockevent, idle/exit MMIO,
 * earlycon, and CNTKCTL_EL1 trapping of user-space CNTVCT_EL0.
 */

#include <linux/clockchips.h>
#include <linux/clocksource.h>
#include <linux/compat.h>
#include <linux/console.h>
#include <linux/delay.h>
#include <linux/hardirq.h>
#include <linux/init.h>
#include <linux/interrupt.h>
#include <linux/irq.h>
#include <linux/kprobes.h>
#include <linux/math64.h>
#include <linux/of.h>
#include <linux/of_fdt.h>
#include <linux/of_irq.h>
#include <linux/pm.h>
#include <linux/sched/clock.h>
#include <linux/sched/task_stack.h>
#include <linux/sched_clock.h>
#include <linux/serial_core.h>
#include <linux/timekeeping.h>

#include <asm/arch_timer.h>
#include <asm/barrier.h>
#include <asm/fixmap.h>
#include <asm/hypervisor.h>
#include <asm/io.h>
#include <asm/irq.h>
#include <asm/memory.h>
#include <asm/processor.h>
#include <asm/sysreg.h>

#include "falsim_common.h"

/*
 * Paravirtual MMIO register page at 0x0900_0000 (shared by macOS HVF and
 * Linux ARM64 KVM). Mapped once into permanent fixmap slot FIX_FALSIM_IO.
 */
#define FALSIM_MMIO_PHYS	0x09000000ULL

static void __iomem *falsim_mmio;

static inline void __iomem *falsim_io_base(void)
{
	if (unlikely(!falsim_mmio)) {
		set_fixmap_io(FIX_FALSIM_IO, FALSIM_MMIO_PHYS);
		falsim_mmio = (void __iomem *)__fix_to_virt(FIX_FALSIM_IO);
	}
	return falsim_mmio;
}

/* 8-byte aligned paravirtual MMIO register offsets matching arm64/layout.rs. */
#define FALSIM_MMIO_EMIT	0x00
#define FALSIM_MMIO_CLOCK	0x08
#define FALSIM_MMIO_TIMER	0x10
#define FALSIM_MMIO_IDLE	0x18
#define FALSIM_MMIO_EXIT	0x20
#define FALSIM_MMIO_SETUP	0x28
#define FALSIM_MMIO_IRQ_ACK	0x30
#define FALSIM_MMIO_SERIAL	0x38
#define FALSIM_MMIO_IRQ_POLL	0x50
#define FALSIM_MMIO_VIRTIO_NOTIFY 0x58
#define FALSIM_MMIO_SWC_PREEMPT	0x60

bool falsim_has_gic __ro_after_init;
static bool falsim_gic_irq_ready;
volatile unsigned int *falsim_deferred_pending;
static struct task_struct *falsim_current_task = &init_task;

/*
 * Deliver deferred Falsim and VirtIO interrupts synchronously right after
 * unmasking IRQs (DAIF.I == 0). The monitor holds IRQ lines deasserted while
 * DAIF.I == 1 so ARM64's non-context-synchronizing MSR DAIF / DAIFClr can
 * never cause host-timing-dependent IRQ arrival skew; polling MMIO_IRQ_POLL
 * traps with DAIF.I == 0 and raises every pending SPI at this exact PC.
 */
noinstr void falsim_poll_irq(void)
{
	volatile unsigned int *p = falsim_deferred_pending;

	if (!p || !*p)
		return;
	if (arch_irqs_disabled())
		return;
	while (*p) {
		isb();
		writeq_relaxed(0, falsim_mmio + FALSIM_MMIO_IRQ_POLL);
		isb();
	}
}

/*
 * Wait for a pending Falsim GICv3 SPI to be delivered before returning when
 * IRQs are unmasked. On Apple Silicon HVF's GICv3, hv_gic_set_spi() is
 * delivered asynchronously to the CPU core; spinning on falsim_shared.pending
 * (cleared atomically via xchg in the SPI handler) pins IRQ entry to this
 * exact instruction boundary across record, replay, and snapshot/restore.
 */
notrace void falsim_sync_irq(void)
{
	if (falsim_deferred_pending) {
		falsim_poll_irq();
		return;
	}
	if (falsim_gic_irq_ready && !irqs_disabled()) {
		while (READ_ONCE(falsim_shared.pending))
			cpu_relax();
	}
}
NOKPROBE_SYMBOL(falsim_sync_irq);

static inline void falsim_hvc_emit(u64 pa)
{
	writeq_relaxed(pa, falsim_io_base() + FALSIM_MMIO_EMIT);
	isb();
}

static inline u64 falsim_hvc_clock(void)
{
	u64 now = readq_relaxed(falsim_io_base() + FALSIM_MMIO_CLOCK);

	isb();
	falsim_sync_irq();
	return now;
}

static inline void falsim_hvc_timer(u64 delta_ns)
{
	writeq_relaxed(delta_ns, falsim_io_base() + FALSIM_MMIO_TIMER);
	isb();
	falsim_sync_irq();
}

static inline void falsim_hvc_idle(void)
{
	writeq_relaxed(0, falsim_io_base() + FALSIM_MMIO_IDLE);
	isb();
	falsim_sync_irq();
}

static inline void falsim_hvc_exit(u64 code)
{
	writeq_relaxed(code, falsim_io_base() + FALSIM_MMIO_EXIT);
}

static inline void falsim_hvc_setup(u64 pa)
{
	writeq_relaxed(pa, falsim_io_base() + FALSIM_MMIO_SETUP);
}

static inline void falsim_hvc_irq_ack(void)
{
	writeq_relaxed(0, falsim_io_base() + FALSIM_MMIO_IRQ_ACK);
}

static inline void falsim_hvc_serial(u8 ch)
{
	writeq_relaxed(ch, falsim_io_base() + FALSIM_MMIO_SERIAL);
}

notrace void falsim_arch_emit(u64 pa)
{
	falsim_hvc_emit(pa);
}
NOKPROBE_SYMBOL(falsim_arch_emit);

notrace void falsim_arch_after_emit(void)
{
	/*
	 * On ARM64, MSR DAIF is not context-synchronizing; force any pending
	 * virtual IRQ asserted during this exit to be taken at this exact
	 * instruction so kernel stack frames stay deterministic across runs.
	 */
	isb();
	falsim_sync_irq();
}
NOKPROBE_SYMBOL(falsim_arch_after_emit);

notrace void falsim_arch_clock_exit(void)
{
	falsim_hvc_clock();
}
NOKPROBE_SYMBOL(falsim_arch_clock_exit);

notrace void falsim_arch_yield(void)
{
	falsim_hvc_clock();
}
NOKPROBE_SYMBOL(falsim_arch_yield);

void falsim_arch_on_switch(struct task_struct *next)
{
	WRITE_ONCE(falsim_current_task, next);
}

bool falsim_arch_is_compat_syscall(void)
{
	return is_compat_task();
}

void falsim_arch_swcount_preempt(u64 pc)
{
	writeq_relaxed(pc, falsim_io_base() + FALSIM_MMIO_SWC_PREEMPT);
	isb();
	falsim_sync_irq();
}

int falsim_arch_virtio_slot(phys_addr_t base)
{
	const phys_addr_t start = 0x09010000ULL;
	const phys_addr_t span = (phys_addr_t)FALSIM_VIRTIO_MAX_SLOTS << 16;

	if (base < start || base >= start + span || (base & 0xffffULL))
		return -1;
	return (int)((base - start) >> 16);
}

void falsim_arch_virtio_notify(u32 val, bool sync)
{
	writeq_relaxed(val, falsim_io_base() + FALSIM_MMIO_VIRTIO_NOTIFY);
	isb();
	falsim_sync_irq();
}

u64 falsim_clock_now(void)
{
	return falsim_common_clock_read();
}

u64 falsim_kvm_counter_read(void)
{
	u32 rate = arch_timer_get_rate();

	if (!rate)
		rate = 24000000;
	return mul_u64_u32_div(falsim_clock_now(), rate, NSEC_PER_SEC);
}

static u64 falsim_clock_read(struct clocksource *cs)
{
	return falsim_clock_now();
}

static struct clocksource falsim_clocksource = {
	.name	= "falsim",
	.rating	= 500,
	.read	= falsim_clock_read,
	.mask	= CLOCKSOURCE_MASK(64),
	.mult	= 1,
	.shift	= 0,
	.flags	= CLOCK_SOURCE_IS_CONTINUOUS,
};

static int falsim_set_next_event(unsigned long delta,
				 struct clock_event_device *evt)
{
	if (falsim_common_set_timer(delta))
		return 0;
	falsim_hvc_timer(delta);
	return 0;
}

static int falsim_timer_shutdown(struct clock_event_device *evt)
{
	if (falsim_common_set_timer(0))
		return 0;
	falsim_hvc_timer(0);
	return 0;
}

static struct clock_event_device falsim_clockevent = {
	.name			= "falsim",
	.features		= CLOCK_EVT_FEAT_ONESHOT,
	.rating			= 500,
	.set_next_event		= falsim_set_next_event,
	.set_state_shutdown	= falsim_timer_shutdown,
	.set_state_oneshot_stopped = falsim_timer_shutdown,
};

struct clock_event_device *falsim_arch_clockevent(void)
{
	return &falsim_clockevent;
}

static void falsim_dispatch_pending(void)
{
	u32 pending;

	falsim_hvc_irq_ack();
	for (;;) {
		/*
		 * Atomically take and clear all Falsim event bits while
		 * preserving FALSIM_PENDING_VIRTIO so deferred VirtIO SPIs
		 * remain queued for the next unmask/poll boundary.
		 */
		pending = atomic_fetch_and(FALSIM_PENDING_VIRTIO,
					   (atomic_t *)&falsim_shared.pending);
		pending &= ~FALSIM_PENDING_VIRTIO;
		if (!pending)
			break;
		falsim_common_dispatch_pending(pending);
	}
}

static void falsim_handle_irq(struct pt_regs *regs)
{
	irq_enter();
	falsim_dispatch_pending();
	irq_exit();
}

static irqreturn_t falsim_gic_irq_handler(int irq, void *dev_id)
{
	falsim_dispatch_pending();
	return IRQ_HANDLED;
}

void __init falsim_irq_init(void)
{
	struct device_node *gic;

	if (!falsim_running)
		return;

	gic = of_find_compatible_node(NULL, NULL, "arm,gic-v3");
	if (gic) {
		of_node_put(gic);
		falsim_has_gic = true;
		return;
	}
	set_handle_irq(falsim_handle_irq);
}

void __init falsim_timer_init(void)
{
	if (falsim_has_gic) {
		struct device_node *np =
			of_find_compatible_node(NULL, NULL, "falsum,platform");
		if (np) {
			int irq = of_irq_get(np, 0);

			of_node_put(np);
			if (irq > 0) {
				int err = request_irq(irq, falsim_gic_irq_handler,
						      IRQF_NO_THREAD | IRQF_NOBALANCING,
						      "falsim", NULL);
				if (err)
					pr_err("falsim: request_irq(%d) failed: %d\n", irq, err);
				else
					falsim_gic_irq_ready = true;
			} else {
				pr_err("falsim: failed to map GIC SPI irq (%d)\n", irq);
			}
		}
	}
	if ((falsim_gic_irq_ready || !falsim_has_gic) &&
	    (READ_ONCE(falsim_shared.trace_flags) & FALSIM_TRACE_FLAG_DEFERRED_IRQ))
		WRITE_ONCE(falsim_deferred_pending, &falsim_shared.pending);

	__clocksource_register(&falsim_clocksource);
	sched_clock_register(falsim_sched_clock, 64, NSEC_PER_SEC);

	falsim_clockevent.cpumask = cpumask_of(0);
	clockevents_config_and_register(&falsim_clockevent, NSEC_PER_SEC,
					NSEC_PER_USEC, 0x7fffffff);
	lpj_fine = NSEC_PER_SEC / HZ;
}

void read_persistent_clock64(struct timespec64 *ts)
{
	if (falsim_running) {
		ts->tv_sec = READ_ONCE(falsim_shared.epoch);
		ts->tv_nsec = 0;
	} else {
		ts->tv_sec = 0;
		ts->tv_nsec = 0;
	}
}

void __cpuidle falsim_idle(void)
{
	raw_local_irq_enable();
	isb();
	falsim_sync_irq();
	if (!need_resched())
		falsim_hvc_idle();
	raw_local_irq_disable();
}

void falsim_power_off(void)
{
	falsim_hvc_exit(FALSIM_EXIT_POWER_OFF);
	for (;;)
		cpu_relax();
}

void falsim_restart(void)
{
	falsim_hvc_exit(FALSIM_EXIT_RESTART);
	for (;;)
		cpu_relax();
}

void falsim_halt(void)
{
	falsim_hvc_exit(FALSIM_EXIT_HALT);
	for (;;)
		cpu_relax();
}

static void falsim_earlycon_write(struct console *con, const char *s,
				  unsigned int n)
{
	unsigned int i;

	for (i = 0; i < n; i++)
		falsim_hvc_serial(s[i]);
}

static int __init falsim_earlycon_setup(struct earlycon_device *dev,
					const char *opt)
{
	dev->con->write = falsim_earlycon_write;
	return 0;
}
EARLYCON_DECLARE(falsim, falsim_earlycon_setup);

static void __init falsim_publish_tasks(void)
{
	struct falsim_tasks *t = &falsim_shared.tasks;

	t->init_task = (u64)&init_task;
	t->current_task = (u64)&falsim_current_task;
	t->page_offset = (u64)phys_to_virt(PHYS_OFFSET) - PHYS_OFFSET;
	t->tasks = offsetof(struct task_struct, tasks);
	t->thread_node = offsetof(struct task_struct, thread_node);
	t->signal = offsetof(struct task_struct, signal);
	t->pid = offsetof(struct task_struct, pid);
	t->tgid = offsetof(struct task_struct, tgid);
	t->stack = offsetof(struct task_struct, stack);
	t->mm = offsetof(struct task_struct, mm);
	t->comm = offsetof(struct task_struct, comm);
	t->thread_head = offsetof(struct signal_struct, thread_head);
	t->pgd = offsetof(struct mm_struct, pgd);
	t->pt_regs = (u64)task_pt_regs(&init_task) - (u64)task_stack_page(&init_task);
	falsim_shared.fsbase = offsetof(struct task_struct, thread.uw.tp_value);
	falsim_shared.gsbase = 0;
}

void __init falsim_init_platform(void)
{
	if (!of_machine_is_compatible("falsum,arm64-vm"))
		return;

	falsim_running = true;
	falsim_publish_tasks();
	falsim_common_init_shared();
	falsim_hvc_setup(__pa_symbol(&falsim_shared));

	pm_power_off = falsim_power_off;
	register_console(&falsim_console);
}

void __init falsim_arch_events_init(void)
{
	/*
	 * Trap user-space counter reads into EL1: arch/arm64/kernel/traps.c
	 * emulates CNTVCT_EL0, CNTVCTSS_EL0, and CNTFRQ_EL0 with Falsim's
	 * virtual clock, while CNTPCT_EL0/CNTPCTSS_EL0 deliver SIGILL
	 * (standard Linux ABI when EL0PCTEN is clear).
	 */
	write_sysreg(0, cntkctl_el1);
	isb();
}
