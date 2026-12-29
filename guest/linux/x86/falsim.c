// SPDX-License-Identifier: GPL-2.0
/*
 * Falsim x86_64 guest platform shim.
 *
 * Supplies the x86-specific transport and hardware hooks for falsim_common.c:
 * CPUID detection, port I/O exits, IDT hypervisor callback vector, virtual
 * clocksource/clockevent, idle exit, wall clock, power/reboot exits, and
 * CR4.TSD / RDTSC user-space trapping.
 */

#include <linux/clockchips.h>
#include <linux/clocksource.h>
#include <linux/console.h>
#include <linux/init.h>
#include <linux/kprobes.h>
#include <linux/pm.h>
#include <linux/reboot.h>
#include <linux/sched.h>
#include <linux/static_call.h>
#include <linux/uaccess.h>

#include <asm/apic.h>
#include <asm/cpufeatures.h>
#include <asm/cpuid/api.h>
#include <asm/e820/api.h>
#include <asm/hypervisor.h>
#include <asm/i8259.h>
#include <asm/idtentry.h>
#include <asm/io.h>
#include <asm/irq_regs.h>
#include <asm/reboot.h>
#include <asm/setup.h>
#include <asm/tlbflush.h>
#include <asm/tsc.h>
#include <asm/x86_init.h>

#include "falsim_common.h"

/* The CPUID signature the monitor advertises at leaf 0x40000000. */
#define FALSIM_SIGNATURE "FalsumFalsum"

/* Ports the monitor traps. Each access is one exit, and one step. */
#define FALSIM_PORT_VIRTIO_NOTIFY 0x5d8 /* outl: fast VirtIO queue notify */
#define FALSIM_PORT_EMIT	0x5e0	/* outl: physical address of a record */
#define FALSIM_PORT_CLOCK	0x5e4	/* inl: refresh falsim_shared.now */
#define FALSIM_PORT_TIMER	0x5ec	/* outl: arm the timer, ns from now */
#define FALSIM_PORT_IDLE	0x5f0	/* outl: nothing is runnable */
#define FALSIM_PORT_EXIT	0x5f4	/* outl: stop the machine */
#define FALSIM_PORT_SETUP	0x5f8	/* outl: physical address of falsim_shared */

/*
 * The monitor reads struct pt_regs as this many u64s, in the order of
 * ptrace's user_regs_struct.
 */
#define FALSIM_PT_REGS_WORDS	21

notrace void falsim_arch_emit(u64 pa)
{
	outl(pa, FALSIM_PORT_EMIT);
}
NOKPROBE_SYMBOL(falsim_arch_emit);

notrace void falsim_arch_after_emit(void)
{
}
NOKPROBE_SYMBOL(falsim_arch_after_emit);

notrace void falsim_arch_clock_exit(void)
{
	inl(FALSIM_PORT_CLOCK);
}
NOKPROBE_SYMBOL(falsim_arch_clock_exit);

notrace void falsim_arch_yield(void)
{
	inl(FALSIM_PORT_CLOCK);
}
NOKPROBE_SYMBOL(falsim_arch_yield);

void falsim_arch_on_switch(struct task_struct *next)
{
}

bool falsim_arch_is_compat_syscall(void)
{
	return in_ia32_syscall();
}

void falsim_arch_swcount_preempt(u64 pc)
{
	(void)pc;
}

int falsim_arch_virtio_slot(phys_addr_t base)
{
	const phys_addr_t start = 0xd0000000ULL;
	const phys_addr_t span = (phys_addr_t)FALSIM_VIRTIO_MAX_SLOTS << 12;

	if (base < start || base >= start + span || (base & 0xfffULL))
		return -1;
	return (int)((base - start) >> 12);
}

void falsim_arch_virtio_notify(u32 val, bool sync)
{
	outl(val, FALSIM_PORT_VIRTIO_NOTIFY);
}

static u32 __init falsim_detect(void)
{
	if (boot_cpu_data.cpuid_level < 0 ||
	    !boot_cpu_has(X86_FEATURE_HYPERVISOR))
		return 0;

	return cpuid_base_hypervisor(FALSIM_SIGNATURE, 0);
}

static u64 falsim_clock_read(struct clocksource *cs)
{
	return falsim_common_clock_read();
}

u64 falsim_kvm_tsc_read(void)
{
	return falsim_clock_read(NULL);
}

static struct clocksource falsim_clocksource = {
	.name	= "falsim",
	.rating	= 400,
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
	outl(delta, FALSIM_PORT_TIMER);
	return 0;
}

static int falsim_timer_shutdown(struct clock_event_device *evt)
{
	if (falsim_common_set_timer(0))
		return 0;
	outl(0, FALSIM_PORT_TIMER);
	return 0;
}

static struct clock_event_device falsim_clockevent = {
	.name			= "falsim",
	.features		= CLOCK_EVT_FEAT_ONESHOT,
	.rating			= 400,
	.set_next_event		= falsim_set_next_event,
	.set_state_shutdown	= falsim_timer_shutdown,
	.set_state_oneshot_stopped = falsim_timer_shutdown,
};

struct clock_event_device *falsim_arch_clockevent(void)
{
	return &falsim_clockevent;
}

DEFINE_IDTENTRY_SYSVEC(sysvec_falsim_callback)
{
	struct pt_regs *old_regs = set_irq_regs(regs);
	u32 pending = xchg(&falsim_shared.pending, 0);

	apic_eoi();
	inc_irq_stat(HYPERVISOR_CALLBACK);
	falsim_common_dispatch_pending(pending);
	set_irq_regs(old_regs);
}

static void __init falsim_timer_init(void)
{
	/*
	 * A nonzero period tells the local APIC code its timer is already
	 * calibrated so it does not spin waiting for ticks.
	 */
	lapic_timer_period = 1;

	__clocksource_register(&falsim_clocksource);

	falsim_clockevent.cpumask = cpumask_of(0);
	clockevents_config_and_register(&falsim_clockevent, NSEC_PER_SEC,
					NSEC_PER_USEC, 0x7fffffff);
}

DECLARE_STATIC_CALL(x86_idle, default_idle);

static void __cpuidle falsim_idle(void)
{
	asm volatile("sti; nop" ::: "memory");
	if (!need_resched())
		outl(0, FALSIM_PORT_IDLE);
	raw_local_irq_disable();
}

static void falsim_get_wallclock(struct timespec64 *now)
{
	now->tv_sec = READ_ONCE(falsim_shared.epoch);
	now->tv_nsec = 0;
}

static int falsim_set_wallclock(const struct timespec64 *now)
{
	return -ENODEV;
}

static void falsim_power_off(void)
{
	outl(FALSIM_EXIT_POWER_OFF, FALSIM_PORT_EXIT);
}

static void falsim_restart(char *cmd)
{
	outl(FALSIM_EXIT_RESTART, FALSIM_PORT_EXIT);
}

static void falsim_emergency_restart(void)
{
	outl(FALSIM_EXIT_RESTART, FALSIM_PORT_EXIT);
}

static void falsim_halt(void)
{
	outl(FALSIM_EXIT_HALT, FALSIM_PORT_EXIT);
}

static void __init falsim_parse_smp_config(void)
{
	register_lapic_address(APIC_DEFAULT_PHYS_BASE);
	topology_register_apic(0, CPU_ACPIID_INVALID, true);
	smp_found_config = 1;
}

static void __init falsim_publish_tasks(void)
{
	struct falsim_tasks *t = &falsim_shared.tasks;

	BUILD_BUG_ON(sizeof(struct pt_regs) != FALSIM_PT_REGS_WORDS * sizeof(u64));
	BUILD_BUG_ON(offsetof(struct pt_regs, ss) !=
		     (FALSIM_PT_REGS_WORDS - 1) * sizeof(u64));

	t->init_task = (u64)&init_task;
	t->current_task = (u64)per_cpu_ptr(&current_task, 0);
	t->page_offset = PAGE_OFFSET;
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
	t->pt_regs = THREAD_SIZE - TOP_OF_KERNEL_STACK_PADDING -
		     sizeof(struct pt_regs);
	falsim_shared.fsbase = offsetof(struct task_struct, thread.fsbase);
	falsim_shared.gsbase = offsetof(struct task_struct, thread.gsbase);
}

static void __init falsim_init_platform(void)
{
	falsim_running = true;
	falsim_publish_tasks();
	falsim_common_init_shared();
	outl(__pa_symbol(&falsim_shared), FALSIM_PORT_SETUP);

	/*
	 * RDTSC traps in every user task (see falsim_fixup_rdtsc). CR4.TSD is
	 * set in falsim_arch_events_init() after cpu_init() runs.
	 */
	set_thread_flag(TIF_NOTSC);

	sysvec_install(HYPERVISOR_CALLBACK_VECTOR, sysvec_falsim_callback);

	/* Keep pre_vector_init (init_ISA_irqs) so virtio_mmio GSIs have a domain. */
	x86_init.timers.timer_init		= falsim_timer_init;
	x86_init.mpparse.find_mptable		= x86_init_noop;
	x86_init.mpparse.early_parse_smp_cfg	= x86_init_noop;
	x86_init.mpparse.parse_smp_cfg		= falsim_parse_smp_config;

	x86_platform.get_wallclock		= falsim_get_wallclock;
	x86_platform.set_wallclock		= falsim_set_wallclock;
	x86_platform.legacy.rtc			= 0;
	x86_platform.legacy.warm_reset		= 0;
	x86_platform.legacy.i8042		= X86_LEGACY_I8042_PLATFORM_ABSENT;

	pm_power_off				= falsim_power_off;
	machine_ops.power_off			= falsim_power_off;
	machine_ops.restart			= falsim_restart;
	machine_ops.emergency_restart		= falsim_emergency_restart;
	machine_ops.halt			= falsim_halt;

	static_call_update(x86_idle, falsim_idle);

	register_console(&falsim_console);
}

void __init falsim_arch_events_init(void)
{
	cr4_set_bits(X86_CR4_TSD);
}

/*
 * Insert legacy persistent memory ranges into the iomem tree without PCI so
 * e820_pmem binds to the input image.
 */
static int __init falsim_reserve_resources(void)
{
	if (falsim_running)
		e820__reserve_resources_late();
	return 0;
}
subsys_initcall(falsim_reserve_resources);

static bool __init falsim_x2apic_available(void)
{
	return false;
}

const __initconst struct hypervisor_x86 x86_hyper_falsim = {
	.name			= "Falsim",
	.detect			= falsim_detect,
	.type			= X86_HYPER_FALSIM,
	.init.init_platform	= falsim_init_platform,
	.init.x2apic_available	= falsim_x2apic_available,
	.ignore_nopv		= true,
};

/*
 * Emulate user-space RDTSC / RDTSCP from #GP using the deterministic virtual
 * clock in nanoseconds.
 */
bool falsim_fixup_rdtsc(struct pt_regs *regs)
{
	u8 insn[3];
	unsigned int len;
	u64 now;

	if (!falsim_running)
		return false;
	if (copy_from_user(insn, (void __user *)regs->ip, 2))
		return false;

	if (insn[0] == 0x0f && insn[1] == 0x31) {
		len = 2;
	} else if (insn[0] == 0x0f && insn[1] == 0x01) {
		if (copy_from_user(&insn[2], (void __user *)(regs->ip + 2), 1) ||
		    insn[2] != 0xf9)
			return false;
		len = 3;
		regs->cx = 0;
	} else {
		return false;
	}

	now = falsim_clock_read(&falsim_clocksource);
	regs->ax = lower_32_bits(now);
	regs->dx = upper_32_bits(now);
	regs->ip += len;
	return true;
}
