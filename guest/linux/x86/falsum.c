// SPDX-License-Identifier: GPL-2.0
/*
 * Falsum x86_64 guest platform shim.
 *
 * Supplies the x86-specific transport and hardware hooks for falsum_common.c:
 * CPUID detection, port I/O exits, IDT hypervisor callback vector, virtual
 * clocksource/clockevent, idle exit, wall clock, power/reboot exits, and
 * CR4.TSD / RDTSC user-space trapping.
 */

#include <linux/clockchips.h>
#include <linux/clocksource.h>
#include <linux/console.h>
#include <linux/init.h>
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

#include "falsum_common.h"

/* The CPUID signature the monitor advertises at leaf 0x40000000. */
#define FALSUM_SIGNATURE "FalsumFalsum"

/* Ports the monitor traps. Each access is one exit, and one step. */
#define FALSUM_PORT_EMIT	0x5e0	/* outl: physical address of a record */
#define FALSUM_PORT_CLOCK	0x5e4	/* inl: refresh falsum_shared.now */
#define FALSUM_PORT_TIMER	0x5ec	/* outl: arm the timer, ns from now */
#define FALSUM_PORT_IDLE	0x5f0	/* outl: nothing is runnable */
#define FALSUM_PORT_EXIT	0x5f4	/* outl: stop the machine */
#define FALSUM_PORT_SETUP	0x5f8	/* outl: physical address of falsum_shared */

/*
 * The monitor reads struct pt_regs as this many u64s, in the order of
 * ptrace's user_regs_struct.
 */
#define FALSUM_PT_REGS_WORDS	21

void falsum_arch_emit(u64 pa)
{
	outl(pa, FALSUM_PORT_EMIT);
}

void falsum_arch_after_emit(void)
{
}

void falsum_arch_clock_exit(void)
{
	inl(FALSUM_PORT_CLOCK);
}

void falsum_arch_yield(void)
{
	inl(FALSUM_PORT_CLOCK);
}

void falsum_arch_on_switch(struct task_struct *next)
{
}

bool falsum_arch_is_compat_syscall(void)
{
	return in_ia32_syscall();
}

static u32 __init falsum_detect(void)
{
	if (boot_cpu_data.cpuid_level < 0 ||
	    !boot_cpu_has(X86_FEATURE_HYPERVISOR))
		return 0;

	return cpuid_base_hypervisor(FALSUM_SIGNATURE, 0);
}

static u64 falsum_clock_read(struct clocksource *cs)
{
	return falsum_common_clock_read();
}

u64 falsum_kvm_tsc_read(void)
{
	return falsum_clock_read(NULL);
}

static struct clocksource falsum_clocksource = {
	.name	= "falsum",
	.rating	= 400,
	.read	= falsum_clock_read,
	.mask	= CLOCKSOURCE_MASK(64),
	.mult	= 1,
	.shift	= 0,
	.flags	= CLOCK_SOURCE_IS_CONTINUOUS,
};

static int falsum_set_next_event(unsigned long delta,
				 struct clock_event_device *evt)
{
	outl(delta, FALSUM_PORT_TIMER);
	return 0;
}

static int falsum_timer_shutdown(struct clock_event_device *evt)
{
	outl(0, FALSUM_PORT_TIMER);
	return 0;
}

static struct clock_event_device falsum_clockevent = {
	.name			= "falsum",
	.features		= CLOCK_EVT_FEAT_ONESHOT,
	.rating			= 400,
	.set_next_event		= falsum_set_next_event,
	.set_state_shutdown	= falsum_timer_shutdown,
	.set_state_oneshot_stopped = falsum_timer_shutdown,
};

struct clock_event_device *falsum_arch_clockevent(void)
{
	return &falsum_clockevent;
}

DEFINE_IDTENTRY_SYSVEC(sysvec_falsum_callback)
{
	struct pt_regs *old_regs = set_irq_regs(regs);
	u32 pending = xchg(&falsum_shared.pending, 0);

	apic_eoi();
	inc_irq_stat(HYPERVISOR_CALLBACK);
	falsum_common_dispatch_pending(pending);
	set_irq_regs(old_regs);
}

static void __init falsum_timer_init(void)
{
	/*
	 * A nonzero period tells the local APIC code its timer is already
	 * calibrated so it does not spin waiting for ticks.
	 */
	lapic_timer_period = 1;

	__clocksource_register(&falsum_clocksource);

	falsum_clockevent.cpumask = cpumask_of(0);
	clockevents_config_and_register(&falsum_clockevent, NSEC_PER_SEC,
					NSEC_PER_USEC, 0x7fffffff);
}

DECLARE_STATIC_CALL(x86_idle, default_idle);

static void __cpuidle falsum_idle(void)
{
	asm volatile("sti; nop" ::: "memory");
	if (!need_resched())
		outl(0, FALSUM_PORT_IDLE);
	raw_local_irq_disable();
}

static void falsum_get_wallclock(struct timespec64 *now)
{
	now->tv_sec = READ_ONCE(falsum_shared.epoch);
	now->tv_nsec = 0;
}

static int falsum_set_wallclock(const struct timespec64 *now)
{
	return -ENODEV;
}

static void falsum_power_off(void)
{
	outl(FALSUM_EXIT_POWER_OFF, FALSUM_PORT_EXIT);
}

static void falsum_restart(char *cmd)
{
	outl(FALSUM_EXIT_RESTART, FALSUM_PORT_EXIT);
}

static void falsum_emergency_restart(void)
{
	outl(FALSUM_EXIT_RESTART, FALSUM_PORT_EXIT);
}

static void falsum_halt(void)
{
	outl(FALSUM_EXIT_HALT, FALSUM_PORT_EXIT);
}

static void __init falsum_parse_smp_config(void)
{
	register_lapic_address(APIC_DEFAULT_PHYS_BASE);
	topology_register_apic(0, CPU_ACPIID_INVALID, true);
	smp_found_config = 1;
}

static void __init falsum_publish_tasks(void)
{
	struct falsum_tasks *t = &falsum_shared.tasks;

	BUILD_BUG_ON(sizeof(struct pt_regs) != FALSUM_PT_REGS_WORDS * sizeof(u64));
	BUILD_BUG_ON(offsetof(struct pt_regs, ss) !=
		     (FALSUM_PT_REGS_WORDS - 1) * sizeof(u64));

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
	falsum_shared.fsbase = offsetof(struct task_struct, thread.fsbase);
	falsum_shared.gsbase = offsetof(struct task_struct, thread.gsbase);
}

static void __init falsum_init_platform(void)
{
	falsum_running = true;
	falsum_publish_tasks();
	falsum_common_init_shared();
	outl(__pa_symbol(&falsum_shared), FALSUM_PORT_SETUP);

	/*
	 * RDTSC traps in every user task (see falsum_fixup_rdtsc). CR4.TSD is
	 * set in falsum_arch_events_init() after cpu_init() runs.
	 */
	set_thread_flag(TIF_NOTSC);

	sysvec_install(HYPERVISOR_CALLBACK_VECTOR, sysvec_falsum_callback);

	/* Keep pre_vector_init (init_ISA_irqs) so virtio_mmio GSIs have a domain. */
	x86_init.timers.timer_init		= falsum_timer_init;
	x86_init.mpparse.find_mptable		= x86_init_noop;
	x86_init.mpparse.early_parse_smp_cfg	= x86_init_noop;
	x86_init.mpparse.parse_smp_cfg		= falsum_parse_smp_config;

	x86_platform.get_wallclock		= falsum_get_wallclock;
	x86_platform.set_wallclock		= falsum_set_wallclock;
	x86_platform.legacy.rtc			= 0;
	x86_platform.legacy.warm_reset		= 0;
	x86_platform.legacy.i8042		= X86_LEGACY_I8042_PLATFORM_ABSENT;

	pm_power_off				= falsum_power_off;
	machine_ops.power_off			= falsum_power_off;
	machine_ops.restart			= falsum_restart;
	machine_ops.emergency_restart		= falsum_emergency_restart;
	machine_ops.halt			= falsum_halt;

	static_call_update(x86_idle, falsum_idle);

	register_console(&falsum_console);
}

void __init falsum_arch_events_init(void)
{
	cr4_set_bits(X86_CR4_TSD);
}

/*
 * Insert legacy persistent memory ranges into the iomem tree without PCI so
 * e820_pmem binds to the input image.
 */
static int __init falsum_reserve_resources(void)
{
	if (falsum_running)
		e820__reserve_resources_late();
	return 0;
}
subsys_initcall(falsum_reserve_resources);

static bool __init falsum_x2apic_available(void)
{
	return false;
}

const __initconst struct hypervisor_x86 x86_hyper_falsum = {
	.name			= "Falsum",
	.detect			= falsum_detect,
	.type			= X86_HYPER_FALSUM,
	.init.init_platform	= falsum_init_platform,
	.init.x2apic_available	= falsum_x2apic_available,
	.ignore_nopv		= true,
};

/*
 * Emulate user-space RDTSC / RDTSCP from #GP using the deterministic virtual
 * clock in nanoseconds.
 */
bool falsum_fixup_rdtsc(struct pt_regs *regs)
{
	u8 insn[3];
	unsigned int len;
	u64 now;

	if (!falsum_running)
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

	now = falsum_clock_read(&falsum_clocksource);
	regs->ax = lower_32_bits(now);
	regs->dx = upper_32_bits(now);
	regs->ip += len;
	return true;
}
