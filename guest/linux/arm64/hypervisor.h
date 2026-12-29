/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __ASM_ARM64_FALSIM_H
#define __ASM_ARM64_FALSIM_H

#ifdef CONFIG_FALSIM_GUEST
#include <linux/types.h>

struct cpumask;
struct pt_regs;
struct task_struct;

extern bool falsim_running;
extern bool falsim_has_gic;

void falsim_init_platform(void);
void falsim_timer_init(void);
void falsim_irq_init(void);
void falsim_idle(void);
void falsim_power_off(void);
void falsim_restart(void);
void falsim_halt(void);
u64 falsim_clock_now(void);
u64 falsim_sched_clock(void);
u64 falsim_kvm_counter_read(void);
void falsim_sync_irq(void);
void falsim_poll_irq(void);
unsigned long falsim_get_entropy(void);

void falsim_remember_cpus(struct task_struct *p, const struct cpumask *mask);
void falsim_report_cpus(const struct task_struct *p, struct cpumask *mask);
const struct cpumask *falsim_fold_cpus(const struct cpumask *mask);
unsigned int falsim_user_cpus(void);
void falsim_yield(void);
void falsim_yield_noexit(void);
bool falsim_sched_fuzz_hit(void);
u32 falsim_sched_fuzz_u32(u32 bound);
void falsim_sched_fuzz_record_event(void);
void falsim_switch(struct task_struct *next, struct task_struct *prev);
bool falsim_virtio_fast_enabled(void);
int falsim_virtio_mmio_slot(phys_addr_t base);
void falsim_virtio_register_irq(u32 slot,
				void (*handler)(void *opaque, u32 status),
				void *opaque);
void falsim_virtio_unregister_irq(u32 slot);
void falsim_virtio_clear_isr(u32 slot);
void falsim_virtio_notify_sync_begin(void);
void falsim_virtio_notify_sync_end(void);
bool falsim_virtio_sync_active(void);
void falsim_virtio_notify(u32 slot, u32 qidx, bool sync);
#endif

#endif /* __ASM_ARM64_FALSIM_H */
