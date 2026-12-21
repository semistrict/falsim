/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __ASM_ARM64_FALSUM_H
#define __ASM_ARM64_FALSUM_H

#ifdef CONFIG_FALSUM_GUEST
#include <linux/types.h>

struct cpumask;
struct pt_regs;
struct task_struct;

extern bool falsum_running;
extern bool falsum_has_gic;

void falsum_init_platform(void);
void falsum_timer_init(void);
void falsum_irq_init(void);
void falsum_idle(void);
void falsum_power_off(void);
void falsum_restart(void);
void falsum_halt(void);
u64 falsum_clock_now(void);
u64 falsum_sched_clock(void);
u64 falsum_kvm_counter_read(void);
void falsum_sync_irq(void);
void falsum_poll_irq(void);
unsigned long falsum_get_entropy(void);

void falsum_remember_cpus(struct task_struct *p, const struct cpumask *mask);
void falsum_report_cpus(const struct task_struct *p, struct cpumask *mask);
const struct cpumask *falsum_fold_cpus(const struct cpumask *mask);
unsigned int falsum_user_cpus(void);
void falsum_yield(void);
void falsum_switch(struct task_struct *next, struct task_struct *prev);
#endif

#endif /* __ASM_ARM64_FALSUM_H */
