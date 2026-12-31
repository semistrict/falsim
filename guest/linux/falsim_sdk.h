/* SPDX-License-Identifier: GPL-2.0 */
/*
 * /dev/falsim-sdk, the node's SDK for the VMs inside it (falsim_sdk.c), and
 * what it needs of the rest of the node's kernel.
 */
#ifndef _LINUX_FALSIM_SDK_H
#define _LINUX_FALSIM_SDK_H

#ifdef CONFIG_FALSIM_GUEST
#include <linux/types.h>

struct mutex;
int falsim_io_fault(const char *op, unsigned int fd, const char __user *path);
int falsim_io_seed(u64 *seed);

/* The node's KVM, after each exit of a guest: takes up the guest's marks. */
void falsim_sdk_poll(void);

/* virtio-fs, once it has found the memory of the coverage region. */
void falsim_sdk_set_coverage(phys_addr_t addr, size_t len);

/*
 * Reports text, in two parts, as one write of the current thread to
 * /dev/falsim (falsim_common.c).
 */
void falsim_mark(const void *a, size_t alen, const void *b, size_t blen);

/* Unlocks a mutex of Falsim's, whose wakeups are not the thread's doing. */
void falsim_unlock(struct mutex *lock);
#endif

#endif /* _LINUX_FALSIM_SDK_H */
