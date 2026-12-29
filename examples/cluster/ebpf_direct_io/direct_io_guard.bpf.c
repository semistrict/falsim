/* SPDX-License-Identifier: MIT */
/*
 * CO-RE eBPF monitor for the `ebpf_direct_io` Falsim example.
 *
 * Watches a storage process (`cfg.target_pid`) that is supposed to perform all
 * block writes to its data file with `O_DIRECT`:
 *   - `fentry/ext4_sync_file`: records coverage probes (`bpf_falsim_probe`),
 *     tracks peak fsync progress (`bpf_falsim_probe_max`), and updates a
 *     semantic state slot (`bpf_falsim_state_set`) that pairs with userspace
 *     `FALSIM_STATE_TAG` slots during `falsim cluster explore`.
 *   - `fentry/generic_perform_write`: fires only on buffered filesystem writes
 *     (never on `O_DIRECT` / `iomap_dio_rw`). When triggered by the guarded
 *     storage worker, it records a probe and immediately fails the branch via
 *     `bpf_falsim_fail_buf`.
 *
 * Build:
 *   clang -O2 -g -target bpf -I ../../../sdk/c \
 *       -c direct_io_guard.bpf.c -o direct_io_guard.bpf.o
 */
#include "falsim-bpf.h"

#define SEC(name) __attribute__((section(name), used))

static unsigned long long (*bpf_get_current_pid_tgid)(void) = (void *)14;
static long (*bpf_snprintf)(char *str, unsigned int str_size, const char *fmt,
			    unsigned long long *data, unsigned int data_len) =
	(void *)165;

/* Shared config/state placed in a writable `.data` array map. */
struct direct_io_guard_cfg {
	unsigned int target_pid;
	unsigned int armed;
	unsigned int fsync_hits;
	unsigned int buffered_write_hits;
};

/* Non-zero initializer guarantees placement in `.data` instead of `.bss`. */
volatile struct direct_io_guard_cfg cfg = {
	.target_pid = 1,
};

SEC("fentry/ext4_sync_file")
int on_ext4_sync_file(unsigned long long *ctx)
{
	unsigned int pid = (unsigned int)(bpf_get_current_pid_tgid() >> 32);
	unsigned int n;

	(void)ctx;
	if (!cfg.armed || pid != cfg.target_pid)
		return 0;

	n = cfg.fsync_hits + 1;
	cfg.fsync_hits = n;

	bpf_falsim_probe("ebpf_dio_fsync");
	bpf_falsim_probe_max("ebpf_dio_fsync_count", (unsigned long long)n);
	bpf_falsim_state_set(24, (unsigned long long)n);
	return 0;
}

SEC("fentry/generic_perform_write")
int on_generic_perform_write(unsigned long long *ctx)
{
	unsigned int pid = (unsigned int)(bpf_get_current_pid_tgid() >> 32);
	unsigned int hits;
	char msg[64];
	unsigned long long args[2];

	(void)ctx;
	if (!cfg.armed || pid != cfg.target_pid)
		return 0;

	hits = cfg.buffered_write_hits + 1;
	cfg.buffered_write_hits = hits;

	bpf_falsim_probe("ebpf_dio_buffered_write");
	bpf_falsim_state_set(25, (unsigned long long)hits);

	args[0] = (unsigned long long)pid;
	args[1] = (unsigned long long)hits;
	bpf_snprintf(msg, sizeof(msg),
		     "O_DIRECT invariant violated: pid=%llu buffered_writes=%llu",
		     args, sizeof(args));
	bpf_falsim_fail_buf("ebpf_direct_io_page_cache", msg, sizeof(msg));
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
